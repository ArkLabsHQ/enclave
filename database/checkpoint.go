package database

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"
)

const (
	checkpointMagic = "enclave database checkpoint\n"

	// publishTimeout bounds one attempt to publish a checkpoint.
	publishTimeout = 10 * time.Second
)

var (
	// ErrSuperseded means another writer holds the next checkpoint number.
	ErrSuperseded = errors.New("another writer has taken over the database")

	// ErrFormatted means the store already holds a checkpoint.
	ErrFormatted = errors.New("the store already holds a checkpoint")

	errNoCheckpoint = errors.New("no checkpoint of this database")
)

// CommitLog is where to start replaying: the first commit, at the beginning of
// Segment. The log has two segments of SegmentSize bytes.
type CommitLog struct {
	WriterID    [16]byte
	Sequence    uint64
	Segment     uint64
	SegmentSize uint64
}

func (l CommitLog) logOffset(segment, offset uint64) int64 {
	return int64(segment*l.SegmentSize + offset)
}

// validate requires whole sectors and room for the largest commit.
func (l CommitLog) validate() error {
	if l.SegmentSize%sectorSize != 0 {
		return fmt.Errorf("commit log segment of %d bytes is not a multiple of %d",
			l.SegmentSize, sectorSize)
	}
	if recordSize := commitRecordSize(maxCommitEntries); l.SegmentSize < recordSize {
		return fmt.Errorf("commit log segment of %d bytes is below the minimum %d",
			l.SegmentSize, recordSize)
	}
	return nil
}

// Checkpoint is the root of trust for one recoverable state of a volume.
type Checkpoint struct {
	DatabaseID [32]byte
	// CheckpointID is this checkpoint's number, counting from 1.
	CheckpointID uint64
	// WriterID is the random ID of one start of the database. Its commits have it too.
	WriterID [16]byte

	MerkleRoot blockTag
	RootSlot   uint64

	CommitLog CommitLog

	// The disk holds the commit log, then the slots.
	BlockCount uint64
	SlotCount  uint64

	// MaxUnprotectedAge is how long this writer may go on after being replaced.
	MaxUnprotectedAge time.Duration
}

func (c Checkpoint) holdsSlot(slot uint64) bool {
	return slot != noSlot && slot < c.SlotCount
}

// slotOffset finds a slot on the disk. The slots come after both log segments.
func (c Checkpoint) slotOffset(slot uint64) int64 {
	return int64(2*c.CommitLog.SegmentSize + slot*blockSize)
}

// validate requires room for one commit and one saved tree beside a full volume,
// without which a writer could wait for space forever.
func (c Checkpoint) validate() error {
	if c.BlockCount == 0 {
		return errors.New("the volume has no blocks")
	}
	if err := c.CommitLog.validate(); err != nil {
		return err
	}
	if needed := minimumSlotCount(c.BlockCount); c.SlotCount < needed {
		return fmt.Errorf("the disk has room for %d slots, the volume needs at least %d",
			c.SlotCount, needed)
	}
	return nil
}

func (c Checkpoint) seal(checkpointKey []byte) ([]byte, error) {
	sealed, err := binary.Append([]byte(checkpointMagic), binary.LittleEndian, c)
	if err != nil {
		return nil, fmt.Errorf("encode checkpoint: %w", err)
	}
	return append(sealed, authenticate(checkpointKey, sealed)...), nil
}

// publish returns nil once the store holds exactly this checkpoint,
// and ErrSuperseded if it holds another. After any other error the outcome is
// unknown, and the same checkpoint may be published again.
func (c Checkpoint) publish(
	ctx context.Context, store CheckpointStore, checkpointKey []byte,
) error {
	sealed, err := c.seal(checkpointKey)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, publishTimeout)
	defer cancel()

	publishErr := store.Publish(ctx, c.CheckpointID, sealed)
	authentic, err := readAuthentic(
		ctx, store, checkpointKey, c.DatabaseID, c.CheckpointID)
	if err != nil {
		return errors.Join(publishErr, err)
	}
	if len(authentic) == 0 {
		return fmt.Errorf("publish checkpoint %d: %w", c.CheckpointID,
			errors.Join(publishErr, errNoCheckpoint))
	}
	if !slices.Equal(authentic, []Checkpoint{c}) {
		return fmt.Errorf("%w: checkpoint %d is taken", ErrSuperseded, c.CheckpointID)
	}
	return nil
}

// publishTimes returns when the store received each copy of this checkpoint, by
// the store's clock, earliest first. The host can store copies of its own.
func (c Checkpoint) publishTimes(
	ctx context.Context, store CheckpointStore, checkpointKey []byte,
) ([]time.Time, error) {
	sealed, err := c.seal(checkpointKey)
	if err != nil {
		return nil, err
	}
	stored, err := store.Read(ctx, c.CheckpointID)
	if err != nil {
		return nil, fmt.Errorf("read checkpoint %d: %w", c.CheckpointID, err)
	}
	var copyTimes []time.Time
	for _, storedCheckpoint := range stored {
		if bytes.Equal(storedCheckpoint.Sealed, sealed) {
			copyTimes = append(copyTimes, storedCheckpoint.PublishedAt)
		}
	}
	if len(copyTimes) == 0 {
		return nil, fmt.Errorf("checkpoint %d: %w", c.CheckpointID, errNoCheckpoint)
	}
	slices.SortFunc(copyTimes, time.Time.Compare)
	// A missing time must not shorten the wait.
	if copyTimes[0].IsZero() {
		return nil, fmt.Errorf("the store gave no time for checkpoint %d", c.CheckpointID)
	}
	return copyTimes, nil
}

// openCheckpoint returns the checkpoint if this database wrote it as checkpointID.
func openCheckpoint(
	checkpointKey []byte, databaseID [32]byte, checkpointID uint64, storedCheckpoint []byte,
) (Checkpoint, error) {
	var checkpoint Checkpoint
	size := len(checkpointMagic) + binary.Size(checkpoint)
	if len(storedCheckpoint) != size+sha256.Size {
		return Checkpoint{}, errors.New("unexpected length")
	}
	if !hmac.Equal(storedCheckpoint[size:], authenticate(checkpointKey, storedCheckpoint[:size])) {
		return Checkpoint{}, errors.New("not authentic")
	}
	encoded, ok := bytes.CutPrefix(storedCheckpoint[:size], []byte(checkpointMagic))
	if !ok {
		return Checkpoint{}, errors.New("not a checkpoint")
	}
	if _, err := binary.Decode(encoded, binary.LittleEndian, &checkpoint); err != nil {
		return Checkpoint{}, err
	}
	if checkpoint.DatabaseID != databaseID {
		return Checkpoint{}, errors.New("belongs to another database")
	}
	if checkpoint.CheckpointID != checkpointID {
		return Checkpoint{}, fmt.Errorf("was published as number %d", checkpoint.CheckpointID)
	}
	return checkpoint, nil
}

// latestCheckpoint returns the newest authentic checkpoint. One that cannot be
// read stops the search, since it may be the newest; forgeries are skipped.
func latestCheckpoint(
	ctx context.Context, store CheckpointStore, checkpointKey []byte, databaseID [32]byte,
) (Checkpoint, error) {
	forged := 0
	for checkpointID, err := range store.Numbers(ctx) {
		if err != nil {
			return Checkpoint{}, fmt.Errorf("list checkpoints: %w", err)
		}
		authentic, err := readAuthentic(ctx, store, checkpointKey, databaseID, checkpointID)
		if err != nil {
			return Checkpoint{}, err
		}
		switch len(authentic) {
		case 0:
			forged++
		case 1:
			return authentic[0], nil
		default:
			return Checkpoint{}, fmt.Errorf("two writers published checkpoint %d", checkpointID)
		}
	}
	return Checkpoint{}, fmt.Errorf("%w: %d forged", errNoCheckpoint, forged)
}

// readAuthentic returns each different checkpoint this database published as checkpointID.
func readAuthentic(
	ctx context.Context, store CheckpointStore,
	checkpointKey []byte, databaseID [32]byte, checkpointID uint64,
) ([]Checkpoint, error) {
	stored, err := store.Read(ctx, checkpointID)
	if err != nil {
		return nil, fmt.Errorf("read checkpoint %d: %w", checkpointID, err)
	}
	var authentic []Checkpoint
	for _, storedCheckpoint := range stored {
		checkpoint, err := openCheckpoint(
			checkpointKey, databaseID, checkpointID, storedCheckpoint.Sealed)
		if err != nil {
			slog.Warn("ignoring a forged checkpoint", "number", checkpointID, "error", err)
			continue
		}
		if !slices.Contains(authentic, checkpoint) {
			authentic = append(authentic, checkpoint)
		}
	}
	return authentic, nil
}

// minimumSlotCount is the fewest slots with which a full volume can still write:
//   - slot 0, which is never used
//   - one slot per block and one per tree node, for the full volume itself
//   - one per tree node again: a checkpoint saves each changed node to a new slot,
//     and the old slot stays in use until that checkpoint is confirmed
//   - maxCommitEntries, for the largest commit, whose new blocks need free slots
//     while the blocks they replace are still held by the last checkpoint
func minimumSlotCount(blockCount uint64) uint64 {
	return 1 + blockCount + 2*treeNodeCount(blockCount) + maxCommitEntries
}
