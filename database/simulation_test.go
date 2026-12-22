package database

import (
	"context"
	"encoding/binary"
	"errors"
	"iter"
	"maps"
	"math/rand/v2"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

var (
	errPowerCut         = errors.New("power cut")
	errStoreUnreachable = errors.New("store unreachable")
)

// simulatedDisk keeps written sectors apart from durable ones, so a power cut
// can lose, keep or tear each unsynced write.
type simulatedDisk struct {
	mu       sync.Mutex
	durable  map[int64][]byte
	unsynced map[int64][][]byte // every version written since the last sync

	// requestsLeft counts down to a power cut; negative means never.
	requestsLeft int
}

func (d *simulatedDisk) ReadAt(p []byte, offset int64) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.requestsLeft == 0 {
		return 0, errPowerCut
	}
	for done := 0; done < len(p); done += sectorSize {
		sector := offset + int64(done)
		contents := d.durable[sector]
		if versions := d.unsynced[sector]; len(versions) > 0 {
			contents = versions[len(versions)-1]
		}
		clear(p[done : done+sectorSize])
		copy(p[done:], contents)
	}
	return len(p), nil
}

func (d *simulatedDisk) WriteAt(p []byte, offset int64) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.requestsLeft == 0 {
		return 0, errPowerCut
	}
	for done := 0; done < len(p); done += sectorSize {
		sector := offset + int64(done)
		d.unsynced[sector] = append(d.unsynced[sector],
			slices.Clone(p[done:done+sectorSize]))
	}
	return len(p), d.spendRequest()
}

func (d *simulatedDisk) Sync() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.requestsLeft == 0 {
		return errPowerCut
	}
	if err := d.spendRequest(); err != nil {
		return err
	}
	for sector, versions := range d.unsynced {
		d.durable[sector] = versions[len(versions)-1]
	}
	clear(d.unsynced)
	return nil
}

func (d *simulatedDisk) spendRequest() error {
	if d.requestsLeft < 0 {
		return nil
	}
	d.requestsLeft--
	if d.requestsLeft == 0 {
		return errPowerCut
	}
	return nil
}

// afterPowerCut returns the disk as found afterwards. Each unsynced sector holds
// its old contents, any version written since, or a mix of two.
func (d *simulatedDisk) afterPowerCut(random *rand.Rand) *simulatedDisk {
	d.mu.Lock()
	defer d.mu.Unlock()
	found := newSimulatedDisk()
	found.durable = maps.Clone(d.durable)
	for _, sector := range slices.Sorted(maps.Keys(d.unsynced)) {
		versions := d.unsynced[sector]
		old := make([]byte, sectorSize)
		copy(old, d.durable[sector])
		versions = append([][]byte{old}, versions...)
		kept := slices.Clone(versions[random.IntN(len(versions))])
		if random.IntN(4) == 0 {
			torn := 512 * random.IntN(sectorSize/512)
			copy(kept[torn:], versions[random.IntN(len(versions))][torn:])
		}
		found.durable[sector] = kept
	}
	return found
}

// copyOfDisk is what a host would keep to put back later.
func (d *simulatedDisk) copyOfDisk() *simulatedDisk {
	d.mu.Lock()
	defer d.mu.Unlock()
	kept := newSimulatedDisk()
	kept.durable = maps.Clone(d.durable)
	for sector, versions := range d.unsynced {
		kept.durable[sector] = versions[len(versions)-1]
	}
	return kept
}

// flipBit changes one bit of what is stored at offset.
func (d *simulatedDisk) flipBit(offset int64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	sector := offset / sectorSize * sectorSize
	changed := make([]byte, sectorSize)
	copy(changed, d.durable[sector])
	changed[offset%sectorSize] ^= 1
	d.durable[sector] = changed
}

// copyRange copies length bytes of another disk's contents over this one's.
func (d *simulatedDisk) copyRange(from *simulatedDisk, offset, length int64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for sector := offset; sector < offset+length; sector += sectorSize {
		d.durable[sector] = from.durable[sector]
	}
}

// simulatedStore is a CheckpointStore shared by writers through storeClients.
type simulatedStore struct {
	mu          sync.Mutex
	sealed      map[uint64][][]byte
	publishedAt map[uint64]time.Time
}

func (s *simulatedStore) client() *storeClient {
	return &storeClient{simulatedStore: s}
}

// storeClient is one writer's connection to the store.
type storeClient struct {
	*simulatedStore
	mu          sync.Mutex
	unreachable bool
	loseReplies bool // publish succeeds but reports a failure, and reads fail
}

func (c *storeClient) Publish(_ context.Context, number uint64, sealed []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.unreachable {
		return errStoreUnreachable
	}
	c.simulatedStore.mu.Lock()
	defer c.simulatedStore.mu.Unlock()
	if c.sealed[number] != nil {
		return errors.New("number is taken")
	}
	c.sealed[number] = [][]byte{slices.Clone(sealed)}
	c.publishedAt[number] = time.Now()
	return nil
}

func (c *storeClient) Read(_ context.Context, number uint64) ([]StoredCheckpoint, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.unreachable {
		return nil, errStoreUnreachable
	}
	if c.loseReplies {
		return nil, errStoreUnreachable
	}
	c.simulatedStore.mu.Lock()
	defer c.simulatedStore.mu.Unlock()
	var stored []StoredCheckpoint
	for _, sealed := range c.sealed[number] {
		stored = append(stored, StoredCheckpoint{
			Sealed: sealed, PublishedAt: c.publishedAt[number],
		})
	}
	return stored, nil
}

func (c *storeClient) Numbers(context.Context) iter.Seq2[uint64, error] {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.unreachable {
		return func(yield func(uint64, error) bool) { yield(0, errStoreUnreachable) }
	}
	c.simulatedStore.mu.Lock()
	defer c.simulatedStore.mu.Unlock()
	numbers := slices.Sorted(maps.Keys(c.sealed))
	return func(yield func(uint64, error) bool) {
		for _, number := range slices.Backward(numbers) {
			if !yield(number, nil) {
				return
			}
		}
	}
}

func (c *storeClient) setUnreachable(unreachable bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.unreachable = unreachable
}

func (c *storeClient) setLoseReplies(loseReplies bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.loseReplies = loseReplies
}

func newSimulatedDisk() *simulatedDisk {
	return &simulatedDisk{
		durable:      make(map[int64][]byte),
		unsynced:     make(map[int64][][]byte),
		requestsLeft: -1,
	}
}

func newSimulatedStore() *simulatedStore {
	return &simulatedStore{
		sealed:      make(map[uint64][][]byte),
		publishedAt: make(map[uint64]time.Time),
	}
}

func testOptions() Options {
	key := make([]byte, 32)
	key[0] = 7
	return Options{
		Key:                key,
		DatabaseID:         [32]byte{1, 2, 3},
		CheckpointInterval: 30 * time.Second,
		MaxUnprotectedAge:  60 * time.Second,
		TagCacheSize:       2 * blockSize,
	}
}

// testCheckpoint sizes the smallest disk for a volume, plus spare slots.
func testCheckpoint(blockCount, spareSlots uint64) Checkpoint {
	treeSlots := 2 * treeNodeCount(blockCount)
	return Checkpoint{
		BlockCount: blockCount,
		SlotCount:  1 + blockCount + treeSlots + maxCommitEntries + spareSlots,
		CommitLog:  CommitLog{SegmentSize: commitRecordSize(maxCommitEntries)},
	}
}

// formatVolume returns an empty volume's disk and store.
func formatVolume(t *testing.T, first Checkpoint) (*simulatedDisk, *simulatedStore) {
	t.Helper()
	store := newSimulatedStore()
	require.NoError(t, Format(t.Context(), store.client(), testOptions(), first))
	return newSimulatedDisk(), store
}

func openVolume(t *testing.T, disk Disk, store CheckpointStore) *Volume {
	t.Helper()
	v, err := Open(t.Context(), disk, store, testOptions())
	require.NoError(t, err)
	return v
}

// stampedHalf is half a block filled with stamp, which identifies one write.
func stampedHalf(stamp uint64) []byte {
	half := make([]byte, 0, sectorSize)
	for len(half) < sectorSize {
		half = binary.LittleEndian.AppendUint64(half, stamp)
	}
	return half
}

func writeStamp(t *testing.T, v *Volume, half int, stamp uint64) {
	t.Helper()
	_, err := v.WriteAt(stampedHalf(stamp), int64(half)*sectorSize)
	require.NoError(t, err)
}

// readStamps returns the stamp of every half block, or an error if any is mixed.
func readStamps(v *Volume) ([]uint64, error) {
	contents := make([]byte, v.Size())
	if _, err := v.ReadAt(contents, 0); err != nil {
		return nil, err
	}
	stamps := make([]uint64, len(contents)/sectorSize)
	for half := range stamps {
		stored := contents[half*sectorSize:][:sectorSize]
		stamps[half] = binary.LittleEndian.Uint64(stored)
		if !slices.Equal(stored, stampedHalf(stamps[half])) {
			return nil, errors.New("half block mixes two writes")
		}
	}
	return stamps, nil
}
