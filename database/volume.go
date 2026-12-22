// Package database stores a block device on a disk its host controls, so that
// any change the host makes to it is detected.
package database

import (
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sync/errgroup"
)

const (
	blockSize  = 8192
	sectorSize = 4096

	// maxBufferedBlocks is how many blocks wait in memory before a write
	// commits them itself instead of leaving it to the next flush.
	maxBufferedBlocks = 4096

	// diskParallelism bounds the disk requests one operation has in flight.
	diskParallelism = 32

	checkpointRetryDelay = time.Second

	// storeClockMargin allows for the store's clock when two of its times are compared.
	storeClockMargin = 5 * time.Second
)

var (
	// ErrIntegrity means the disk does not hold what this volume wrote.
	ErrIntegrity = errors.New("storage failed authentication")
	// ErrClosed means the volume was closed.
	ErrClosed = errors.New("volume is closed")
	// ErrOutOfRange means a request reaches beyond the volume.
	ErrOutOfRange = errors.New("request is outside the volume")
)

// Disk is the untrusted storage beneath a volume. Offsets, lengths and buffers
// are multiples of sectorSize.
type Disk interface {
	io.ReaderAt
	io.WriterAt
	// Sync returns once every completed write is durable.
	Sync() error
}

// Options configures a volume.
type Options struct {
	// Key is the 32-byte secret that all of the volume's keys derive from.
	Key        []byte
	DatabaseID [32]byte
	// CheckpointInterval is how often a checkpoint is published.
	CheckpointInterval time.Duration
	// MaxUnprotectedAge is how long flushes are acknowledged after the last
	// confirmed checkpoint. It bounds what a host can roll back unnoticed.
	MaxUnprotectedAge time.Duration
	// TagCacheSize is the memory in bytes for block tags.
	TagCacheSize int
}

type volumeKeys struct {
	block      []byte
	commit     []byte
	checkpoint []byte
	blockMACs  *sync.Pool // of hash.Hash
}

// pendingCheckpoint is on disk but not confirmed by the store.
type pendingCheckpoint struct {
	checkpoint Checkpoint
	images     []nodeImage // nil once written
	firstTried time.Time
}

// Volume is an authenticated block device. Its methods may be called
// concurrently.
type Volume struct {
	disk       Disk
	store      CheckpointStore
	options    Options
	keys       volumeKeys
	checkpoint Checkpoint // claimed on opening, and never changed after
	writer     [16]byte

	checkpointMu                sync.Mutex // one checkpoint at a time
	pending                     *pendingCheckpoint
	latestConfirmedCheckpointID uint64

	flushMu      sync.Mutex // one flush at a time
	commitBuffer []byte

	commitMu     sync.Mutex // everything a commit changes
	slots        *slotAllocator
	nextSequence uint64
	nextSegment  uint64 // where the next commit record goes: its segment,
	nextOffset   uint64 // and its offset within that segment

	mu             sync.RWMutex // everything a read looks at
	tree           *tagTree
	buffered       map[uint64][]byte // written, not yet being committed
	committing     map[uint64][]byte // being committed by the current flush
	protectedSince time.Time         // when the last confirmed publish began
	failure        error
	stateChanged   chan struct{} // closed on a confirmed checkpoint or failure

	partialWrites    [256]sync.Mutex // by block, for read-modify-write
	checkpointWanted chan struct{}
	stopCheckpoints  context.CancelFunc
	checkpointsDone  chan struct{}
}

// Open takes over a volume and recovers every acknowledged write. It claims the
// next checkpoint first, waits until the previous writer must have stopped, and
// only then reads that writer's last commits.
func Open(
	ctx context.Context, disk Disk, store CheckpointStore, options Options,
) (*Volume, error) {
	if options.CheckpointInterval <= 0 {
		return nil, errors.New("the checkpoint interval must be positive")
	}
	if options.MaxUnprotectedAge <= options.CheckpointInterval {
		return nil, errors.New("the maximum unprotected age must exceed the checkpoint interval")
	}
	// With less than one page, locate would load and evict the same page forever.
	if options.TagCacheSize < blockSize {
		return nil, fmt.Errorf("the tag cache must be at least %d bytes", blockSize)
	}
	keys, err := deriveVolumeKeys(options)
	if err != nil {
		return nil, err
	}
	v := &Volume{
		disk: disk, store: store, options: options, keys: keys, writer: newWriterID(),
		commitBuffer:     alignedBuffer(maxCommitEntries * blockSize),
		buffered:         make(map[uint64][]byte),
		stateChanged:     make(chan struct{}),
		checkpointWanted: make(chan struct{}, 1),
		checkpointsDone:  make(chan struct{}),
	}
	// Nothing has changed yet: taking the next checkpoint number stops the previous writer.
	previousCheckpoint, successorCheckpoint, err := v.takeOver(ctx)
	if err != nil {
		return nil, err
	}
	takenOverAt := time.Now()
	v.checkpoint = successorCheckpoint
	v.latestConfirmedCheckpointID = successorCheckpoint.CheckpointID

	if err := v.loadTree(successorCheckpoint); err != nil {
		return nil, fmt.Errorf("load the tree of checkpoint %d: %w",
			previousCheckpoint.CheckpointID, err)
	}
	timeLeft, err := v.previousWriterTimeLeft(ctx, previousCheckpoint, successorCheckpoint)
	if err != nil {
		return nil, err
	}
	wait := time.Until(takenOverAt.Add(timeLeft))
	slog.Info("waiting for the previous writer to stop", "wait", wait)
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(wait):
	}

	if err := v.replayCommitLog(successorCheckpoint); err != nil {
		return nil, fmt.Errorf("replay commits after checkpoint %d: %w",
			previousCheckpoint.CheckpointID, err)
	}
	if err := v.Checkpoint(ctx); err != nil {
		return nil, err
	}

	background, stop := context.WithCancel(context.WithoutCancel(ctx))
	v.stopCheckpoints = stop
	go v.runCheckpoints(background)
	return v, nil
}

// Size returns the volume's size in bytes.
func (v *Volume) Size() int64 {
	return int64(v.checkpoint.BlockCount * blockSize)
}

// ReadAt reads verified contents. It fails with ErrIntegrity rather than return
// anything the volume did not write.
func (v *Volume) ReadAt(p []byte, offset int64) (int, error) {
	if err := v.checkRequest(len(p), offset); err != nil {
		return 0, err
	}
	if len(p) == 0 {
		return 0, nil
	}
	first := uint64(offset) / blockSize
	last := (uint64(offset) + uint64(len(p)) - 1) / blockSize
	blocks := alignedBuffer(int(last-first+1) * blockSize)
	if err := v.readBlocks(first, blocks); err != nil {
		return 0, err
	}
	return copy(p, blocks[uint64(offset)%blockSize:]), nil
}

// WriteAt buffers p in memory. It is durable once a later Flush returns.
func (v *Volume) WriteAt(p []byte, offset int64) (int, error) {
	if err := v.checkRequest(len(p), offset); err != nil {
		return 0, err
	}
	for done := 0; done < len(p); {
		position := uint64(offset) + uint64(done)
		within := int(position % blockSize)
		length := min(blockSize-within, len(p)-done)
		if err := v.writeBlock(position/blockSize, within, p[done:done+length]); err != nil {
			return done, err
		}
		done += length
	}
	v.mu.RLock()
	full := len(v.buffered) >= maxBufferedBlocks
	v.mu.RUnlock()
	if full {
		if err := v.commitBuffered(); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

// Flush returns once every completed write is durable and the volume was
// protected by a recent enough checkpoint.
func (v *Volume) Flush() error {
	if err := v.commitBuffered(); err != nil {
		return err
	}
	return v.awaitProtection()
}

// Checkpoint publishes every commit made before it was called. After a failure
// other than ErrSuperseded, calling it again retries the same checkpoint first.
func (v *Volume) Checkpoint(ctx context.Context) error {
	v.checkpointMu.Lock()
	defer v.checkpointMu.Unlock()
	if err := v.failureReason(); err != nil {
		return err
	}
	return v.publishCommitted(ctx)
}

// Close commits what is buffered and publishes a final checkpoint, so that the
// host cannot drop any commit while the volume is closed.
func (v *Volume) Close(ctx context.Context) error {
	giveUp := context.AfterFunc(ctx, func() { v.fail(ErrClosed) })
	defer giveUp()
	defer v.fail(ErrClosed)
	commitErr := v.commitBuffered()
	v.stopCheckpoints()
	<-v.checkpointsDone
	if commitErr != nil {
		return commitErr
	}

	v.checkpointMu.Lock()
	defer v.checkpointMu.Unlock()
	// Nothing may be acknowledged after the final checkpoint.
	v.flushMu.Lock()
	defer v.flushMu.Unlock()
	if err := v.failureReason(); err != nil {
		return err
	}
	v.fail(ErrClosed)
	return v.publishCommitted(ctx)
}

// Wait blocks until the volume has stopped for good, and returns the reason.
func (v *Volume) Wait() error {
	for {
		changed, err := v.watchState()
		if err != nil {
			return err
		}
		<-changed
	}
}

// Scrub verifies every block ever written and returns how many there are.
func (v *Volume) Scrub(ctx context.Context) (uint64, error) {
	const scrubBlocks = treeFanout
	var written atomic.Uint64
	scrubbers, scrubbing := errgroup.WithContext(ctx)
	scrubbers.SetLimit(diskParallelism)
	for first := uint64(0); first < v.checkpoint.BlockCount; first += scrubBlocks {
		if scrubbing.Err() != nil {
			break
		}
		scrubbers.Go(func() error {
			count := min(scrubBlocks, v.checkpoint.BlockCount-first)
			for block := first; block < first+count; block++ {
				location, err := v.locate(block)
				if err != nil {
					return err
				}
				if location.written() {
					written.Add(1)
				}
			}
			return v.readBlocks(first, alignedBuffer(int(count)*blockSize))
		})
	}
	if err := scrubbers.Wait(); err != nil {
		return written.Load(), err
	}
	return written.Load(), ctx.Err()
}

func (v *Volume) checkRequest(length int, offset int64) error {
	if err := v.failureReason(); err != nil {
		return err
	}
	if offset < 0 {
		return ErrOutOfRange
	}
	if int64(length) > v.Size()-offset {
		return ErrOutOfRange
	}
	return nil
}

// writeBlock replaces part or all of one block. Buffered contents are never
// edited in place, so a read or commit that holds them is unaffected.
func (v *Volume) writeBlock(block uint64, within int, p []byte) error {
	partial := &v.partialWrites[block%uint64(len(v.partialWrites))]
	partial.Lock()
	defer partial.Unlock()

	contents := alignedBuffer(blockSize)
	if len(p) < blockSize {
		if err := v.readBlocks(block, contents); err != nil {
			return err
		}
	}
	copy(contents[within:], p)
	v.mu.Lock()
	defer v.mu.Unlock()
	v.buffered[block] = contents
	return nil
}

// readBlocks fills dst, which is aligned and a whole number of blocks.
func (v *Volume) readBlocks(first uint64, dst []byte) error {
	locations := make([]blockLocation, len(dst)/blockSize)
	for i := range locations {
		location, err := v.locate(first + uint64(i))
		if err != nil {
			return err
		}
		locations[i] = location
	}
	var reads errgroup.Group
	for start := 0; start < len(locations); {
		end := start + 1
		for end < len(locations) && locations[end].follows(locations[end-1]) {
			end++
		}
		block, run := first+uint64(start), locations[start:end]
		contents := dst[start*blockSize : end*blockSize]
		reads.Go(func() error { return v.readRun(block, run, contents) })
		start = end
	}
	return reads.Wait()
}

// readRun reads blocks stored in consecutive slots with one disk request.
func (v *Volume) readRun(first uint64, run []blockLocation, dst []byte) error {
	if !run[0].written() {
		clear(dst)
		return nil
	}
	if run[0].contents != nil {
		copy(dst, run[0].contents)
		return nil
	}
	if !v.checkpoint.holdsSlot(run[len(run)-1].slot) {
		return v.integrityFailure("block %d points outside the disk", first)
	}
	if _, err := v.disk.ReadAt(dst, v.checkpoint.slotOffset(run[0].slot)); err != nil {
		return fmt.Errorf("read block %d: %w", first, err)
	}
	for i, location := range run {
		block, contents := first+uint64(i), dst[i*blockSize:(i+1)*blockSize]
		if v.blockTag(block, contents) == location.tag {
			continue
		}
		if err := v.rereadMoved(block, location, contents); err != nil {
			return err
		}
	}
	return nil
}

// rereadMoved retries a block that failed its tag. Its slot may have been reused
// since it was located; if it is still there, the disk is at fault.
func (v *Volume) rereadMoved(block uint64, stale blockLocation, dst []byte) error {
	current, err := v.locate(block)
	if err != nil {
		return err
	}
	if current.contents == nil && current.slot == stale.slot && current.tag == stale.tag {
		return v.integrityFailure("block %d in slot %d", block, stale.slot)
	}
	return v.readRun(block, []blockLocation{current}, dst)
}

func (v *Volume) integrityFailure(format string, args ...any) error {
	err := fmt.Errorf("%w: "+format, append([]any{ErrIntegrity}, args...)...)
	slog.Error("rejected disk contents", "error", err)
	return err
}

// locate finds a block's latest contents, loading its tag page if needed.
func (v *Volume) locate(block uint64) (blockLocation, error) {
	position := nodePosition{index: block / treeFanout}
	v.mu.RLock()
	for _, inMemory := range []map[uint64][]byte{v.buffered, v.committing} {
		if contents, ok := inMemory[block]; ok {
			v.mu.RUnlock()
			return blockLocation{contents: contents}, nil
		}
	}
	page, cached := v.tree.page(position.index)
	tag, slot := v.tree.reference(position)
	v.mu.RUnlock()
	if cached {
		child := block % treeFanout
		return blockLocation{tag: page.tags[child], slot: page.slots[child]}, nil
	}

	page, readErr := v.readNode(position, tag, slot)
	v.mu.Lock()
	currentTag, currentSlot := v.tree.reference(position)
	// The read counts only if the node is neither cached nor replaced meanwhile.
	if v.tree.levels[0][position.index] == nil && currentTag == tag && currentSlot == slot {
		if readErr != nil {
			v.mu.Unlock()
			return blockLocation{}, readErr
		}
		v.tree.put(position, page)
		v.tree.evict()
	}
	v.mu.Unlock()
	// Start over: the block may have been written or committed meanwhile.
	return v.locate(block)
}

// readNode reads a node and checks it against the tag its parent holds.
func (v *Volume) readNode(position nodePosition, tag blockTag, slot uint64) (*treeNode, error) {
	if !v.checkpoint.holdsSlot(slot) {
		return nil, fmt.Errorf("%w: tree node %v points outside the disk", ErrIntegrity, position)
	}
	encoded := alignedBuffer(blockSize)
	if _, err := v.disk.ReadAt(encoded, v.checkpoint.slotOffset(slot)); err != nil {
		return nil, fmt.Errorf("read tree node: %w", err)
	}
	node := decodeTreeNode(encoded)
	if node.digest(position.level) != tag {
		return nil, fmt.Errorf("%w: tree node %v in slot %d", ErrIntegrity, position, slot)
	}
	return node, nil
}

// blockTag returns HMAC-SHA256(block key, index || contents).
func (v *Volume) blockTag(block uint64, contents []byte) blockTag {
	mac := v.keys.blockMACs.Get().(hash.Hash)
	mac.Reset()
	var index [8]byte
	binary.LittleEndian.PutUint64(index[:], block)
	mac.Write(index[:])
	mac.Write(contents)
	var tag blockTag
	mac.Sum(tag[:0])
	v.keys.blockMACs.Put(mac)
	return tag
}

// commitBuffered makes every write completed before the call durable. Flushes
// that queue here find their writes already committed by the one before.
func (v *Volume) commitBuffered() error {
	v.flushMu.Lock()
	defer v.flushMu.Unlock()
	v.mu.Lock()
	if v.failure != nil {
		defer v.mu.Unlock()
		return v.failure
	}
	if len(v.buffered) == 0 {
		v.mu.Unlock()
		return nil
	}
	v.committing, v.buffered = v.buffered, make(map[uint64][]byte)
	v.mu.Unlock()

	blocks := slices.Sorted(maps.Keys(v.committing))
	for batch := range slices.Chunk(blocks, maxCommitEntries) {
		if err := v.commit(batch); err != nil {
			v.fail(err)
			return err
		}
	}
	v.mu.Lock()
	v.committing = nil
	v.mu.Unlock()
	return nil
}

// commit writes a batch to free slots and then the record that makes it count.
func (v *Volume) commit(blocks []uint64) error {
	entries := make([]commitEntry, len(blocks))
	var tagging errgroup.Group
	tagging.SetLimit(diskParallelism)
	for i, block := range blocks {
		tagging.Go(func() error {
			contents := v.committing[block]
			copy(v.commitBuffer[i*blockSize:], contents)
			entries[i] = commitEntry{block: block, tag: v.blockTag(block, contents)}
			return nil
		})
	}
	_ = tagging.Wait()

	v.commitMu.Lock()
	defer v.commitMu.Unlock()
	if err := v.awaitRoom(blocks); err != nil {
		return err
	}
	for i, slot := range v.slots.allocate(len(entries)) {
		entries[i].slot = slot
	}
	if err := v.writeData(entries); err != nil {
		return fmt.Errorf("write blocks: %w", err)
	}

	staged, err := v.tree.stage(entries, v.readNode)
	if err != nil {
		return err
	}

	encoded := encodeCommitRecord(v.keys.commit, commitRecord{
		writer: v.writer, sequence: v.nextSequence, merkleRoot: staged.root, entries: entries,
	})
	position := v.checkpoint.CommitLog.logOffset(v.nextSegment, v.nextOffset)
	if _, err := v.disk.WriteAt(encoded, position); err != nil {
		return fmt.Errorf("write commit record: %w", err)
	}
	// This one sync makes the blocks and their record durable.
	if err := v.disk.Sync(); err != nil {
		return fmt.Errorf("sync commit record: %w", err)
	}
	v.nextOffset += uint64(len(encoded))
	v.nextSequence++
	v.commitToTree(staged)
	return nil
}

// commitToTree makes a durable commit visible and releases the slots it replaced.
func (v *Volume) commitToTree(staged stagedTree) {
	v.mu.Lock()
	v.tree.promoteStagedTree(staged)
	v.tree.evict()
	v.mu.Unlock()
	for _, replaced := range staged.replacedSlots {
		if v.checkpoint.holdsSlot(replaced) {
			v.slots.release(replaced)
		}
	}
}

// writeData writes the commit buffer to the entries' slots, one request for
// each run of consecutive slots.
func (v *Volume) writeData(entries []commitEntry) error {
	var writes errgroup.Group
	writes.SetLimit(diskParallelism)
	for start := 0; start < len(entries); {
		end := start + 1
		for end < len(entries) && entries[end].slot == entries[end-1].slot+1 {
			end++
		}
		run, slot := v.commitBuffer[start*blockSize:end*blockSize], entries[start].slot
		writes.Go(func() error {
			_, err := v.disk.WriteAt(run, v.checkpoint.slotOffset(slot))
			return err
		})
		start = end
	}
	return writes.Wait()
}

// awaitRoom waits, releasing commitMu meanwhile, until the log has room for the
// commit and the pool for its blocks and for saving the tree afterwards. It also
// waits for protection: without it, a new writer may already own the disk.
func (v *Volume) awaitRoom(blocks []uint64) error {
	for {
		changed, err := v.watchState()
		if err != nil {
			return err
		}
		protected := v.protected()
		recordEnd := v.nextOffset + commitRecordSize(len(blocks))
		logRoom := recordEnd <= v.checkpoint.CommitLog.SegmentSize
		slotsNeeded := len(blocks) + v.tree.unsavedAfter(blocks)
		slotRoom := uint64(slotsNeeded) <= v.slots.freeCount
		if protected && logRoom && slotRoom {
			return nil
		}
		v.requestCheckpoint()
		v.commitMu.Unlock()
		<-changed
		v.commitMu.Lock()
	}
}

// awaitProtection waits while the last confirmed checkpoint is too old. It waits
// rather than fail because PostgreSQL panics when a WAL flush fails.
func (v *Volume) awaitProtection() error {
	for {
		changed, err := v.watchState()
		if err != nil {
			return err
		}
		if v.protected() {
			return nil
		}
		v.requestCheckpoint()
		<-changed
	}
}

func (v *Volume) protected() bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return time.Since(v.protectedSince) < v.options.MaxUnprotectedAge
}

// watchState returns a channel closed on the next confirmed checkpoint or
// failure, or the failure if there is one already.
func (v *Volume) watchState() (<-chan struct{}, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.stateChanged, v.failure
}

func (v *Volume) failureReason() error {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.failure
}

// fail stops the volume for good, keeping the first reason.
func (v *Volume) fail(reason error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.failure != nil {
		return
	}
	v.failure = reason
	v.announceChange()
}

// announceChange wakes everything waiting on stateChanged. The caller holds mu.
func (v *Volume) announceChange() {
	close(v.stateChanged)
	v.stateChanged = make(chan struct{})
}

func (v *Volume) requestCheckpoint() {
	select {
	case v.checkpointWanted <- struct{}{}:
	default:
	}
}

// runCheckpoints publishes a checkpoint every interval, even when nothing
// changed: it also proves that this writer still owns the database.
func (v *Volume) runCheckpoints(ctx context.Context) {
	defer close(v.checkpointsDone)
	for {
		v.mu.RLock()
		due := time.NewTimer(time.Until(v.protectedSince.Add(v.options.CheckpointInterval)))
		v.mu.RUnlock()
		select {
		case <-ctx.Done():
			return
		case <-due.C:
		case <-v.checkpointWanted:
		}
		if err := v.Checkpoint(ctx); err != nil {
			if v.failureReason() != nil {
				return
			}
			slog.Warn("checkpoint not confirmed; retrying", "error", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(checkpointRetryDelay):
			}
		}
	}
}

// publishCommitted publishes every commit made so far. A pending checkpoint was
// sealed before some of them, so it goes first. The caller holds checkpointMu.
func (v *Volume) publishCommitted(ctx context.Context) error {
	if v.pending != nil {
		if err := v.publishNext(ctx); err != nil {
			return err
		}
	}
	return v.publishNext(ctx)
}

// publishNext publishes the pending checkpoint, sealing a new one if there is
// none. The caller holds checkpointMu.
func (v *Volume) publishNext(ctx context.Context) error {
	if v.pending == nil {
		v.sealCheckpoint()
	}
	if err := v.writeNodes(v.pending.images); err != nil {
		err = fmt.Errorf("save tree: %w", err)
		v.fail(err)
		return err
	}
	if v.pending.images != nil {
		v.pending.images = nil
		v.mu.Lock()
		v.tree.saving = nil
		v.mu.Unlock()
	}

	if v.pending.firstTried.IsZero() {
		v.pending.firstTried = time.Now()
	}
	err := v.pending.checkpoint.publish(ctx, v.store, v.keys.checkpoint)
	if errors.Is(err, ErrSuperseded) {
		v.fail(err)
	}
	if err != nil {
		return err
	}
	v.confirmCheckpoint()
	return nil
}

// sealCheckpoint fixes the state to publish. Later commits go to the other log
// segment, which is free because no earlier checkpoint is pending.
func (v *Volume) sealCheckpoint() {
	v.commitMu.Lock()
	defer v.commitMu.Unlock()
	v.mu.Lock()
	defer v.mu.Unlock()
	images, replaced := v.tree.assignSlots(v.slots.allocate(len(v.tree.unsaved)))
	for _, slot := range replaced {
		if v.checkpoint.holdsSlot(slot) {
			v.slots.release(slot)
		}
	}
	v.slots.hold()
	v.nextSegment, v.nextOffset = v.nextSegment^1, 0
	v.pending = &pendingCheckpoint{
		images: images,
		checkpoint: Checkpoint{
			DatabaseID:   v.options.DatabaseID,
			CheckpointID: v.latestConfirmedCheckpointID + 1,
			WriterID:     v.writer,
			MerkleRoot:   v.tree.root,
			RootSlot:     v.tree.rootSlot,
			CommitLog: CommitLog{
				WriterID:    v.writer,
				Sequence:    v.nextSequence,
				Segment:     v.nextSegment,
				SegmentSize: v.checkpoint.CommitLog.SegmentSize,
			},
			BlockCount:        v.checkpoint.BlockCount,
			SlotCount:         v.checkpoint.SlotCount,
			MaxUnprotectedAge: v.options.MaxUnprotectedAge,
		},
	}
}

// confirmCheckpoint lets go of the checkpoint before the pending one. Protection
// counts from the first attempt to publish, because a new writer may have taken
// over any time after that.
func (v *Volume) confirmCheckpoint() {
	v.commitMu.Lock()
	defer v.commitMu.Unlock()
	v.slots.releaseOldest()
	v.mu.Lock()
	defer v.mu.Unlock()
	v.latestConfirmedCheckpointID = v.pending.checkpoint.CheckpointID
	v.protectedSince = v.pending.firstTried
	v.pending = nil
	v.announceChange()
}

func (v *Volume) writeNodes(images []nodeImage) error {
	if len(images) == 0 {
		return nil
	}
	var writes errgroup.Group
	writes.SetLimit(diskParallelism)
	for _, image := range images {
		writes.Go(func() error {
			encoded := alignedBuffer(blockSize)
			image.node.encode(encoded)
			_, err := v.disk.WriteAt(encoded, v.checkpoint.slotOffset(image.slot))
			return err
		})
	}
	if err := writes.Wait(); err != nil {
		return err
	}
	return v.disk.Sync()
}

// takeOver publishes the latest checkpoint again under the next number, which stops
// its writer from publishing any more. If that writer gets there first, takeOver
// starts over from the checkpoint it published.
func (v *Volume) takeOver(
	ctx context.Context,
) (previousCheckpoint, successorCheckpoint Checkpoint, err error) {
	for {
		previousCheckpoint, err = v.latestOnThisDisk(ctx)
		if err != nil {
			return Checkpoint{}, Checkpoint{}, err
		}
		successorCheckpoint = previousCheckpoint
		successorCheckpoint.CheckpointID++
		successorCheckpoint.WriterID = v.writer
		// The writer before may still be running if this start fails.
		successorCheckpoint.MaxUnprotectedAge = max(
			v.options.MaxUnprotectedAge, previousCheckpoint.MaxUnprotectedAge)
		err = successorCheckpoint.publish(ctx, v.store, v.keys.checkpoint)
		if errors.Is(err, ErrSuperseded) {
			continue
		}
		return previousCheckpoint, successorCheckpoint, err
	}
}

// latestOnThisDisk returns the latest checkpoint once the disk is seen to hold
// its root. Claiming with the wrong disk would stop a healthy writer for nothing.
func (v *Volume) latestOnThisDisk(ctx context.Context) (Checkpoint, error) {
	latest, err := latestCheckpoint(ctx, v.store, v.keys.checkpoint, v.options.DatabaseID)
	if err != nil {
		return Checkpoint{}, err
	}
	for {
		wrongDisk := v.holdsRoot(latest)
		if wrongDisk == nil {
			return latest, nil
		}
		// A running writer may have moved its root, so look for a newer checkpoint.
		newer, err := latestCheckpoint(ctx, v.store, v.keys.checkpoint, v.options.DatabaseID)
		if err != nil {
			return Checkpoint{}, err
		}
		if newer.CheckpointID == latest.CheckpointID {
			return Checkpoint{}, wrongDisk
		}
		latest = newer
	}
}

// holdsRoot fails unless the disk has the root of the checkpoint's tree.
func (v *Volume) holdsRoot(checkpoint Checkpoint) error {
	if checkpoint.MerkleRoot == (blockTag{}) {
		return nil
	}
	v.checkpoint = checkpoint
	root, rootSlot := checkpoint.MerkleRoot, checkpoint.RootSlot
	tree := newTagTree(checkpoint, 1, &v.mu)
	if _, err := v.readNode(tree.top(), root, rootSlot); err != nil {
		return fmt.Errorf("the disk does not match checkpoint %d: %w", checkpoint.CheckpointID, err)
	}
	return nil
}

// loadTree verifies the whole tree and works out which slots it uses.
func (v *Volume) loadTree(successorCheckpoint Checkpoint) error {
	v.tree = newTagTree(successorCheckpoint, v.options.TagCacheSize/blockSize, &v.mu)
	var mu sync.Mutex
	live := newSlotSet(successorCheckpoint.SlotCount)
	for level := v.tree.top().level; level >= 0; level-- {
		var loads errgroup.Group
		loads.SetLimit(diskParallelism)
		for index := range uint64(len(v.tree.levels[level])) {
			position := nodePosition{level: level, index: index}
			loads.Go(func() error {
				v.mu.RLock()
				tag, slot := v.tree.reference(position)
				v.mu.RUnlock()
				if tag == (blockTag{}) {
					return nil
				}
				node, err := v.readNode(position, tag, slot)
				if err != nil {
					return err
				}
				v.mu.Lock()
				v.tree.put(position, node)
				v.tree.evict()
				v.mu.Unlock()

				mu.Lock()
				defer mu.Unlock()
				if level > 0 {
					return v.claimSlots(live, slot)
				}
				return v.claimSlots(live, append(node.writtenSlots(), slot)...)
			})
		}
		if err := loads.Wait(); err != nil {
			return err
		}
	}
	v.slots = newSlotAllocator(successorCheckpoint.SlotCount, live)
	return nil
}

// claimSlots adds slots to live. No slot can belong to two blocks or nodes.
func (v *Volume) claimSlots(live slotSet, slots ...uint64) error {
	for _, slot := range slots {
		if !v.checkpoint.holdsSlot(slot) {
			return fmt.Errorf("%w: slot %d is outside the disk", ErrIntegrity, slot)
		}
		if live.contains(slot) {
			return fmt.Errorf("%w: slot %d is used twice", ErrIntegrity, slot)
		}
		live.add(slot)
	}
	return nil
}

// previousWriterTimeLeft returns how long after the claim the previous writer may
// still acknowledge writes: until MaxUnprotectedAge after its last checkpoint.
// Both times are the store's, so the sandboxes' clocks are never compared.
func (v *Volume) previousWriterTimeLeft(
	ctx context.Context, previousCheckpoint, successorCheckpoint Checkpoint,
) (time.Duration, error) {
	previousTimes, err := previousCheckpoint.publishTimes(ctx, v.store, v.keys.checkpoint)
	if err != nil {
		return 0, err
	}
	claimTimes, err := successorCheckpoint.publishTimes(ctx, v.store, v.keys.checkpoint)
	if err != nil {
		return 0, err
	}
	// The host can store copies dated earlier or later, so the pair that waits
	// longest counts: the latest previous checkpoint and the earliest claim.
	previousAt, claimAt := previousTimes[len(previousTimes)-1], claimTimes[0]
	timeLeft := previousCheckpoint.MaxUnprotectedAge - claimAt.Sub(previousAt) + storeClockMargin
	// Waiting the whole age from the claim is always enough.
	if timeLeft > previousCheckpoint.MaxUnprotectedAge {
		timeLeft = previousCheckpoint.MaxUnprotectedAge
	}
	return timeLeft, nil
}

// replayCommitLog applies the commits made after the claimed checkpoint.
func (v *Volume) replayCommitLog(successorCheckpoint Checkpoint) error {
	log := commitLogReader{
		CommitLog: successorCheckpoint.CommitLog, disk: v.disk, commitKey: v.keys.commit,
	}
	records, err := log.recordsFrom()
	if err != nil {
		return err
	}
	if records, err = v.dropIncomplete(records); err != nil {
		return err
	}
	v.nextSegment = successorCheckpoint.CommitLog.Segment
	v.nextSequence = successorCheckpoint.CommitLog.Sequence + uint64(len(records))
	if len(records) == 0 {
		return nil
	}

	latest := make(map[uint64]commitEntry)
	for _, record := range records {
		for _, entry := range record.entries {
			latest[entry.block] = entry
		}
	}
	entries := slices.Collect(maps.Values(latest))
	for _, entry := range entries {
		v.slots.claim(entry.slot)
	}
	staged, err := v.tree.stage(entries, v.readNode)
	if err != nil {
		return err
	}
	if staged.root != records[len(records)-1].merkleRoot {
		return fmt.Errorf("%w: replayed commits do not match their root", ErrIntegrity)
	}
	v.commitToTree(staged)
	return nil
}

// dropIncomplete removes the last commit if its blocks did not all reach the
// disk. Earlier ones did, since each commit is synced before the next begins.
func (v *Volume) dropIncomplete(records []commitRecord) ([]commitRecord, error) {
	if len(records) == 0 {
		return records, nil
	}
	last := records[len(records)-1]
	contents := alignedBuffer(blockSize)
	for _, entry := range last.entries {
		if _, err := v.disk.ReadAt(
			contents,
			v.checkpoint.slotOffset(entry.slot),
		); err != nil {
			return nil, fmt.Errorf("read block %d: %w", entry.block, err)
		}
		if v.blockTag(entry.block, contents) != entry.tag {
			slog.Warn("dropping an incomplete commit", "sequence", last.sequence)
			return records[:len(records)-1], nil
		}
	}
	return records, nil
}

// blockLocation is where a block's latest contents are: in memory, or in a slot
// with the tag they must match. With neither, the block reads as zeros.
type blockLocation struct {
	contents []byte
	tag      blockTag
	slot     uint64
}

func (l blockLocation) written() bool {
	if l.contents != nil {
		return true
	}
	return l.tag != blockTag{}
}

// follows reports whether l can be read together with the block before it.
func (l blockLocation) follows(previous blockLocation) bool {
	onDisk := l.contents == nil && previous.contents == nil
	written := l.written() && previous.written()
	return onDisk && written && l.slot == previous.slot+1
}

// Format creates an empty volume by publishing its first checkpoint, of which the
// caller sets only the three sizes. It refuses a store that already holds one,
// and writes nothing to the disk.
func Format(
	ctx context.Context, store CheckpointStore, options Options, first Checkpoint,
) error {
	if err := first.validate(); err != nil {
		return fmt.Errorf("invalid volume size: %w", err)
	}
	keys, err := deriveVolumeKeys(options)
	if err != nil {
		return err
	}
	for _, err := range store.Numbers(ctx) {
		if err != nil {
			return fmt.Errorf("list checkpoints: %w", err)
		}
		return ErrFormatted
	}
	// Its maximum unprotected age stays zero: no writer came before.
	first.DatabaseID, first.CheckpointID = options.DatabaseID, 1
	return first.publish(ctx, store, keys.checkpoint)
}

func newWriterID() [16]byte {
	var writer [16]byte
	_, _ = rand.Read(writer[:])
	return writer
}

// deriveVolumeKeys separates the keys by purpose and by database.
func deriveVolumeKeys(options Options) (volumeKeys, error) {
	if len(options.Key) != sha256.Size {
		return volumeKeys{}, fmt.Errorf("key must be %d bytes, got %d",
			sha256.Size, len(options.Key))
	}
	var derived [3][]byte
	for i, purpose := range []string{"block", "commit", "checkpoint"} {
		key, err := hkdf.Key(sha256.New, options.Key, options.DatabaseID[:],
			"enclave database "+purpose, sha256.Size)
		if err != nil {
			return volumeKeys{}, fmt.Errorf("derive %s key: %w", purpose, err)
		}
		derived[i] = key
	}
	return volumeKeys{
		block: derived[0], commit: derived[1], checkpoint: derived[2],
		blockMACs: &sync.Pool{New: func() any { return hmac.New(sha256.New, derived[0]) }},
	}, nil
}

func authenticate(key, message []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	return mac.Sum(nil)
}

// alignedBuffer returns memory a disk opened with O_DIRECT accepts.
func alignedBuffer(size int) []byte {
	buffer := make([]byte, size+sectorSize)
	skip := sectorSize - int(uintptr(unsafe.Pointer(unsafe.SliceData(buffer)))%sectorSize)
	return buffer[skip%sectorSize:][:size:size]
}
