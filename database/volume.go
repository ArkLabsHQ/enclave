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
	// SingleSync makes data and its commit record durable with one sync.
	SingleSync bool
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

// Stats counts a volume's work since it was opened.
type Stats struct {
	HMACNanos            int64 `json:"hmac_ns"`
	TreeNanos            int64 `json:"tree_ns"`
	CommitNanos          int64 `json:"commit_ns"`
	CheckpointNanos      int64 `json:"checkpoint_ns"`
	RecoveryNanos        int64 `json:"recovery_ns"`
	Flushes              int64 `json:"flushes"`
	Commits              int64 `json:"commits"`
	CommittedBlocks      int64 `json:"committed_blocks"`
	RecoveredCommits     int64 `json:"recovered_commits"`
	Checkpoints          int64 `json:"checkpoints"`
	PartialWrites        int64 `json:"partial_writes"`
	TagPageLoads         int64 `json:"tag_page_loads"`
	RequestedWriteBytes  int64 `json:"requested_write_bytes"`
	DataWriteBytes       int64 `json:"data_write_bytes"`
	LogWriteBytes        int64 `json:"log_write_bytes"`
	TreeWriteBytes       int64 `json:"tree_write_bytes"`
	PeakSlotsUsed        int64 `json:"peak_slots_used"`
	SlotCount            int64 `json:"slot_count"`
	VolumeBlocks         int64 `json:"volume_blocks"`
	IntegrityFailures    int64 `json:"integrity_failures"`
	UnprotectedWaitNanos int64 `json:"unprotected_wait_ns"`
}

type volumeStats struct {
	hmacNanos, treeNanos, commitNanos, checkpointNanos, recoveryNanos atomic.Int64

	flushes, commits, committedBlocks, recoveredCommits, checkpoints atomic.Int64

	partialWrites, tagPageLoads, requestedWriteBytes atomic.Int64

	dataWriteBytes, logWriteBytes, treeWriteBytes atomic.Int64

	peakSlotsUsed, integrityFailures, unprotectedWaitNanos atomic.Int64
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
	stats      volumeStats

	checkpointMu sync.Mutex // one checkpoint at a time
	pending      *pendingCheckpoint
	number       uint64 // of the last confirmed checkpoint

	flushMu      sync.Mutex // one flush at a time
	commitBuffer []byte
	recordBuffer []byte

	commitMu     sync.Mutex // everything a commit changes
	slots        *slotAllocator
	nextSequence uint64
	nextRecord   logPosition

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
	v.stats.requestedWriteBytes.Add(int64(len(p)))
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
	v.stats.flushes.Add(1)
	if err := v.commitBuffered(); err != nil {
		return err
	}
	return v.awaitProtection()
}

// Checkpoint publishes the committed state. After a failure other than
// ErrSuperseded, calling it again retries the same checkpoint.
func (v *Volume) Checkpoint(ctx context.Context) error {
	v.checkpointMu.Lock()
	defer v.checkpointMu.Unlock()
	if err := v.failureReason(); err != nil {
		return err
	}
	return v.publishNext(ctx, false)
}

// Close commits what is buffered and publishes a checkpoint that lets the next
// writer start at once. If ctx ends first, the next writer has to wait.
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
	// Nothing may be acknowledged once the released checkpoint exists.
	v.flushMu.Lock()
	defer v.flushMu.Unlock()
	if err := v.failureReason(); err != nil {
		return err
	}
	v.fail(ErrClosed)
	if v.pending != nil {
		if err := v.publishNext(ctx, false); err != nil {
			return err
		}
	}
	return v.publishNext(ctx, true)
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

// Stats returns the volume's counters.
func (v *Volume) Stats() Stats {
	return Stats{
		HMACNanos:            v.stats.hmacNanos.Load(),
		TreeNanos:            v.stats.treeNanos.Load(),
		CommitNanos:          v.stats.commitNanos.Load(),
		CheckpointNanos:      v.stats.checkpointNanos.Load(),
		RecoveryNanos:        v.stats.recoveryNanos.Load(),
		Flushes:              v.stats.flushes.Load(),
		Commits:              v.stats.commits.Load(),
		CommittedBlocks:      v.stats.committedBlocks.Load(),
		RecoveredCommits:     v.stats.recoveredCommits.Load(),
		Checkpoints:          v.stats.checkpoints.Load(),
		PartialWrites:        v.stats.partialWrites.Load(),
		TagPageLoads:         v.stats.tagPageLoads.Load(),
		RequestedWriteBytes:  v.stats.requestedWriteBytes.Load(),
		DataWriteBytes:       v.stats.dataWriteBytes.Load(),
		LogWriteBytes:        v.stats.logWriteBytes.Load(),
		TreeWriteBytes:       v.stats.treeWriteBytes.Load(),
		PeakSlotsUsed:        v.stats.peakSlotsUsed.Load(),
		SlotCount:            int64(v.checkpoint.SlotCount),
		VolumeBlocks:         int64(v.checkpoint.BlockCount),
		IntegrityFailures:    v.stats.integrityFailures.Load(),
		UnprotectedWaitNanos: v.stats.unprotectedWaitNanos.Load(),
	}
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
		v.stats.partialWrites.Add(1)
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
	if _, err := v.disk.ReadAt(dst, v.checkpoint.CommitLog.slotOffset(run[0].slot)); err != nil {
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
	v.stats.integrityFailures.Add(1)
	err := fmt.Errorf("%w: "+format, append([]any{ErrIntegrity}, args...)...)
	slog.Error("rejected disk contents", "error", err)
	return err
}

// locate finds a block's latest contents, loading its tag page if needed.
func (v *Volume) locate(block uint64) (blockLocation, error) {
	v.mu.RLock()
	for _, inMemory := range []map[uint64][]byte{v.buffered, v.committing} {
		if contents, ok := inMemory[block]; ok {
			v.mu.RUnlock()
			return blockLocation{contents: contents}, nil
		}
	}
	page, cached := v.tree.page(block / treeFanout)
	v.mu.RUnlock()
	if !cached {
		// Start over: the block may have been written or committed meanwhile.
		if err := v.loadTagPage(block / treeFanout); err != nil {
			return blockLocation{}, err
		}
		return v.locate(block)
	}
	child := block % treeFanout
	return blockLocation{tag: page.tags[child], slot: page.slots[child]}, nil
}

// loadTagPage reads a level 0 node into the cache.
func (v *Volume) loadTagPage(index uint64) error {
	position := nodePosition{index: index}
	for {
		v.mu.RLock()
		tag, slot := v.tree.reference(position)
		v.mu.RUnlock()
		page, readErr := v.readNode(position, tag, slot)

		v.mu.Lock()
		if v.tree.levels[0][index] != nil {
			v.mu.Unlock()
			return nil
		}
		currentTag, currentSlot := v.tree.reference(position)
		if currentTag == tag && currentSlot == slot {
			if readErr == nil {
				v.tree.put(position, page)
				v.tree.evict()
			}
			v.mu.Unlock()
			return readErr
		}
		v.mu.Unlock()
	}
}

// readNode reads a node and checks it against the tag its parent holds.
func (v *Volume) readNode(position nodePosition, tag blockTag, slot uint64) (*treeNode, error) {
	v.stats.tagPageLoads.Add(1)
	if !v.checkpoint.holdsSlot(slot) {
		return nil, fmt.Errorf("%w: tree node %v points outside the disk", ErrIntegrity, position)
	}
	encoded := alignedBuffer(blockSize)
	if _, err := v.disk.ReadAt(encoded, v.checkpoint.CommitLog.slotOffset(slot)); err != nil {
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
	start := time.Now()
	mac := v.keys.blockMACs.Get().(hash.Hash)
	mac.Reset()
	var index [8]byte
	binary.LittleEndian.PutUint64(index[:], block)
	mac.Write(index[:])
	mac.Write(contents)
	var tag blockTag
	mac.Sum(tag[:0])
	v.keys.blockMACs.Put(mac)
	v.stats.hmacNanos.Add(int64(time.Since(start)))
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

	start := time.Now()
	blocks := slices.Sorted(maps.Keys(v.committing))
	for batch := range slices.Chunk(blocks, maxCommitBlocks) {
		if err := v.commit(batch); err != nil {
			v.fail(err)
			return err
		}
	}
	v.mu.Lock()
	v.committing = nil
	v.mu.Unlock()
	v.stats.commitNanos.Add(int64(time.Since(start)))
	return nil
}

// commit writes a batch to free slots and then the record that makes it count.
func (v *Volume) commit(blocks []uint64) error {
	entries := make([]commitEntry, len(blocks))
	var tagging errgroup.Group
	tagging.SetLimit(diskParallelism)
	for i, block := range blocks {
		prepare := func() error {
			contents := v.committing[block]
			copy(v.commitBuffer[i*blockSize:], contents)
			entries[i] = commitEntry{block: block, tag: v.blockTag(block, contents)}
			return nil
		}
		if len(blocks) == 1 {
			_ = prepare()
			break
		}
		tagging.Go(prepare)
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
	v.recordSlotUse()
	if err := v.writeData(entries); err != nil {
		return fmt.Errorf("write blocks: %w", err)
	}
	if !v.options.SingleSync {
		if err := v.disk.Sync(); err != nil {
			return fmt.Errorf("sync blocks: %w", err)
		}
	}

	pages, err := v.tagPages(entries)
	if err != nil {
		return err
	}
	start := time.Now()
	staged := v.tree.stage(entries, pages)
	v.stats.treeNanos.Add(int64(time.Since(start)))

	encoded := v.recordBuffer[:commitRecordSize(len(entries))]
	commitRecord{
		writer: v.writer, sequence: v.nextSequence, root: staged.root, entries: entries,
	}.encode(v.keys.commit, encoded)
	position := v.checkpoint.CommitLog.logOffset(v.nextRecord.segment, v.nextRecord.offset)
	if _, err := v.disk.WriteAt(encoded, position); err != nil {
		return fmt.Errorf("write commit record: %w", err)
	}
	if err := v.disk.Sync(); err != nil {
		return fmt.Errorf("sync commit record: %w", err)
	}
	v.nextRecord.offset += uint64(len(encoded))
	v.nextSequence++
	v.apply(entries, pages, staged)

	v.stats.commits.Add(1)
	v.stats.committedBlocks.Add(int64(len(entries)))
	v.stats.dataWriteBytes.Add(int64(len(entries) * blockSize))
	v.stats.logWriteBytes.Add(int64(len(encoded)))
	return nil
}

// apply makes a durable commit visible and releases the slots it replaced.
func (v *Volume) apply(
	entries []commitEntry, pages map[uint64]*treeNode, staged stagedCommit,
) {
	v.mu.Lock()
	v.tree.install(staged)
	v.tree.evict()
	v.mu.Unlock()
	for _, entry := range entries {
		replaced := pages[entry.block/treeFanout].slots[entry.block%treeFanout]
		if v.checkpoint.holdsSlot(replaced) {
			v.slots.release(replaced)
		}
	}
}

// tagPages returns the current level 0 node of every entry.
func (v *Volume) tagPages(entries []commitEntry) (map[uint64]*treeNode, error) {
	var mu sync.Mutex
	pages := make(map[uint64]*treeNode)
	for _, entry := range entries {
		pages[entry.block/treeFanout] = nil
	}
	var loads errgroup.Group
	loads.SetLimit(diskParallelism)
	for _, index := range slices.Collect(maps.Keys(pages)) {
		loads.Go(func() error {
			for {
				v.mu.RLock()
				page, cached := v.tree.page(index)
				v.mu.RUnlock()
				if cached {
					mu.Lock()
					defer mu.Unlock()
					pages[index] = page
					return nil
				}
				if err := v.loadTagPage(index); err != nil {
					return err
				}
			}
		})
	}
	return pages, loads.Wait()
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
			_, err := v.disk.WriteAt(run, v.checkpoint.CommitLog.slotOffset(slot))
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
		recordEnd := v.nextRecord.offset + commitRecordSize(len(blocks))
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
	start := time.Now()
	for {
		changed, err := v.watchState()
		if err != nil {
			return err
		}
		if v.protected() {
			v.stats.unprotectedWaitNanos.Add(int64(time.Since(start)))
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

// publishNext publishes the pending checkpoint, sealing a new one if there is
// none. The caller holds checkpointMu.
func (v *Volume) publishNext(ctx context.Context, released bool) error {
	start := time.Now()
	if v.pending == nil {
		v.sealCheckpoint(released)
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
	v.stats.checkpoints.Add(1)
	v.stats.checkpointNanos.Add(int64(time.Since(start)))
	return nil
}

// sealCheckpoint fixes the state to publish. Later commits go to the other log
// segment, which is free because no earlier checkpoint is pending.
func (v *Volume) sealCheckpoint(released bool) {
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
	v.recordSlotUse()
	v.nextRecord = logPosition{segment: v.nextRecord.segment ^ 1}
	v.pending = &pendingCheckpoint{
		images: images,
		checkpoint: Checkpoint{
			DatabaseID:   v.options.DatabaseID,
			CheckpointID: v.number + 1,
			WriterID:     v.writer,
			MerkleRoot:   v.tree.root,
			RootSlot:     v.tree.rootSlot,
			CommitLog: CommitLog{
				WriterID:    v.writer,
				Sequence:    v.nextSequence,
				Segment:     v.nextRecord.segment,
				SegmentSize: v.checkpoint.CommitLog.SegmentSize,
			},
			BlockCount:        v.checkpoint.BlockCount,
			SlotCount:         v.checkpoint.SlotCount,
			MaxUnprotectedAge: v.options.MaxUnprotectedAge,
			Released:          released,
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
	v.number = v.pending.checkpoint.CheckpointID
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
			_, err := v.disk.WriteAt(encoded, v.checkpoint.CommitLog.slotOffset(image.slot))
			return err
		})
	}
	if err := writes.Wait(); err != nil {
		return err
	}
	v.stats.treeWriteBytes.Add(int64(len(images) * blockSize))
	return v.disk.Sync()
}

func (v *Volume) recordSlotUse() {
	used := int64(v.checkpoint.SlotCount - v.slots.freeCount)
	if used > v.stats.peakSlotsUsed.Load() {
		v.stats.peakSlotsUsed.Store(used)
	}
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
	first.DatabaseID, first.CheckpointID, first.Released = options.DatabaseID, 1, true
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
