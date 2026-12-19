package database

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"
)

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
	keys, err := deriveVolumeKeys(options)
	if err != nil {
		return nil, err
	}
	v := &Volume{
		disk: disk, store: store, options: options, keys: keys, writer: newWriterID(),
		commitBuffer:     alignedBuffer(maxCommitBlocks * blockSize),
		recordBuffer:     alignedBuffer(int(commitRecordSize(maxCommitBlocks))),
		buffered:         make(map[uint64][]byte),
		stateChanged:     make(chan struct{}),
		checkpointWanted: make(chan struct{}, 1),
		checkpointsDone:  make(chan struct{}),
	}
	previous, claim, err := v.claim(ctx)
	if err != nil {
		return nil, err
	}
	claimed := time.Now()
	v.checkpoint, v.number = claim, claim.CheckpointID

	if err := v.loadTree(claim); err != nil {
		return nil, fmt.Errorf("load the tree of checkpoint %d: %w", previous.CheckpointID, err)
	}
	v.stats.recoveryNanos.Add(int64(time.Since(claimed)))
	if !previous.Released {
		wait := time.Until(claimed.Add(previous.MaxUnprotectedAge))
		slog.Info("waiting for the previous writer to stop", "wait", wait)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
	}

	replaying := time.Now()
	if err := v.replay(claim); err != nil {
		return nil, fmt.Errorf("replay commits after checkpoint %d: %w", previous.CheckpointID, err)
	}
	if err := v.Checkpoint(ctx); err != nil {
		return nil, err
	}
	v.stats.recoveryNanos.Add(int64(time.Since(replaying)))

	background, stop := context.WithCancel(context.WithoutCancel(ctx))
	v.stopCheckpoints = stop
	go v.runCheckpoints(background)
	return v, nil
}

// claim publishes the latest checkpoint again under the next number, which stops
// its writer from publishing any more. If that writer gets there first, claim
// starts over from the checkpoint it published.
func (v *Volume) claim(ctx context.Context) (previous, claim Checkpoint, err error) {
	var wrongDisk error
	for {
		latest, err := latestCheckpoint(ctx, v.store, v.keys.checkpoint, v.options.DatabaseID)
		if err != nil {
			return Checkpoint{}, Checkpoint{}, err
		}
		if wrongDisk != nil && latest.CheckpointID == previous.CheckpointID {
			return Checkpoint{}, Checkpoint{}, wrongDisk
		}
		previous, claim = latest, latest
		// Claiming with the wrong disk would stop a healthy writer for nothing.
		// A running writer may also have moved its root, so look once more.
		if wrongDisk = v.holdsRoot(latest); wrongDisk != nil {
			continue
		}
		claim.CheckpointID++
		claim.WriterID = v.writer
		claim.Released = false
		claim.MaxUnprotectedAge = v.options.MaxUnprotectedAge
		if !latest.Released {
			// The writer before may still be running if this start fails.
			claim.MaxUnprotectedAge = max(claim.MaxUnprotectedAge, latest.MaxUnprotectedAge)
		}
		err = claim.publish(ctx, v.store, v.keys.checkpoint)
		if errors.Is(err, ErrSuperseded) {
			continue
		}
		return previous, claim, err
	}
}

// holdsRoot fails unless the disk has the root of the checkpoint's tree.
func (v *Volume) holdsRoot(checkpoint Checkpoint) error {
	if checkpoint.MerkleRoot == (blockTag{}) {
		return nil
	}
	v.checkpoint = checkpoint
	root, rootSlot := checkpoint.MerkleRoot, checkpoint.RootSlot
	tree := newTagTree(checkpoint.BlockCount, root, rootSlot, 1)
	if _, err := v.readNode(tree.top(), root, rootSlot); err != nil {
		return fmt.Errorf("the disk does not match checkpoint %d: %w", checkpoint.CheckpointID, err)
	}
	return nil
}

// loadTree verifies the whole tree and works out which slots it uses.
func (v *Volume) loadTree(claim Checkpoint) error {
	v.tree = newTagTree(claim.BlockCount, claim.MerkleRoot, claim.RootSlot,
		v.options.TagCacheSize/blockSize)
	var mu sync.Mutex
	live := newSlotSet(claim.SlotCount)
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
	v.slots = newSlotAllocator(claim.SlotCount, live)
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

func (n *treeNode) writtenSlots() []uint64 {
	var slots []uint64
	for child, tag := range n.tags {
		if tag != (blockTag{}) {
			slots = append(slots, n.slots[child])
		}
	}
	return slots
}

// replay applies the commits made after the claimed checkpoint.
func (v *Volume) replay(claim Checkpoint) error {
	log := commitLogReader{disk: v.disk, checkpoint: claim, commitKey: v.keys.commit}
	records, err := log.recordsFrom(claim.CommitLog)
	if err != nil {
		return err
	}
	if records, err = v.dropIncomplete(records); err != nil {
		return err
	}
	v.nextRecord = logPosition{segment: claim.CommitLog.Segment}
	v.nextSequence = claim.CommitLog.Sequence + uint64(len(records))
	v.stats.recoveredCommits.Add(int64(len(records)))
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
	pages, err := v.tagPages(entries)
	if err != nil {
		return err
	}
	staged := v.tree.stage(entries, pages)
	if staged.root != records[len(records)-1].root {
		return fmt.Errorf("%w: replayed commits do not match their root", ErrIntegrity)
	}
	v.apply(entries, pages, staged)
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
			v.checkpoint.CommitLog.slotOffset(entry.slot),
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
