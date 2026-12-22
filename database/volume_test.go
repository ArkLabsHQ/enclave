package database

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	mathrand "math/rand/v2"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

const tamperedBlocks = 400

func TestVolumeMatchesPlainDisk(t *testing.T) {
	// One, two and three tree levels.
	for _, blockCount := range []uint64{100, 900, treeFanout*treeFanout + 500} {
		t.Run(fmt.Sprintf("%d blocks", blockCount), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) { compareWithPlainDisk(t, blockCount) })
		})
	}
}

func TestConcurrentWrites(t *testing.T) {
	// The fake clock skips the wait before the reopened volume serves.
	synctest.Test(t, func(t *testing.T) {
		const (
			writers = 16
			rounds  = 60
			blocks  = 400
		)
		disk, store := formatVolume(t, testCheckpoint(blocks, 0))
		v := openVolume(t, disk, store.client())

		// Writer w owns every writers-th half block, so blocks are shared.
		var wait sync.WaitGroup
		want := make([]uint64, 2*blocks)
		for writer := range writers {
			wait.Go(func() {
				random := mathrand.New(mathrand.NewPCG(uint64(writer), 2))
				for round := range uint64(rounds) {
					half := random.IntN(len(want)/writers)*writers + writer
					stamp := round<<8 | uint64(writer) + 1
					if _, err := v.WriteAt(stampedHalf(stamp), int64(half)*sectorSize); err != nil {
						t.Error(err)
						return
					}
					want[half] = stamp
					stored := make([]byte, sectorSize)
					if _, err := v.ReadAt(stored, int64(half)*sectorSize); err != nil {
						t.Error(err)
					}
					if !bytes.Equal(stored, stampedHalf(stamp)) {
						t.Errorf("half %d lost a write", half)
					}
					if round%4 == 0 {
						if err := v.Flush(); err != nil {
							t.Error(err)
						}
					}
					if round%16 == 0 {
						if err := v.Checkpoint(t.Context()); err != nil {
							t.Error(err)
						}
					}
				}
			})
		}
		wait.Wait()
		requireStamps(t, want, v)
		require.NoError(t, v.Close(t.Context()))

		reopened := openVolume(t, disk, store.client())
		requireStamps(t, want, reopened)
		written, err := reopened.Scrub(t.Context())
		require.NoError(t, err)
		require.NotZero(t, written)
		require.NoError(t, reopened.Close(t.Context()))
	})
}

// TestSmallestDiskNeverStalls rewrites a full volume on the least spare space
// that Format accepts.
func TestSmallestDiskNeverStalls(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const blocks = 1500
		disk, store := formatVolume(t, testCheckpoint(blocks, 0))
		v := openVolume(t, disk, store.client())
		want := make([]uint64, 2*blocks)
		for pass := range uint64(5) {
			for half := range want {
				want[half] = pass*10_000 + uint64(half) + 1
				writeStamp(t, v, half, want[half])
			}
			require.NoError(t, v.Flush())
		}
		requireStamps(t, want, v)
		require.NoError(t, v.Close(t.Context()))
	})
}

func TestRequestsOutsideTheVolume(t *testing.T) {
	disk, store := formatVolume(t, testCheckpoint(10, 0))
	v := openVolume(t, disk, store.client())
	defer func() { require.NoError(t, v.Close(t.Context())) }()
	for _, tc := range []struct {
		name   string
		length int
		offset int64
		want   error
	}{
		{name: "whole volume", length: 10 * blockSize, offset: 0, want: nil},
		{name: "nothing at the end", length: 0, offset: 10 * blockSize, want: nil},
		{name: "one byte past the end", length: 1, offset: 10 * blockSize, want: ErrOutOfRange},
		{name: "straddling the end", length: 2, offset: 10*blockSize - 1, want: ErrOutOfRange},
		{name: "before the start", length: 1, offset: -1, want: ErrOutOfRange},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, readErr := v.ReadAt(make([]byte, tc.length), tc.offset)
			_, writeErr := v.WriteAt(make([]byte, tc.length), tc.offset)
			require.Equal(t, []error{tc.want, tc.want}, []error{readErr, writeErr})
		})
	}
}

func TestFormatRefusesTooSmallADisk(t *testing.T) {
	valid := testCheckpoint(1000, 0)
	tooFewSlots, shortLog := valid, valid
	tooFewSlots.SlotCount--
	shortLog.CommitLog.SegmentSize -= sectorSize
	for _, tc := range []struct {
		name  string
		first Checkpoint
		want  string
	}{
		{"no blocks", Checkpoint{}, "the volume has no blocks"},
		{"too few slots", tooFewSlots, "the disk has room for"},
		{"log too short", shortLog, "is below the minimum"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := newSimulatedStore()
			err := Format(t.Context(), store.client(), testOptions(), tc.first)
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func TestFormatRefusesAStoreInUse(t *testing.T) {
	first := testCheckpoint(10, 0)
	_, store := formatVolume(t, first)
	err := Format(t.Context(), store.client(), testOptions(), first)
	require.ErrorIs(t, err, ErrFormatted)
}

// A host may hand a new volume the disk of an earlier one with the same key.
func TestNewVolumeOnAUsedDisk(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		first := testCheckpoint(10, 10)
		first.CommitLog.SegmentSize = 1 << 20
		disk, store := formatVolume(t, first)
		earlier := openVolume(t, disk, store.client())
		for stamp := range uint64(20) {
			writeStamp(t, earlier, 0, stamp)
			require.NoError(t, earlier.Flush())
		}
		abandon(earlier)

		_, store = formatVolume(t, first)
		v := openVolume(t, disk, store.client())
		writeStamp(t, v, 0, 100)
		require.NoError(t, v.Flush())
		abandon(v)

		v = openVolume(t, disk, store.client())
		stamps, err := readStamps(v)
		require.NoError(t, err)
		require.Equal(t, append([]uint64{100}, make([]uint64, 19)...), stamps)
		require.NoError(t, v.Close(t.Context()))
	})
}

// TestPowerCuts cuts the power at random points, over and over, while writing,
// checkpointing and starting. Every start must find the last acknowledged flush,
// or the one that was in progress.
func TestPowerCuts(t *testing.T) {
	const seeds = 60
	for seed := range uint64(seeds) {
		t.Run(fmt.Sprintf("seed=%d", seed), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) { runPowerCuts(t, seed) })
		})
	}
}

// TestTamperingWhileRunning changes the disk under an open volume. The tag cache
// holds two of its four pages, so blocks and tree nodes are both read again.
func TestTamperingWhileRunning(t *testing.T) {
	for _, tc := range []struct {
		name   string
		tamper func(v *Volume, disk, older *simulatedDisk)
		want   error
	}{
		{
			name:   "untouched",
			tamper: func(*Volume, *simulatedDisk, *simulatedDisk) {},
			want:   nil,
		},
		{
			name: "block altered",
			tamper: func(v *Volume, disk, _ *simulatedDisk) {
				disk.flipBit(v.checkpoint.slotOffset(slotOf(v, 5)) + 100)
			},
			want: ErrIntegrity,
		},
		{
			name: "two blocks swapped",
			tamper: func(v *Volume, disk, _ *simulatedDisk) {
				five := v.checkpoint.slotOffset(slotOf(v, 5))
				six := v.checkpoint.slotOffset(slotOf(v, 6))
				original := disk.copyOfDisk()
				for sector := int64(0); sector < blockSize; sector += sectorSize {
					disk.durable[five+sector] = original.durable[six+sector]
					disk.durable[six+sector] = original.durable[five+sector]
				}
			},
			want: ErrIntegrity,
		},
		{
			name: "every tree node's tags altered",
			tamper: func(v *Volume, disk, _ *simulatedDisk) {
				for index := range uint64(4) {
					_, slot := v.tree.reference(nodePosition{index: index})
					disk.flipBit(v.checkpoint.slotOffset(slot) + 5*tagSize)
				}
			},
			want: ErrIntegrity,
		},
		{
			name: "every tree node's slots altered",
			tamper: func(v *Volume, disk, _ *simulatedDisk) {
				for index := range uint64(4) {
					_, slot := v.tree.reference(nodePosition{index: index})
					disk.flipBit(v.checkpoint.slotOffset(slot) + treeFanout*tagSize + 5*8)
				}
			},
			want: ErrIntegrity,
		},
		{
			name: "whole disk put back to an older copy",
			tamper: func(v *Volume, disk, older *simulatedDisk) {
				disk.copyRange(older, 0, v.checkpoint.slotOffset(v.checkpoint.SlotCount))
			},
			want: ErrIntegrity,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				v, disk, older := volumeWithHistory(t)
				tc.tamper(v, disk, older)
				_, err := readStamps(v)
				require.ErrorIs(t, err, tc.want)
				_ = v.Close(t.Context())
			})
		})
	}
}

// TestTamperingWhileStopped changes the disk between two runs.
func TestTamperingWhileStopped(t *testing.T) {
	for _, tc := range []struct {
		name   string
		tamper func(v *Volume, disk, older *simulatedDisk)
		want   error
	}{
		{
			name:   "untouched",
			tamper: func(*Volume, *simulatedDisk, *simulatedDisk) {},
			want:   nil,
		},
		{
			name: "block altered",
			tamper: func(v *Volume, disk, _ *simulatedDisk) {
				disk.flipBit(v.checkpoint.slotOffset(slotOf(v, 5)))
			},
			want: ErrIntegrity,
		},
		{
			name: "tree node altered",
			tamper: func(v *Volume, disk, _ *simulatedDisk) {
				_, slot := v.tree.reference(nodePosition{index: 2})
				disk.flipBit(v.checkpoint.slotOffset(slot))
			},
			want: ErrIntegrity,
		},
		{
			name: "root node altered",
			tamper: func(v *Volume, disk, _ *simulatedDisk) {
				disk.flipBit(v.checkpoint.slotOffset(v.tree.rootSlot))
			},
			want: ErrIntegrity,
		},
		{
			name: "earlier commit record altered",
			tamper: func(v *Volume, disk, _ *simulatedDisk) {
				disk.flipBit(v.checkpoint.CommitLog.logOffset(v.nextSegment, 100))
			},
			want: ErrIntegrity,
		},
		{
			name: "whole disk put back to an older copy",
			tamper: func(v *Volume, disk, older *simulatedDisk) {
				disk.copyRange(older, 0, v.checkpoint.slotOffset(v.checkpoint.SlotCount))
			},
			want: ErrIntegrity,
		},
		{
			name: "disk wiped",
			tamper: func(_ *Volume, disk, _ *simulatedDisk) {
				clear(disk.durable)
			},
			want: ErrIntegrity,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				v, disk, older := volumeWithHistory(t)
				store := v.store
				abandon(v)
				tc.tamper(v, disk, older)
				require.ErrorIs(t, openAndRead(t, disk, store, testOptions()), tc.want)
			})
		})
	}
}

// TestHidingRecentCommitsIsAccepted shows the limit of the protection: the host
// can drop what was committed since the last checkpoint, and no more.
func TestHidingRecentCommitsIsAccepted(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		disk, store := formatVolume(t, testCheckpoint(tamperedBlocks, 0))
		v := openVolume(t, disk, store.client())
		writeStamp(t, v, 0, 1)
		require.NoError(t, v.Flush())
		require.NoError(t, v.Checkpoint(t.Context()))
		writeStamp(t, v, 0, 2)
		require.NoError(t, v.Flush())
		abandon(v)
		disk.flipBit(v.checkpoint.CommitLog.logOffset(v.nextSegment, 0))

		rolledBack := openVolume(t, disk, store.client())
		stamps, err := readStamps(rolledBack)
		require.NoError(t, err)
		require.Equal(t, uint64(1), stamps[0])
		require.NoError(t, rolledBack.Close(t.Context()))
	})
}

func TestWrongKeyOrDatabase(t *testing.T) {
	disk, store := formatVolume(t, testCheckpoint(10, 0))
	otherKey, otherDatabase := testOptions(), testOptions()
	otherKey.Key = slices.Clone(otherKey.Key)
	otherKey.Key[1]++
	otherDatabase.DatabaseID[0]++
	for _, tc := range []struct {
		name    string
		options Options
		want    error
	}{
		{"same key and database", testOptions(), nil},
		{"another key", otherKey, errNoCheckpoint},
		{"another database", otherDatabase, errNoCheckpoint},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.ErrorIs(t, openAndRead(t, disk, store.client(), tc.options), tc.want)
		})
	}
}

func TestFlushWaitsWithoutProtection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		disk, store := formatVolume(t, testCheckpoint(100, 0))
		connection := store.client()
		v := openVolume(t, disk, connection)
		connection.setUnreachable(true)

		time.Sleep(59 * time.Second)
		writeStamp(t, v, 0, 1)
		require.NoError(t, v.Flush())

		time.Sleep(time.Second)
		writeStamp(t, v, 0, 2)
		flushed := make(chan error, 1)
		go func() { flushed <- v.Flush() }()
		time.Sleep(time.Hour)
		require.Empty(t, flushed)
		stamps, err := readStamps(v)
		require.NoError(t, err)
		require.Equal(t, uint64(2), stamps[0])

		connection.setUnreachable(false)
		time.Sleep(2 * time.Second)
		require.Len(t, flushed, 1)
		require.NoError(t, <-flushed)
		require.NoError(t, v.Close(t.Context()))
	})
}

// TestLostRepliesAreRetried covers a checkpoint that was stored although the
// writer was told otherwise.
func TestLostRepliesAreRetried(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		disk, store := formatVolume(t, testCheckpoint(100, 0))
		connection := store.client()
		v := openVolume(t, disk, connection)
		writeStamp(t, v, 0, 1)
		require.NoError(t, v.Flush())

		connection.setLoseReplies(true)
		require.ErrorIs(t, v.Checkpoint(t.Context()), errStoreUnreachable)
		writeStamp(t, v, 0, 2)
		require.NoError(t, v.Flush())
		connection.setLoseReplies(false)
		require.NoError(t, v.Checkpoint(t.Context()))
		require.NoError(t, v.Close(t.Context()))

		reopened := openVolume(t, disk, store.client())
		stamps, err := readStamps(reopened)
		require.NoError(t, err)
		require.Equal(t, uint64(2), stamps[0])
		require.NoError(t, reopened.Close(t.Context()))
	})
}

// TestTakeoverKeepsAcknowledgedWrites starts a second writer while the first,
// cut off from the store, still acknowledges flushes to the same disk.
func TestTakeoverKeepsAcknowledgedWrites(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		first := testCheckpoint(100, 100)
		first.CommitLog.SegmentSize = 1 << 20 // room for a minute of flushes
		disk, store := formatVolume(t, first)
		connection := store.client()
		old := openVolume(t, disk, connection)
		connection.setUnreachable(true)

		started := time.Now()
		successor := make(chan *Volume, 1)
		go func() {
			v, err := Open(t.Context(), disk, store.client(), testOptions())
			if err != nil {
				t.Error(err)
			}
			successor <- v
		}()

		acknowledged := uint64(0)
		oldDone := make(chan error, 1)
		go func() {
			for stamp := uint64(1); ; stamp++ {
				if _, err := old.WriteAt(stampedHalf(stamp), 0); err != nil {
					oldDone <- err
					return
				}
				if err := old.Flush(); err != nil {
					oldDone <- err
					return
				}
				acknowledged = stamp
				time.Sleep(time.Second)
			}
		}()

		v := <-successor
		require.Equal(t, 60*time.Second, time.Since(started))
		require.Equal(t, uint64(60), acknowledged)
		stamps, err := readStamps(v)
		require.NoError(t, err)
		require.Equal(t, uint64(60), stamps[0])

		connection.setUnreachable(false)
		require.ErrorIs(t, <-oldDone, ErrSuperseded)
		_, err = readStamps(old)
		require.ErrorIs(t, err, ErrSuperseded)
		require.Error(t, old.Close(t.Context()))
		_, err = v.Scrub(t.Context())
		require.NoError(t, err)
		require.NoError(t, v.Close(t.Context()))
	})
}

func TestWaitBeforeServing(t *testing.T) {
	longer := testOptions()
	longer.MaxUnprotectedAge = 5 * time.Minute
	for _, tc := range []struct {
		name     string
		previous Options
		stop     func(t *testing.T, v *Volume)
		// copiesOffBy is how much earlier and later the host dates its copies.
		copiesOffBy time.Duration
		// downtime is how long ago the previous writer stopped.
		downtime time.Duration
		want     time.Duration
	}{
		{
			name:     "closed cleanly",
			previous: testOptions(),
			stop:     func(t *testing.T, v *Volume) { require.NoError(t, v.Close(t.Context())) },
			want:     60 * time.Second,
		},
		{
			name:     "crashed",
			previous: testOptions(),
			stop:     func(_ *testing.T, v *Volume) { abandon(v) },
			want:     60 * time.Second,
		},
		{
			name:     "crashed with a longer limit than ours",
			previous: longer,
			stop:     func(_ *testing.T, v *Volume) { abandon(v) },
			want:     5 * time.Minute,
		},
		{
			name:     "crashed 20 seconds ago",
			previous: testOptions(),
			stop:     func(_ *testing.T, v *Volume) { abandon(v) },
			downtime: 20 * time.Second,
			want:     45 * time.Second,
		},
		{
			name:     "crashed 65 seconds ago",
			previous: testOptions(),
			stop:     func(_ *testing.T, v *Volume) { abandon(v) },
			downtime: 65 * time.Second,
			want:     0,
		},
		{
			name:        "crashed 20 seconds ago, and the host stored misdated copies",
			previous:    testOptions(),
			stop:        func(_ *testing.T, v *Volume) { abandon(v) },
			copiesOffBy: time.Hour,
			downtime:    20 * time.Second,
			want:        60 * time.Second,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				disk, store := formatVolume(t, testCheckpoint(100, 0))
				previous, err := Open(t.Context(), disk, store.client(), tc.previous)
				require.NoError(t, err)
				tc.stop(t, previous)
				time.Sleep(tc.downtime)

				started := time.Now()
				v := openVolume(t, disk, misdatedCopies{store.client(), tc.copiesOffBy})
				require.Equal(t, tc.want, time.Since(started))
				require.NoError(t, v.Close(t.Context()))
			})
		})
	}
}

// TestCompetingStarts opens the same volume several times at once, while its
// writer publishes and closes. Exactly one writer is left that can still publish,
// and it has everything committed before.
func TestCompetingStarts(t *testing.T) {
	const starts = 5
	for range 50 {
		synctest.Test(t, func(t *testing.T) {
			disk, store := formatVolume(t, testCheckpoint(100, 0))
			first := openVolume(t, disk, store.client())
			writeStamp(t, first, 0, 1)
			require.NoError(t, first.Flush())

			opened := make(chan *Volume, starts)
			for range starts {
				go func() {
					v, err := Open(t.Context(), disk, store.client(), testOptions())
					requireSupersededIfAny(t, err)
					opened <- v
				}()
			}
			requireSupersededIfAny(t, first.Checkpoint(t.Context()))
			requireSupersededIfAny(t, first.Close(t.Context()))

			var owners []*Volume
			for range starts {
				v := <-opened
				if v == nil {
					continue
				}
				time.Sleep(time.Hour)
				if err := v.Checkpoint(t.Context()); err != nil {
					require.ErrorIs(t, err, ErrSuperseded)
					require.Error(t, v.Close(t.Context()))
					continue
				}
				owners = append(owners, v)
			}
			require.Len(t, owners, 1)
			stamps, err := readStamps(owners[0])
			require.NoError(t, err)
			require.Equal(t, uint64(1), stamps[0])
			require.NoError(t, owners[0].Close(t.Context()))
		})
	}
}

// TestWrongDiskLeavesTheWriterRunning starts a second sandbox by mistake.
func TestWrongDiskLeavesTheWriterRunning(t *testing.T) {
	for _, tc := range []struct {
		name string
		disk func(older *simulatedDisk) *simulatedDisk
	}{
		{"empty", func(*simulatedDisk) *simulatedDisk { return newSimulatedDisk() }},
		{"an older copy", func(older *simulatedDisk) *simulatedDisk { return older }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				v, _, older := volumeWithHistory(t)
				_, err := Open(t.Context(), tc.disk(older), v.store, testOptions())
				require.ErrorIs(t, err, ErrIntegrity)
				require.NoError(t, v.Checkpoint(t.Context()))
				require.NoError(t, v.Close(t.Context()))
			})
		})
	}
}

func BenchmarkBlockTag(b *testing.B) {
	keys, err := deriveVolumeKeys(testOptions())
	require.NoError(b, err)
	v := &Volume{keys: keys}
	contents := make([]byte, blockSize)
	b.SetBytes(blockSize)
	for b.Loop() {
		v.blockTag(1, contents)
	}
}

// BenchmarkStageCommit measures updating the tree of a 100 GiB volume.
func BenchmarkStageCommit(b *testing.B) {
	const blockCount = 100 << 30 / blockSize
	for _, blocks := range []int{1, 16, 256, maxCommitEntries} {
		b.Run(fmt.Sprintf("%d blocks", blocks), func(b *testing.B) {
			random := mathrand.New(mathrand.NewPCG(1, 1))
			tree := newTagTree(Checkpoint{BlockCount: blockCount}, 1<<20, &sync.RWMutex{})
			readNoDisk := func(position nodePosition, _ blockTag, _ uint64) (*treeNode, error) {
				return nil, fmt.Errorf("node %v is not in memory", position)
			}
			for b.Loop() {
				entries := make([]commitEntry, blocks)
				for i := range entries {
					entries[i] = commitEntry{
						block: random.Uint64N(blockCount), tag: blockTag{1}, slot: 1,
					}
				}
				staged, err := tree.stage(entries, readNoDisk)
				require.NoError(b, err)
				tree.promoteStagedTree(staged)
			}
		})
	}
}

// misdatedCopies is a store where the host has added two copies of every
// checkpoint, dated offBy before and after the genuine one.
type misdatedCopies struct {
	CheckpointStore
	offBy time.Duration
}

func (s misdatedCopies) Read(ctx context.Context, number uint64) ([]StoredCheckpoint, error) {
	genuine, err := s.CheckpointStore.Read(ctx, number)
	var stored []StoredCheckpoint
	for _, checkpoint := range genuine {
		earlier, later := checkpoint, checkpoint
		earlier.PublishedAt = checkpoint.PublishedAt.Add(-s.offBy)
		later.PublishedAt = checkpoint.PublishedAt.Add(s.offBy)
		stored = append(stored, earlier, checkpoint, later)
	}
	return stored, err
}

// compareWithPlainDisk runs the same unaligned requests on both.
func compareWithPlainDisk(t *testing.T, blockCount uint64) {
	const requests = 1500
	random := mathrand.New(mathrand.NewPCG(blockCount, 3))
	disk, store := formatVolume(t, testCheckpoint(blockCount, 100))
	v := openVolume(t, disk, store.client())
	plain := make([]byte, v.Size())
	for range requests {
		offset := random.Int64N(v.Size())
		length := min(1+random.Int64N(5*blockSize), v.Size()-offset)
		switch random.IntN(12) {
		case 0:
			require.NoError(t, v.Flush())
		case 1:
			require.NoError(t, v.Checkpoint(t.Context()))
		case 2:
			time.Sleep(time.Duration(random.IntN(40)) * time.Second)
		case 3:
			if random.IntN(10) == 0 {
				require.NoError(t, v.Close(t.Context()))
				v = openVolume(t, disk, store.client())
			}
		case 4, 5, 6, 7:
			_, _ = rand.Read(plain[offset : offset+length])
			_, err := v.WriteAt(plain[offset:offset+length], offset)
			require.NoError(t, err)
		default:
			stored := make([]byte, length)
			_, err := v.ReadAt(stored, offset)
			require.NoError(t, err)
			require.True(t, bytes.Equal(plain[offset:offset+length], stored))
		}
	}
	require.NoError(t, v.Close(t.Context()))
}

func runPowerCuts(t *testing.T, seed uint64) {
	const (
		powerCuts  = 25
		blockCount = 300
	)
	random := mathrand.New(mathrand.NewPCG(seed, 1))
	options := testOptions()
	disk, store := formatVolume(t, testCheckpoint(blockCount, 64))

	acknowledged := make([]uint64, 2*blockCount)
	inProgress := slices.Clone(acknowledged)
	stamp := uint64(0)
	starts := 0
	for range powerCuts {
		disk.requestsLeft = 1 + random.IntN(60)
		v, err := Open(t.Context(), disk, store.client(), options)
		if err != nil {
			require.ErrorIs(t, err, errPowerCut)
			disk = disk.afterPowerCut(random)
			continue
		}
		recovered, err := readStamps(v)
		if err == nil {
			starts++
			require.Contains(t, [][]uint64{acknowledged, inProgress}, recovered)
			acknowledged = recovered
		}
		for err == nil {
			inProgress = slices.Clone(acknowledged)
			for range 1 + random.IntN(20) {
				stamp++
				half := random.IntN(len(inProgress))
				if _, err = v.WriteAt(stampedHalf(stamp), int64(half)*sectorSize); err != nil {
					break
				}
				inProgress[half] = stamp
			}
			checkpointed := make(chan struct{})
			checkpointNow := random.IntN(4) == 0
			go func() {
				defer close(checkpointed)
				if checkpointNow {
					_ = v.Checkpoint(t.Context())
				}
			}()
			if err == nil {
				err = v.Flush()
			}
			<-checkpointed
			if err == nil {
				acknowledged = inProgress
			}
			time.Sleep(time.Duration(random.IntN(20)) * time.Second)
		}
		require.ErrorIs(t, err, errPowerCut)
		require.Error(t, v.Close(t.Context()))
		disk = disk.afterPowerCut(random)
	}
	require.NotZero(t, starts)

	final, err := Open(t.Context(), disk, store.client(), options)
	require.NoError(t, err)
	recovered, err := readStamps(final)
	require.NoError(t, err)
	require.Contains(t, [][]uint64{acknowledged, inProgress}, recovered)
	require.NoError(t, final.Close(t.Context()))
}

func requireStamps(t *testing.T, want []uint64, v *Volume) {
	t.Helper()
	stamps, err := readStamps(v)
	require.NoError(t, err)
	require.Equal(t, want, stamps)
}

// volumeWithHistory returns a volume with checkpointed blocks that were all
// rewritten since older was taken, and three commits after the checkpoint.
func volumeWithHistory(t *testing.T) (v *Volume, disk, older *simulatedDisk) {
	t.Helper()
	disk, store := formatVolume(t, testCheckpoint(tamperedBlocks, 0))
	v = openVolume(t, disk, store.client())
	for pass := range uint64(3) {
		for half := range 2 * tamperedBlocks {
			writeStamp(t, v, half, pass*10_000+uint64(half)+1)
		}
		require.NoError(t, v.Flush())
		require.NoError(t, v.Checkpoint(t.Context()))
		if pass == 0 {
			older = disk.copyOfDisk()
		}
	}
	for half := range 3 {
		writeStamp(t, v, 300+half, uint64(half)+1)
		require.NoError(t, v.Flush())
	}
	return v, disk, older
}

// abandon stops a volume the way a crash would: without a final checkpoint.
func abandon(v *Volume) {
	v.fail(errPowerCut)
	v.stopCheckpoints()
	<-v.checkpointsDone
}

func slotOf(v *Volume, block uint64) uint64 {
	location, err := v.locate(block)
	if err != nil {
		return noSlot
	}
	return location.slot
}

// openAndRead opens a volume and reads all of it.
func openAndRead(
	t *testing.T, disk Disk, store CheckpointStore, options Options,
) error {
	t.Helper()
	v, err := Open(t.Context(), disk, store, options)
	if err != nil {
		return err
	}
	defer func() { _ = v.Close(t.Context()) }()
	_, err = readStamps(v)
	return err
}

func requireSupersededIfAny(t *testing.T, err error) {
	t.Helper()
	if err != nil && !errors.Is(err, ErrSuperseded) {
		t.Errorf("unexpected failure: %v", err)
	}
}
