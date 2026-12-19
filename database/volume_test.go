package database

import (
	"bytes"
	"crypto/rand"
	"fmt"
	mathrand "math/rand/v2"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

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
			store := &simulatedStore{sealed: make(map[uint64][][]byte)}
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
	for _, blocks := range []int{1, 16, 256, maxCommitBlocks} {
		b.Run(fmt.Sprintf("%d blocks", blocks), func(b *testing.B) {
			random := mathrand.New(mathrand.NewPCG(1, 1))
			tree := newTagTree(blockCount, blockTag{}, noSlot, 1<<20)
			for b.Loop() {
				entries := make([]commitEntry, blocks)
				pages := make(map[uint64]*treeNode)
				for i := range entries {
					entries[i] = commitEntry{
						block: random.Uint64N(blockCount), tag: blockTag{1}, slot: 1,
					}
					index := entries[i].block / treeFanout
					pages[index], _ = tree.page(index)
				}
				tree.install(tree.stage(entries, pages))
			}
		})
	}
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

func requireStamps(t *testing.T, want []uint64, v *Volume) {
	t.Helper()
	stamps, err := readStamps(v)
	require.NoError(t, err)
	require.Equal(t, want, stamps)
}
