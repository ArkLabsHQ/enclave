package database

import (
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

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
		want     time.Duration
	}{
		{
			name:     "closed cleanly",
			previous: testOptions(),
			stop:     func(t *testing.T, v *Volume) { require.NoError(t, v.Close(t.Context())) },
			want:     0,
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
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				disk, store := formatVolume(t, testCheckpoint(100, 0))
				previous, err := Open(t.Context(), disk, store.client(), tc.previous)
				require.NoError(t, err)
				tc.stop(t, previous)

				started := time.Now()
				v := openVolume(t, disk, store.client())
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

func requireSupersededIfAny(t *testing.T, err error) {
	t.Helper()
	if err != nil && !errors.Is(err, ErrSuperseded) {
		t.Errorf("unexpected failure: %v", err)
	}
}
