package database

import (
	"slices"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/require"
)

const tamperedBlocks = 400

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
				disk.flipBit(v.checkpoint.CommitLog.slotOffset(slotOf(v, 5)) + 100)
			},
			want: ErrIntegrity,
		},
		{
			name: "two blocks swapped",
			tamper: func(v *Volume, disk, _ *simulatedDisk) {
				five := v.checkpoint.CommitLog.slotOffset(slotOf(v, 5))
				six := v.checkpoint.CommitLog.slotOffset(slotOf(v, 6))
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
					disk.flipBit(v.checkpoint.CommitLog.slotOffset(slot) + 5*tagSize)
				}
			},
			want: ErrIntegrity,
		},
		{
			name: "every tree node's slots altered",
			tamper: func(v *Volume, disk, _ *simulatedDisk) {
				for index := range uint64(4) {
					_, slot := v.tree.reference(nodePosition{index: index})
					disk.flipBit(v.checkpoint.CommitLog.slotOffset(slot) + treeFanout*tagSize + 5*8)
				}
			},
			want: ErrIntegrity,
		},
		{
			name: "whole disk put back to an older copy",
			tamper: func(v *Volume, disk, older *simulatedDisk) {
				disk.copyRange(older, 0, v.checkpoint.CommitLog.slotOffset(v.checkpoint.SlotCount))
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
				disk.flipBit(v.checkpoint.CommitLog.slotOffset(slotOf(v, 5)))
			},
			want: ErrIntegrity,
		},
		{
			name: "tree node altered",
			tamper: func(v *Volume, disk, _ *simulatedDisk) {
				_, slot := v.tree.reference(nodePosition{index: 2})
				disk.flipBit(v.checkpoint.CommitLog.slotOffset(slot))
			},
			want: ErrIntegrity,
		},
		{
			name: "root node altered",
			tamper: func(v *Volume, disk, _ *simulatedDisk) {
				disk.flipBit(v.checkpoint.CommitLog.slotOffset(v.tree.rootSlot))
			},
			want: ErrIntegrity,
		},
		{
			name: "earlier commit record altered",
			tamper: func(v *Volume, disk, _ *simulatedDisk) {
				disk.flipBit(v.checkpoint.CommitLog.logOffset(v.nextRecord.segment, 100))
			},
			want: ErrIntegrity,
		},
		{
			name: "whole disk put back to an older copy",
			tamper: func(v *Volume, disk, older *simulatedDisk) {
				disk.copyRange(older, 0, v.checkpoint.CommitLog.slotOffset(v.checkpoint.SlotCount))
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
		disk.flipBit(v.checkpoint.CommitLog.logOffset(v.nextRecord.segment, 0))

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
