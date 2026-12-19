package database

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

// TestPowerCuts cuts the power at random points, over and over, while writing,
// checkpointing and starting. Every start must find the last acknowledged flush,
// or the one that was in progress.
func TestPowerCuts(t *testing.T) {
	const seeds = 60
	for _, singleSync := range []bool{false, true} {
		for seed := range uint64(seeds) {
			t.Run(fmt.Sprintf("single_sync=%v/seed=%d", singleSync, seed), func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) { runPowerCuts(t, seed, singleSync) })
			})
		}
	}
}

func runPowerCuts(t *testing.T, seed uint64, singleSync bool) {
	const (
		powerCuts  = 25
		blockCount = 300
	)
	random := rand.New(rand.NewPCG(seed, 1))
	options := testOptions()
	options.SingleSync = singleSync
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
