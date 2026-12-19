package database

import (
	"context"
	"os"
	"slices"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestLatestCheckpoint stores checkpoints 1 to 3 and what a host could add.
func TestLatestCheckpoint(t *testing.T) {
	options := testOptions()
	keys, err := deriveVolumeKeys(options)
	require.NoError(t, err)
	sealed := func(key []byte, checkpoint Checkpoint) []byte {
		body, err := checkpoint.seal(key)
		require.NoError(t, err)
		return body
	}
	checkpoint := func(number uint64) Checkpoint {
		return Checkpoint{DatabaseID: options.DatabaseID, CheckpointID: number}
	}
	altered := sealed(keys.checkpoint, checkpoint(4))
	altered[60] ^= 1

	authentic := sealed(keys.checkpoint, checkpoint(4))
	otherWriter := checkpoint(4)
	otherWriter.WriterID[0] = 1

	type outcome struct {
		latest  Checkpoint
		refused bool
	}
	for _, tc := range []struct {
		name  string
		added [][]byte // under number 4
		want  outcome
	}{
		{"nothing added", nil, outcome{latest: checkpoint(3)}},
		{"newer and authentic", [][]byte{authentic}, outcome{latest: checkpoint(4)}},
		{"altered", [][]byte{altered}, outcome{latest: checkpoint(3)}},
		{"empty", [][]byte{{}}, outcome{latest: checkpoint(3)}},
		{
			"an old one under a new number",
			[][]byte{sealed(keys.checkpoint, checkpoint(1))},
			outcome{latest: checkpoint(3)},
		},
		{
			"sealed with another key",
			[][]byte{sealed(keys.commit, checkpoint(4))},
			outcome{latest: checkpoint(3)},
		},
		{
			"another database's",
			[][]byte{sealed(keys.checkpoint, Checkpoint{CheckpointID: 4})},
			outcome{latest: checkpoint(3)},
		},
		{
			"authentic between forgeries",
			[][]byte{altered, authentic, {}},
			outcome{latest: checkpoint(4)},
		},
		{
			"the same one stored twice",
			[][]byte{authentic, authentic},
			outcome{latest: checkpoint(4)},
		},
		{
			"two writers under one number",
			[][]byte{authentic, sealed(keys.checkpoint, otherWriter)},
			outcome{refused: true},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &simulatedStore{sealed: map[uint64][][]byte{
				1: {sealed(keys.checkpoint, checkpoint(1))},
				2: {sealed(keys.checkpoint, checkpoint(2))},
				3: {sealed(keys.checkpoint, checkpoint(3))},
				4: tc.added,
			}}
			latest, err := latestCheckpoint(
				t.Context(), store.client(), keys.checkpoint, options.DatabaseID,
			)
			require.Equal(t, tc.want, outcome{latest: latest, refused: err != nil})
		})
	}
}

func TestDirectoryStoreGivesEachNumberToOneWriter(t *testing.T) {
	store := NewDirectoryStore(t.TempDir())
	var wait sync.WaitGroup
	results := make([]error, 20)
	for writer := range results {
		wait.Go(func() {
			results[writer] = store.Publish(context.Background(), 7, []byte{byte(writer)})
		})
	}
	wait.Wait()

	winner := slices.Index(results, nil)
	require.NotEqual(t, -1, winner)
	for writer, err := range results {
		if writer != winner {
			require.ErrorIs(t, err, os.ErrExist)
		}
	}
	stored, err := store.Read(t.Context(), 7)
	require.NoError(t, err)
	require.Equal(t, [][]byte{{byte(winner)}}, stored)
}

func TestDirectoryStoreListsNewestFirst(t *testing.T) {
	store := NewDirectoryStore(t.TempDir())
	for _, number := range []uint64{9, 100, 10} {
		require.NoError(t, store.Publish(t.Context(), number, []byte("sealed")))
	}
	var numbers []uint64
	for number, err := range store.Numbers(t.Context()) {
		require.NoError(t, err)
		numbers = append(numbers, number)
	}
	require.Equal(t, []uint64{100, 10, 9}, numbers)
	stored, err := store.Read(t.Context(), 11)
	require.NoError(t, err)
	require.Empty(t, stored)
}
