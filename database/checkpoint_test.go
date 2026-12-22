package database

import (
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
