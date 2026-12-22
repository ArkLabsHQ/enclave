package database

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestOwnershipAdmitsOnlyItsOwner(t *testing.T) {
	first, second := testIdentity(1), testIdentity(2)
	unreachable := errors.New("S3 is unreachable")
	tests := []struct {
		name string
		// checkpoints are what the volume's checkpoints return, in turn.
		checkpoints []error
		clients     []ed25519.PublicKey
		want        ownershipOutcome
	}{
		{
			name:    "the first client becomes the owner",
			clients: []ed25519.PublicKey{first},
			want: ownershipOutcome{
				Admissions: []string{"admitted"}, Owner: first, Saved: first, Checkpoints: 1,
			},
		},
		{
			name:    "the owner is admitted again",
			clients: []ed25519.PublicKey{first, first},
			want: ownershipOutcome{
				Admissions: []string{"admitted", "admitted"},
				Owner:      first, Saved: first, Checkpoints: 1,
			},
		},
		{
			name:    "another client is refused",
			clients: []ed25519.PublicKey{first, second},
			want: ownershipOutcome{
				Admissions: []string{"admitted", errNotOwner.Error()},
				Owner:      first, Saved: first, Checkpoints: 1,
			},
		},
		{
			name:        "a failed checkpoint enrolls no one",
			checkpoints: []error{unreachable},
			clients:     []ed25519.PublicKey{first},
			want: ownershipOutcome{
				Admissions: []string{"enroll the owner: S3 is unreachable"}, Checkpoints: 1,
			},
		},
		{
			name:        "after a failed checkpoint, the next client enrolls",
			checkpoints: []error{unreachable},
			clients:     []ed25519.PublicKey{first, second},
			want: ownershipOutcome{
				Admissions: []string{"enroll the owner: S3 is unreachable", "admitted"},
				Owner:      second, Saved: second, Checkpoints: 2,
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			checkpoints := &fakeCheckpoints{results: test.checkpoints}
			path := filepath.Join(t.TempDir(), "client")
			owners, err := loadOwnership(path, checkpoints.checkpoint)
			require.NoError(t, err)
			var admissions []string
			for _, client := range test.clients {
				admissions = append(admissions, admission(owners.admit(t.Context(), client)))
			}
			require.Equal(t, test.want, ownershipOutcome{
				Admissions:  admissions,
				Owner:       owners.owner,
				Saved:       savedOwner(t, path),
				Checkpoints: checkpoints.calls,
			})
		})
	}
}

func TestOwnershipSurvivesARestart(t *testing.T) {
	first, second := testIdentity(1), testIdentity(2)
	path := filepath.Join(t.TempDir(), "client")
	before, err := loadOwnership(path, (&fakeCheckpoints{}).checkpoint)
	require.NoError(t, err)
	require.NoError(t, before.admit(t.Context(), first))

	after, err := loadOwnership(path, (&fakeCheckpoints{}).checkpoint)
	require.NoError(t, err)
	admissions := []string{
		admission(after.admit(t.Context(), first)),
		admission(after.admit(t.Context(), second)),
	}
	require.Equal(t, []string{"admitted", errNotOwner.Error()}, admissions)
}

// TestOwnershipEnrollsOneOfTwoSimultaneousClients lets a second client arrive
// while the first one's checkpoint is being confirmed.
func TestOwnershipEnrollsOneOfTwoSimultaneousClients(t *testing.T) {
	first, second := testIdentity(1), testIdentity(2)
	enrolling, confirm := make(chan struct{}, 2), make(chan struct{})
	owners, err := loadOwnership(
		filepath.Join(t.TempDir(), "client"),
		func(context.Context) error {
			enrolling <- struct{}{}
			<-confirm
			return nil
		},
	)
	require.NoError(t, err)
	admissions := make(chan string, 2)
	arrive := func(identity ed25519.PublicKey) {
		admissions <- admission(owners.admit(context.Background(), identity))
	}
	go arrive(first)
	<-enrolling
	go arrive(second)
	time.Sleep(50 * time.Millisecond) // the second client reaches admit
	close(confirm)
	outcomes := []string{<-admissions, <-admissions}
	slices.Sort(outcomes)
	require.Equal(t,
		ownershipRace{Admissions: []string{"admitted", errNotOwner.Error()}, Owner: first},
		ownershipRace{Admissions: outcomes, Owner: owners.owner, LaterEnrollments: len(enrolling)},
	)
}

// ownershipOutcome is what a series of admissions left behind.
type ownershipOutcome struct {
	Admissions  []string
	Owner       ed25519.PublicKey
	Saved       []byte
	Checkpoints int
}

// ownershipRace is how two simultaneous first clients fared.
type ownershipRace struct {
	Admissions       []string
	Owner            ed25519.PublicKey
	LaterEnrollments int
}

// fakeCheckpoints returns each result in turn, then nil, and counts the calls.
type fakeCheckpoints struct {
	results []error
	calls   int
}

func (f *fakeCheckpoints) checkpoint(context.Context) error {
	f.calls++
	if len(f.results) == 0 {
		return nil
	}
	result := f.results[0]
	f.results = f.results[1:]
	return result
}

func testIdentity(seed byte) ed25519.PublicKey {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
	return key.Public().(ed25519.PublicKey)
}

// admission is "admitted", or why admit refused.
func admission(err error) string {
	if err != nil {
		return err.Error()
	}
	return "admitted"
}

// savedOwner returns what the ownership file holds, or nil if there is none.
func savedOwner(t *testing.T, path string) []byte {
	t.Helper()
	saved, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	require.NoError(t, err)
	return saved
}
