package runtime

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestFindGenesis(t *testing.T) {
	p0, p1, p2 := genesisTestPCR0(1), genesisTestPCR0(2), genesisTestPCR0(3)
	for _, tc := range []struct {
		name      string
		current   Snapshot
		published []Snapshot
		want      genesisLookup
	}{
		{
			name:    "a genesis is its own genesis",
			current: testSnapshot(p0, "key-0", "", ""),
			want:    genesisLookup{pcr0: p0, kmsKeyID: "key-0"},
		},
		{
			name:    "a later generation follows its predecessors to genesis",
			current: testSnapshot(p2, "key-2", p1, "key-1"),
			published: []Snapshot{
				testSnapshot(p1, "key-1", p0, "key-0"),
				testSnapshot(p0, "key-0", "", ""),
			},
			want: genesisLookup{pcr0: p0, kmsKeyID: "key-0"},
		},
		{
			name:      "a predecessor snapshot with another key",
			current:   testSnapshot(p1, "key-1", p0, "key-0"),
			published: []Snapshot{testSnapshot(p0, "substituted-key", "", "")},
			want: genesisLookup{
				err: "snapshot of " + prefix16(p0) + " has unexpected KMS key ID",
			},
		},
		{
			name:    "a missing predecessor snapshot",
			current: testSnapshot(p1, "key-1", p0, "key-0"),
			want:    genesisLookup{err: "no snapshot for " + prefix16(p0)},
		},
		{
			name:      "a chain that returns to itself",
			current:   testSnapshot(p1, "key-1", p0, "key-0"),
			published: []Snapshot{testSnapshot(p0, "key-0", p1, "key-1")},
			want:      genesisLookup{err: "ancestor chain returns to " + prefix16(p1)},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newSnapshotTestFixture(t)
			for _, snapshot := range tc.published {
				pcr0, err := hex.DecodeString(snapshot.ownerPCR0)
				require.NoError(t, err)
				fx.seed(t, pcr0, fx.body(t, snapshot, nil), time.Now())
			}

			genesis, err := findGenesis(context.Background(), testCfg, fx.s3f, fx.boot.nsm,
				stateOriginTestMigrationIntentBucket(), tc.current)

			require.Equal(t, tc.want, genesisLookup{
				pcr0: genesis.ownerPCR0, kmsKeyID: genesis.kmsKeyID, err: errorText(err),
			})
		})
	}
}

// genesisLookup is the generation findGenesis found, with its error as text.
type genesisLookup struct {
	pcr0     string
	kmsKeyID string
	err      string
}

func genesisTestPCR0(n int) string { return fmt.Sprintf("%096x", n) }

func testSnapshot(pcr0, keyID, prevPCR0, prevKeyID string) Snapshot {
	return Snapshot{
		ownerPCR0: pcr0, kmsKeyID: keyID,
		predecessorPCR0: prevPCR0, predecessorKMSKeyID: prevKeyID,
		migrationIntentBucketName: stateOriginTestMigrationIntentBucket(),
		masterSeedCiphertext:      base64.StdEncoding.EncodeToString([]byte("seed-" + keyID)),
		tlsKeyCiphertext:          base64.StdEncoding.EncodeToString([]byte("tls-" + keyID)),
	}
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
