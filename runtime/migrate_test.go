package runtime

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"maps"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ArkLabsHQ/enclave/internal/migration"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/fxamacker/cbor/v2"
	"github.com/hf/nsm/request"
	"github.com/stretchr/testify/require"
)

// The unauthenticated info endpoint is answered from the measured config and the
// snapshot boot published, never from SSM or S3.
func TestMigratorPreviousPCR0Info(t *testing.T) {
	ctx := context.Background()
	infoPCR0Bytes := bytes.Repeat([]byte{0x5a}, 48)
	s3f := newFakeS3()
	s3f.listErr, s3f.getErr = errors.New("s3 down"), errors.New("s3 down")
	newInfoMigrator := func(previous string) Migrator {
		m, err := NewMigrator(
			successorTestCfg(previous),
			kmsTestNSMWithPCR0(t, infoPCR0Bytes), NewSSM(&fakeSSM{err: errors.New("ssm down")}),
			s3f, newFakeKMS(), migrationIntentTestBucket,
		)
		require.NoError(t, err)
		return m
	}

	genesis := newInfoMigrator(genesisPreviousPCR0)
	info, err := genesis.PreviousPCR0Info(ctx)
	require.NoError(t, err)
	require.Equal(t, &PreviousPCR0Info{PCR0: genesisPreviousPCR0}, info, "nothing established yet")

	genesis.SetSnapshot(testGenerationSnapshot(infoPCR0Bytes, nil, "key-0"))
	info, err = genesis.PreviousPCR0Info(ctx)
	require.NoError(t, err)
	require.Equal(t, &PreviousPCR0Info{PCR0: genesisPreviousPCR0}, info)

	predecessor := hex.EncodeToString(snapshotTestPredecessor)
	successor := newInfoMigrator(strings.ToUpper(predecessor))
	info, err = successor.PreviousPCR0Info(ctx)
	require.NoError(t, err)
	require.Equal(t, &PreviousPCR0Info{PCR0: predecessor}, info, "candidate: measured, unattested")

	migrated := testGenerationSnapshot(infoPCR0Bytes, snapshotTestPredecessor, "key-1")
	successor.SetSnapshot(withTransition(migrated, "transition"))
	info, err = successor.PreviousPCR0Info(ctx)
	require.NoError(t, err)
	require.Equal(t, &PreviousPCR0Info{PCR0: predecessor, Attestation: "transition"}, info)
}

// A caller that stops waiting for KMS still gets the genesis, its key state unknown.
func TestMigratorGenesisInfoReportsUnknownWhenCallerStops(t *testing.T) {
	kms := newFakeKMS()
	m := &migrator{cfg: testCfg, kmsAPI: kms, genesisInfo: newTTLCache[*GenesisInfo](1)}
	m.SetSnapshot(Snapshot{genesisPCR0: "genesis", genesisKMSKeyID: "genesis-key"})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// Holding the fake's lock keeps KMS from answering before the caller gives up.
	kms.mu.Lock()
	defer kms.mu.Unlock()

	got := m.GenesisInfo(ctx)

	require.NotNil(t, got)
	want := &GenesisInfo{
		PCR0: "genesis",
		Key: migration.KMSKeyStatus{
			ID: "genesis-key", State: keyStateUnknown, CheckedAt: got.Key.CheckedAt,
		},
	}
	require.Equal(t, want, got)
}

func TestMigratorMigrationStatus(t *testing.T) {
	ctx := context.Background()
	targetPCR0 := strings.Repeat("cd", 48)
	setup := func(t *testing.T) (*migrator, *migrationIntentFixture) {
		t.Helper()
		fx := newMigrationIntentFixture(t)
		// An explicit cooldown rather than a posture's: this test is about the
		// status machine, not about which value the config picks.
		cfg := newTestConfig("prod", "app", false)
		cfg.MigrationCooldown = 2 * time.Minute
		m := &migrator{
			cfg: cfg, nsm: fx.nsm, pcr0: fx.source, intent: fx.log,
			ssm: NewSSM(&fakeSSM{}),
		}
		return m, fx
	}
	request := func(t *testing.T, m *migrator, fx *migrationIntentFixture) error {
		t.Helper()
		_, err := requestMigrationTo(t, ctx, m, fx.signer, targetPCR0)
		return err
	}
	// seed publishes a pending intent whose S3 version is dated publishedAt.
	seed := func(t *testing.T, fx *migrationIntentFixture, publishedAt time.Time) {
		t.Helper()
		fx.s3.putRawObjectAt(
			migrationIntentObjectKey(fx.source, 1),
			fx.object(
				t, 1, migrationIntentRequested, targetPCR0, migrationIntentTestBucket, fx.pcr0,
			),
			publishedAt,
		)
	}

	t.Run("none", func(t *testing.T) {
		m, fx := setup(t)
		status, err := m.scanMigrationStatus(ctx)

		require.NoError(t, err)
		require.Equal(t, &MigrationStatus{State: migrationStateNone, SourcePCR0: fx.source}, status)
	})

	t.Run("pending", func(t *testing.T) {
		m, fx := setup(t)
		require.NoError(t, request(t, m, fx))
		status, err := m.scanMigrationStatus(ctx)

		require.NoError(t, err)
		require.Equal(t, migrationStateCoolingDown, status.State)
		require.Greater(t, status.RemainingSeconds, 0)
		require.LessOrEqual(t, status.RemainingSeconds, 120)
	})

	t.Run("aborted", func(t *testing.T) {
		m, fx := setup(t)
		require.NoError(t, request(t, m, fx))
		_, err := m.intent.Abort(ctx, fx.source, targetPCR0)
		require.NoError(t, err)
		status, err := m.scanMigrationStatus(ctx)

		require.NoError(t, err)
		require.Equal(t, migrationStateAborted, status.State)
		require.Zero(t, status.RemainingSeconds)
	})

	t.Run("eligible once the cooldown has elapsed", func(t *testing.T) {
		m, fx := setup(t)
		published := time.Now().UTC().Add(-3 * time.Minute)
		seed(t, fx, published)
		status, err := m.scanMigrationStatus(ctx)

		require.NoError(t, err)
		require.Equal(t, migrationStateEligible, status.State)
		require.Zero(t, status.RemainingSeconds)
		require.Equal(t, published.Add(2*time.Minute), *status.EligibleAt)
	})

	t.Run("a duplicate does not move the cooldown", func(t *testing.T) {
		m, fx := setup(t)
		published := time.Now().UTC().Add(-time.Minute)
		key := migrationIntentObjectKey(fx.source, 1)
		body := fx.object(
			t, 1, migrationIntentRequested, targetPCR0, migrationIntentTestBucket, fx.pcr0,
		)
		fx.s3.putRawObjectAt(key, body, published)
		fx.s3.putRawObjectAt(key, fx.reattest(t, body), published)
		fx.s3.putRawObjectAt(key, body, time.Now().UTC())
		status, err := m.scanMigrationStatus(ctx)

		require.NoError(t, err)
		require.Equal(t, migrationStateCoolingDown, status.State)
		require.Equal(t, published.Add(2*time.Minute), *status.EligibleAt)
	})

	t.Run("a partial second left still counts as one", func(t *testing.T) {
		m, fx := setup(t)
		// Just under a second of the two-minute cooldown is left.
		seed(t, fx, time.Now().UTC().Add(-2*time.Minute+999*time.Millisecond))
		status, err := m.scanMigrationStatus(ctx)

		require.NoError(t, err)
		require.Equal(t, migrationStateCoolingDown, status.State)
		require.Equal(t, 1, status.RemainingSeconds)
	})

	t.Run("zero cooldown is eligible even ahead of the clock", func(t *testing.T) {
		m, fx := setup(t)
		m.cfg.MigrationCooldown = 0
		published := time.Now().UTC().Add(time.Minute)
		seed(t, fx, published)
		status, err := m.scanMigrationStatus(ctx)

		require.NoError(t, err)
		require.Equal(t, migrationStateEligible, status.State)
		require.Zero(t, status.RemainingSeconds)
		require.Equal(t, published, *status.EligibleAt)
	})
}

// A cached scan must not freeze the attested abort window past the handoff's eligibility.
func TestMigrationStatusMeasuresTheCooldownOnEveryRead(t *testing.T) {
	source := strings.Repeat("ab", 48)
	target := strings.Repeat("cd", 48)
	passed := time.Now().Add(-time.Second)
	running := time.Now().Add(30 * time.Second)

	for _, tc := range []struct {
		name   string
		cached MigrationStatus
		want   MigrationStatus
	}{
		{
			name: "a cooldown that ran out since the scan is served as eligible",
			cached: MigrationStatus{
				State: migrationStateCoolingDown, TargetPCR0: target,
				EligibleAt: &passed, RemainingSeconds: 30,
			},
			want: MigrationStatus{
				State: migrationStateEligible, TargetPCR0: target, EligibleAt: &passed,
			},
		},
		{
			name: "a running cooldown counts down from the scan",
			cached: MigrationStatus{
				State: migrationStateCoolingDown, TargetPCR0: target,
				EligibleAt: &running, RemainingSeconds: 300,
			},
			want: MigrationStatus{
				State: migrationStateCoolingDown, TargetPCR0: target,
				EligibleAt: &running, RemainingSeconds: 30,
			},
		},
		{
			name:   "a finalised handoff is served as scanned",
			cached: MigrationStatus{State: migrationStateFinalised, TargetPCR0: target},
			want:   MigrationStatus{State: migrationStateFinalised, TargetPCR0: target},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := &migrator{
				cfg: testCfg, pcr0: source,
				migrationStatus: newTTLCache[*MigrationStatus](1),
			}
			cached := tc.cached
			m.migrationStatus.store(source, &cached, time.Minute)

			served, err := m.MigrationStatus(context.Background())

			require.NoError(t, err)
			require.Equal(t,
				[]MigrationStatus{tc.want, tc.cached}, []MigrationStatus{*served, cached},
				"served as measured now, with the shared cached status left as scanned")
		})
	}
}

func TestAwaitCandidateHandoffWaitsOnAmbiguousIntent(t *testing.T) {
	fx, m := newCandidateMigrator(t)
	predecessor := mustDecodeHex(t, handoffPredecessorPCR0)
	publishedAt := time.Now()
	for _, target := range []string{fx.pcr0Hex, strings.Repeat("ef", 48)} {
		seedMigrationIntent(
			t, fx.s3f, fx.signer, predecessor,
			migrationIntentRequested, target, 1, publishedAt,
		)
	}
	_, err := m.intent.Head(t.Context(), handoffPredecessorPCR0)
	require.ErrorIs(t, err, errMigrationIntentAmbiguous)

	err = m.AwaitCandidateHandoff(contextFor(t, 50*time.Millisecond))

	require.ErrorIs(t, err, context.DeadlineExceeded)
}

func migrationTestCfg() *Config {
	cfg := newTestConfig("prod", "app", false)
	cfg.MigrationCooldown = 0
	return cfg
}

func successorTestCfg(prev string) *Config {
	cfg := migrationTestCfg()
	cfg.PreviousPCR0 = prev
	return cfg
}

func TestHandOffToSuccessor(t *testing.T) {
	const migrationKeyID = "fake-kms-key-1"
	migrationIntentBucketName := migrationIntentBucketName(testCfg, fakeSTSAccountID)

	oldPCR0 := bytes.Repeat([]byte{0xab}, 48)
	oldPCR0Hex := hex.EncodeToString(oldPCR0)
	newPCR0Bytes := bytes.Repeat([]byte{0xcd}, 48)
	newPCR0 := hex.EncodeToString(newPCR0Bytes)
	masterSeed := bytes.Repeat([]byte{0x42}, 32)
	dekKey, err := deriveSecret(masterSeed, storageDEKDerivationName)
	require.NoError(t, err)
	dekKeyBytes, err := hex.DecodeString(dekKey)
	require.NoError(t, err)
	secretPlaintext, err := deriveSecret(masterSeed, "signing_key")
	require.NoError(t, err)

	successorCfg := successorTestCfg(oldPCR0Hex)
	successorCfg.StaticSecretConfig = `[{"name":"signing_key","env_var":"SIGNING_KEY"}]`

	ctx := context.Background()
	setup := func(t *testing.T, opts ...func(*startMigrationFixture)) *startMigrationFixture {
		t.Helper()
		session := newFakeNSM(t).withPCRs(map[uint][]byte{0: oldPCR0}).session
		nsm := &nsmW{nsm: session.nsm}
		ssmf := &fakeSSM{params: map[string]string{}}
		ssm := NewSSM(ssmf)
		s3f := newFakeS3()
		// The predecessor's genesis snapshot, which the successor's genesis lookup follows.
		predecessorState := &snapshotTestFixture{s3f: s3f, signer: session.nsm}
		predecessorState.seed(t, oldPCR0, predecessorState.body(
			t, testGenerationSnapshot(oldPCR0, nil, "old-key"), nil,
		), time.Now())
		kmsf := newFakeKMS()
		sts := &fakeSTS{arn: testRoleARN}
		fx := &startMigrationFixture{
			session: session,
			ssmf:    ssmf,
			ssm:     ssm,
			s3f:     s3f,
			kmsf:    kmsf,
		}

		for _, opt := range opts {
			opt(fx)
		}
		m, err := newMigrator(migrationTestCfg(), nsm, fx.ssm, s3f, migrationIntentBucketName)
		require.NoError(t, err)
		m.kms = &kmsW{cfg: testCfg, nsm: nsm, kms: kmsf, sts: sts, keyID: "old-key"}
		m.masterSeed = masterSeed
		m.tlsKey = newTestTLSKey(t)
		fx.m = m
		return fx
	}
	request := func(t *testing.T, fx *startMigrationFixture, targetPCR0 string) {
		t.Helper()
		status, err := requestMigrationTo(t, ctx, fx.m, fx.session.nsm, targetPCR0)
		require.NoError(t, err)
		require.Equal(t, migrationStateEligible, status.State)
	}
	// handoff is the snapshot the predecessor's active intent hands to newPCR0.
	handoff := func(t *testing.T, fx *startMigrationFixture) *Snapshot {
		t.Helper()
		head, err := fx.m.intent.Head(ctx, oldPCR0Hex)
		require.NoError(t, err)
		require.Equal(t, migrationIntentFinalised, head.Action)
		require.Equal(t, newPCR0, head.TargetPCR0)
		return head.FinalisedSnapshot
	}
	// successor boots the candidate image against the predecessor's AWS surface.
	successor := func(t *testing.T, fx *startMigrationFixture) (bootState, error) {
		t.Helper()
		newBoot, err := NewBoot(
			successorCfg,
			successorNSM(t, fx, newPCR0Bytes),
			fx.kmsf,
			&fakeSTS{arn: testRoleARN},
			fx.ssm,
			fx.s3f,
		)
		require.NoError(t, err)
		return newBoot.Boot(ctx)
	}
	// requireNothingAdoptable proves a failed handoff released nothing.
	requireNothingAdoptable := func(t *testing.T, fx *startMigrationFixture) {
		t.Helper()
		require.Zero(t, finalisedIntentCount(fx.s3f), "a failed handoff releases nothing")
		_, err := successor(t, fx)
		require.Error(t, err)
		require.Zero(t, fx.kmsf.decryptCalls)
		require.Empty(t, fx.s3f.objects[snapshotObjectKey(newPCR0)])
	}

	t.Run("records a locked handoff that the target adopts", func(t *testing.T) {
		fx := setup(t)
		request(t, fx, newPCR0)
		// Scope the assertions below to finalise alone; initiation has its own
		// SSM traffic.
		fx.ssmf.calls = nil
		before := maps.Clone(fx.ssmf.params)

		err := fx.m.handOffToSuccessor(ctx, leaseHeld)

		require.NoError(t, err)
		require.Equal(
			t,
			[]string{fx.m.cfg.migrationResponseParam(oldPCR0Hex, migrationAbortResponse)},
			fx.ssmf.calls,
			"finalise reads only the abort parameter",
		)
		require.Equal(t, before, fx.ssmf.params, "finalise writes nothing to SSM")

		status, err := fx.m.scanMigrationStatus(ctx)
		require.NoError(t, err)
		require.Equal(t, migrationStateFinalised, status.State)
		require.Equal(t, newPCR0, status.TargetPCR0)
		stored := fx.s3f.objects[migrationIntentObjectKey(oldPCR0Hex, status.Sequence)]
		require.Len(t, stored, 1)
		require.Equal(t, s3types.ObjectLockModeCompliance, stored[0].lockMode,
			"the handoff is locked like every other intent")

		snapshot := handoff(t, fx)
		require.Equal(t, migrationKeyID, snapshot.kmsKeyID)
		require.Equal(t, newPCR0, snapshot.ownerPCR0)
		require.Equal(t, oldPCR0Hex, snapshot.predecessorPCR0)
		require.Equal(t, "old-key", snapshot.predecessorKMSKeyID)
		require.NotEmpty(t, snapshot.transitionReceipt)
		requireKMSCiphertextPlaintext(t, fx.kmsf, snapshot.masterSeedCiphertext, masterSeed)
		requireKeyPolicyPosture(t, fx.kmsf.keyPolicy(migrationKeyID), testRoleARN, newPCR0, true)
		require.NotNil(t, fx.session.attestationRoots)

		established, err := successor(t, fx)
		require.NoError(t, err)
		require.Equal(t, dekKeyBytes, established.dek.(*dek).key)
		require.Equal(t, secretPlaintext, established.secrets.Static[0].Plaintext)
		accountKey, err := deriveACMEAccountKey(masterSeed)
		require.NoError(t, err)
		require.Equal(t, accountKey, established.acmeAccountKey)
		require.Equal(t, fx.m.tlsKey, established.tlsKey)
		require.Equal(t, migrationIntentBucketName, established.migrationIntentBucketName)
		require.Equal(t, oldPCR0Hex, established.snapshot.predecessorPCR0)
		require.Len(t, fx.s3f.objects[snapshotObjectKey(newPCR0)], 1,
			"the successor publishes its adopted state")

		// The predecessor never adopts the migration key: the key's policy does not
		// admit its PCR0.
		require.Error(
			t,
			verifyKeyPolicyPosture(
				t,
				fx.kmsf.keyPolicy(migrationKeyID),
				testRoleARN,
				oldPCR0Hex,
				true,
			),
		)
	})

	t.Run("does not finalise a handoff twice", func(t *testing.T) {
		fx := setup(t)
		request(t, fx, newPCR0)
		require.NoError(t, fx.m.handOffToSuccessor(ctx, leaseHeld))
		snapshot := handoff(t, fx)

		err := fx.m.handOffToSuccessor(ctx, leaseHeld)

		require.ErrorIs(t, err, errMigrationAlreadyFinalised)
		// The state is checked before any key is minted, so the handoff stays
		// exactly as it was released.
		require.Equal(t, snapshot, handoff(t, fx))
		fx.kmsf.mu.Lock()
		require.Len(t, fx.kmsf.keys, 1)
		fx.kmsf.mu.Unlock()
	})

	t.Run("predecessor cannot read back what it wrote under the migration key",
		func(t *testing.T) {
			fx := setup(t)
			request(t, fx, newPCR0)

			err := fx.m.handOffToSuccessor(ctx, leaseHeld)
			require.NoError(t, err)

			predecessorOnMigrationKey := &kmsW{
				cfg:   testCfg,
				nsm:   fx.m.nsm,
				kms:   fx.kmsf,
				keyID: migrationKeyID,
			}
			_, err = predecessorOnMigrationKey.Decrypt(ctx, handoff(t, fx).masterSeedCiphertext)
			require.ErrorContains(t, err, "AccessDenied")
		})

	t.Run("requires a published intent with zero cooldown", func(t *testing.T) {
		fx := setup(t)

		err := fx.m.handOffToSuccessor(ctx, leaseHeld)

		require.ErrorIs(t, err, errMigrationIntentAbsent)
		requireNoMigrationSideEffects(t, fx)
	})

	t.Run("rejects active cooldown", func(t *testing.T) {
		fx := setup(t)
		fx.m.cfg.MigrationCooldown = 2 * time.Minute
		status, err := requestMigrationTo(t, ctx, fx.m, fx.session.nsm, newPCR0)
		require.NoError(t, err)
		require.Equal(t, migrationStateCoolingDown, status.State)

		err = fx.m.handOffToSuccessor(ctx, leaseHeld)

		require.ErrorIs(t, err, errMigrationCooldownActive)
		requireNoMigrationSideEffects(t, fx)
	})

	t.Run("rejects aborted intent", func(t *testing.T) {
		fx := setup(t)
		request(t, fx, newPCR0)
		_, err := fx.m.intent.Abort(ctx, oldPCR0Hex, newPCR0)
		require.NoError(t, err)

		err = fx.m.handOffToSuccessor(ctx, leaseHeld)

		require.ErrorIs(t, err, errMigrationIntentAborted)
		requireNoMigrationSideEffects(t, fx)
	})

	t.Run("fails closed on intent store error", func(t *testing.T) {
		fx := setup(t)
		fx.s3f.listErr = errors.New("list failed")

		err := fx.m.handOffToSuccessor(ctx, leaseHeld)

		require.ErrorContains(t, err, "list failed")
		requireNoMigrationSideEffects(t, fx)
	})

	t.Run("recovers intent after migrator restart", func(t *testing.T) {
		fx := setup(t)
		request(t, fx, newPCR0)
		// A fresh migrator would resolve the production cooldown; this test is
		// about recovering the intent across a restart, not about waiting one out.
		restarted, err := newMigrator(
			migrationTestCfg(), fx.m.nsm, fx.ssm, fx.s3f, migrationIntentBucketName,
		)
		require.NoError(t, err)
		restarted.kms, restarted.masterSeed = fx.m.kms, fx.m.masterSeed
		restarted.tlsKey = fx.m.tlsKey

		err = restarted.handOffToSuccessor(ctx, leaseHeld)

		require.NoError(t, err)
		require.Equal(t, migrationKeyID, handoff(t, fx).kmsKeyID)
	})

	t.Run("fails when migration KMS creation fails", func(t *testing.T) {
		fx := setup(t, func(fx *startMigrationFixture) {
			fx.kmsf.createKeyErr = errors.New("create failed")
		})
		request(t, fx, newPCR0)

		err := fx.m.handOffToSuccessor(ctx, leaseHeld)

		require.Error(t, err)
		require.Contains(t, err.Error(), "failed to create migration key")
	})

	t.Run("fails when master seed encryption fails", func(t *testing.T) {
		fx := setup(t, func(fx *startMigrationFixture) {
			fx.kmsf.encryptErr = errors.New("encrypt failed")
		})
		request(t, fx, newPCR0)

		err := fx.m.handOffToSuccessor(ctx, leaseHeld)

		require.Error(t, err)
		require.Contains(t, err.Error(), "failed to re-encrypt master seed")
	})

	// The finalised record is the only write, so a handoff that fails before it
	// has released nothing and a retry starts over under a freshly minted key.
	t.Run("retries cleanly after the finalised record fails to write", func(t *testing.T) {
		fx := setup(t)
		request(t, fx, newPCR0)
		fx.s3f.putErr = errors.New("throttled")

		err := fx.m.handOffToSuccessor(ctx, leaseHeld)
		require.ErrorIs(t, err, errMigrationIntentStoreUnavailable)
		fx.s3f.putErr = nil
		requireNothingAdoptable(t, fx)

		require.NoError(t, fx.m.handOffToSuccessor(ctx, leaseHeld))

		require.NotEqual(
			t, migrationKeyID, handoff(t, fx).kmsKeyID,
			"the retry must release a freshly minted key, not the dead attempt's",
		)
		// The successor adopts the retry's generation and recovers its state.
		established, err := successor(t, fx)
		require.NoError(t, err)
		require.Equal(t, dekKeyBytes, established.dek.(*dek).key)
		require.Equal(t, secretPlaintext, established.secrets.Static[0].Plaintext)
	})

	t.Run("releases nothing when aborted during the handoff", func(t *testing.T) {
		fx := setup(t)
		request(t, fx, newPCR0)
		fx.m.kms = hookedMigrationKMS{PrimaryKMS: fx.m.kms, hook: func() {
			// An operator aborts on a peer while this handoff is mid-flight.
			_, err := fx.m.intent.Abort(ctx, oldPCR0Hex, newPCR0)
			require.NoError(t, err)
		}}
		before := maps.Clone(fx.ssmf.params)

		err := fx.m.handOffToSuccessor(ctx, leaseHeld)

		require.ErrorIs(t, err, errMigrationIntentAborted)
		require.Equal(t, before, fx.ssmf.params, "an aborted handoff writes nothing to SSM")
		requireNothingAdoptable(t, fx)
	})

	// The lease is checked last before each final write, so a replica that lost
	// it to a peer neither commits nor records an abort.
	lost := func(context.Context) error { return ErrLeaseLost }
	t.Run("releases nothing after losing the lease", func(t *testing.T) {
		fx := setup(t)
		request(t, fx, newPCR0)
		before := maps.Clone(fx.ssmf.params)

		err := fx.m.handOffToSuccessor(ctx, lost)

		require.ErrorIs(t, err, ErrLeaseLost)
		require.Equal(t, before, fx.ssmf.params)
		requireNothingAdoptable(t, fx)
	})

	t.Run("records no abort after losing the lease", func(t *testing.T) {
		fx := setup(t)
		request(t, fx, newPCR0)
		fx.ssmf.params[testCfg.migrationResponseParam(oldPCR0Hex, migrationAbortResponse)] = newPCR0

		aborted, err := fx.m.mayAbortMigration(ctx, lost, newPCR0)

		require.ErrorIs(t, err, ErrLeaseLost)
		require.False(t, aborted)
		status, err := fx.m.scanMigrationStatus(ctx)
		require.NoError(t, err)
		require.Equal(t, migrationStateEligible, status.State, "the intent log is unchanged")
	})

	t.Run("fails closed when the intent store is unreadable at commit", func(t *testing.T) {
		fx := setup(t)
		request(t, fx, newPCR0)
		fx.m.kms = hookedMigrationKMS{PrimaryKMS: fx.m.kms, hook: func() {
			fx.s3f.listErr = errors.New("s3 unavailable")
		}}

		err := fx.m.handOffToSuccessor(ctx, leaseHeld)

		require.ErrorIs(t, err, errMigrationIntentStoreUnavailable)
		fx.s3f.listErr = nil
		requireNothingAdoptable(t, fx)
	})

	// Adoption is a one-time event. Once the successor has published its state
	// it resumes from that, so a later abort - which the log accepts at any time -
	// cannot invalidate a running generation.
	t.Run("successor restart is not revalidated against the intent log", func(t *testing.T) {
		fx := setup(t)
		request(t, fx, newPCR0)
		err := fx.m.handOffToSuccessor(ctx, leaseHeld)
		require.NoError(t, err)

		_, err = successor(t, fx)
		require.NoError(t, err)

		_, err = fx.m.intent.Abort(ctx, oldPCR0Hex, newPCR0)
		require.NoError(t, err)

		established, err := successor(t, fx)
		require.NoError(t, err, "a committed generation must survive a later abort")
		require.Equal(t, dekKeyBytes, established.dek.(*dek).key)
	})

	// Issue #236. The host has the handoff released, aborts it, clears the abort
	// and lets the same target be requested again. The release stays in the log,
	// but the target must wait out the fresh cooldown for a new one.
	t.Run("an aborted target needs a fresh finalised handoff to adopt",
		func(t *testing.T) {
			fx := setup(t)
			request(t, fx, newPCR0)
			require.NoError(t, fx.m.handOffToSuccessor(ctx, leaseHeld))
			originalKeyID := handoff(t, fx).kmsKeyID

			abort := fx.m.cfg.migrationResponseParam(oldPCR0Hex, migrationAbortResponse)
			fx.ssmf.params[abort] = newPCR0
			require.NoError(t, advanceMigrationForTest(t, ctx, fx.m))
			status, err := fx.m.scanMigrationStatus(ctx)
			require.NoError(t, err)
			require.Equal(t, migrationStateAborted, status.State)

			delete(fx.ssmf.params, abort)
			fx.m.cfg.MigrationCooldown = 2 * time.Minute
			status, err = requestMigrationTo(t, ctx, fx.m, fx.session.nsm, newPCR0)
			require.NoError(t, err)
			require.Equal(t, migrationStateCoolingDown, status.State)
			require.Equal(t, newPCR0, status.TargetPCR0)

			_, err = successor(t, fx)

			require.ErrorContains(t, err, "holds no handoff")
			require.Equal(t, 1, finalisedIntentCount(fx.s3f), "the release stays on record")
			require.Zero(t, fx.kmsf.decryptCalls, "nothing may decrypt during the cooldown")
			require.Empty(t, fx.s3f.objects[snapshotObjectKey(newPCR0)])

			// Make the fresh request eligible without waiting for the cooldown.
			fx.m.cfg.MigrationCooldown = 0
			require.NoError(t, advanceMigrationForTest(t, ctx, fx.m))
			snapshot := handoff(t, fx)
			require.NotEqual(t, originalKeyID, snapshot.kmsKeyID)
			require.Equal(t, 2, finalisedIntentCount(fx.s3f))

			established, err := successor(t, fx)
			require.NoError(t, err)
			require.Equal(t, snapshot.kmsKeyID, established.kms.KeyID())
			require.Equal(t, dekKeyBytes, established.dek.(*dek).key)
		})
}

func TestVerifySuccessorAttestation(t *testing.T) {
	ctx := context.Background()
	challenge := bytes.Repeat([]byte{0x11}, 32)
	// Verify one response against the supplied challenge.
	verify := func(t *testing.T, fx *successorTestFixture, doc string, issued []byte) string {
		t.Helper()
		m := fx.predecessor
		m.pcr0 = strings.Repeat("ab", 48)
		var challenge *migrationChallenge
		if issued != nil {
			challenge = &migrationChallenge{Nonce: issued, IssuedAt: time.Now()}
		}
		m.ssm = NewSSM(&fakeSSM{params: map[string]string{
			m.cfg.migrationResponseParam(m.pcr0, fx.targetPCR0): doc,
		}})
		responses, err := m.ssm.ListParams(ctx, m.cfg.migrationResponseParam(m.pcr0, ""))
		require.NoError(t, err)
		target, err := m.verifyChallengeResponses(ctx, challenge, responses)
		require.NoError(t, err)
		return target
	}

	t.Run("derives the target PCR0 from the document", func(t *testing.T) {
		fx := newSuccessorTestFixture(t)

		doc, err := successorAttestation(fx.successor, challenge)
		require.NoError(t, err)

		require.Equal(t, fx.targetPCR0, verify(t, fx, doc, challenge))
	})

	t.Run("rejects a document answering a different challenge", func(t *testing.T) {
		fx := newSuccessorTestFixture(t)

		// Reject replay from an earlier exchange.
		doc, err := successorAttestation(fx.successor, bytes.Repeat([]byte{0x22}, 32))
		require.NoError(t, err)

		require.Empty(t, verify(t, fx, doc, challenge))
	})

	t.Run("rejects a claim for another app", func(t *testing.T) {
		fx := newSuccessorTestFixture(t)

		fx.successor.cfg = newTestConfig(fx.predecessor.cfg.Namespace, "other-app", false)
		doc, err := successorAttestation(fx.successor, challenge)
		require.NoError(t, err)

		require.Empty(t, verify(t, fx, doc, challenge))
	})

	t.Run("rejects a claim with another lock posture", func(t *testing.T) {
		fx := newSuccessorTestFixture(t)

		fx.successor.cfg = newTestConfig(
			fx.predecessor.cfg.Namespace, fx.predecessor.cfg.AppName, false,
		)
		fx.successor.cfg.KMSLocked = false
		doc, err := successorAttestation(fx.successor, challenge)
		require.NoError(t, err)

		require.Empty(t, verify(t, fx, doc, challenge))
	})

	t.Run("rejects a claim for another namespace", func(t *testing.T) {
		fx := newSuccessorTestFixture(t)

		fx.successor.cfg = newTestConfig("ark/prod", "app", false)
		doc, err := successorAttestation(fx.successor, challenge)
		require.NoError(t, err)

		require.Empty(t, verify(t, fx, doc, challenge))
	})

	t.Run("rejects a claim with the wrong schema", func(t *testing.T) {
		fx := newSuccessorTestFixture(t)

		enc, err := cbor.CoreDetEncOptions().EncMode()
		require.NoError(t, err)
		payload, err := enc.Marshal(migrationAttestationPayload{
			Schemas:   []string{"enclave.successor_claim.v2"},
			Namespace: fx.predecessor.cfg.Namespace,
			AppName:   fx.predecessor.cfg.AppName,
			Lock:      fx.predecessor.cfg.lockSegment(),
		})
		require.NoError(t, err)
		raw, _, err := fx.successor.nsm.BuildAttestationDocument(
			WithNonce(challenge), WithUserData(payload),
		)
		require.NoError(t, err)

		require.Empty(t, verify(t, fx, base64.StdEncoding.EncodeToString(raw), challenge))
	})

	t.Run("rejects a document signed by an unrelated root", func(t *testing.T) {
		fx := newSuccessorTestFixture(t)

		stranger := successorMigrator(t, testCfg, newFakeNSM(t), bytes.Repeat([]byte{0xcd}, 48))
		doc, err := successorAttestation(stranger, challenge)
		require.NoError(t, err)

		require.Empty(t, verify(t, fx, doc, challenge))
	})

	t.Run("rejects a malformed document", func(t *testing.T) {
		fx := newSuccessorTestFixture(t)

		require.Empty(t, verify(t, fx, "not base64", challenge))
	})

	t.Run("requires both a document and a challenge", func(t *testing.T) {
		fx := newSuccessorTestFixture(t)

		require.Empty(t, verify(t, fx, "", challenge))

		doc, err := successorAttestation(fx.successor, challenge)
		require.NoError(t, err)
		require.Empty(t, verify(t, fx, doc, nil))
	})
}

func TestChallengeRotationRetiresOldAnswers(t *testing.T) {
	ctx := context.Background()
	fx := newMigrationIntentFixture(t)
	m := &migrator{
		cfg: migrationTestCfg(), nsm: fx.nsm, pcr0: fx.source, intent: fx.log,
		ssm: NewSSM(&fakeSSM{}),
	}
	target := strings.Repeat("cd", 48)

	own := m.pcr0
	challenge, err := m.mayPublishChallenge(ctx)
	require.NoError(t, err)
	candidate := successorMigrator(t, m.cfg, fx.signer, mustDecodeHex(t, target))
	doc, err := successorAttestation(candidate, challenge.Nonce)
	require.NoError(t, err)

	// Standing in for the challenge aging past its rotation.
	expired := attestedChallenge(
		t, m.cfg, fx.signer, fx.pcr0, challenge.Nonce,
		time.Now().Add(-2*migrationChallengeRotate),
	)
	require.NoError(t, m.ssm.Set(ctx, m.cfg.migrationChallengeParam(own), expired))
	rotated, err := m.mayPublishChallenge(ctx)
	require.NoError(t, err)
	require.NotEqual(t, challenge.Nonce, rotated.Nonce)

	// The answer to the retired challenge is now inert, so no intent is recorded.
	require.NoError(t, m.ssm.Set(
		ctx, m.cfg.migrationResponseParam(own, target), doc, WithAdvancedTier(),
	))
	require.NoError(t, advanceMigrationForTest(t, ctx, m))

	status, err := m.scanMigrationStatus(ctx)
	require.NoError(t, err)
	require.Equal(t, migrationStateNone, status.State)
	require.Empty(t, fx.s3.objects, "a stale answer must publish no intent")
}

func TestFailedChallengeRotationRecordsNoIntent(t *testing.T) {
	ctx := context.Background()
	fx := newMigrationIntentFixture(t)
	ssmf := &fakeSSM{}
	m := &migrator{
		cfg: migrationTestCfg(), nsm: fx.nsm, pcr0: fx.source, intent: fx.log,
		ssm: NewSSM(ssmf),
	}
	target := strings.Repeat("cd", 48)

	challenge, err := m.mayPublishChallenge(ctx)
	require.NoError(t, err)
	candidate := successorMigrator(t, m.cfg, fx.signer, mustDecodeHex(t, target))
	answer, err := successorAttestation(candidate, challenge.Nonce)
	require.NoError(t, err)
	require.NoError(t, m.ssm.Set(
		ctx, m.cfg.migrationResponseParam(m.pcr0, target), answer, WithAdvancedTier(),
	))

	ssmf.putErrs = map[string]error{
		m.cfg.migrationChallengeParam(m.pcr0): errors.New("throttled"),
	}
	require.Error(t, advanceMigrationForTest(t, ctx, m))

	// An intent recorded here would outlive its still-live challenge.
	status, err := m.scanMigrationStatus(ctx)
	require.NoError(t, err)
	require.Equal(t, migrationStateNone, status.State)
	require.Empty(t, fx.s3.objects)

	// The answer still matches the unrotated challenge, so the next round adopts it.
	ssmf.putErrs = nil
	require.NoError(t, advanceMigrationForTest(t, ctx, m))
	status, err = m.scanMigrationStatus(ctx)
	require.NoError(t, err)
	require.Equal(t, target, status.TargetPCR0)
}

func TestPredecessorIgnoresChallengeFromAnotherMeasurement(t *testing.T) {
	ctx := context.Background()
	fx := newMigrationIntentFixture(t)
	m := &migrator{
		cfg: migrationTestCfg(), nsm: fx.nsm, pcr0: fx.source, intent: fx.log,
		ssm: NewSSM(&fakeSSM{}),
	}
	target := strings.Repeat("cd", 48)
	otherPCR0 := bytes.Repeat([]byte{0x22}, 48)
	nonce := bytes.Repeat([]byte{0x11}, 32)

	candidate := successorMigrator(t, m.cfg, fx.signer, mustDecodeHex(t, target))
	answer, err := successorAttestation(candidate, nonce)
	require.NoError(t, err)
	require.NoError(t, m.ssm.Set(
		ctx, m.cfg.migrationResponseParam(m.pcr0, target), answer, WithAdvancedTier(),
	))
	require.NoError(t, m.ssm.Set(
		ctx, m.cfg.migrationChallengeParam(m.pcr0),
		attestedChallenge(t, m.cfg, fx.signer, otherPCR0, nonce, time.Now()),
	))

	require.NoError(t, advanceMigrationForTest(t, ctx, m))

	status, err := m.scanMigrationStatus(ctx)
	require.NoError(t, err)
	require.Equal(t, migrationStateNone, status.State)
	require.Empty(t, fx.s3.objects, "an answer to a foreign challenge must publish no intent")
}

func TestMigrationLeaseAdmitsOnePredecessorReplica(t *testing.T) {
	ctx := context.Background()
	cfg := migrationTestCfg()
	pcr0 := strings.Repeat("ab", 48)
	s3f := newFakeS3()
	nsm := newMigrationIntentFixture(t).nsm
	ssm := NewSSM(&fakeSSM{params: map[string]string{cfg.leaseBucketParam(): testLeaseBucket}})
	first := &migrator{cfg: cfg, nsm: nsm, pcr0: pcr0, s3: s3f, ssm: ssm}
	second := &migrator{cfg: cfg, nsm: nsm, pcr0: pcr0, s3: s3f, ssm: ssm}

	firstLease, err := first.tryAcquireMigrationLease(ctx)
	require.NoError(t, err)
	require.NotNil(t, firstLease)
	challenge, err := first.mayPublishChallenge(ctx)
	require.NoError(t, err)

	secondLease, err := second.tryAcquireMigrationLease(ctx)
	require.NoError(t, err)
	require.Nil(t, secondLease)

	require.NoError(t, firstLease.Release(ctx))
	secondLease, err = second.tryAcquireMigrationLease(ctx)
	require.NoError(t, err)
	require.NotNil(t, secondLease)
	t.Cleanup(func() { _ = secondLease.Release(context.Background()) })
	shared, err := second.mayPublishChallenge(ctx)
	require.NoError(t, err)
	require.Equal(t, challenge.Nonce, shared.Nonce)
	require.True(t, challenge.IssuedAt.Equal(shared.IssuedAt))
}

func TestMayRecordMigrationTakesTheFirstValidAnswer(t *testing.T) {
	ctx := context.Background()
	setup := func(t *testing.T) (*migrator, *migrationIntentFixture, string, []byte) {
		t.Helper()
		fx := newMigrationIntentFixture(t)
		m := &migrator{
			cfg: migrationTestCfg(), nsm: fx.nsm, pcr0: fx.source, intent: fx.log,
			ssm: NewSSM(&fakeSSM{}),
		}
		own := m.pcr0
		challenge, err := m.mayPublishChallenge(ctx)
		require.NoError(t, err)
		return m, fx, own, challenge.Nonce
	}
	answer := func(
		t *testing.T, m *migrator, fx *migrationIntentFixture,
		own, target string, challenge []byte,
	) {
		t.Helper()
		candidate := successorMigrator(t, m.cfg, fx.signer, mustDecodeHex(t, target))
		doc, err := successorAttestation(candidate, challenge)
		require.NoError(t, err)
		require.NoError(t, m.ssm.Set(
			ctx, m.cfg.migrationResponseParam(own, target), doc, WithAdvancedTier(),
		))
	}

	t.Run("an invalid answer does not block a valid one", func(t *testing.T) {
		m, fx, own, challenge := setup(t)
		live := strings.Repeat("cd", 48)
		answer(t, m, fx, own, strings.Repeat("ee", 48), bytes.Repeat([]byte{0x22}, 32))
		answer(t, m, fx, own, live, challenge)

		require.NoError(t, advanceMigrationForTest(t, ctx, m))

		status, err := m.scanMigrationStatus(ctx)
		require.NoError(t, err)
		require.Equal(t, live, status.TargetPCR0)
	})

	t.Run("two valid answers record exactly one intent", func(t *testing.T) {
		m, fx, own, challenge := setup(t)
		candidates := []string{strings.Repeat("cd", 48), strings.Repeat("ee", 48)}
		for _, target := range candidates {
			answer(t, m, fx, own, target, challenge)
		}

		require.NoError(t, advanceMigrationForTest(t, ctx, m))

		status, err := m.scanMigrationStatus(ctx)
		require.NoError(t, err)
		require.Contains(t, candidates, status.TargetPCR0)
		require.Equal(t, uint64(1), status.Sequence)
	})

	t.Run("an aborted candidate's answer records nothing", func(t *testing.T) {
		m, fx, own, challenge := setup(t)
		aborted := strings.Repeat("cd", 48)
		answer(t, m, fx, own, aborted, challenge)
		require.NoError(t, m.ssm.Set(
			ctx, m.cfg.migrationResponseParam(own, migrationAbortResponse), aborted,
		))

		require.NoError(t, advanceMigrationForTest(t, ctx, m))

		status, err := m.scanMigrationStatus(ctx)
		require.NoError(t, err)
		require.Equal(t, &MigrationStatus{State: migrationStateNone, SourcePCR0: own}, status)
	})
}

func TestMayRecordMigrationTargetsTheAttestedPCR0(t *testing.T) {
	ctx := context.Background()
	fx := newMigrationIntentFixture(t)
	m := &migrator{
		cfg: migrationTestCfg(), nsm: fx.nsm, pcr0: fx.source, intent: fx.log,
		ssm: NewSSM(&fakeSSM{}),
	}
	attested := strings.Repeat("cd", 48)

	status, err := requestMigrationTo(t, ctx, m, fx.signer, attested)

	require.NoError(t, err)
	// The recorded target is the successor's own measurement. Nothing the caller
	// sent could have named it.
	require.Equal(t, attested, status.TargetPCR0)
}

func TestInboundIntentIsReported(t *testing.T) {
	ctx := context.Background()
	fx := newMigrationIntentFixture(t)
	m := &migrator{
		cfg: migrationTestCfg(), nsm: fx.nsm, pcr0: fx.source, intent: fx.log,
		ssm: NewSSM(&fakeSSM{}),
	}
	target := strings.Repeat("cd", 48)

	_, err := requestMigrationTo(t, ctx, m, fx.signer, target)
	require.NoError(t, err)

	candidate := func(pcr0, previous string) *migrator {
		return &migrator{
			cfg: successorTestCfg(previous), pcr0: pcr0, intent: fx.log,
			candidateInfo: newTTLCache[*CandidateInfo](1),
		}
	}

	t.Run("a candidate can see who is offering it a handoff", func(t *testing.T) {
		info, err := candidate(target, fx.source).CandidateInfo(ctx)

		require.NoError(t, err)
		require.NotNil(t, info)
		require.Equal(t, fx.source, info.AwaitingHandoffFrom)
	})

	t.Run("intents aimed elsewhere are not reported", func(t *testing.T) {
		info, err := candidate(strings.Repeat("ee", 48), fx.source).CandidateInfo(ctx)

		require.NoError(t, err)
		require.Nil(t, info)
	})

	t.Run("only the predecessor the image names is read", func(t *testing.T) {
		info, err := candidate(target, strings.Repeat("ee", 48)).CandidateInfo(ctx)

		require.NoError(t, err)
		require.Nil(t, info)
	})

	t.Run("an aborted intent is not reported", func(t *testing.T) {
		_, err := m.intent.Abort(ctx, fx.source, target)
		require.NoError(t, err)

		info, err := candidate(target, fx.source).CandidateInfo(ctx)

		require.NoError(t, err)
		require.Nil(t, info)
	})
}

func TestPredecessorHandoffCommitsAndAborts(t *testing.T) {
	migrationIntentBucketName := migrationIntentBucketName(testCfg, fakeSTSAccountID)

	oldPCR0 := bytes.Repeat([]byte{0xab}, 48)
	oldPCR0Hex := hex.EncodeToString(oldPCR0)
	newPCR0 := strings.Repeat("cd", 48)

	ctx := context.Background()
	setup := func(t *testing.T) (*migrator, *fakeSSM, *fakeNSMSession) {
		t.Helper()
		session := newFakeNSM(t).withPCRs(map[uint][]byte{0: oldPCR0}).session
		nsm := &nsmW{nsm: session.nsm}
		ssmf := &fakeSSM{params: map[string]string{}}
		m, err := newMigrator(
			migrationTestCfg(), nsm, NewSSM(ssmf), newFakeS3(), migrationIntentBucketName,
		)
		require.NoError(t, err)
		m.kms = &kmsW{
			cfg: testCfg, nsm: nsm, kms: newFakeKMS(), sts: &fakeSTS{arn: testRoleARN},
			keyID: "old-key",
		}
		m.masterSeed = bytes.Repeat([]byte{0x42}, 32)
		m.tlsKey = newTestTLSKey(t)
		return m, ssmf, session
	}

	// Standing in for a candidate publishing its answer to the live challenge.
	answer := func(t *testing.T, m *migrator, session *fakeNSMSession, target string) {
		t.Helper()
		published, err := m.ssm.MayGet(ctx, m.cfg.migrationChallengeParam(oldPCR0Hex))
		require.NoError(t, err)
		require.NotEmpty(t, published, "predecessor must publish a challenge")
		challenge, err := m.verifyMigrationChallenge(published, oldPCR0Hex)
		require.NoError(t, err)

		candidate := successorMigrator(t, m.cfg, session.nsm, mustDecodeHex(t, target))
		doc, err := successorAttestation(candidate, challenge.Nonce)
		require.NoError(t, err)
		require.NoError(t, m.ssm.Set(
			ctx, m.cfg.migrationResponseParam(oldPCR0Hex, target), doc, WithAdvancedTier(),
		))
	}

	// isFinalisedFor reports whether m's active intent is finalised for target.
	isFinalisedFor := func(t *testing.T, m *migrator, target string) bool {
		t.Helper()
		status, err := m.scanMigrationStatus(ctx)
		require.NoError(t, err)
		return status.State == migrationStateFinalised && status.TargetPCR0 == target
	}
	// released counts the handoffs m has released, whatever became of them.
	released := func(m *migrator) int { return finalisedIntentCount(m.intent.s3.(*fakeS3)) }

	t.Run("an abort written during the handoff stops the commit", func(t *testing.T) {
		m, ssmf, session := setup(t)

		require.NoError(t, advanceMigrationForTest(t, ctx, m))
		answer(t, m, session, newPCR0)
		require.NoError(t, advanceMigrationForTest(t, ctx, m))

		// The abort lands while the key is being minted: absent on the eligible
		// round's first read, named on the re-read before the commit.
		ssmf.getSeq = map[string][]string{
			m.cfg.migrationResponseParam(oldPCR0Hex, migrationAbortResponse): {"", newPCR0},
		}

		require.ErrorIs(
			t,
			advanceMigrationForTest(t, ctx, m), errMigrationIntentAborted,
		)
		require.Zero(t, released(m), "a late abort must stop the handoff before it releases")

		// Nothing is lost: the next round records the abort as it always would.
		require.NoError(t, advanceMigrationForTest(t, ctx, m))
		status, err := m.scanMigrationStatus(ctx)
		require.NoError(t, err)
		require.Equal(t, migrationStateAborted, status.State)
	})

	t.Run("an abort replacing an earlier one is not hidden by the cache", func(t *testing.T) {
		m, ssmf, session := setup(t)
		m.ssm = NewSSMTTLCache(m.ssm, time.Minute) // as production wraps it

		require.NoError(t, advanceMigrationForTest(t, ctx, m))
		answer(t, m, session, newPCR0)
		require.NoError(t, advanceMigrationForTest(t, ctx, m))

		// The abort still names an earlier candidate on the eligible round's first
		// read, and names this target by the re-read before the commit.
		earlierTarget := strings.Repeat("ef", 48)
		ssmf.getSeq = map[string][]string{
			m.cfg.migrationResponseParam(oldPCR0Hex, migrationAbortResponse): {
				earlierTarget, newPCR0,
			},
		}

		require.ErrorIs(
			t,
			advanceMigrationForTest(t, ctx, m), errMigrationIntentAborted,
		)
		require.Zero(t, released(m), "a cached abort must not let the handoff release")
	})

	t.Run("a candidate answering is the whole trigger", func(t *testing.T) {
		m, _, session := setup(t)

		// Round one publishes a challenge; nobody has answered yet.
		require.NoError(t, advanceMigrationForTest(t, ctx, m))
		require.Zero(t, released(m))

		answer(t, m, session, newPCR0)

		// Round two records the migration, round three hands off once eligible.
		require.NoError(t, advanceMigrationForTest(t, ctx, m))
		require.NoError(t, advanceMigrationForTest(t, ctx, m))

		require.True(t, isFinalisedFor(t, m, newPCR0), "the handoff must be finalised")

		// A finalised handoff is not released again on later rounds.
		require.NoError(t, advanceMigrationForTest(t, ctx, m))
		require.Equal(t, 1, released(m))
	})

	t.Run("an operator abort stops the commit", func(t *testing.T) {
		m, ssmf, session := setup(t)

		require.NoError(t, advanceMigrationForTest(t, ctx, m))
		answer(t, m, session, newPCR0)
		require.NoError(t, advanceMigrationForTest(t, ctx, m))

		// Written before the cooldown elapses; this is the only operator control.
		ssmf.params[m.cfg.migrationResponseParam(oldPCR0Hex, migrationAbortResponse)] = newPCR0

		require.NoError(t, advanceMigrationForTest(t, ctx, m))

		require.Zero(t, released(m), "an aborted handoff must release nothing")
		status, err := m.scanMigrationStatus(ctx)
		require.NoError(t, err)
		require.Equal(t, migrationStateAborted, status.State)

		// The parameter stays: a new answer gets the candidate adopted again, and
		// aborted again before it can commit.
		require.NoError(t, advanceMigrationForTest(t, ctx, m))
		answer(t, m, session, newPCR0)
		require.NoError(t, advanceMigrationForTest(t, ctx, m))
		require.NoError(t, advanceMigrationForTest(t, ctx, m))

		require.Zero(t, released(m))
		status, err = m.scanMigrationStatus(ctx)
		require.NoError(t, err)
		require.Equal(t, migrationStateAborted, status.State)
	})

	t.Run("an abort is recorded while still cooling down", func(t *testing.T) {
		m, ssmf, session := setup(t)
		m.cfg.MigrationCooldown = 2 * time.Minute

		require.NoError(t, advanceMigrationForTest(t, ctx, m))
		answer(t, m, session, newPCR0)
		require.NoError(t, advanceMigrationForTest(t, ctx, m))
		status, err := m.scanMigrationStatus(ctx)
		require.NoError(t, err)
		require.Equal(t, migrationStateCoolingDown, status.State)

		ssmf.params[m.cfg.migrationResponseParam(oldPCR0Hex, migrationAbortResponse)] = newPCR0
		require.NoError(t, advanceMigrationForTest(t, ctx, m))

		status, err = m.scanMigrationStatus(ctx)
		require.NoError(t, err)
		require.Equal(t, migrationStateAborted, status.State)
	})

	t.Run("an abort after the commit is still recorded", func(t *testing.T) {
		m, ssmf, session := setup(t)

		require.NoError(t, advanceMigrationForTest(t, ctx, m))
		answer(t, m, session, newPCR0)
		require.NoError(t, advanceMigrationForTest(t, ctx, m))
		require.NoError(t, advanceMigrationForTest(t, ctx, m))
		require.True(t, isFinalisedFor(t, m, newPCR0))

		// An inadequate target must never block every later migration.
		ssmf.params[m.cfg.migrationResponseParam(oldPCR0Hex, migrationAbortResponse)] = newPCR0
		require.NoError(t, advanceMigrationForTest(t, ctx, m))

		status, err := m.scanMigrationStatus(ctx)
		require.NoError(t, err)
		require.Equal(t, migrationStateAborted, status.State)
		require.Equal(t, 1, released(m), "the released handoff stays on record")
	})

	t.Run("an abort naming a different target does not apply", func(t *testing.T) {
		m, ssmf, session := setup(t)

		require.NoError(t, advanceMigrationForTest(t, ctx, m))
		answer(t, m, session, newPCR0)
		require.NoError(t, advanceMigrationForTest(t, ctx, m))

		abort := m.cfg.migrationResponseParam(oldPCR0Hex, migrationAbortResponse)
		ssmf.params[abort] = strings.Repeat("ee", 48)

		require.NoError(t, advanceMigrationForTest(t, ctx, m))

		require.True(t, isFinalisedFor(t, m, newPCR0))
	})

	otherPCR0 := strings.Repeat("ef", 48)
	freshPCR0 := strings.Repeat("12", 48)
	tiedAt := time.Now().Add(-time.Hour).UTC()
	// intents writes records into m's own log, signed as m would sign them.
	intents := func(m *migrator, session *fakeNSMSession) *migrationIntentFixture {
		return &migrationIntentFixture{
			log: m.intent, s3: m.intent.s3.(*fakeS3), pcr0: oldPCR0, source: oldPCR0Hex,
			signer: session.nsm,
		}
	}
	// tie publishes a request to each target at sequence 1, all at tiedAt.
	tie := func(t *testing.T, fx *migrationIntentFixture, pcr0 []byte, targets ...string) {
		t.Helper()
		for _, target := range targets {
			fx.s3.putRawObjectAt(migrationIntentObjectKey(oldPCR0Hex, 1),
				fx.object(t, 1, migrationIntentRequested, target, fx.log.bucket, pcr0), tiedAt)
		}
	}
	requireNothingAppended := func(t *testing.T, fx *migrationIntentFixture) {
		t.Helper()
		require.Empty(t, fx.s3.objects[migrationIntentObjectKey(oldPCR0Hex, 2)])
	}

	t.Run("equivalent duplicate intents still hand off", func(t *testing.T) {
		m, _, session := setup(t)
		fx := intents(m, session)
		body := fx.object(t, 1, migrationIntentRequested, newPCR0, fx.log.bucket, oldPCR0)
		fx.s3.putRawObjectAt(migrationIntentObjectKey(oldPCR0Hex, 1), body, tiedAt)
		fx.s3.putRawObjectAt(migrationIntentObjectKey(oldPCR0Hex, 1), fx.reattest(t, body), tiedAt)

		require.NoError(t, advanceMigrationForTest(t, ctx, m))

		require.True(t, isFinalisedFor(t, m, newPCR0))
	})

	t.Run("an operator abort naming either tied target ends the conflict", func(t *testing.T) {
		for _, order := range [][]string{{newPCR0, otherPCR0}, {otherPCR0, newPCR0}} {
			for _, aborted := range []string{
				newPCR0, otherPCR0, strings.ToUpper(newPCR0), strings.ToUpper(otherPCR0),
			} {
				name := "listed " + order[0][:4] + " first, abort " + aborted[:4]
				t.Run(name, func(t *testing.T) {
					m, ssmf, session := setup(t)
					fx := intents(m, session)
					tie(t, fx, oldPCR0, order...)

					require.ErrorIs(t, advanceMigrationForTest(t, ctx, m),
						errMigrationIntentAmbiguous)

					abort := m.cfg.migrationResponseParam(oldPCR0Hex, migrationAbortResponse)
					ssmf.params[abort] = aborted
					require.NoError(t, advanceMigrationForTest(t, ctx, m))

					status, err := m.scanMigrationStatus(ctx)
					require.NoError(t, err)
					require.Equal(t, migrationStateAborted, status.State)
					require.Equal(t, uint64(2), status.Sequence)
					require.Equal(t, strings.ToLower(aborted), status.TargetPCR0,
						"the abort names the operator's selected target")
					require.Len(t, fx.s3.objects[migrationIntentObjectKey(oldPCR0Hex, 1)], 2,
						"the locked records stay as they were")

					// The log is open again: a new candidate is adopted and handed off.
					require.NoError(t, advanceMigrationForTest(t, ctx, m))
					answer(t, m, session, freshPCR0)
					require.NoError(t, advanceMigrationForTest(t, ctx, m))
					require.NoError(t, advanceMigrationForTest(t, ctx, m))
					require.True(t, isFinalisedFor(t, m, freshPCR0))
				})
			}
		}
	})

	t.Run("an absent or unrelated abort leaves the conflict blocked", func(t *testing.T) {
		m, ssmf, session := setup(t)
		fx := intents(m, session)
		tie(t, fx, oldPCR0, newPCR0, otherPCR0)
		// Tied as well, but attested by another measurement, so no part of the conflict.
		tie(t, fx, bytes.Repeat([]byte{0xee}, 48), freshPCR0)

		for _, abort := range []string{"", freshPCR0, strings.Repeat("ee", 48)} {
			if abort != "" {
				ssmf.params[m.cfg.migrationResponseParam(oldPCR0Hex, migrationAbortResponse)] = abort
			}

			require.ErrorIs(t, advanceMigrationForTest(t, ctx, m), errMigrationIntentAmbiguous)
		}
		status, err := m.scanMigrationStatus(ctx)
		require.NoError(t, err)
		require.Equal(t, migrationStateAmbiguous, status.State)
		require.ElementsMatch(t, []string{newPCR0, otherPCR0}, status.AmbiguousTargets,
			"the forged record is not part of the conflict")
		requireNothingAppended(t, fx)
	})

	t.Run("storage errors surface through conflict recovery", func(t *testing.T) {
		ssmDown := errors.New("ssm down")
		for name, tc := range map[string]struct {
			fail func(ssmf *fakeSSM, s3f *fakeS3, abort string)
			want error
		}{
			"reading the abort": {
				fail: func(ssmf *fakeSSM, _ *fakeS3, abort string) {
					ssmf.getErrs = map[string]error{abort: ssmDown}
				},
				want: ssmDown,
			},
			"recording the abort": {
				fail: func(_ *fakeSSM, s3f *fakeS3, _ string) { s3f.putErr = errors.New("put failed") },
				want: errMigrationIntentStoreUnavailable,
			},
			"listing intents": {
				fail: func(_ *fakeSSM, s3f *fakeS3, _ string) { s3f.listErr = errors.New("list failed") },
				want: errMigrationIntentStoreUnavailable,
			},
		} {
			t.Run(name, func(t *testing.T) {
				m, ssmf, session := setup(t)
				fx := intents(m, session)
				tie(t, fx, oldPCR0, newPCR0, otherPCR0)
				abort := m.cfg.migrationResponseParam(oldPCR0Hex, migrationAbortResponse)
				ssmf.params[abort] = newPCR0
				tc.fail(ssmf, fx.s3, abort)

				err := advanceMigrationForTest(t, ctx, m)

				require.ErrorIs(t, err, tc.want)
				require.NotErrorIs(t, err, errMigrationIntentAmbiguous)
				requireNothingAppended(t, fx)
			})
		}
	})
}

func TestCandidateAnswersPublishedChallenges(t *testing.T) {
	ctx := context.Background()
	fx := newMigrationIntentFixture(t)
	ssmf := &fakeSSM{params: map[string]string{}}
	m := &migrator{
		cfg: migrationTestCfg(), nsm: fx.nsm, pcr0: fx.source, intent: fx.log,
		ssm: NewSSM(ssmf),
	}

	predecessor := strings.Repeat("11", 48)
	m.cfg.PreviousPCR0 = predecessor
	issuer := successorMigrator(t, m.cfg, fx.signer, mustDecodeHex(t, predecessor))
	issuer.pcr0, issuer.ssm = predecessor, m.ssm
	challenge, err := issuer.issueMigrationChallenge(ctx)
	require.NoError(t, err)

	require.NoError(t, m.respondToChallenge(ctx))

	// The candidate publishes under the challenging enclave's prefix, so a
	// predecessor finds only answers to its own challenge.
	doc := ssmf.params[m.cfg.migrationResponseParam(predecessor, fx.source)]
	require.NotEmpty(t, doc)

	// The predecessor that issued the challenge adopts the candidate from it.
	responses, err := issuer.ssm.ListParams(
		ctx, issuer.cfg.migrationResponseParam(issuer.pcr0, ""),
	)
	require.NoError(t, err)
	target, err := issuer.verifyChallengeResponses(ctx, challenge, responses)
	require.NoError(t, err)
	require.Equal(t, fx.source, target)

	// An unchanged challenge is not answered again; a new one is.
	response := m.cfg.migrationResponseParam(predecessor, fx.source)
	delete(ssmf.params, response)
	require.NoError(t, m.respondToChallenge(ctx))
	require.Empty(t, ssmf.params[response])

	_, err = issuer.issueMigrationChallenge(ctx)
	require.NoError(t, err)
	require.NoError(t, m.respondToChallenge(ctx))
	require.NotEmpty(t, ssmf.params[response])
}

func TestCandidateAnswersOnlyItsPredecessorsChallenge(t *testing.T) {
	fx := newMigrationIntentFixture(t)
	ssmf := &fakeSSM{params: map[string]string{}}
	cfg := migrationTestCfg()
	cfg.PreviousPCR0 = strings.Repeat("11", 48)
	m := &migrator{
		cfg: cfg, nsm: fx.nsm, pcr0: fx.source, intent: fx.log, ssm: NewSSM(ssmf),
	}
	otherPCR0 := bytes.Repeat([]byte{0x22}, 48)
	nonce := bytes.Repeat([]byte{0xab}, 32)
	ssmf.params[cfg.migrationChallengeParam(cfg.PreviousPCR0)] = attestedChallenge(
		t, cfg, fx.signer, otherPCR0, nonce, time.Now(),
	)

	require.Error(t, m.respondToChallenge(context.Background()))
	require.Empty(t, ssmf.params[cfg.migrationResponseParam(cfg.PreviousPCR0, fx.source)])
}

// A candidate answers only a genuine challenge carrying its own schemas.
func TestCandidateChecksChallengeBeforeAnswering(t *testing.T) {
	ctx := context.Background()
	predecessor := strings.Repeat("11", 48)
	cfg := successorTestCfg(predecessor)
	nonce := bytes.Repeat([]byte{0x5a}, 32)

	type challenge struct {
		claim       migrationAttestationPayload
		pcr0, nonce []byte
		signer      *fakeNSM
	}
	// answer publishes an edited copy of the challenge this runtime issues and
	// returns whatever response the candidate published.
	answer := func(t *testing.T, fx *migrationIntentFixture, edit func(*challenge)) (string, error) {
		t.Helper()
		ssmf := &fakeSSM{params: map[string]string{}}
		m := &migrator{cfg: cfg, nsm: fx.nsm, pcr0: fx.source, ssm: NewSSM(ssmf)}

		c := challenge{
			claim: migrationAttestationPayload{
				Schemas:   []string{migrationChallengeSchemaV1, successorClaimSchemaV1},
				Namespace: cfg.Namespace, AppName: cfg.AppName, Lock: cfg.lockSegment(),
			},
			pcr0: mustDecodeHex(t, predecessor), nonce: nonce, signer: fx.signer,
		}
		edit(&c)
		enc, err := cbor.CoreDetEncOptions().EncMode()
		require.NoError(t, err)
		userData, err := enc.Marshal(c.claim)
		require.NoError(t, err)
		ssmf.params[cfg.migrationChallengeParam(predecessor)] = c.signer.attestWithNonce(
			map[uint][]byte{0: c.pcr0}, time.Now(), userData, c.nonce, nil,
		).docB64

		err = m.respondToChallenge(ctx)
		return ssmf.params[cfg.migrationResponseParam(predecessor, fx.source)], err
	}
	// adopts returns the PCR0 the predecessor adopts from response to nonce.
	adopts := func(t *testing.T, fx *migrationIntentFixture, response string, nonce []byte) string {
		t.Helper()
		issuer := &migrator{cfg: cfg, nsm: fx.nsm, pcr0: predecessor, ssm: NewSSM(&fakeSSM{})}
		target, err := issuer.verifyChallengeResponses(
			ctx, &migrationChallenge{Nonce: nonce}, []Param{{Name: "response", Value: response}},
		)
		require.NoError(t, err)
		return target
	}

	t.Run("answers bound to the nonce", func(t *testing.T) {
		fx := newMigrationIntentFixture(t)
		response, err := answer(t, fx, func(*challenge) {})
		require.NoError(t, err)
		require.Equal(t, fx.source, adopts(t, fx, response, nonce))
		require.Empty(t, adopts(t, fx, response, bytes.Repeat([]byte{0x5b}, 32)))
	})

	unrelated := newFakeNSM(t)
	for _, tc := range []struct {
		name   string
		edit   func(*challenge)
		reason string
	}{
		{"another successor claim schema", func(c *challenge) {
			c.claim.Schemas = []string{migrationChallengeSchemaV1, "enclave.successor_claim.v2"}
		}, "not bound to this state namespace"},
		{"no successor claim schema", func(c *challenge) {
			c.claim.Schemas = []string{migrationChallengeSchemaV1}
		}, "not bound to this state namespace"},
		{"another challenge schema", func(c *challenge) {
			c.claim.Schemas = []string{"enclave.migration_challenge.v2", successorClaimSchemaV1}
		}, "not bound to this state namespace"},
		{
			"another namespace",
			func(c *challenge) { c.claim.Namespace = "other" },
			"not bound to this state namespace",
		},
		{
			"another app",
			func(c *challenge) { c.claim.AppName = "other-app" },
			"not bound to this state namespace",
		},
		{
			"another lock posture",
			func(c *challenge) { c.claim.Lock = "unlocked" },
			"not bound to this state namespace",
		},
		{
			"another measurement",
			func(c *challenge) { c.pcr0 = bytes.Repeat([]byte{0x22}, 48) },
			"verify migration challenge",
		},
		{
			"an unrelated root",
			func(c *challenge) { c.signer = unrelated },
			"verify migration challenge",
		},
		{"no nonce", func(c *challenge) { c.nonce = nil }, "has no nonce"},
	} {
		t.Run("rejects "+tc.name, func(t *testing.T) {
			response, err := answer(t, newMigrationIntentFixture(t), tc.edit)
			require.ErrorContains(t, err, tc.reason)
			require.Empty(t, response)
		})
	}
}

func TestMigrationGraphWalkAllowlist(t *testing.T) {
	ctx := context.Background()

	t.Run("multi-hop lineage, aborted fork, pending excluded, forged ignored", func(t *testing.T) {
		genesisBytes := bytes.Repeat([]byte{0x11}, 48)
		gen1Bytes := bytes.Repeat([]byte{0x22}, 48)
		abortedForkBytes := bytes.Repeat([]byte{0x33}, 48)
		gen2Bytes := bytes.Repeat([]byte{0x44}, 48)
		pendingBytes := bytes.Repeat([]byte{0x55}, 48)
		forgedBytes := bytes.Repeat([]byte{0x66}, 48)

		genesisHex := hex.EncodeToString(genesisBytes)
		gen1Hex := hex.EncodeToString(gen1Bytes)
		abortedForkHex := hex.EncodeToString(abortedForkBytes)
		gen2Hex := hex.EncodeToString(gen2Bytes)
		pendingHex := hex.EncodeToString(pendingBytes)
		forgedHex := hex.EncodeToString(forgedBytes)

		fx := newGenesisFixture(t, gen2Bytes)
		now := time.Now().UTC()

		// genesis -> gen1 (finalised).
		seedHandoff(t, fx.s3f, fx.signer, genesisBytes,
			testGenerationSnapshot(gen1Bytes, genesisBytes, "key-gen1"), now.Add(-10*time.Minute))

		// gen1 -> abortedFork (finalised, then aborted).
		seedHandoff(t, fx.s3f, fx.signer, gen1Bytes,
			testGenerationSnapshot(abortedForkBytes, gen1Bytes, "key-aborted"),
			now.Add(-8*time.Minute))
		seedMigrationIntent(t, fx.s3f, fx.signer, gen1Bytes,
			migrationIntentAborted, abortedForkHex, 3, now.Add(-7*time.Minute))

		// gen1 -> gen2 (finalised after abort).
		seedMigrationIntent(t, fx.s3f, fx.signer, gen1Bytes,
			migrationIntentRequested, gen2Hex, 4, now.Add(-6*time.Minute))
		seedMigrationFinalisedIntent(t, fx.s3f, fx.signer, map[uint][]byte{0: gen1Bytes},
			gen2Hex, testGenerationSnapshot(gen2Bytes, gen1Bytes, "key-gen2"), 5,
			now.Add(-5*time.Minute))

		// Forged handoff from gen1 signed by an unrelated root must be ignored.
		untrusted := newFakeNSM(t)
		seedMigrationIntent(t, fx.s3f, untrusted, gen1Bytes,
			migrationIntentRequested, forgedHex, 6, now.Add(-4*time.Minute))
		seedMigrationFinalisedIntent(t, fx.s3f, untrusted, map[uint][]byte{0: gen1Bytes},
			forgedHex, testGenerationSnapshot(forgedBytes, gen1Bytes, "key-forged"), 7,
			now.Add(-3*time.Minute))

		// gen2 -> pending (requested only, must stay excluded).
		seedMigrationIntent(t, fx.s3f, fx.signer, gen2Bytes,
			migrationIntentRequested, pendingHex, 1, now.Add(-2*time.Minute))

		m, err := newMigrator(
			testCfg, fx.nsm, fx.ssm, fx.s3f, stateOriginTestMigrationIntentBucket(),
		)
		require.NoError(t, err)
		m.SetSnapshot(Snapshot{genesisPCR0: genesisHex})

		require.NoError(t, m.RefreshMigrationGraph(ctx))
		require.Equal(t, map[string]bool{
			genesisHex:     true,
			gen1Hex:        true,
			abortedForkHex: true,
			gen2Hex:        true,
		}, m.allowed)
		require.False(t, m.allowed[pendingHex])
		require.False(t, m.allowed[forgedHex])
	})

	t.Run("cycle terminates", func(t *testing.T) {
		genABytes := bytes.Repeat([]byte{0xaa}, 48)
		genBBytes := bytes.Repeat([]byte{0xbb}, 48)
		genAHex := hex.EncodeToString(genABytes)
		genBHex := hex.EncodeToString(genBBytes)

		fx := newGenesisFixture(t, genABytes)
		now := time.Now().UTC()

		seedHandoff(t, fx.s3f, fx.signer, genABytes,
			testGenerationSnapshot(genBBytes, genABytes, "key-b"), now.Add(-2*time.Minute))
		seedHandoff(t, fx.s3f, fx.signer, genBBytes,
			testGenerationSnapshot(genABytes, genBBytes, "key-a"), now.Add(-time.Minute))

		log, err := newMigrationIntentLog(
			testCfg, fx.s3f, fx.nsm, stateOriginTestMigrationIntentBucket(),
		)
		require.NoError(t, err)

		reached, err := log.walkGenerationGraph(ctx, strings.ToUpper(genAHex))
		require.NoError(t, err)
		require.Equal(t, map[string]bool{genAHex: true, genBHex: true}, reached)
	})
}

func TestMigrationGenerationRejectsUnallowlistedWithoutS3(t *testing.T) {
	ctx := context.Background()
	fx := newGenesisFixture(t, bytes.Repeat([]byte{0xab}, 48))
	s3c := &countingS3{S3API: fx.s3f}
	m, err := newMigrator(
		testCfg, fx.nsm, fx.ssm, s3c, stateOriginTestMigrationIntentBucket(),
	)
	require.NoError(t, err)
	unknownPCR0 := strings.Repeat("ff", 48)

	// Pre-walk returns 503-mapped unavailable error without touching S3 or cache.
	_, err = m.MigrationGeneration(ctx, "")
	require.ErrorIs(t, err, errMigrationIntentStoreUnavailable)
	_, err = m.MigrationGeneration(ctx, unknownPCR0)
	require.ErrorIs(t, err, errMigrationIntentStoreUnavailable)
	require.Zero(t, s3c.reads.Load())
	require.Empty(t, m.generations.entries)

	// Post-walk rejects unknown PCR0 with 404-mapped error without touching S3 or cache.
	m.SetSnapshot(Snapshot{genesisPCR0: fx.pcr0Hex})
	require.NoError(t, m.RefreshMigrationGraph(ctx))
	readsAfterWalk := s3c.reads.Load()

	_, err = m.MigrationGeneration(ctx, unknownPCR0)
	require.ErrorIs(t, err, errMigrationGenerationNotFound)
	require.Equal(t, readsAfterWalk, s3c.reads.Load())
	require.Empty(t, m.generations.entries)
}

func TestMigrationGenerationCachesZeroRecordGenerations(t *testing.T) {
	ctx := context.Background()
	genesisBytes := bytes.Repeat([]byte{0x11}, 48)
	abortedForkBytes := bytes.Repeat([]byte{0x22}, 48)
	leafBytes := bytes.Repeat([]byte{0x33}, 48)

	genesisHex := hex.EncodeToString(genesisBytes)
	abortedForkHex := hex.EncodeToString(abortedForkBytes)
	leafHex := hex.EncodeToString(leafBytes)

	fx := newGenesisFixture(t, leafBytes)
	now := time.Now().UTC()
	seedHandoff(t, fx.s3f, fx.signer, genesisBytes,
		testGenerationSnapshot(abortedForkBytes, genesisBytes, "key-aborted"),
		now.Add(-5*time.Minute))
	seedMigrationIntent(t, fx.s3f, fx.signer, genesisBytes,
		migrationIntentAborted, abortedForkHex, 3, now.Add(-4*time.Minute))
	seedMigrationIntent(t, fx.s3f, fx.signer, genesisBytes,
		migrationIntentRequested, leafHex, 4, now.Add(-3*time.Minute))
	seedMigrationFinalisedIntent(t, fx.s3f, fx.signer, map[uint][]byte{0: genesisBytes},
		leafHex, testGenerationSnapshot(leafBytes, genesisBytes, "key-leaf"), 5,
		now.Add(-2*time.Minute))

	s3c := &countingS3{S3API: fx.s3f}
	m, err := newMigrator(
		testCfg, fx.nsm, fx.ssm, s3c, stateOriginTestMigrationIntentBucket(),
	)
	require.NoError(t, err)
	m.SetSnapshot(Snapshot{genesisPCR0: genesisHex})
	require.NoError(t, m.RefreshMigrationGraph(ctx))

	for name, target := range map[string]string{
		"leaf generation":  leafHex,
		"aborted dead-end": abortedForkHex,
	} {
		t.Run(name, func(t *testing.T) {
			readsBefore := s3c.reads.Load()
			gen, err := m.MigrationGeneration(ctx, target)
			require.NoError(t, err)
			require.Equal(t, &MigrationGeneration{PCR0: target, Records: []migration.Record{}}, gen)
			readsAfterFirst := s3c.reads.Load()
			require.Greater(t, readsAfterFirst, readsBefore)

			m.generations.mu.Lock()
			expires := m.generations.entries[target].expires
			m.generations.mu.Unlock()
			require.WithinDuration(
				t,
				time.Now().Add(m.cfg.MigrationReadTTL),
				expires,
				2*time.Second,
			)

			// Repeat read serves the cached empty log with zero S3 calls.
			gen2, err := m.MigrationGeneration(ctx, target)
			require.NoError(t, err)
			require.Equal(t, gen, gen2)
			require.Equal(t, readsAfterFirst, s3c.reads.Load())
		})
	}
}

func TestRefreshMigrationGraphLoop(t *testing.T) {
	genesisBytes := bytes.Repeat([]byte{0x11}, 48)
	forkBytes := bytes.Repeat([]byte{0x22}, 48)
	genesisHex := hex.EncodeToString(genesisBytes)
	forkHex := hex.EncodeToString(forkBytes)

	fx := newGenesisFixture(t, genesisBytes)
	s3c := &countingS3{S3API: fx.s3f}
	m, err := newMigrator(
		testCfg, fx.nsm, fx.ssm, s3c, stateOriginTestMigrationIntentBucket(),
	)
	require.NoError(t, err)
	m.SetSnapshot(Snapshot{genesisPCR0: genesisHex})
	require.NoError(t, m.RefreshMigrationGraph(context.Background()))

	// Transient S3 failure keeps the existing allowlist intact.
	s3c.setListErr(errors.New("transient s3 outage"))

	loopCtx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		refreshMigrationGraph(loopCtx, m, 20*time.Millisecond)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	require.Eventually(t, func() bool {
		return s3c.listErrors.Load() > 0
	}, 2*time.Second, 10*time.Millisecond)

	m.allowedMu.RLock()
	stillHasGenesis := m.allowed[genesisHex]
	m.allowedMu.RUnlock()
	require.True(t, stillHasGenesis)
	_, err = m.MigrationGeneration(context.Background(), forkHex)
	require.ErrorIs(t, err, errMigrationGenerationNotFound)

	// Once S3 recovers and a new fork is finalised, the next tick adds it.
	seedHandoff(t, fx.s3f, fx.signer, genesisBytes,
		testGenerationSnapshot(forkBytes, genesisBytes, "key-fork"), time.Now().UTC())
	s3c.setListErr(nil)

	require.Eventually(t, func() bool {
		gen, err := m.MigrationGeneration(context.Background(), forkHex)
		return err == nil && gen.PCR0 == forkHex && len(gen.Records) == 0
	}, 2*time.Second, 10*time.Millisecond)
}

type startMigrationFixture struct {
	m       *migrator
	session *fakeNSMSession
	ssmf    *fakeSSM
	ssm     SSM
	s3f     *fakeS3
	kmsf    *fakeKMS
}

func requireNoMigrationSideEffects(t *testing.T, fx *startMigrationFixture) {
	t.Helper()
	fx.kmsf.mu.Lock()
	require.Empty(t, fx.kmsf.keys)
	require.Empty(t, fx.kmsf.blobs)
	fx.kmsf.mu.Unlock()

	require.Zero(t, finalisedIntentCount(fx.s3f))
}

// finalisedIntentCount counts the stored intent versions that release a handoff.
func finalisedIntentCount(s3f *fakeS3) int {
	s3f.mu.Lock()
	defer s3f.mu.Unlock()
	count := 0
	for key, versions := range s3f.objects {
		if !strings.HasPrefix(key, migrationIntentPrefix) {
			continue
		}
		for _, version := range versions {
			entry, err := decodeMigrationIntentObject(version.body)
			if err == nil && entry.Action == migrationIntentFinalised {
				count++
			}
		}
	}
	return count
}

// hookedMigrationKMS runs hook as a handoff mints its migration key: after the
// handoff has started, before its final intent and lease checks.
type hookedMigrationKMS struct {
	PrimaryKMS
	hook func()
}

func (k hookedMigrationKMS) CreateMigrationKMS(
	ctx context.Context, newPCR0 string,
) (KMS, error) {
	k.hook()
	return k.PrimaryKMS.CreateMigrationKMS(ctx, newPCR0)
}

// successorMigrator stands in for a live candidate. It signs with the
// predecessor's test root, mirroring production where every enclave chains to
// the same AWS Nitro root — otherwise the predecessor could not verify any
// document but its own, and the exchange would be untestable for the wrong
// reason. Only cfg and nsm are populated, which is all the claim methods reach for.
func successorMigrator(t *testing.T, cfg *Config, signer *fakeNSM, pcr0 []byte) *migrator {
	t.Helper()
	return &migrator{cfg: cfg, nsm: &nsmW{nsm: signer.peer().withPCRs(map[uint][]byte{0: pcr0})}}
}

// attestedChallenge builds the challenge an enclave measuring pcr0 publishes.
func attestedChallenge(
	t *testing.T,
	cfg *Config,
	signer *fakeNSM,
	pcr0, nonce []byte,
	issuedAt time.Time,
) string {
	t.Helper()
	payload, err := (&migrator{cfg: cfg}).attestationPayload(
		migrationChallengeSchemaV1, successorClaimSchemaV1,
	)
	require.NoError(t, err)
	return signer.attestWithNonce(map[uint][]byte{0: pcr0}, issuedAt, payload, nonce, nil).docB64
}

// successorAttestation builds a candidate response.
func successorAttestation(m *migrator, challenge []byte) (string, error) {
	payload, err := m.attestationPayload(successorClaimSchemaV1)
	if err != nil {
		return "", err
	}
	doc, _, err := m.nsm.BuildAttestationDocument(WithNonce(challenge), WithUserData(payload))
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(doc), nil
}

// requestMigrationTo drives the real initiation exchange through SSM: the
// predecessor publishes a challenge, a candidate answers it, and the predecessor
// records the migration to it. Nothing here names the target to the predecessor.
// successorNSM is a successor enclave signing under the predecessor's root, as
// real enclaves share the AWS Nitro root.
func successorNSM(t *testing.T, fx *startMigrationFixture, pcr0 []byte) NSM {
	t.Helper()
	return &nsmW{nsm: fx.session.nsm.peer().withPCRs(map[uint][]byte{0: pcr0})}
}

func requestMigrationTo(
	t *testing.T,
	ctx context.Context,
	m *migrator,
	predecessorSigner *fakeNSM,
	targetPCR0 string,
) (*MigrationStatus, error) {
	t.Helper()

	own := m.pcr0
	challenge, err := m.mayPublishChallenge(ctx)
	require.NoError(t, err)

	candidate := successorMigrator(t, m.cfg, predecessorSigner, mustDecodeHex(t, targetPCR0))
	doc, err := successorAttestation(candidate, challenge.Nonce)
	require.NoError(t, err)
	require.NoError(t, m.ssm.Set(
		ctx, m.cfg.migrationResponseParam(own, targetPCR0), doc, WithAdvancedTier(),
	))

	if err := advanceMigrationForTest(t, ctx, m); err != nil {
		return nil, err
	}
	return m.scanMigrationStatus(ctx)
}

// leaseHeld stands in for a migration lease that is still held.
func leaseHeld(context.Context) error { return nil }

func advanceMigrationForTest(t *testing.T, ctx context.Context, m *migrator) error {
	t.Helper()
	m.s3 = newFakeS3()
	if err := m.ssm.Set(ctx, m.cfg.leaseBucketParam(), testLeaseBucket); err != nil {
		return err
	}
	return m.advanceMigration(ctx)
}

func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(s)
	require.NoError(t, err)
	return decoded
}

// successorTestFixture pairs a predecessor with a would-be successor signing
// under the same root, as real enclaves share the AWS Nitro root.
type successorTestFixture struct {
	predecessor *migrator
	successor   *migrator
	targetPCR0  string
}

func newSuccessorTestFixture(t *testing.T) *successorTestFixture {
	t.Helper()
	session := newFakeNSM(t).withPCRs(map[uint][]byte{0: bytes.Repeat([]byte{0xab}, 48)}).session
	predecessor := &migrator{cfg: testCfg, nsm: &nsmW{nsm: session.nsm}}
	target := bytes.Repeat([]byte{0xcd}, 48)

	return &successorTestFixture{
		predecessor: predecessor,
		successor:   successorMigrator(t, testCfg, session.nsm, target),
		targetPCR0:  hex.EncodeToString(target),
	}
}

func requireKMSCiphertextPlaintext(
	t *testing.T,
	kmsf *fakeKMS,
	ciphertextB64 string,
	want []byte,
) {
	t.Helper()
	blob, err := base64.StdEncoding.DecodeString(ciphertextB64)
	require.NoError(t, err)

	kmsf.mu.Lock()
	got := append([]byte(nil), kmsf.blobs[string(blob)]...)
	kmsf.mu.Unlock()
	require.Equal(t, want, got)
}

func requireExtendPCR(
	t *testing.T,
	session *fakeNSMSession,
	index uint,
) *request.ExtendPCR {
	t.Helper()
	for _, req := range session.requests {
		extend, ok := req.(*request.ExtendPCR)
		if ok && uint(extend.Index) == index {
			return extend
		}
	}
	t.Fatalf("ExtendPCR(%d) was not requested", index)
	return nil
}

func TestCandidateIgnoresUnrelatedChallenges(t *testing.T) {
	for _, previous := range []string{"", "genesis", strings.Repeat("11", 48)} {
		fx := newMigrationIntentFixture(t)
		ssmf := &fakeSSM{params: map[string]string{}}
		cfg := migrationTestCfg()
		cfg.PreviousPCR0 = previous
		m := &migrator{
			cfg: cfg, nsm: fx.nsm, pcr0: fx.source, intent: fx.log, ssm: NewSSM(ssmf),
		}
		unrelated := strings.Repeat("22", 48)
		ssmf.params[cfg.migrationChallengeParam(unrelated)] = strings.Repeat("ab", 32)
		require.NoError(t, m.respondToChallenge(context.Background()))
		require.Empty(t, ssmf.params[cfg.migrationResponseParam(unrelated, fx.source)])
		require.Empty(t, ssmf.params[cfg.migrationResponseParam(previous, fx.source)])
	}
}

// handoffPredecessorPCR0 is the predecessor the candidate fixtures' images name.
var handoffPredecessorPCR0 = strings.Repeat("ab", 48)

// seedCandidateHandoff finalises a handoff to fx's candidate from the
// predecessor its image names.
func seedCandidateHandoff(t *testing.T, fx *genesisFixture) {
	t.Helper()
	predecessor := mustDecodeHex(t, handoffPredecessorPCR0)
	seedHandoff(t, fx.s3f, fx.signer, predecessor, testGenerationSnapshot(
		mustDecodeHex(t, fx.pcr0Hex), predecessor, "successor-key",
	), time.Now())
}

// newCandidateMigrator creates an uncommitted successor.
func newCandidateMigrator(t *testing.T) (*genesisFixture, *migrator) {
	t.Helper()
	fx := newGenesisFixture(t, bytes.Repeat([]byte{0xcd}, 48))

	m, err := newMigrator(
		testConfigWithPreviousPCR0(handoffPredecessorPCR0),
		fx.nsm, fx.ssm, fx.s3f, stateOriginTestMigrationIntentBucket(),
	)
	require.NoError(t, err)
	return fx, m
}

func contextFor(t *testing.T, timeout time.Duration) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	t.Cleanup(cancel)
	return ctx
}

// A candidate waits for commit while answering its predecessor.
func TestAwaitCandidateHandoffWaitsAndAnswersItsPredecessor(t *testing.T) {
	fx, m := newCandidateMigrator(t)
	issuer := successorMigrator(t, m.cfg, fx.signer, mustDecodeHex(t, handoffPredecessorPCR0))
	issuer.pcr0, issuer.ssm = handoffPredecessorPCR0, m.ssm
	issued, err := issuer.issueMigrationChallenge(context.Background())
	require.NoError(t, err)

	err = m.AwaitCandidateHandoff(contextFor(t, 50*time.Millisecond))

	require.ErrorIs(t, err, context.DeadlineExceeded)
	// The predecessor verifies the candidate's answer.
	responses, err := issuer.ssm.ListParams(
		context.Background(), issuer.cfg.migrationResponseParam(issuer.pcr0, ""),
	)
	require.NoError(t, err)
	target, err := issuer.verifyChallengeResponses(context.Background(), issued, responses)
	require.NoError(t, err)
	require.Equal(t, fx.pcr0Hex, target)

	seedCandidateHandoff(t, fx)
	require.NoError(t, m.AwaitCandidateHandoff(contextFor(t, 5*time.Second)))
}

// Existing generations and fresh deployments do not wait.
func TestAwaitCandidateHandoffReturnsWhenThereIsNothingToWaitFor(t *testing.T) {
	t.Run("finalised handoff", func(t *testing.T) {
		fx, m := newCandidateMigrator(t)
		seedCandidateHandoff(t, fx)
		challenge := m.cfg.migrationChallengeParam(handoffPredecessorPCR0)
		fx.ssmf.params[challenge] = strings.Repeat("ab", 32)

		require.NoError(t, m.AwaitCandidateHandoff(contextFor(t, 5*time.Second)))
		require.Empty(
			t,
			fx.ssmf.params[m.cfg.migrationResponseParam(handoffPredecessorPCR0, fx.pcr0Hex)],
			"an enclave with a finalised handoff answers no challenge",
		)
	})

	t.Run("published state", func(t *testing.T) {
		fx, m := newCandidateMigrator(t)
		pcr0 := mustDecodeHex(t, fx.pcr0Hex)
		state := &snapshotTestFixture{signer: fx.signer}
		fx.s3f.putRawObject(snapshotObjectKey(fx.pcr0Hex), state.body(t, testGenerationSnapshot(
			pcr0, mustDecodeHex(t, handoffPredecessorPCR0), "adopted-key",
		), nil))

		require.NoError(t, m.AwaitCandidateHandoff(contextFor(t, 5*time.Second)))
	})

	t.Run("genesis image", func(t *testing.T) {
		fx := newGenesisFixture(t, bytes.Repeat([]byte{0xcd}, 48))
		fx.ssmf.err = errors.New("a genesis image reads nothing to decide")
		m, err := newMigrator(
			testConfigWithPreviousPCR0(genesisPreviousPCR0),
			fx.nsm, fx.ssm, fx.s3f, stateOriginTestMigrationIntentBucket(),
		)
		require.NoError(t, err)

		require.NoError(t, m.AwaitCandidateHandoff(contextFor(t, 5*time.Second)))
	})
}

// An intent alone cannot end candidacy.
func TestInboundIntentDoesNotEndCandidacy(t *testing.T) {
	ctx := context.Background()
	fx := newMigrationIntentFixture(t)
	target := strings.Repeat("cd", 48)

	_, err := fx.log.Request(ctx, fx.source, target)
	require.NoError(t, err)

	_, ssm := stateOriginTestSSM(nil)
	m, err := newMigrator(
		testConfigWithPreviousPCR0(fx.source),
		&nsmW{nsm: fx.signer.peer().withPCRs(map[uint][]byte{0: mustDecodeHex(t, target)})},
		ssm, fx.s3, migrationIntentTestBucket,
	)
	require.NoError(t, err)
	info, err := m.CandidateInfo(ctx)
	require.NoError(t, err)
	require.NotNil(t, info)

	err = m.AwaitCandidateHandoff(contextFor(t, 50*time.Millisecond))

	require.ErrorIs(t, err, context.DeadlineExceeded)
}

// State read failures are fatal.
func TestAwaitCandidateHandoffDoesNotRetryFatalErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		fail func(*genesisFixture)
		want string
	}{
		{
			name: "predecessor intent unreadable",
			fail: func(fx *genesisFixture) {
				seedMigrationIntent(
					t, fx.s3f, fx.signer, mustDecodeHex(t, handoffPredecessorPCR0),
					migrationIntentRequested, fx.pcr0Hex, 1, time.Now(),
				)
				fx.s3f.getErr = errors.New("intent unavailable")
			},
			want: "intent unavailable",
		},
		{
			name: "generation state unreadable",
			fail: func(fx *genesisFixture) { fx.s3f.listErr = errors.New("s3 unavailable") },
			want: "s3 unavailable",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx, m := newCandidateMigrator(t)
			tc.fail(fx)

			err := m.AwaitCandidateHandoff(contextFor(t, 5*time.Second))

			require.ErrorContains(t, err, tc.want)
			require.NotErrorIs(t, err, context.DeadlineExceeded)
		})
	}
}

func TestMigrationStatusSerialize(t *testing.T) {
	const (
		cooldownTagHex = "636f6f6c646f776e3a" // "cooldown:"
		pcr0TagHex     = "706372303a"         // "pcr0:"
	)
	targetHex := strings.Repeat("ab", 48)
	zeroHex := strings.Repeat("00", 48)
	for _, tc := range []struct {
		status MigrationStatus
		want   string
	}{
		{
			MigrationStatus{State: migrationStateNone},
			cooldownTagHex + "0000000000000000" + pcr0TagHex + zeroHex,
		},
		{
			MigrationStatus{State: migrationStateCoolingDown, TargetPCR0: targetHex, RemainingSeconds: 60},
			cooldownTagHex + "000000000000003c" + pcr0TagHex + targetHex,
		},
		{
			MigrationStatus{State: migrationStateEligible, TargetPCR0: targetHex},
			cooldownTagHex + "0000000000000000" + pcr0TagHex + targetHex,
		},
		{
			MigrationStatus{State: migrationStateAborted, TargetPCR0: targetHex},
			cooldownTagHex + "0000000000000000" + pcr0TagHex + zeroHex,
		},
		// Cannot hand off until an abort resolves it.
		{
			MigrationStatus{State: migrationStateAmbiguous},
			cooldownTagHex + "0000000000000000" + pcr0TagHex + zeroHex,
		},
	} {
		got, err := tc.status.Serialize()
		require.NoError(t, err, tc.status.State)
		require.Len(t, got, 70, tc.status.State)
		require.Equal(t, tc.want, hex.EncodeToString(got), tc.status.State)
	}
	_, err := (&MigrationStatus{State: migrationStateCoolingDown, TargetPCR0: "ab"}).Serialize()
	require.Error(t, err)
}

// A candidate named by the abort parameter leaves the challenge unanswered.
func TestCandidateAnswersUnlessAborted(t *testing.T) {
	candidate := strings.Repeat("ab", 48)
	for _, tc := range []struct {
		name string
		// abort is the operator's abort parameter.
		abort string
		// want is the target the predecessor adopts.
		want string
	}{
		{name: "no abort", want: candidate},
		{name: "abort names another target", abort: strings.Repeat("cd", 48), want: candidate},
		{name: "abort names the candidate", abort: candidate, want: ""},
		{name: "abort in upper case", abort: strings.ToUpper(candidate), want: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, adoptedAfterCandidatePoll(t, tc.abort))
		})
	}
}

// Deleting the abort parameter is all it takes to resume the candidate.
func TestAbortedCandidateAnswersOnceAbortDeleted(t *testing.T) {
	ctx := context.Background()
	fx := newMigrationIntentFixture(t)
	ssmf := &fakeSSM{params: map[string]string{}}
	predecessor := strings.Repeat("11", 48)
	cfg := successorTestCfg(predecessor)
	m := &migrator{cfg: cfg, nsm: fx.nsm, pcr0: fx.source, ssm: NewSSM(ssmf)}
	issuer := successorMigrator(t, cfg, fx.signer, mustDecodeHex(t, predecessor))
	issuer.pcr0, issuer.ssm = predecessor, m.ssm
	abort := cfg.migrationResponseParam(predecessor, migrationAbortResponse)
	_, err := issuer.issueMigrationChallenge(ctx)
	require.NoError(t, err)
	require.NoError(t, m.respondToChallenge(ctx))

	// The operator aborts and the predecessor rotates: the old answer is stale.
	ssmf.params[abort] = fx.source
	challenge, err := issuer.issueMigrationChallenge(ctx)
	require.NoError(t, err)
	require.NoError(t, m.respondToChallenge(ctx))
	responses, err := issuer.ssm.ListParams(ctx, cfg.migrationResponseParam(predecessor, ""))
	require.NoError(t, err)
	adopted, err := issuer.verifyChallengeResponses(ctx, challenge, responses)
	require.NoError(t, err)
	require.Empty(t, adopted)

	// With the abort deleted the candidate answers the same challenge.
	delete(ssmf.params, abort)
	require.NoError(t, m.respondToChallenge(ctx))
	responses, err = issuer.ssm.ListParams(ctx, cfg.migrationResponseParam(predecessor, ""))
	require.NoError(t, err)
	adopted, err = issuer.verifyChallengeResponses(ctx, challenge, responses)
	require.NoError(t, err)
	require.Equal(t, fx.source, adopted)
}

// adoptedAfterCandidatePoll sets the abort parameter, polls once as the candidate
// and returns the target the predecessor adopts.
func adoptedAfterCandidatePoll(t *testing.T, abort string) string {
	t.Helper()
	ctx := context.Background()
	fx := newMigrationIntentFixture(t)
	ssmf := &fakeSSM{params: map[string]string{}}
	predecessor := strings.Repeat("11", 48)
	cfg := successorTestCfg(predecessor)
	m := &migrator{cfg: cfg, nsm: fx.nsm, pcr0: fx.source, ssm: NewSSM(ssmf)}
	issuer := successorMigrator(t, cfg, fx.signer, mustDecodeHex(t, predecessor))
	issuer.pcr0, issuer.ssm = predecessor, m.ssm
	challenge, err := issuer.issueMigrationChallenge(ctx)
	require.NoError(t, err)
	ssmf.params[cfg.migrationResponseParam(predecessor, migrationAbortResponse)] = abort

	require.NoError(t, m.respondToChallenge(ctx))

	responses, err := issuer.ssm.ListParams(ctx, cfg.migrationResponseParam(predecessor, ""))
	require.NoError(t, err)
	adopted, err := issuer.verifyChallengeResponses(ctx, challenge, responses)
	require.NoError(t, err)
	return adopted
}

// countingS3 wraps S3API to count read calls and inject thread-safe list errors.
type countingS3 struct {
	S3API
	reads      atomic.Int64
	listErrors atomic.Int64
	listErr    atomic.Pointer[error]
}

func (s *countingS3) ListObjectVersions(
	ctx context.Context, in *s3.ListObjectVersionsInput, opts ...func(*s3.Options),
) (*s3.ListObjectVersionsOutput, error) {
	s.reads.Add(1)
	if errPtr := s.listErr.Load(); errPtr != nil {
		s.listErrors.Add(1)
		return nil, *errPtr
	}
	return s.S3API.ListObjectVersions(ctx, in, opts...)
}

func (s *countingS3) GetObject(
	ctx context.Context, in *s3.GetObjectInput, opts ...func(*s3.Options),
) (*s3.GetObjectOutput, error) {
	s.reads.Add(1)
	return s.S3API.GetObject(ctx, in, opts...)
}

func (s *countingS3) setListErr(err error) {
	if err == nil {
		s.listErr.Store(nil)
		return
	}
	s.listErr.Store(&err)
}
