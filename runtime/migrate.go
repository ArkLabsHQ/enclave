package runtime

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ArkLabsHQ/enclave/internal/migration"
	"github.com/aws/aws-sdk-go-v2/aws"
	kmscmd "github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/fxamacker/cbor/v2"
)

const (
	successorClaimSchemaV1     = "enclave.successor_claim.v1"
	migrationChallengeSchemaV1 = "enclave.migration_challenge.v1"

	// migrationReadTTL is how long served intent logs and key states are reused by default.
	migrationReadTTL          = time.Minute
	maxMigrationReadTTL       = 10 * time.Minute
	minMigrationReadTTL       = time.Second // so a tiny TTL cannot turn the cache off
	migrationReadCacheEntries = 1024
	// unknownKeyStateTTL caps reuse of an unknown key state, so a failed read retries soon.
	unknownKeyStateTTL = 30 * time.Second

	migrationGraphRefreshInterval    = 5 * time.Minute
	maxMigrationGraphRefreshInterval = 10 * time.Minute
	minMigrationGraphRefreshInterval = 10 * time.Second
)

// migrationAttestationPayload binds an attestation to its state namespace
type migrationAttestationPayload struct {
	Schemas   []string `cbor:"schemas"`
	Namespace string   `cbor:"namespace"`
	AppName   string   `cbor:"app_name"`
	Lock      string   `cbor:"lock"`
}

// CandidateInfo is reported by an enclave still awaiting a handoff.
type CandidateInfo struct {
	AwaitingHandoffFrom string     `json:"awaiting_handoff_from,omitempty"`
	RequestedAt         *time.Time `json:"requested_at,omitempty"`
}

type PreviousPCR0Info struct {
	PCR0        string
	Attestation string
}

type MigrationStatus struct {
	State            string     `json:"state"`
	SourcePCR0       string     `json:"source_pcr0,omitempty"`
	TargetPCR0       string     `json:"target_pcr0,omitempty"`
	Sequence         uint64     `json:"sequence,omitempty"`
	Action           string     `json:"action,omitempty"`
	PublishedAt      *time.Time `json:"published_at,omitempty"`
	EligibleAt       *time.Time `json:"eligible_at,omitempty"`
	RemainingSeconds int        `json:"remaining_seconds"`
	AmbiguousTargets []string   `json:"ambiguous_targets,omitempty"`
}

// MigrationGeneration is the JSON body returned by GET /enclave/v1/migration:
// one generation's intent log, each record as stored.
type MigrationGeneration = migration.Generation

// Serialize encodes "cooldown:", RemainingSeconds as a big-endian uint64,
// "pcr0:", then the 48-byte target PCR0 (70 bytes), zero unless cooling down or eligible.
func (s *MigrationStatus) Serialize() ([]byte, error) {
	var target [sha512.Size384]byte
	if s.State == migrationStateCoolingDown || s.State == migrationStateEligible {
		_, raw, err := normalizePCR0(s.TargetPCR0)
		if err != nil {
			return nil, fmt.Errorf("pending migration target PCR0: %w", err)
		}
		copy(target[:], raw)
	}
	payload := binary.BigEndian.AppendUint64([]byte(cooldownPrefix), uint64(s.RemainingSeconds))
	payload = append(payload, pcr0Prefix...)
	return append(payload, target[:]...), nil
}

// migrationChallenge is the verified content of a predecessor's challenge
// attestation. Both fields are signed by the NSM, so SSM cannot alter them.
type migrationChallenge struct {
	Nonce    []byte
	IssuedAt time.Time
}

const (
	migrationStateNone        = "none"
	migrationStateCoolingDown = "cooling_down"
	migrationStateEligible    = "eligible"
	migrationStateFinalised   = "finalised"
	migrationStateAborted     = "aborted"
	migrationStateAmbiguous   = "ambiguous"
)

type Migrator interface {
	RunPredecessorHandoff(
		ctx context.Context, kms PrimaryKMS, masterSeed []byte, tlsKey crypto.Signer,
	)
	AwaitCandidateHandoff(ctx context.Context) error

	CurrentPCR0() string
	PreviousPCR0Info(ctx context.Context) (*PreviousPCR0Info, error)

	SetSnapshot(snapshot Snapshot)

	MigrationStatus(ctx context.Context) (*MigrationStatus, error)
	CandidateInfo(ctx context.Context) (*CandidateInfo, error)
	MigrationIntentBucket() string
	MigrationGeneration(ctx context.Context, pcr0 string) (*MigrationGeneration, error)
	RefreshMigrationGraph(ctx context.Context) error
	GenesisInfo(ctx context.Context) *GenesisInfo
}

type migrator struct {
	cfg        *Config
	nsm        NSM
	pcr0       string // hex; read from the NSM once, in newMigrator
	kms        PrimaryKMS
	ssm        SSM
	masterSeed []byte
	tlsKey     crypto.Signer
	intent     *migrationIntentLog
	bucket     string

	snapshot            atomic.Pointer[Snapshot]
	generationAllowlist atomic.Pointer[map[string]bool] // nil until initial walk completes

	kmsAPI          KMSAPI // reads the key states /enclave/v1/info and /migration report
	generations     *ttlCache[*MigrationGeneration]
	genesisInfo     *ttlCache[*GenesisInfo]     // one entry: one genesis per boot
	migrationStatus *ttlCache[*MigrationStatus] // one entry: it scans its own log
	candidateInfo   *ttlCache[*CandidateInfo]   // one entry: the predecessor the image names

	answeredChallenge string
	s3                S3API
}

// NewMigrator initializes migration before enclave state is available.
func NewMigrator(
	cfg *Config,
	nsm NSM,
	ssm SSM,
	s3 S3API,
	kmsAPI KMSAPI,
	migrationIntentBucketName string,
) (Migrator, error) {
	m, err := newMigrator(cfg, nsm, ssm, s3, migrationIntentBucketName)
	if err != nil {
		return nil, err
	}
	m.kmsAPI = kmsAPI
	return m, nil
}

func newMigrator(
	cfg *Config,
	nsm NSM,
	ssm SSM,
	s3 S3API,
	migrationIntentBucketName string,
) (*migrator, error) {
	pcr0, err := nsm.PCR0()
	if err != nil {
		return nil, fmt.Errorf("read PCR0: %w", err)
	}
	if len(pcr0) != 48 {
		return nil, fmt.Errorf("PCR0 must be 48 bytes, got %d", len(pcr0))
	}
	intent, err := newMigrationIntentLog(cfg, s3, nsm, migrationIntentBucketName)
	if err != nil {
		return nil, err
	}
	return &migrator{
		cfg:             cfg,
		nsm:             nsm,
		pcr0:            hex.EncodeToString(pcr0),
		ssm:             ssm,
		intent:          intent,
		s3:              s3,
		bucket:          migrationIntentBucketName,
		generations:     newTTLCache[*MigrationGeneration](migrationReadCacheEntries),
		genesisInfo:     newTTLCache[*GenesisInfo](1),
		migrationStatus: newTTLCache[*MigrationStatus](1),
		candidateInfo:   newTTLCache[*CandidateInfo](1),
	}, nil
}

func (m *migrator) SetSnapshot(snapshot Snapshot) {
	m.snapshot.Store(&snapshot)
}

// CurrentPCR0 is this enclave's own PCR0, in hex.
func (m *migrator) CurrentPCR0() string {
	return m.pcr0
}

func (m *migrator) PreviousPCR0Info(context.Context) (*PreviousPCR0Info, error) {
	snapshot := m.snapshot.Load()
	// Until a snapshot is adopted, report the measured predecessor without attestation.
	if snapshot == nil || snapshot.predecessorPCR0 == "" {
		return &PreviousPCR0Info{PCR0: strings.ToLower(m.cfg.PreviousPCR0)}, nil
	}
	return &PreviousPCR0Info{
		PCR0:        snapshot.predecessorPCR0,
		Attestation: snapshot.transitionReceipt,
	}, nil
}

// GenesisInfo reports the chain's first generation and its key's status, once boot has found it.
func (m *migrator) GenesisInfo(ctx context.Context) *GenesisInfo {
	snapshot := m.snapshot.Load()
	if snapshot == nil {
		return nil
	}
	if snapshot.genesisPCR0 == "" {
		return nil
	}
	info, err := m.genesisInfo.get(ctx, snapshot.genesisPCR0,
		func(ctx context.Context) (*GenesisInfo, time.Duration, error) {
			genesis := &GenesisInfo{
				PCR0: snapshot.genesisPCR0,
				Key: migration.KMSKeyStatus{
					ID:        snapshot.genesisKMSKeyID,
					State:     m.describeKeyState(ctx, snapshot.genesisKMSKeyID),
					CheckedAt: time.Now().UTC(),
				},
			}
			if genesis.Key.State == keyStateUnknown {
				return genesis, min(m.cfg.MigrationReadTTL, unknownKeyStateTTL), nil
			}
			return genesis, m.cfg.MigrationReadTTL, nil
		})
	if err != nil {
		// The caller stopped waiting before the reading arrived.
		return &GenesisInfo{
			PCR0: snapshot.genesisPCR0,
			Key: migration.KMSKeyStatus{
				ID:        snapshot.genesisKMSKeyID,
				State:     keyStateUnknown,
				CheckedAt: time.Now().UTC(),
			},
		}
	}
	return info
}

// CandidateInfo is reused for the read TTL: a candidate serves /info for the whole cooldown.
func (m *migrator) CandidateInfo(ctx context.Context) (*CandidateInfo, error) {
	// Report only the configured predecessor's handoff.
	predecessorPCR0 := strings.ToLower(m.cfg.PreviousPCR0)
	return m.candidateInfo.get(ctx, predecessorPCR0,
		func(ctx context.Context) (*CandidateInfo, time.Duration, error) {
			head, err := m.intent.Head(ctx, predecessorPCR0)
			if err != nil || head == nil || head.Action != migrationIntentRequested ||
				!strings.EqualFold(head.TargetPCR0, m.pcr0) {
				return nil, m.cfg.MigrationReadTTL, err
			}

			publishedAt := head.PublishedAt
			return &CandidateInfo{
				AwaitingHandoffFrom: head.SourcePCR0,
				RequestedAt:         &publishedAt,
			}, m.cfg.MigrationReadTTL, nil
		})
}

// MigrationStatus is the served status: its scan is reused for the read TTL so a flood cannot
// scan per request, but its cooldown is measured on every read.
func (m *migrator) MigrationStatus(ctx context.Context) (*MigrationStatus, error) {
	scanned, err := m.migrationStatus.get(ctx, m.pcr0,
		func(ctx context.Context) (*MigrationStatus, time.Duration, error) {
			status, err := m.scanMigrationStatus(ctx)
			return status, m.cfg.MigrationReadTTL, err
		})
	if err != nil {
		return nil, err
	}
	return m.measureCooldown(scanned), nil
}

// scanMigrationStatus reads the intent log uncached, so a handoff is never decided on a stale scan.
func (m *migrator) scanMigrationStatus(ctx context.Context) (*MigrationStatus, error) {
	state, _, err := m.intent.scanIntents(ctx, m.pcr0)
	if err != nil {
		return nil, err
	}
	if len(state.ambiguous) > 0 {
		status := &MigrationStatus{State: migrationStateAmbiguous, SourcePCR0: m.pcr0}
		for _, intent := range state.ambiguous {
			status.AmbiguousTargets = append(status.AmbiguousTargets, intent.TargetPCR0)
		}
		return status, nil
	}
	if state.current == nil {
		return &MigrationStatus{State: migrationStateNone, SourcePCR0: m.pcr0}, nil
	}
	head := state.current

	status := &MigrationStatus{
		SourcePCR0:  head.SourcePCR0,
		TargetPCR0:  head.TargetPCR0,
		Sequence:    head.Sequence,
		Action:      head.Action,
		PublishedAt: &head.PublishedAt,
	}
	if head.Action == migrationIntentAborted {
		status.State = migrationStateAborted
		return status, nil
	}
	if head.Action == migrationIntentFinalised {
		status.State = migrationStateFinalised
		return status, nil
	}

	eligibleAt := head.PublishedAt.Add(m.cfg.MigrationCooldown)
	status.EligibleAt = &eligibleAt
	return m.measureCooldown(status), nil
}

// measureCooldown returns a copy of a pending status with its cooldown measured now, leaving a
// cached status untouched; a status with no pending request is returned as it is.
func (m *migrator) measureCooldown(status *MigrationStatus) *MigrationStatus {
	if status.EligibleAt == nil {
		return status
	}
	measured := *status
	remaining := time.Until(*status.EligibleAt)
	// Zero cooldown ignores clock skew.
	if m.cfg.MigrationCooldown == 0 || remaining <= 0 {
		measured.State = migrationStateEligible
		measured.RemainingSeconds = 0
		return &measured
	}
	measured.State = migrationStateCoolingDown
	measured.RemainingSeconds = int(math.Ceil(remaining.Seconds()))
	return &measured
}

// Challenges are coordinated through SSM; candidates attest their own PCR0.
// The handoff itself is one locked record in the intent log.
//
//	predecessor                              candidate
//	  publish challenge  -------------->  read it
//	  read answers       <--------------  publish attestation
//	  verify, record intent
//	  ... cooldown ...
//	  record finalised intent  -------->  adopt, publish snapshot/<target>
//

func (m *migrator) RunPredecessorHandoff(
	ctx context.Context, kms PrimaryKMS, masterSeed []byte, tlsKey crypto.Signer,
) {
	m.kms, m.masterSeed, m.tlsKey = kms, masterSeed, tlsKey

	ticker := time.NewTicker(migrationPollInterval)
	defer ticker.Stop()
	for {
		if err := m.advanceMigration(ctx); err != nil &&
			!errors.Is(err, errMigrationIntentAbsent) {
			slog.Warn("predecessor handoff", "error", err)
		}

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// AwaitCandidateHandoff waits for the predecessor's atomic commit. It returns
// immediately for a genesis image or a generation whose state is published.
func (m *migrator) AwaitCandidateHandoff(ctx context.Context) error {
	if m.cfg.genesisImage() {
		return nil
	}
	// Published generations no longer need the handoff.
	snapshot, err := readSnapshot(ctx, m.cfg, m.s3, m.nsm, m.bucket, m.pcr0)
	if err != nil {
		return fmt.Errorf("failed to read snapshot: %w", err)
	}
	if snapshot != nil {
		return nil
	}

	finalised, err := m.isHandOffFinalised(ctx)
	if err != nil {
		return err
	}
	if finalised {
		return nil
	}

	slog.Info("candidate: awaiting migration handoff",
		"predecessor_pcr0", prefix16(m.cfg.PreviousPCR0))
	ticker := time.NewTicker(migrationPollInterval)
	defer ticker.Stop()
	for !finalised {
		if err := m.respondToChallenge(ctx); err != nil {
			slog.Warn("candidate handoff", "error", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
		if finalised, err = m.isHandOffFinalised(ctx); err != nil {
			return err
		}
	}
	return nil
}

func (m *migrator) isHandOffFinalised(ctx context.Context) (bool, error) {
	head, err := m.intent.Head(ctx, strings.ToLower(m.cfg.PreviousPCR0))
	if errors.Is(err, errMigrationIntentStoreUnavailable) {
		return false, fmt.Errorf("failed to read predecessor migration intent: %w", err)
	}
	return err == nil && head != nil && head.Action == migrationIntentFinalised &&
		strings.EqualFold(head.TargetPCR0, m.pcr0), nil
}

func (m *migrator) MigrationIntentBucket() string {
	return m.bucket
}

// RefreshMigrationGraph walks finalised handoffs from genesis and merges all
// reached generation PCR0s into the allowlist.
func (m *migrator) RefreshMigrationGraph(ctx context.Context) error {
	snapshot := m.snapshot.Load()
	if snapshot == nil || snapshot.genesisPCR0 == "" {
		return fmt.Errorf("%w: migration graph not ready", errMigrationIntentStoreUnavailable)
	}
	reached, err := m.intent.walkGenerationGraph(ctx, snapshot.genesisPCR0)
	if err != nil {
		return err
	}
	if m.pcr0 != "" {
		reached[m.pcr0] = true
	}
	// Single writer: boot finishes before refreshMigrationGraph starts.
	if previous := m.generationAllowlist.Load(); previous != nil {
		maps.Copy(reached, *previous)
	}
	m.generationAllowlist.Store(&reached)
	return nil
}

// MigrationGeneration returns the intent log written by pcr0, or by this
// enclave when pcr0 is empty, with each record as stored and the state of each
// handed-off key. Only allowlisted generations are served and cached.
func (m *migrator) MigrationGeneration(
	ctx context.Context, pcr0 string,
) (*MigrationGeneration, error) {
	if pcr0 == "" {
		pcr0 = m.pcr0
	}
	pcr0 = strings.ToLower(pcr0)
	allowlist := m.generationAllowlist.Load()
	if allowlist == nil {
		return nil, fmt.Errorf("%w: migration graph not ready", errMigrationIntentStoreUnavailable)
	}
	if !(*allowlist)[pcr0] {
		return nil, errMigrationGenerationNotFound
	}
	return m.generations.get(ctx, pcr0,
		func(ctx context.Context) (*MigrationGeneration, time.Duration, error) {
			records, err := m.intent.listRecords(ctx, pcr0)
			if err != nil {
				return nil, 0, err
			}
			ttl := m.cfg.MigrationReadTTL
			for i, record := range records {
				keyID, ok := m.handedOffKeyID(record)
				if !ok {
					continue
				}
				audit := &migration.KMSKeyStatus{
					ID:        keyID,
					State:     m.describeKeyState(ctx, keyID),
					CheckedAt: time.Now().UTC(),
				}
				records[i].Key = audit
				if audit.State == keyStateUnknown {
					ttl = min(ttl, unknownKeyStateTTL)
				}
			}
			return &MigrationGeneration{PCR0: pcr0, Records: records}, ttl, nil
		})
}

// handedOffKeyID is the key a finalised record's snapshot hands its target, if it names one.
func (m *migrator) handedOffKeyID(record migration.Record) (string, bool) {
	entry, err := decodeMigrationIntentObject(record.Object)
	if err != nil {
		return "", false
	}
	if entry.Action != migrationIntentFinalised {
		return "", false
	}
	// An undecodable snapshot names no key; verifiers ignore the record anyway.
	snapshot, err := decodeSnapshot(m.cfg, entry.FinalisedSnapshot)
	if err != nil {
		return "", false
	}
	return snapshot.kmsKeyID, true
}

// describeKeyState reports whether keyID exists, is pending deletion, or is gone.
func (m *migrator) describeKeyState(ctx context.Context, keyID string) string {
	if keyID == "" {
		return keyStateUnknown
	}
	out, err := m.kmsAPI.DescribeKey(ctx, &kmscmd.DescribeKeyInput{KeyId: aws.String(keyID)})
	if err != nil {
		var notFound *kmstypes.NotFoundException
		if errors.As(err, &notFound) {
			return keyStateDeleted
		}
		return keyStateUnknown
	}
	if out == nil || out.KeyMetadata == nil {
		return keyStateUnknown
	}
	if out.KeyMetadata.KeyState == kmstypes.KeyStatePendingDeletion ||
		out.KeyMetadata.KeyState == kmstypes.KeyStatePendingReplicaDeletion {
		return keyStatePendingDeletion
	}
	return keyStateExists
}

func (m *migrator) advanceMigration(ctx context.Context) error {
	lease, err := m.tryAcquireMigrationLease(ctx)
	if err != nil {
		return err
	}
	if lease == nil {
		return nil
	}
	defer func() { _ = lease.Release(context.WithoutCancel(ctx)) }()

	status, err := m.scanMigrationStatus(ctx)
	if err != nil {
		return err
	}

	switch status.State {
	case migrationStateAmbiguous:
		aborted, err := m.mayAbortMigration(ctx, lease.Verify, status.AmbiguousTargets...)
		if err != nil || aborted {
			return err
		}
		return errMigrationIntentAmbiguous
	case migrationStateCoolingDown, migrationStateFinalised:
		_, err := m.mayAbortMigration(ctx, lease.Verify, status.TargetPCR0)
		return err
	case migrationStateEligible:
		aborted, err := m.mayAbortMigration(ctx, lease.Verify, status.TargetPCR0)
		if err != nil || aborted {
			return err
		}
		err = m.handOffToSuccessor(ctx, lease.Verify)
		if !errors.Is(err, errMigrationAlreadyFinalised) {
			return err
		}
		return nil
	}

	challenge, err := m.mayPublishChallenge(ctx)
	if err != nil {
		return err
	}

	responses, err := m.ssm.ListParams(ctx, m.cfg.migrationResponseParam(m.pcr0, ""))
	if err != nil {
		return fmt.Errorf("list migration responses: %w", err)
	}
	if len(responses) == 0 {
		return nil
	}

	target, err := m.verifyChallengeResponses(ctx, challenge, responses)
	if err != nil {
		return err
	}
	if target == "" {
		return nil
	}

	if err := lease.Verify(ctx); err != nil {
		return fmt.Errorf("verify migration lease: %w", err)
	}
	// Retire this challenge before recording, so a failed rotation cannot leave
	// its answers live to re-adopt a target after an abort.
	if _, err := m.issueMigrationChallenge(ctx); err != nil {
		return err
	}
	if _, err := m.intent.Request(ctx, m.pcr0, target); err != nil {
		return err
	}
	slog.Info("migration intent recorded from candidate attestation",
		"target_pcr0", prefix16(target))
	return nil
}

func (m *migrator) tryAcquireMigrationLease(ctx context.Context) (*Lease, error) {
	bucket, err := m.ssm.MustGet(ctx, m.cfg.leaseBucketParam())
	if err != nil {
		return nil, fmt.Errorf("read lease bucket: %w", err)
	}
	lease, err := TryAcquireLease(
		ctx, m.cfg, m.s3, bucket, "migration-"+strings.ToLower(m.pcr0), leaseTTL,
	)
	if err != nil {
		return nil, fmt.Errorf("acquire migration lease: %w", err)
	}
	return lease, nil
}

// mayPublishChallenge creates or rotates the live nonce.
func (m *migrator) mayPublishChallenge(ctx context.Context) (*migrationChallenge, error) {
	param := m.cfg.migrationChallengeParam(m.pcr0)
	published, err := m.ssm.MayGet(ctx, param)
	if err != nil {
		return nil, fmt.Errorf("read migration challenge: %w", err)
	}
	if published != "" {
		challenge, err := m.verifyMigrationChallenge(published, m.pcr0)
		if err == nil && time.Since(challenge.IssuedAt) < migrationChallengeRotate {
			return challenge, nil
		}
		if err != nil {
			slog.Warn("replacing migration challenge", "error", err)
		}
	}
	return m.issueMigrationChallenge(ctx)
}

// issueMigrationChallenge publishes a fresh attested nonce, retiring the previous one.
func (m *migrator) issueMigrationChallenge(ctx context.Context) (*migrationChallenge, error) {
	nonce := make([]byte, 32)
	if _, err := secureRandom(nonce); err != nil {
		return nil, fmt.Errorf("generate migration challenge: %w", err)
	}
	payload, err := m.attestationPayload(migrationChallengeSchemaV1, successorClaimSchemaV1)
	if err != nil {
		return nil, fmt.Errorf("attest migration challenge: %w", err)
	}
	doc, _, err := m.nsm.BuildAttestationDocument(WithNonce(nonce), WithUserData(payload))
	if err != nil {
		return nil, fmt.Errorf("attest migration challenge: %w", err)
	}
	published := base64.StdEncoding.EncodeToString(doc)
	challenge, err := m.verifyMigrationChallenge(published, m.pcr0)
	if err != nil {
		return nil, err
	}
	if err := m.ssm.Set(
		ctx, m.cfg.migrationChallengeParam(m.pcr0), published, WithAdvancedTier(),
	); err != nil {
		return nil, fmt.Errorf("publish migration challenge: %w", err)
	}
	return challenge, nil
}

// verifyMigrationChallenge returns the nonce and issue time of a challenge
// attested by an enclave measuring issuerPCR0 for this state namespace.
func (m *migrator) verifyMigrationChallenge(
	published, issuerPCR0 string,
) (*migrationChallenge, error) {
	doc, err := m.nsm.VerifyAttestationDocument(published, map[uint]string{0: issuerPCR0})
	if err != nil {
		return nil, fmt.Errorf("verify migration challenge: %w", err)
	}
	expectedPayload, err := m.attestationPayload(
		migrationChallengeSchemaV1, successorClaimSchemaV1,
	)
	if err != nil {
		return nil, fmt.Errorf("verify migration challenge: %w", err)
	}
	if !bytes.Equal(doc.Document.UserData, expectedPayload) {
		return nil, errors.New("migration challenge is not bound to this state namespace")
	}
	if len(doc.Document.Nonce) == 0 {
		return nil, errors.New("migration challenge has no nonce")
	}
	return &migrationChallenge{
		Nonce:    doc.Document.Nonce,
		IssuedAt: time.UnixMilli(int64(doc.Document.Timestamp)),
	}, nil
}

// verifyChallengeResponses returns the first candidate answering the live challenge.
func (m *migrator) verifyChallengeResponses(
	ctx context.Context,
	challenge *migrationChallenge,
	responses []Param,
) (string, error) {
	if challenge == nil {
		return "", nil
	}
	issued := challenge.Nonce
	if len(issued) == 0 {
		return "", errors.New("invalid migration challenge")
	}

	expectedPayload, err := m.attestationPayload(successorClaimSchemaV1)
	if err != nil {
		return "", err
	}
	abortParam := m.cfg.migrationResponseParam(m.pcr0, migrationAbortResponse)
	abortedPCR0, err := m.ssm.MayGet(ctx, abortParam)
	if err != nil {
		return "", fmt.Errorf("read migration abort: %w", err)
	}

	reject := func(response Param, err error) {
		slog.Warn("ignoring successor attestation", "param", response.Name, "error", err)
	}
	for _, response := range responses {
		doc, err := m.nsm.VerifyAttestationDocument(response.Value, nil)
		if err != nil {
			reject(response, fmt.Errorf("verify successor attestation: %w", err))
			continue
		}
		if !bytes.Equal(doc.Document.UserData, expectedPayload) {
			reject(response, errors.New("attested user data does not match expected user data"))
			continue
		}
		if !bytes.Equal(doc.Document.Nonce, issued) {
			reject(
				response,
				errors.New("successor attestation does not answer the issued challenge"),
			)
			continue
		}
		if len(doc.Document.PCRs[0]) == 0 {
			reject(response, errors.New("successor attestation has no PCR0"))
			continue
		}

		attested, _, err := normalizePCR0(hex.EncodeToString(doc.Document.PCRs[0]))
		if err != nil {
			reject(response, fmt.Errorf("successor PCR0 %w", err))
			continue
		}
		if strings.EqualFold(attested, m.pcr0) {
			continue
		}

		if strings.EqualFold(attested, abortedPCR0) {
			continue
		}

		return attested, nil
	}
	return "", nil
}

// mayAbortMigration records an abort naming one of targets, even after the
// handoff commits, so an inadequate target can always be abandoned.
func (m *migrator) mayAbortMigration(
	ctx context.Context, verifyLease func(context.Context) error, targets ...string,
) (bool, error) {
	abortedPCR0, err := m.abortedTarget(ctx, targets...)
	if err != nil {
		return false, err
	}
	if abortedPCR0 == "" {
		return false, nil
	}

	// Only the lease holder records an abort: a replica that lost the lease may be
	// racing a peer's commit.
	if err := verifyLease(ctx); err != nil {
		return false, fmt.Errorf("verify migration lease: %w", err)
	}
	if _, err := m.intent.Abort(ctx, m.pcr0, abortedPCR0); err != nil {
		return false, err
	}
	slog.Warn("migration abort recorded", "target_pcr0", prefix16(abortedPCR0))
	return true, nil
}

// abortedTarget returns the target the abort parameter names, "" for none. It
// only reads: recording an abort is the lease holder's, in mayAbortMigration.
func (m *migrator) abortedTarget(ctx context.Context, targets ...string) (string, error) {
	abortParam := m.cfg.migrationResponseParam(m.pcr0, migrationAbortResponse)
	// Uncached: a cached earlier abort would hide one written during the handoff.
	abortedPCR0, err := m.ssm.MayGet(ctx, abortParam, WithoutCache())
	if err != nil {
		return "", fmt.Errorf("read migration abort: %w", err)
	}
	if abortedPCR0 == "" {
		return "", nil
	}
	if !slices.ContainsFunc(targets, func(target string) bool {
		return strings.EqualFold(abortedPCR0, target)
	}) {
		return "", nil
	}
	return abortedPCR0, nil
}

func (m *migrator) eligibleHandOff(ctx context.Context) (*MigrationStatus, error) {
	status, err := m.scanMigrationStatus(ctx)
	if err != nil {
		return nil, fmt.Errorf("resolve migration intent: %w", err)
	}
	switch status.State {
	case migrationStateEligible:
		return status, nil
	case migrationStateFinalised:
		return nil, errMigrationAlreadyFinalised
	case migrationStateNone:
		return nil, errMigrationIntentAbsent
	case migrationStateAborted:
		return nil, errMigrationIntentAborted
	case migrationStateAmbiguous:
		return nil, errMigrationIntentAmbiguous
	case migrationStateCoolingDown:
		return nil, fmt.Errorf(
			"%w: %d seconds remaining",
			errMigrationCooldownActive,
			status.RemainingSeconds,
		)
	}
	return nil, fmt.Errorf("migration intent has unexpected state %q", status.State)
}

// handOffToSuccessor exports state and commits the target generation in one
// locked record. Nothing leaves the enclave before that record.
func (m *migrator) handOffToSuccessor(
	ctx context.Context, verifyLease func(context.Context) error,
) error {
	status, err := m.eligibleHandOff(ctx)
	if err != nil {
		return err
	}

	targetPCR0, _, err := normalizePCR0(status.TargetPCR0)
	if err != nil {
		return fmt.Errorf("migration intent has invalid target PCR0: %w", err)
	}

	migrationKMS, err := m.kms.CreateMigrationKMS(ctx, targetPCR0)
	if err != nil {
		return fmt.Errorf("failed to create migration key: %w", err)
	}

	slog.Info(
		"created migration KMS key",
		"key_id", migrationKMS.KeyID(),
		"own_pcr0", prefix16(m.pcr0),
		"new_pcr0", prefix16(targetPCR0),
	)

	seedCiphertext, err := migrationKMS.Encrypt(ctx, m.masterSeed)
	if err != nil {
		return fmt.Errorf("failed to re-encrypt master seed: %w", err)
	}
	tlsKey, err := x509.MarshalPKCS8PrivateKey(m.tlsKey)
	if err != nil {
		return fmt.Errorf("failed to marshal TLS key: %w", err)
	}
	tlsKeyCiphertext, err := migrationKMS.Encrypt(ctx, tlsKey)
	if err != nil {
		return fmt.Errorf("failed to re-encrypt TLS key: %w", err)
	}

	snapshot := Snapshot{
		kmsKeyID:                  migrationKMS.KeyID(),
		ownerPCR0:                 targetPCR0,
		predecessorPCR0:           m.pcr0,
		predecessorKMSKeyID:       m.kms.KeyID(),
		masterSeedCiphertext:      seedCiphertext,
		tlsKeyCiphertext:          tlsKeyCiphertext,
		migrationIntentBucketName: m.intent.bucket,
	}

	// The abort parameter was last read before this key was minted, and only a
	// lease holder's next poll records one: re-read it so an abort written
	// during the handoff still stops the commit.
	aborted, err := m.abortedTarget(ctx, targetPCR0)
	if err != nil {
		return err
	}
	if aborted != "" {
		return fmt.Errorf("%w: abort names %s", errMigrationIntentAborted, prefix16(aborted))
	}

	// Checked last: a replica that lost the lease to a peer, which may be
	// recording an abort, must not commit.
	if err := verifyLease(ctx); err != nil {
		return fmt.Errorf("verify migration lease: %w", err)
	}

	// Atomic commit: the finalised record releases the ciphertexts and is
	// what the successor adopts.
	if _, err := m.intent.Finalise(
		ctx, m.pcr0, targetPCR0, status.Sequence, snapshot,
	); err != nil {
		return fmt.Errorf("failed to finalise migration intent: %w", err)
	}

	slog.Info(
		"committed successor KMSKeyID",
		"key_id", migrationKMS.KeyID(),
		"target_pcr0", prefix16(targetPCR0),
	)
	return nil
}

func (m *migrator) respondToChallenge(ctx context.Context) error {
	predecessor := m.cfg.PreviousPCR0

	published, err := m.ssm.MayGet(ctx, m.cfg.migrationChallengeParam(predecessor))
	if err != nil {
		return fmt.Errorf("read migration challenge: %w", err)
	}
	if published == "" || published == m.answeredChallenge {
		return nil
	}
	// An aborted candidate answers nothing until the operator deletes the abort.
	abortParam := m.cfg.migrationResponseParam(predecessor, migrationAbortResponse)
	abortedPCR0, err := m.ssm.MayGet(ctx, abortParam)
	if err != nil {
		return fmt.Errorf("read migration abort: %w", err)
	}
	if strings.EqualFold(abortedPCR0, m.pcr0) {
		slog.Warn("candidate: migration aborted, not answering the challenge",
			"predecessor_pcr0", prefix16(predecessor))
		return nil
	}
	// Answer only challenges attested by the predecessor itself.
	challenge, err := m.verifyMigrationChallenge(published, predecessor)
	if err != nil {
		return err
	}

	// Bind the answer to the challenge nonce.
	payload, err := m.attestationPayload(successorClaimSchemaV1)
	if err != nil {
		return fmt.Errorf("attest successor claim: %w", err)
	}
	doc, _, err := m.nsm.BuildAttestationDocument(
		WithNonce(challenge.Nonce), WithUserData(payload),
	)
	if err != nil {
		return fmt.Errorf("attest successor claim: %w", err)
	}

	if err := m.ssm.Set(
		ctx, m.cfg.migrationResponseParam(predecessor, m.pcr0),
		base64.StdEncoding.EncodeToString(doc), WithAdvancedTier(),
	); err != nil {
		return fmt.Errorf("publish successor attestation: %w", err)
	}
	m.answeredChallenge = published
	return nil
}

// attestationPayload encodes the state namespace under schemas, so attestations
// made for one purpose or deployment cannot stand in for another.
func (m *migrator) attestationPayload(schemas ...string) ([]byte, error) {
	enc, err := cbor.CoreDetEncOptions().EncMode()
	if err != nil {
		return nil, fmt.Errorf("build canonical CBOR encoder: %w", err)
	}
	payload, err := enc.Marshal(migrationAttestationPayload{
		Schemas:   schemas,
		Namespace: m.cfg.Namespace,
		AppName:   m.cfg.AppName,
		Lock:      m.cfg.lockSegment(),
	})
	if err != nil {
		return nil, fmt.Errorf("serialize attestation payload: %w", err)
	}
	return payload, nil
}

// refreshMigrationGraph periodically refreshes the migration generation allowlist.
func refreshMigrationGraph(ctx context.Context, m Migrator, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			refreshCtx, cancel := context.WithTimeout(ctx, ttlCacheLoadTimeout)
			if err := m.RefreshMigrationGraph(refreshCtx); err != nil && ctx.Err() == nil {
				slog.Warn("refresh migration graph", "error", err)
			}
			cancel()
		}
	}
}
