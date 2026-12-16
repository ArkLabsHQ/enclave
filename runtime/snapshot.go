package runtime

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/ArkLabsHQ/enclave/internal/migration"
	"github.com/fxamacker/cbor/v2"
)

const (
	snapshotObjectPrefix   = "snapshot/"
	snapshotObjectSchemaV1 = "enclave.snapshot_object.v1"
	snapshotSchemaV1       = "enclave.snapshot.v1"
	snapshotRootDomainV1   = migration.SnapshotRootDomainV1 // SHA256 domain separator

	purposeStateOrigin = "enclave.state_origin"
)

var (
	errSnapshotStoreUnavailable = errors.New("snapshot store: unavailable")
	errSnapshotConflict         = errors.New("snapshot: another snapshot is published")
	errSnapshotAmbiguous        = errors.New("snapshot: ambiguous")
	errSnapshotUnverifiable     = errors.New("snapshot: no version verifies")
)

// Snapshot holds a generation's state and its predecessor's transition receipt.
// Its owner publishes it at snapshot/<pcr0> with an attested root and Object Lock.
type Snapshot struct {
	kmsKeyID                  string
	ownerPCR0                 string
	predecessorPCR0           string
	predecessorKMSKeyID       string
	masterSeedCiphertext      string
	tlsKeyCiphertext          string
	migrationIntentBucketName string

	// Empty at genesis; excluded from the root it attests.
	transitionReceipt string

	// Found at boot by following predecessors; never encoded or attested.
	genesisPCR0     string
	genesisKMSKeyID string
}

type snapshotRootPayloadV1 struct {
	Purpose             string `cbor:"purpose"`
	SnapshotRoot        []byte `cbor:"snapshot_root"`
	KMSKeyID            string `cbor:"kms_key_id,omitempty"`
	PredecessorPCR0     string `cbor:"predecessor_pcr0,omitempty"`
	PredecessorKMSKeyID string `cbor:"predecessor_kms_key_id,omitempty"`
}

func (s Snapshot) attestOrigin(cfg *Config, nsm NSM) (string, error) {
	root, err := s.root(cfg)
	if err != nil {
		return "", err
	}
	payload, err := cbor.Marshal(s.originPayload(root))
	if err != nil {
		return "", fmt.Errorf("serialize state-origin receipt payload: %w", err)
	}
	doc, _, err := nsm.BuildAttestationDocument(WithUserData(payload))
	if err != nil {
		return "", fmt.Errorf("failed to attest state origin: %w", err)
	}
	return base64.StdEncoding.EncodeToString(doc), nil
}

func (s Snapshot) originPayload(root []byte) snapshotRootPayloadV1 {
	return snapshotRootPayloadV1{
		Purpose: purposeStateOrigin, SnapshotRoot: root,
		KMSKeyID: s.kmsKeyID, PredecessorPCR0: s.predecessorPCR0,
		PredecessorKMSKeyID: s.predecessorKMSKeyID,
	}
}

func (s Snapshot) verifyOriginReceipt(nsm NSM, receipt string, root []byte) error {
	payload, err := cbor.Marshal(s.originPayload(root))
	if err != nil {
		return fmt.Errorf("failed to encode state origin payload: %w", err)
	}
	return verifyAttestationUserData(
		nsm, receipt, map[uint]string{0: s.ownerPCR0}, payload,
	)
}

// verifyTransitionReceipt binds the predecessor's finalised intent to this snapshot.
func (s Snapshot) verifyTransitionReceipt(nsm NSM, root []byte) error {
	result, err := nsm.VerifyAttestationDocument(
		s.transitionReceipt, map[uint]string{0: s.predecessorPCR0},
	)
	if err != nil {
		return err
	}
	var intent migrationIntentUserDataV1
	if err := cbor.Unmarshal(result.Document.UserData, &intent); err != nil {
		return fmt.Errorf("decode attested migration intent: %w", err)
	}
	switch {
	case intent.Schema != migrationIntentSchemaV1:
		return fmt.Errorf("unexpected transition receipt schema %q", intent.Schema)
	case intent.Action != migrationIntentFinalised:
		return errors.New("attested migration intent is not finalised")
	case intent.TargetPCR0 != s.ownerPCR0:
		return errors.New("attested migration intent targets another PCR0")
	case intent.BucketName != s.migrationIntentBucketName:
		return errors.New("attested migration intent names another bucket")
	case !bytes.Equal(intent.FinalisedSnapshotRoot, root):
		return errors.New("attested migration intent finalises another snapshot")
	}
	return nil
}

// Both receipts attest the root of this canonical snapshot encoding.
type snapshotV1 struct {
	Schema               string `cbor:"schema"`
	Namespace            string `cbor:"namespace"`
	AppName              string `cbor:"app_name"`
	Lock                 string `cbor:"lock"`
	Bucket               string `cbor:"bucket"`
	OwnerPCR0            string `cbor:"owner_pcr0"`
	KMSKeyID             string `cbor:"kms_key_id"`
	MasterSeedCiphertext []byte `cbor:"master_seed_ciphertext"`
	TLSKeyCiphertext     []byte `cbor:"tls_key_ciphertext"`
	PredecessorPCR0      string `cbor:"predecessor_pcr0"`
	PredecessorKMSKeyID  string `cbor:"predecessor_kms_key_id"`
}

// Receipts wrap the snapshot so adding them does not change its root.
type snapshotObjectV1 struct {
	Schema                string `json:"schema"`
	Snapshot              []byte `json:"snapshot"`
	TransitionAttestation string `json:"transition_attestation"`
	OriginAttestation     string `json:"origin_attestation"`
}

func (s Snapshot) marshalObject(cfg *Config, originReceipt string) ([]byte, error) {
	raw, err := s.encode(cfg)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(snapshotObjectV1{
		Schema:                snapshotObjectSchemaV1,
		Snapshot:              raw,
		TransitionAttestation: s.transitionReceipt,
		OriginAttestation:     originReceipt,
	})
	if err != nil {
		return nil, fmt.Errorf("encode snapshot object: %w", err)
	}
	return body, nil
}

// readSnapshot returns the earliest verified version, or nil only for an absent
// key. Object Lock protects versions; newer writes and delete markers can hide
// them. Invalid or unreadable state must not be mistaken for a fresh genesis,
// and a version that cannot be read fails the scan when it is no newer than the
// one adopted: skipping it would let a later version stand in for the earliest.
// A newer unreadable version is ignored, so junk cannot block a boot.
func readSnapshot(
	ctx context.Context, cfg *Config, s3api S3API, nsm NSM, bucket, pcr0 string,
) (*Snapshot, error) {
	key := snapshotObjectKey(pcr0)
	var earliest *Snapshot
	var earliestAt time.Time
	// The oldest version that could not be read, and why. One newer than the
	// snapshot adopted cannot displace it; one older might have been it.
	var unreadableAt time.Time
	var unreadableErr error
	ambiguous := false
	versions := 0
	err := forEachObjectVersion(ctx, s3api, bucket, key, errSnapshotStoreUnavailable,
		"list snapshots",
		func(versionKey, versionID string, lastModified *time.Time) (bool, error) {
			if versionKey != key || versionID == "" || lastModified == nil {
				return false, nil
			}
			versions++
			publishedAt := lastModified.UTC()
			body, ok, err := readLockedVersion(
				ctx, s3api, bucket, key, versionID, publishedAt,
				cfg.SnapshotRetention, cfg.IntentWriteTimeout,
				errSnapshotStoreUnavailable, "snapshot",
			)
			if err != nil {
				slog.Warn("ignoring unreadable snapshot",
					"key", key, "version", versionID, "error", err)
				switch {
				case unreadableAt.IsZero(), publishedAt.Before(unreadableAt):
					unreadableAt, unreadableErr = publishedAt, err
				}
				return false, nil
			}
			if !ok {
				return false, nil
			}
			snapshot, err := openSnapshot(cfg, nsm, bucket, strings.ToLower(pcr0), body)
			if err != nil {
				slog.Warn("ignoring invalid snapshot",
					"key", key, "version", versionID, "error", err)
				return false, nil
			}
			switch {
			case earliest == nil || publishedAt.Before(earliestAt):
				earliest, earliestAt, ambiguous = &snapshot, publishedAt, false
			case publishedAt.Equal(earliestAt) && !snapshot.sameState(*earliest):
				ambiguous = true
			}
			return false, nil
		})
	if err != nil {
		return nil, err
	}
	if earliest == nil && versions > 0 {
		return nil, fmt.Errorf("%w: %s has %d versions", errSnapshotUnverifiable, key, versions)
	}
	// A version at or before the one adopted may have been the earliest, and
	// adopting a later generation's state would let its reader be chosen for us.
	if earliest != nil && !unreadableAt.IsZero() && !unreadableAt.After(earliestAt) {
		return nil, unreadableErr
	}
	if ambiguous {
		return nil, fmt.Errorf(
			"%w: %s has different states published at %s", errSnapshotAmbiguous, key, earliestAt,
		)
	}
	return earliest, nil
}

func openSnapshot(cfg *Config, nsm NSM, bucket, pcr0 string, body []byte) (Snapshot, error) {
	snapshot, err := parseSnapshotObject(cfg, nsm, body)
	if err != nil {
		return Snapshot{}, err
	}
	if snapshot.ownerPCR0 != pcr0 {
		return Snapshot{}, fmt.Errorf("snapshot belongs to %s", prefix16(snapshot.ownerPCR0))
	}
	if snapshot.migrationIntentBucketName != bucket {
		return Snapshot{}, fmt.Errorf(
			"snapshot names bucket %q", snapshot.migrationIntentBucketName,
		)
	}
	return snapshot, nil
}

// parseSnapshotObject validates canonical encoding and the required receipts:
// origin for every snapshot, plus transition for a migrated generation.
func parseSnapshotObject(cfg *Config, nsm NSM, body []byte) (Snapshot, error) {
	var obj snapshotObjectV1
	if err := json.Unmarshal(body, &obj); err != nil {
		return Snapshot{}, fmt.Errorf("decode snapshot object: %w", err)
	}
	if canonical, err := json.Marshal(obj); err != nil || !bytes.Equal(canonical, body) {
		return Snapshot{}, errors.New("snapshot object is not canonical")
	}
	if obj.Schema != snapshotObjectSchemaV1 {
		return Snapshot{}, fmt.Errorf("unexpected snapshot object schema %q", obj.Schema)
	}
	snapshot, err := decodeSnapshot(cfg, obj.Snapshot)
	if err != nil {
		return Snapshot{}, err
	}
	snapshot.transitionReceipt = obj.TransitionAttestation

	root, err := snapshot.root(cfg)
	if err != nil {
		return Snapshot{}, err
	}
	if err := snapshot.verifyOriginReceipt(nsm, obj.OriginAttestation, root); err != nil {
		return Snapshot{}, fmt.Errorf("invalid state-origin receipt: %w", err)
	}
	if snapshot.predecessorPCR0 == "" {
		if snapshot.transitionReceipt != "" {
			return Snapshot{}, errors.New("genesis snapshot carries a transition receipt")
		}
		return snapshot, nil
	}
	if err := snapshot.verifyTransitionReceipt(nsm, root); err != nil {
		return Snapshot{}, fmt.Errorf("invalid transition receipt: %w", err)
	}
	return snapshot, nil
}

// Receipt bytes may differ for the same state root.
func (s Snapshot) sameState(other Snapshot) bool {
	s.transitionReceipt, other.transitionReceipt = "", ""
	return s == other
}

func snapshotObjectKey(pcr0 string) string {
	return snapshotObjectPrefix + strings.ToLower(pcr0)
}

func (s Snapshot) root(cfg *Config) ([]byte, error) {
	raw, err := s.encode(cfg)
	if err != nil {
		return nil, err
	}
	return migration.SnapshotRoot(raw), nil
}

func (s Snapshot) encode(cfg *Config) ([]byte, error) {
	if s.ownerPCR0 == "" {
		return nil, fmt.Errorf("snapshot has no owner PCR0")
	}
	seed, err := base64.StdEncoding.DecodeString(s.masterSeedCiphertext)
	if err != nil {
		return nil, fmt.Errorf("decode master seed ciphertext: %w", err)
	}
	tlsKey, err := base64.StdEncoding.DecodeString(s.tlsKeyCiphertext)
	if err != nil {
		return nil, fmt.Errorf("decode TLS key ciphertext: %w", err)
	}
	return encodeSnapshotDoc(snapshotV1{
		Schema:               snapshotSchemaV1,
		Namespace:            cfg.Namespace,
		AppName:              cfg.AppName,
		Lock:                 cfg.lockSegment(),
		Bucket:               s.migrationIntentBucketName,
		OwnerPCR0:            s.ownerPCR0,
		KMSKeyID:             s.kmsKeyID,
		MasterSeedCiphertext: seed,
		TLSKeyCiphertext:     tlsKey,
		PredecessorPCR0:      s.predecessorPCR0,
		PredecessorKMSKeyID:  s.predecessorKMSKeyID,
	})
}

func encodeSnapshotDoc(doc snapshotV1) ([]byte, error) {
	enc, err := cbor.CoreDetEncOptions().EncMode()
	if err != nil {
		return nil, fmt.Errorf("build canonical CBOR encoder: %w", err)
	}
	raw, err := enc.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("encode snapshot: %w", err)
	}
	return raw, nil
}

// decodeSnapshot accepts only the one canonical encoding of a complete snapshot
// for this deployment. Re-encoding catches unknown and duplicate fields.
func decodeSnapshot(cfg *Config, raw []byte) (Snapshot, error) {
	var doc snapshotV1
	if err := cbor.Unmarshal(raw, &doc); err != nil {
		return Snapshot{}, fmt.Errorf("decode snapshot: %w", err)
	}
	if canonical, err := encodeSnapshotDoc(doc); err != nil || !bytes.Equal(canonical, raw) {
		return Snapshot{}, errors.New("snapshot is not canonical CBOR")
	}
	switch {
	case doc.Schema != snapshotSchemaV1:
		return Snapshot{}, fmt.Errorf("unexpected snapshot schema %q", doc.Schema)
	case doc.Namespace != cfg.Namespace || doc.AppName != cfg.AppName ||
		doc.Lock != cfg.lockSegment():
		return Snapshot{}, errors.New("snapshot belongs to another deployment")
	case !isCanonicalPCR0(doc.OwnerPCR0):
		return Snapshot{}, errors.New("snapshot owner is not a canonical PCR0")
	case doc.KMSKeyID == "" || len(doc.MasterSeedCiphertext) == 0 || len(doc.TLSKeyCiphertext) == 0:
		return Snapshot{}, errors.New("snapshot is incomplete")
	case (doc.PredecessorPCR0 == "") != (doc.PredecessorKMSKeyID == ""):
		return Snapshot{}, errors.New("snapshot predecessor identity is incomplete")
	case doc.PredecessorPCR0 != "" &&
		(!isCanonicalPCR0(doc.PredecessorPCR0) || doc.PredecessorPCR0 == doc.OwnerPCR0):
		return Snapshot{}, errors.New("snapshot predecessor is invalid")
	}
	return Snapshot{
		kmsKeyID:                  doc.KMSKeyID,
		ownerPCR0:                 doc.OwnerPCR0,
		predecessorPCR0:           doc.PredecessorPCR0,
		predecessorKMSKeyID:       doc.PredecessorKMSKeyID,
		masterSeedCiphertext:      base64.StdEncoding.EncodeToString(doc.MasterSeedCiphertext),
		tlsKeyCiphertext:          base64.StdEncoding.EncodeToString(doc.TLSKeyCiphertext),
		migrationIntentBucketName: doc.Bucket,
	}, nil
}

// findGenesis follows predecessors through verified snapshots to the one that has none.
func findGenesis(
	ctx context.Context, cfg *Config, s3api S3API, nsm NSM, bucket string, current Snapshot,
) (Snapshot, error) {
	visited := map[string]bool{current.ownerPCR0: true}
	for current.predecessorPCR0 != "" {
		if current.predecessorKMSKeyID == "" {
			return Snapshot{}, fmt.Errorf("%s names no predecessor key",
				prefix16(current.ownerPCR0))
		}
		if visited[current.predecessorPCR0] {
			return Snapshot{}, fmt.Errorf("ancestor chain returns to %s",
				prefix16(current.predecessorPCR0))
		}
		visited[current.predecessorPCR0] = true

		predecessor, err := readSnapshot(ctx, cfg, s3api, nsm, bucket, current.predecessorPCR0)
		if err != nil {
			return Snapshot{}, err
		}
		if predecessor == nil {
			return Snapshot{}, fmt.Errorf("no snapshot for %s", prefix16(current.predecessorPCR0))
		}
		if predecessor.kmsKeyID != current.predecessorKMSKeyID {
			return Snapshot{}, fmt.Errorf("snapshot of %s has unexpected KMS key ID",
				prefix16(current.predecessorPCR0))
		}
		current = *predecessor
	}
	return current, nil
}
