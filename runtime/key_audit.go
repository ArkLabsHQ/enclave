package runtime

import (
	"context"
	"errors"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	kmscmd "github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"

	"github.com/ArkLabsHQ/enclave/internal/migration"
)

// keyAuditCacheEntries caps how many keys' readings are kept.
const keyAuditCacheEntries = 1024

// keyAuditor reads the KMS key states that /enclave/v1/migration and /enclave/v1/info
// report, reusing each reading until it expires.
type keyAuditor struct {
	kms      KMSAPI
	readings *ttlCache[migration.KMSKeyStatus]
}

// audit reads keyID's state, or reuses an unexpired reading.
func (a *keyAuditor) audit(ctx context.Context, keyID string) migration.KMSKeyStatus {
	audit, err := a.readings.get(ctx, keyID,
		func(ctx context.Context) (migration.KMSKeyStatus, bool, error) {
			return migration.KMSKeyStatus{
				ID:        keyID,
				State:     a.describeKeyState(ctx, keyID),
				CheckedAt: time.Now().UTC(),
			}, true, nil
		})
	if err != nil {
		// The caller stopped waiting before the reading arrived.
		return migration.KMSKeyStatus{
			ID:        keyID,
			State:     keyStateUnknown,
			CheckedAt: time.Now().UTC(),
		}
	}
	return audit
}

// describeKeyState reports whether keyID exists, is pending deletion, or is gone.
func (a *keyAuditor) describeKeyState(ctx context.Context, keyID string) string {
	if keyID == "" {
		return keyStateUnknown
	}
	ctx, cancel := context.WithTimeout(ctx, keyStateProbeTimeout)
	defer cancel()

	out, err := a.kms.DescribeKey(ctx, &kmscmd.DescribeKeyInput{KeyId: aws.String(keyID)})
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

func newKeyAuditor(kms KMSAPI, ttl time.Duration) *keyAuditor {
	return &keyAuditor{
		kms:      kms,
		readings: newTTLCache[migration.KMSKeyStatus](ttl, keyAuditCacheEntries),
	}
}
