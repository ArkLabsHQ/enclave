package runtime

// Shared runtime helpers.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/hf/nsm"
)

// maxUntrustedBodyBytes caps every small object the runtime buffers from the
// host's S3 and IMDS: a certificate bundle, a lease document, an instance ID.
// Each is a few hundred bytes to a few kilobytes, so this leaves ample room.
const maxUntrustedBodyBytes = 64 << 10

func verifyAttestationUserData(
	nsm NSM,
	attestDocB64 string,
	expectedPCRs map[uint]string,
	expectedUserData []byte,
) error {
	result, err := nsm.VerifyAttestationDocument(attestDocB64, expectedPCRs)
	if err != nil {
		return err
	}
	if !bytes.Equal(result.Document.UserData, expectedUserData) {
		return fmt.Errorf("attested user data does not match expected user data")
	}
	return nil
}

// generateRuntimeToken returns a 32-byte hex bearer token.
func generateRuntimeToken() (string, error) {
	b := make([]byte, 32)
	if _, err := secureRandom(b); err != nil {
		return "", fmt.Errorf("secure random: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// secureRandom uses NSM RNG when available, else crypto/rand.
func secureRandom(b []byte) (int, error) {
	session, err := nsm.OpenDefaultSession()
	if err != nil {
		return rand.Read(b)
	}
	defer func() { _ = session.Close() }()
	return session.Read(b)
}

// prefix16 truncates a string to at most 16 characters for less noisy log fields.
func prefix16(s string) string {
	return s[:min(16, len(s))]
}

// ForEachObjectVersion pages a versioned listing
func ForEachObjectVersion(
	ctx context.Context,
	s3api S3API,
	bucket, prefix string,
	storeErr error,
	what string,
	visit func(key, versionID string, lastModified *time.Time) (stop bool, err error),
) error {
	var keyMarker, versionMarker *string
	for {
		out, err := s3api.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{
			Bucket:          aws.String(bucket),
			Prefix:          aws.String(prefix),
			KeyMarker:       keyMarker,
			VersionIdMarker: versionMarker,
		})
		if err != nil {
			return fmt.Errorf("%w: %s: %w", storeErr, what, err)
		}
		for _, version := range out.Versions {
			stop, err := visit(
				aws.ToString(version.Key),
				aws.ToString(version.VersionId),
				version.LastModified,
			)
			if err != nil {
				return err
			}
			if stop {
				return nil
			}
		}
		if !aws.ToBool(out.IsTruncated) {
			return nil
		}
		if out.NextKeyMarker == nil && out.NextVersionIdMarker == nil {
			return fmt.Errorf(
				"%w: %s: truncated response missing markers",
				storeErr,
				what,
			)
		}
		keyMarker, versionMarker = out.NextKeyMarker, out.NextVersionIdMarker
	}
}

// ReadLockedVersion returns one exact version's body if it is a single-part
// upload retained under compliance mode for the configured period. A version
// S3 answers for and that falls short reports false and is logged as what; a
// failed read, or a lock S3 will not disclose, is an error wrapping storeErr.
func ReadLockedVersion(
	ctx context.Context,
	s3api S3API,
	bucket, key, versionID string,
	publishedAt time.Time,
	retention, writeBudget time.Duration,
	storeErr error,
	what string,
) ([]byte, bool, error) {
	lock, locked, err := readObjectRetention(ctx, s3api, bucket, key, versionID, storeErr, what)
	if err != nil {
		return nil, false, err
	}
	if !locked {
		slog.Warn("ignoring "+what+" that carries no Object Lock",
			"key", key, "version", versionID)
		return nil, false, nil
	}
	if !compliesWithObjectLock(what, key, versionID, publishedAt, lock, retention, writeBudget) {
		return nil, false, nil
	}
	out, err := s3api.GetObject(ctx, &s3.GetObjectInput{
		Bucket:     aws.String(bucket),
		Key:        aws.String(key),
		VersionId:  aws.String(versionID),
		PartNumber: aws.Int32(1), // Exposes res.PartsCount if object was a multipart upload
	})
	if err != nil {
		return nil, false, fmt.Errorf(
			"%w: get %s %q version %q: %w", storeErr, what, key, versionID, err,
		)
	}
	defer func() { _ = out.Body.Close() }()
	// Multipart LastModified dates from upload initiation, so a host could
	// replay a record into an old upload to backdate it.
	if out.PartsCount != nil {
		slog.Warn("ignoring multipart "+what, "key", key, "version", versionID)
		return nil, false, nil
	}
	body, err := io.ReadAll(out.Body)
	if err != nil {
		return nil, false, fmt.Errorf(
			"%w: read %s %q version %q: %w", storeErr, what, key, versionID, err,
		)
	}
	return body, true, nil
}

// compliesWithObjectLock accepts only compliance mode, retained for retention
// after publishedAt less writeBudget, the allowance for upload delay and for skew
// between the writer's clock and S3's LastModified.
func compliesWithObjectLock(
	what, key, versionID string,
	publishedAt time.Time,
	lock s3types.ObjectLockRetention,
	retention, writeBudget time.Duration,
) bool {
	if lock.Mode != s3types.ObjectLockRetentionModeCompliance {
		slog.Warn("ignoring "+what+" that is not retained under compliance mode",
			"key", key, "version", versionID, "mode", string(lock.Mode))
		return false
	}

	retainUntil := aws.ToTime(lock.RetainUntilDate)
	minimum := retention - writeBudget
	if retainUntil.IsZero() || retainUntil.Before(publishedAt.Add(minimum)) {
		slog.Warn("ignoring "+what+" retained for less than the configured period",
			"key", key, "version", versionID,
			"retained_for", retainUntil.Sub(publishedAt), "minimum", minimum)
		return false
	}
	return true
}

// readObjectRetention asks S3 for one version's retention. GetObject serves the
// object with its lock fields simply absent when the reader lacks
// s3:GetObjectRetention, so the retention is asked for on its own: only S3's
// answer for an unlocked version reports false, and a refusal is an error.
func readObjectRetention(
	ctx context.Context,
	s3api S3API,
	bucket, key, versionID string,
	storeErr error,
	what string,
) (s3types.ObjectLockRetention, bool, error) {
	none := s3types.ObjectLockRetention{}
	out, err := s3api.GetObjectRetention(ctx, &s3.GetObjectRetentionInput{
		Bucket:    aws.String(bucket),
		Key:       aws.String(key),
		VersionId: aws.String(versionID),
	})
	// S3's answer for an unlocked version; a refusal falls through as an error.
	if s3ErrorCode(err) == "NoSuchObjectLockConfiguration" {
		return none, false, nil
	}
	if err != nil {
		return none, false, fmt.Errorf(
			"%w: get retention of %s %q version %q: %w", storeErr, what, key, versionID, err,
		)
	}
	if out.Retention == nil {
		return none, false, nil
	}
	return *out.Retention, true, nil
}

// readBoundedBody buffers a body the host serves, refusing one too long rather
// than truncating it: nothing has authenticated these bytes yet, so an oversized
// object must not be allowed to exhaust the enclave's memory first.
func readBoundedBody(r io.Reader) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r, maxUntrustedBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxUntrustedBodyBytes {
		return nil, fmt.Errorf("body exceeds %d bytes", maxUntrustedBodyBytes)
	}
	return body, nil
}
