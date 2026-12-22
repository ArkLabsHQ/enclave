package database

import (
	"bytes"
	"context"
	"errors"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	"github.com/stretchr/testify/require"

	"github.com/ArkLabsHQ/enclave/runtime"
)

func TestRead(t *testing.T) {
	const day = 24 * time.Hour
	locked := func(body string) objectVersion {
		return objectVersion{
			body: body, mode: s3types.ObjectLockRetentionModeCompliance, retention: day,
		}
	}
	unlocked := objectVersion{body: "unlocked"}
	governance := locked("governance")
	governance.mode = s3types.ObjectLockRetentionModeGovernance
	short := locked("short")
	short.retention = time.Hour
	unreadable := locked("unreadable")
	unreadable.unreadable = true

	for _, tc := range []struct {
		name     string
		versions []objectVersion
		want     readOutcome
	}{
		{"nothing stored", nil, readOutcome{}},
		{"one", []objectVersion{locked("a")}, readOutcome{bodies: []string{"a"}}},
		{
			"hidden by a delete marker",
			[]objectVersion{locked("a"), {deleteMarker: true}},
			readOutcome{bodies: []string{"a"}},
		},
		{
			"another writer after a delete marker",
			[]objectVersion{locked("a"), {deleteMarker: true}, locked("b")},
			readOutcome{bodies: []string{"b", "a"}},
		},
		{
			"versions the host could delete",
			[]objectVersion{unlocked, governance, short, locked("a")},
			readOutcome{bodies: []string{"a"}},
		},
		{"one unreadable", []objectVersion{locked("a"), unreadable}, readOutcome{failed: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bucket := &versionedBucket{versions: map[string][]objectVersion{
				checkpointObjectKey(7): tc.versions,
				checkpointObjectKey(8): {locked("another number")},
			}}
			store := s3CheckpointStore{s3: bucket, bucket: "locked", retention: day}
			stored, err := store.Read(t.Context(), 7)
			got := readOutcome{failed: err != nil}
			if err == nil {
				for _, storedCheckpoint := range stored {
					got.bodies = append(got.bodies, string(storedCheckpoint.Sealed))
				}
			}
			require.Equal(t, tc.want, got)
		})
	}
}

// TestPublishThenList checks what Publish stores, and that listing gives every
// number once, newest first, across several pages.
func TestPublishThenList(t *testing.T) {
	bucket := &versionedBucket{versions: map[string][]objectVersion{
		checkpointPrefix + "junk":                 {{body: "junk"}},
		checkpointPrefix + "00000000000000000012": {{body: "junk"}, {body: "junk"}},
		"snapshot/other":                          {{body: "junk"}},
	}}
	store := s3CheckpointStore{s3: bucket, bucket: "locked", retention: 24 * time.Hour}
	for _, number := range []uint64{1, 2, 9, 10, 11, 100} {
		sealed := []byte(strconv.FormatUint(number, 10))
		require.NoError(t, store.Publish(t.Context(), number, sealed))
		require.Error(t, store.Publish(t.Context(), number, []byte("second writer")))
		stored, err := store.Read(t.Context(), number)
		require.NoError(t, err)
		require.Equal(t,
			[]StoredCheckpoint{{Sealed: sealed, PublishedAt: publishedAt}}, stored)
	}
	var numbers []uint64
	for number, err := range store.Numbers(t.Context()) {
		require.NoError(t, err)
		numbers = append(numbers, number)
	}
	// The host's own object claims the highest number; Read then finds no lock.
	require.Equal(t, []uint64{^uint64(12), 100, 11, 10, 9, 2, 1}, numbers)
}

func TestNumbersReportsAnUnreachableStore(t *testing.T) {
	store := s3CheckpointStore{s3: &versionedBucket{unreachable: true}}
	var failures []error
	for _, err := range store.Numbers(t.Context()) {
		failures = append(failures, err)
	}
	require.Len(t, failures, 1)
	require.ErrorIs(t, failures[0], errCheckpointStore)
}

type readOutcome struct {
	bodies []string
	failed bool
}

type objectVersion struct {
	body         string
	mode         s3types.ObjectLockRetentionMode
	retention    time.Duration
	unreadable   bool
	deleteMarker bool
}

// versionedBucket is the part of S3 the store uses, listing two keys a page.
type versionedBucket struct {
	runtime.S3API
	versions    map[string][]objectVersion // oldest first
	unreachable bool
}

func (b *versionedBucket) PutObject(
	_ context.Context, in *s3.PutObjectInput, _ ...func(*s3.Options),
) (*s3.PutObjectOutput, error) {
	stored := b.versions[*in.Key]
	if aws.ToString(in.IfNoneMatch) == "*" && len(stored) > 0 &&
		!stored[len(stored)-1].deleteMarker {
		return nil, &smithy.GenericAPIError{Code: "PreconditionFailed"}
	}
	body, err := io.ReadAll(in.Body)
	if err != nil {
		return nil, err
	}
	b.versions[*in.Key] = append(stored, objectVersion{
		body:      string(body),
		mode:      s3types.ObjectLockRetentionMode(in.ObjectLockMode),
		retention: in.ObjectLockRetainUntilDate.Sub(publishedAt),
	})
	return &s3.PutObjectOutput{}, nil
}

func (b *versionedBucket) ListObjectVersions(
	_ context.Context, in *s3.ListObjectVersionsInput, _ ...func(*s3.Options),
) (*s3.ListObjectVersionsOutput, error) {
	if b.unreachable {
		return nil, errors.New("unreachable")
	}
	out := &s3.ListObjectVersionsOutput{IsTruncated: aws.Bool(false)}
	keysListed := 0
	for _, key := range slices.Sorted(maps.Keys(b.versions)) {
		if !strings.HasPrefix(key, *in.Prefix) || key <= aws.ToString(in.KeyMarker) {
			continue
		}
		if keysListed == 2 {
			out.IsTruncated = aws.Bool(true)
			break
		}
		keysListed++
		out.NextKeyMarker = aws.String(key)
		for index, version := range slices.Backward(b.versions[key]) {
			if version.deleteMarker {
				continue
			}
			out.Versions = append(out.Versions, s3types.ObjectVersion{
				Key:          aws.String(key),
				VersionId:    aws.String(strconv.Itoa(index)),
				LastModified: aws.Time(publishedAt),
			})
		}
	}
	return out, nil
}

func (b *versionedBucket) GetObjectRetention(
	_ context.Context, in *s3.GetObjectRetentionInput, _ ...func(*s3.Options),
) (*s3.GetObjectRetentionOutput, error) {
	version := b.version(*in.Key, *in.VersionId)
	if version.mode == "" {
		return nil, &smithy.GenericAPIError{Code: "NoSuchObjectLockConfiguration"}
	}
	return &s3.GetObjectRetentionOutput{Retention: &s3types.ObjectLockRetention{
		Mode: version.mode, RetainUntilDate: aws.Time(publishedAt.Add(version.retention)),
	}}, nil
}

func (b *versionedBucket) GetObject(
	_ context.Context, in *s3.GetObjectInput, _ ...func(*s3.Options),
) (*s3.GetObjectOutput, error) {
	version := b.version(*in.Key, *in.VersionId)
	if version.unreadable {
		return nil, &smithy.GenericAPIError{Code: "AccessDenied"}
	}
	return &s3.GetObjectOutput{
		Body: io.NopCloser(bytes.NewReader([]byte(version.body))),
	}, nil
}

func (b *versionedBucket) version(key, versionID string) objectVersion {
	index, _ := strconv.Atoi(versionID)
	return b.versions[key][index]
}

var publishedAt = time.Now()
