package database

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"iter"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"

	"github.com/ArkLabsHQ/enclave/runtime"
)

const (
	checkpointPrefix = "database-checkpoint/"

	// lockAllowance is how much shorter a lock may be than the retention, for
	// upload delay and for skew between our clock and S3's.
	lockAllowance = 10 * time.Minute
)

var errCheckpointStore = errors.New("checkpoint store unavailable")

// s3CheckpointStore keeps checkpoints as objects nobody can delete or replace
// until their retention ends.
type s3CheckpointStore struct {
	s3        runtime.S3API
	bucket    string
	retention time.Duration
}

func (s *s3CheckpointStore) Publish(ctx context.Context, number uint64, sealed []byte) error {
	_, err := s.s3.PutObject(ctx, &s3.PutObjectInput{
		Bucket:                    aws.String(s.bucket),
		Key:                       aws.String(checkpointObjectKey(number)),
		Body:                      bytes.NewReader(sealed),
		IfNoneMatch:               aws.String("*"),
		ObjectLockMode:            s3types.ObjectLockModeCompliance,
		ObjectLockRetainUntilDate: aws.Time(time.Now().Add(s.retention)),
	})
	return err
}

// Read returns every locked version, since a delete marker lets a second writer
// through. It skips versions without a lock: the host can replace those.
func (s *s3CheckpointStore) Read(
	ctx context.Context, number uint64,
) ([]StoredCheckpoint, error) {
	var stored []StoredCheckpoint
	key := checkpointObjectKey(number)
	err := runtime.ForEachObjectVersion(ctx, s.s3, s.bucket, key, errCheckpointStore,
		"list checkpoint versions",
		func(versionKey, versionID string, lastModified *time.Time) (bool, error) {
			if versionKey != key {
				return false, nil
			}
			sealed, locked, err := runtime.ReadLockedVersion(
				ctx, s.s3, s.bucket, key, versionID, aws.ToTime(lastModified),
				s.retention, lockAllowance, errCheckpointStore, "checkpoint",
			)
			if err != nil {
				return false, err
			}
			if locked {
				stored = append(stored, StoredCheckpoint{
					Sealed: sealed, PublishedAt: aws.ToTime(lastModified),
				})
			}
			return false, nil
		})
	return stored, err
}

func (s *s3CheckpointStore) Numbers(ctx context.Context) iter.Seq2[uint64, error] {
	return func(yield func(uint64, error) bool) {
		previousKey := ""
		err := runtime.ForEachObjectVersion(ctx, s.s3, s.bucket, checkpointPrefix,
			errCheckpointStore, "list checkpoints",
			func(key, _ string, _ *time.Time) (bool, error) {
				if key == previousKey {
					return false, nil
				}
				previousKey = key
				number, ok := checkpointNumber(key)
				if !ok {
					return false, nil
				}
				return !yield(number, nil), nil
			})
		if err != nil {
			yield(0, err)
		}
	}
}

// checkpointObjectKey counts down, because S3 lists keys in ascending order and
// the newest checkpoint is wanted first.
func checkpointObjectKey(number uint64) string {
	return fmt.Sprintf("%s%020d", checkpointPrefix, ^number)
}

func checkpointNumber(key string) (uint64, bool) {
	countdown, err := strconv.ParseUint(strings.TrimPrefix(key, checkpointPrefix), 10, 64)
	if err != nil {
		return 0, false
	}
	return ^countdown, checkpointObjectKey(^countdown) == key
}
