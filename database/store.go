package database

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"iter"
	"os"
	"path/filepath"
	"slices"
	"strconv"
)

// CheckpointStore keeps checkpoints where the host cannot alter or delete them.
type CheckpointStore interface {
	// Publish stores a checkpoint under a number no other writer can then take.
	Publish(ctx context.Context, number uint64, sealed []byte) error
	// Read returns everything stored under number, forgeries included. It fails
	// if any of it cannot be read.
	Read(ctx context.Context, number uint64) ([][]byte, error)
	// Numbers lists the stored checkpoint numbers, newest first.
	Numbers(ctx context.Context) iter.Seq2[uint64, error]
}

// DirectoryStore is a CheckpointStore for local runs: one file per checkpoint.
// It stands in for S3 and protects nothing by itself.
type DirectoryStore struct {
	path string
}

func (s *DirectoryStore) Publish(_ context.Context, number uint64, sealed []byte) error {
	unpublished, err := os.CreateTemp(s.path, "unpublished-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(unpublished.Name()) }()
	_, writeErr := unpublished.Write(sealed)
	if err := errors.Join(writeErr, unpublished.Sync(), unpublished.Close()); err != nil {
		return err
	}
	// Link fails if the number is taken, so only one writer can publish it.
	if err := os.Link(unpublished.Name(), s.checkpointPath(number)); err != nil {
		return err
	}
	return syncDirectory(s.path)
}

func (s *DirectoryStore) Read(_ context.Context, number uint64) ([][]byte, error) {
	sealed, err := os.ReadFile(s.checkpointPath(number))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return [][]byte{sealed}, nil
}

func (s *DirectoryStore) Numbers(context.Context) iter.Seq2[uint64, error] {
	return func(yield func(uint64, error) bool) {
		files, err := os.ReadDir(s.path) // sorted, and every name has 20 digits
		if err != nil {
			yield(0, err)
			return
		}
		for _, file := range slices.Backward(files) {
			number, err := strconv.ParseUint(file.Name(), 10, 64)
			if err != nil {
				continue
			}
			if !yield(number, nil) {
				return
			}
		}
	}
}

func (s *DirectoryStore) checkpointPath(number uint64) string {
	return filepath.Join(s.path, fmt.Sprintf("%020d", number))
}

// NewDirectoryStore returns a store of checkpoints in an existing directory.
func NewDirectoryStore(path string) *DirectoryStore {
	return &DirectoryStore{path: path}
}

func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(directory.Sync(), directory.Close())
}
