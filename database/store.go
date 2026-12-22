package database

import (
	"context"
	"iter"
	"time"
)

// CheckpointStore keeps checkpoints where the host cannot alter or delete them.
type CheckpointStore interface {
	// Publish stores a checkpoint under a number no other writer can then take.
	Publish(ctx context.Context, number uint64, sealed []byte) error
	// Read returns everything stored under number, forgeries included. It fails
	// if any of it cannot be read.
	Read(ctx context.Context, number uint64) ([]StoredCheckpoint, error)
	// Numbers lists the stored checkpoint numbers, newest first.
	Numbers(ctx context.Context) iter.Seq2[uint64, error]
}

// StoredCheckpoint is one thing a store holds under a number.
type StoredCheckpoint struct {
	Sealed []byte
	// PublishedAt is when the store received it, by the store's own clock.
	PublishedAt time.Time
}
