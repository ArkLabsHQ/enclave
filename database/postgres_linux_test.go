package database

import (
	"errors"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
)

var errInterrupted = errors.New("interrupted")

// TestInterruptedFirstBoot stops the first boot before each step, then boots
// again twice: creation starts over, and never runs again once it is complete.
func TestInterruptedFirstBoot(t *testing.T) {
	steps := []string{"mkfs", "mount", "initdb", "sync", "marker", "flush"}
	for _, interrupted := range steps {
		t.Run(interrupted, func(t *testing.T) {
			boot := &recordedBoot{blockDevice: make([]byte, 4*blockSize)}
			boot.interruptedAt = interrupted
			require.ErrorIs(t, mountCluster(boot, boot.steps()), errInterrupted)
			// A power cut loses the marker unless it was flushed.
			require.NotContains(t, boot.completed, "flush")
			boot.blockDevice = make([]byte, 4*blockSize)

			boot.interruptedAt, boot.completed = "", nil
			require.NoError(t, mountCluster(boot, boot.steps()))
			require.Equal(t, steps, boot.completed)

			boot.completed = nil
			require.NoError(t, mountCluster(boot, boot.steps()))
			require.Equal(t, []string{"mount"}, boot.completed)
		})
	}
}

func TestUnknownMarkerIsNotOverwritten(t *testing.T) {
	boot := &recordedBoot{blockDevice: slices.Repeat([]byte{1}, 4*blockSize)}
	require.Error(t, mountCluster(boot, boot.steps()))
	require.Empty(t, boot.completed)
}

// recordedBoot is a volume and the steps run on it.
type recordedBoot struct {
	blockDevice   []byte
	interruptedAt string
	completed     []string
}

func (b *recordedBoot) Size() int64 { return int64(len(b.blockDevice)) }

func (b *recordedBoot) ReadAt(p []byte, offset int64) (int, error) {
	return copy(p, b.blockDevice[offset:]), nil
}

func (b *recordedBoot) WriteAt(p []byte, offset int64) (int, error) {
	if err := b.step("marker")(); err != nil {
		return 0, err
	}
	return copy(b.blockDevice[offset:], p), nil
}

func (b *recordedBoot) Flush() error { return b.step("flush")() }

func (b *recordedBoot) step(name string) func() error {
	return func() error {
		if name == b.interruptedAt {
			return errInterrupted
		}
		b.completed = append(b.completed, name)
		return nil
	}
}

func (b *recordedBoot) steps() clusterSteps {
	return clusterSteps{
		makeFileSystem: b.step("mkfs"),
		mount:          b.step("mount"),
		createCluster:  b.step("initdb"),
		syncFiles:      b.step("sync"),
	}
}
