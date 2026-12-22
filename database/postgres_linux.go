package database

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	goruntime "runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/ArkLabsHQ/enclave/runtime"
)

const (
	// DatabaseSecret is derived from the master seed, so an upgrade inherits it.
	DatabaseSecret = "DatabaseKey"

	DiskPath    = "/dev/vda"
	nbdPath     = "/dev/nbd0"
	nbdSizePath = "/sys/block/nbd0/size"
	mountPath   = "/data"
	clusterPath = mountPath + "/cluster"
	socketPath  = "/run/postgresql"
	// configPath is in the measured image. Its settings replace the cluster's own.
	configPath = "/etc/postgresql/postgresql.conf"

	ext4BlockSize        = 4096
	commitLogSegmentSize = 64 << 20
	tagCacheSize         = 64 << 20
	nbdConnections       = 4

	// postgresID is the user and group PostgreSQL runs as; it refuses to run as root.
	postgresID = 70
	// AsPostgresCommand starts this program again to become that user.
	AsPostgresCommand = "as-postgres"

	shutdownTimeout = time.Minute
	pollInterval    = 50 * time.Millisecond
)

// clusterCreated fills the volume's last block once the file system and the
// PostgreSQL cluster are complete. ext4 ends before that block.
var clusterCreated = bytes.Repeat([]byte("cluster created\n"), blockSize/16)

// databaseSettings come from the measured image only.
type databaseSettings struct {
	checkpointInterval time.Duration
	maxUnprotectedAge  time.Duration
	// checkpointRetention must exceed the longest time the database is ever off:
	// the host can roll it back once its last checkpoints can be deleted.
	checkpointRetention time.Duration
}

// clusterSteps are the parts of creating and mounting a cluster that need root.
type clusterSteps struct {
	makeFileSystem func() error
	mount          func() error
	createCluster  func() error
	syncFiles      func() error
}

// runningDatabase is PostgreSQL on its authenticated volume.
type runningDatabase struct {
	volume     *Volume
	postmaster *exec.Cmd
	exited     chan struct{}
	clients    net.Listener

	detach   context.CancelFunc
	detached chan error
}

// Wait returns once PostgreSQL has stopped. It stops PostgreSQL itself when the
// volume fails, or a superseded one would go on answering from its cache.
func (d *runningDatabase) Wait() error {
	volumeFailed := make(chan error, 1)
	go func() { volumeFailed <- d.volume.Wait() }()
	select {
	case <-d.exited:
		return fmt.Errorf("PostgreSQL stopped: %s", d.postmaster.ProcessState)
	case err := <-volumeFailed:
		_ = d.postmaster.Process.Signal(syscall.SIGQUIT)
		<-d.exited
		return fmt.Errorf("the volume stopped: %w", err)
	}
}

// Stop shuts PostgreSQL down and closes the volume with a final checkpoint.
func (d *runningDatabase) Stop() error {
	_ = d.clients.Close()
	ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	// At the deadline, fail the volume: each step below may wait on its flushes.
	context.AfterFunc(ctx, func() { d.volume.fail(ErrClosed) })
	defer cancel()
	_ = d.postmaster.Process.Signal(syscall.SIGINT)
	select {
	case <-d.exited:
	case <-ctx.Done():
		_ = d.postmaster.Process.Signal(syscall.SIGQUIT)
		<-d.exited
	}
	unmountErr := unix.Unmount(mountPath, 0)
	d.detach()
	return errors.Join(unmountErr, <-d.detached, d.volume.Close(ctx))
}

func (d *runningDatabase) startPostgres(ctx context.Context) error {
	if err := makePostgresDirectory(socketPath); err != nil {
		return err
	}
	d.postmaster = asPostgres("postgres", "-D", clusterPath, "-c", "config_file="+configPath)
	if err := d.postmaster.Start(); err != nil {
		return err
	}
	go func() {
		_ = d.postmaster.Wait() // ProcessState has the reason
		close(d.exited)
	}()
	for exec.Command("pg_isready", "-q", "-h", socketPath, "-U", "postgres").Run() != nil {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-d.exited:
			return fmt.Errorf("PostgreSQL did not start: %s", d.postmaster.ProcessState)
		case <-time.After(time.Second): // each attempt leaves a line in its log
		}
	}
	return nil
}

// programLog writes each line of a program's output to the log.
type programLog struct {
	program    string
	incomplete []byte
}

func (l *programLog) Write(output []byte) (int, error) {
	l.incomplete = append(l.incomplete, output...)
	for {
		line, rest, found := bytes.Cut(l.incomplete, []byte("\n"))
		if !found {
			return len(output), nil
		}
		slog.Info(string(line), "program", l.program)
		l.incomplete = rest
	}
}

func LoadSettings() (databaseSettings, error) {
	var settings databaseSettings
	for _, setting := range []struct {
		variable string
		fallback time.Duration
		value    *time.Duration
	}{
		{"DATABASE_CHECKPOINT_INTERVAL", 30 * time.Second, &settings.checkpointInterval},
		{"DATABASE_MAX_UNPROTECTED_AGE", time.Minute, &settings.maxUnprotectedAge},
		{"DATABASE_CHECKPOINT_RETENTION", 365 * 24 * time.Hour, &settings.checkpointRetention},
	} {
		*setting.value = setting.fallback
		text, ok := os.LookupEnv(setting.variable)
		if !ok {
			continue
		}
		value, err := time.ParseDuration(text)
		if err != nil {
			return databaseSettings{}, fmt.Errorf("%s: %w", setting.variable, err)
		}
		*setting.value = value
	}
	if settings.checkpointRetention <= lockAllowance {
		return databaseSettings{}, fmt.Errorf(
			"DATABASE_CHECKPOINT_RETENTION must exceed %s", lockAllowance)
	}
	return settings, nil
}

// StartDatabase opens the volume, creating it on the first boot, and returns
// once PostgreSQL accepts the owner's connections.
func StartDatabase(
	ctx context.Context, settings databaseSettings, state runtime.EstablishedState,
) (*runningDatabase, error) {
	key, err := volumeKey(state.Secrets.Static)
	if err != nil {
		return nil, err
	}
	disk, err := OpenDisk(DiskPath)
	if err != nil {
		return nil, err
	}
	store := &s3CheckpointStore{
		s3: state.S3, bucket: state.LockedBucket, retention: settings.checkpointRetention,
	}
	options := Options{
		Key:                key,
		DatabaseID:         sha256.Sum256([]byte(DatabaseSecret)),
		CheckpointInterval: settings.checkpointInterval,
		MaxUnprotectedAge:  settings.maxUnprotectedAge,
		TagCacheSize:       tagCacheSize,
	}
	// Only a store without any checkpoint is formatted. Open refuses one that
	// holds nothing but forgeries.
	err = Format(ctx, store, options, firstCheckpoint(disk.Size()))
	switch {
	case err == nil:
		slog.Info("created a new volume")
	case !errors.Is(err, ErrFormatted):
		return nil, fmt.Errorf("create the volume: %w", err)
	}
	volume, err := Open(ctx, disk, store, options)
	if err != nil {
		return nil, fmt.Errorf("open the volume: %w", err)
	}

	attached, detach := context.WithCancel(context.Background())
	started := &runningDatabase{
		volume: volume, exited: make(chan struct{}), detach: detach, detached: make(chan error, 1),
	}
	go func() {
		started.detached <- ServeNBD(attached, nbdPath, volume, nbdConnections)
	}()
	if err := waitForNBD(ctx); err != nil {
		return nil, err
	}
	if err := mountCluster(volume, hostSteps(volume.Size())); err != nil {
		return nil, err
	}
	if err := started.startPostgres(ctx); err != nil {
		return started, err
	}
	started.clients, err = listenForClients(state.PeerIdentity, volume)
	return started, err
}

func volumeKey(secrets []runtime.StaticSecret) ([]byte, error) {
	index := slices.IndexFunc(secrets, func(secret runtime.StaticSecret) bool {
		return secret.Name == DatabaseSecret
	})
	if index < 0 {
		return nil, fmt.Errorf("the runtime has no secret named %s", DatabaseSecret)
	}
	return hex.DecodeString(secrets[index].Plaintext)
}

// firstCheckpoint gives the volume four fifths of the slots. The rest takes what
// is overwritten until a checkpoint is confirmed.
func firstCheckpoint(diskSize int64) Checkpoint {
	slots := uint64(max(0, diskSize-2*commitLogSegmentSize)) / blockSize
	return Checkpoint{
		BlockCount: slots / 5 * 4,
		SlotCount:  slots,
		CommitLog:  CommitLog{SegmentSize: commitLogSegmentSize},
	}
}

// mountCluster mounts the file system, creating it and the cluster first unless
// an earlier boot finished that. An attempt that was cut short starts over.
func mountCluster(volume BlockDevice, steps clusterSteps) error {
	lastBlock := volume.Size() - blockSize
	marker := make([]byte, blockSize)
	if _, err := volume.ReadAt(marker, lastBlock); err != nil {
		return fmt.Errorf("read the cluster marker: %w", err)
	}
	if bytes.Equal(marker, clusterCreated) {
		return steps.mount()
	}
	if !bytes.Equal(marker, make([]byte, blockSize)) {
		return errors.New("the volume's last block is not a cluster marker")
	}

	slog.Info("creating the PostgreSQL cluster")
	for _, step := range []func() error{
		steps.makeFileSystem, steps.mount, steps.createCluster, steps.syncFiles,
	} {
		if err := step(); err != nil {
			return fmt.Errorf("create the cluster: %w", err)
		}
	}
	if _, err := volume.WriteAt(clusterCreated, lastBlock); err != nil {
		return fmt.Errorf("write the cluster marker: %w", err)
	}
	return volume.Flush()
}

func hostSteps(volumeSize int64) clusterSteps {
	fileSystemBlocks := strconv.FormatInt((volumeSize-blockSize)/ext4BlockSize, 10)
	return clusterSteps{
		makeFileSystem: func() error {
			return logged("mkfs.ext4", exec.Command("mkfs.ext4", "-q", "-F",
				"-b", strconv.Itoa(ext4BlockSize), nbdPath, fileSystemBlocks)).Run()
		},
		mount: func() error {
			if err := os.MkdirAll(mountPath, 0o755); err != nil {
				return err
			}
			return unix.Mount(nbdPath, mountPath, "ext4", unix.MS_NOATIME, "")
		},
		createCluster: func() error {
			if err := makePostgresDirectory(clusterPath); err != nil {
				return err
			}
			return asPostgres("initdb", "-D", clusterPath, "-U", "postgres",
				"--no-locale", "--encoding=UTF8").Run()
		},
		syncFiles: func() error {
			mounted, err := os.Open(mountPath)
			if err != nil {
				return err
			}
			return errors.Join(unix.Syncfs(int(mounted.Fd())), mounted.Close())
		},
	}
}

func makePostgresDirectory(path string) error {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return err
	}
	return os.Chown(path, postgresID, postgresID)
}

// waitForNBD returns once the kernel knows the volume's size.
func waitForNBD(ctx context.Context) error {
	for {
		sectors, err := os.ReadFile(nbdSizePath)
		if err != nil {
			return err
		}
		if strings.TrimSpace(string(sectors)) != "0" {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(pollInterval):
		}
	}
}

func asPostgres(program string, args ...string) *exec.Cmd {
	return logged(program, exec.Command("/proc/self/exe",
		append([]string{AsPostgresCommand, program}, args...)...))
}

// BecomePostgres replaces this process with a program run as the postgres user.
func BecomePostgres(command []string) error {
	goruntime.LockOSThread()
	// Only the process serving the volume may skip writeback; see ServeNBD.
	if err := unix.Prctl(unix.PR_SET_IO_FLUSHER, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("stop being an I/O flusher: %w", err)
	}
	if err := errors.Join(
		syscall.Setgroups(nil), syscall.Setgid(postgresID), syscall.Setuid(postgresID),
	); err != nil {
		return fmt.Errorf("become the postgres user: %w", err)
	}
	path, err := exec.LookPath(command[0])
	if err != nil {
		return err
	}
	return syscall.Exec(path, command, os.Environ())
}

// logged sends a program's output to the runtime's log, since a confidential
// sandbox has no console.
func logged(program string, command *exec.Cmd) *exec.Cmd {
	output := &programLog{program: program}
	command.Stdout, command.Stderr = output, output
	return command
}
