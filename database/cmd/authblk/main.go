// Command authblk attaches an authenticated volume as a Linux block device.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ArkLabsHQ/enclave/database"
)

const (
	usage = "usage: authblk format|serve|scrub|passthrough [flags]"

	mebibyte  = 1 << 20
	blockSize = 8192

	// closeTimeout bounds the final commit and checkpoint.
	closeTimeout = 30 * time.Second
)

// settings holds every command's flags.
type settings struct {
	disk        string
	checkpoints string
	keyFile     string
	database    string

	volumeMiB uint64
	logMiB    uint64

	device      string
	connections int
	tagCacheMiB int
	options     database.Options
}

// report is what serve and scrub print as JSON.
type report struct {
	database.Stats
	PeakMemoryBytes int64  `json:"peak_memory_bytes"`
	BlocksVerified  uint64 `json:"blocks_verified,omitempty"`
	ScrubNanos      int64  `json:"scrub_ns,omitempty"`
}

// passthroughDevice serves a disk as it is, to measure the cost of NBD alone.
type passthroughDevice struct {
	*database.DiskFile
}

func (d passthroughDevice) Flush() error { return d.Sync() }

func main() {
	if err := run(os.Args[1:]); err != nil {
		slog.Error("authblk failed", "error", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	s, err := parseSettings(args[0], args[1:])
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	disk, err := database.OpenDisk(s.disk)
	if err != nil {
		return err
	}
	defer func() { _ = disk.Close() }()
	switch args[0] {
	case "format":
		return format(ctx, s, disk)
	case "serve":
		return serve(ctx, s, disk)
	case "scrub":
		return scrub(ctx, s, disk)
	case "passthrough":
		return database.ServeNBD(ctx, s.device, passthroughDevice{disk}, s.connections)
	default:
		return errors.New(usage)
	}
}

func parseSettings(command string, args []string) (settings, error) {
	var s settings
	flags := flag.NewFlagSet("authblk "+command, flag.ContinueOnError)
	flags.StringVar(&s.disk, "disk", "", "file or block device holding the volume")
	flags.StringVar(&s.checkpoints, "checkpoints", "", "directory holding the checkpoints")
	flags.StringVar(&s.keyFile, "key-file", "", "file holding the 32-byte key")
	flags.StringVar(&s.database, "database", "", "name of the database, which the keys depend on")
	flags.Uint64Var(&s.volumeMiB, "volume-mib", 1024, "format: size of the volume")
	flags.Uint64Var(&s.logMiB, "log-mib", 64, "format: size of each segment of the commit log")
	flags.StringVar(&s.device, "device", "/dev/nbd0", "serve: NBD node to attach")
	flags.IntVar(&s.connections, "connections", 4, "serve: number of NBD connections")
	flags.IntVar(&s.tagCacheMiB, "tag-cache-mib", 64, "memory for block tags")
	flags.DurationVar(&s.options.CheckpointInterval, "checkpoint-interval", 30*time.Second,
		"time between checkpoints")
	flags.DurationVar(&s.options.MaxUnprotectedAge, "max-unprotected-age", time.Minute,
		"how long flushes are acknowledged without a new checkpoint")
	flags.BoolVar(&s.options.SingleSync, "single-sync", true,
		"sync data and commit record together")
	if err := flags.Parse(args); err != nil {
		return settings{}, err
	}
	s.options.TagCacheSize = s.tagCacheMiB * mebibyte
	s.options.DatabaseID = sha256.Sum256([]byte(s.database))
	if command == "passthrough" {
		return s, nil
	}
	key, err := os.ReadFile(s.keyFile)
	if err != nil {
		return settings{}, fmt.Errorf("read key: %w", err)
	}
	s.options.Key = key
	return s, nil
}

// format gives the volume its size and every slot that fits on the disk.
func format(ctx context.Context, s settings, disk *database.DiskFile) error {
	commitLogSegmentSize := s.logMiB * mebibyte
	slotBytes := disk.Size() - int64(2*commitLogSegmentSize)
	if slotBytes < 0 {
		return errors.New("the disk is smaller than the commit log")
	}
	return database.Format(ctx, database.NewDirectoryStore(s.checkpoints), s.options,
		database.Checkpoint{
			BlockCount: s.volumeMiB * mebibyte / blockSize,
			SlotCount:  uint64(slotBytes) / blockSize,
			CommitLog:  database.CommitLog{SegmentSize: commitLogSegmentSize},
		})
}

// serve attaches the volume until it is told to stop. SIGUSR1 prints a report.
func serve(ctx context.Context, s settings, disk *database.DiskFile) error {
	v, err := database.Open(ctx, disk, database.NewDirectoryStore(s.checkpoints), s.options)
	if err != nil {
		return err
	}
	reportRequested := make(chan os.Signal, 1)
	signal.Notify(reportRequested, syscall.SIGUSR1)
	go func() {
		for range reportRequested {
			printReport(report{Stats: v.Stats()})
		}
	}()

	slog.Info("attaching", "device", s.device, "bytes", v.Size())
	serveErr := database.ServeNBD(ctx, s.device, v, s.connections)
	return errors.Join(serveErr, closeVolume(v))
}

// scrub verifies the whole volume.
func scrub(ctx context.Context, s settings, disk *database.DiskFile) error {
	v, err := database.Open(ctx, disk, database.NewDirectoryStore(s.checkpoints), s.options)
	if err != nil {
		return err
	}
	start := time.Now()
	verified, scrubErr := v.Scrub(ctx)
	printReport(report{
		Stats: v.Stats(), BlocksVerified: verified, ScrubNanos: int64(time.Since(start)),
	})
	return errors.Join(scrubErr, closeVolume(v))
}

func closeVolume(v *database.Volume) error {
	ctx, cancel := context.WithTimeout(context.Background(), closeTimeout)
	defer cancel()
	return v.Close(ctx)
}

func printReport(r report) {
	var usage syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &usage); err == nil {
		r.PeakMemoryBytes = usage.Maxrss * 1024
	}
	if err := json.NewEncoder(os.Stdout).Encode(r); err != nil {
		slog.Error("print report", "error", err)
	}
}
