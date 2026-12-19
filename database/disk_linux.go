package database

import (
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// DiskFile is a Disk on a file or block device, bypassing the page cache.
type DiskFile struct {
	file *os.File
	size int64
}

func (d *DiskFile) ReadAt(p []byte, offset int64) (int, error)  { return d.file.ReadAt(p, offset) }
func (d *DiskFile) WriteAt(p []byte, offset int64) (int, error) { return d.file.WriteAt(p, offset) }
func (d *DiskFile) Close() error                                { return d.file.Close() }

// Size returns the disk's size in bytes.
func (d *DiskFile) Size() int64 { return d.size }

func (d *DiskFile) Sync() error {
	for {
		if err := unix.Fdatasync(int(d.file.Fd())); err != unix.EINTR {
			return err
		}
	}
}

// OpenDisk opens an existing file or block device.
func OpenDisk(path string) (*DiskFile, error) {
	file, err := os.OpenFile(path, os.O_RDWR|unix.O_DIRECT, 0)
	if err != nil {
		return nil, err
	}
	// Seeking to the end also works for block devices, unlike Stat.
	size, err := file.Seek(0, io.SeekEnd)
	if err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("find the size of %s: %w", path, err)
	}
	return &DiskFile{file: file, size: size}, nil
}
