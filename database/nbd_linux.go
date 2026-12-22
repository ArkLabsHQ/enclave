package database

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

// From linux/nbd.h.
const (
	nbdSetSocket     = 0xab00
	nbdSetBlockSize  = 0xab01
	nbdRun           = 0xab03
	nbdClearSocket   = 0xab04
	nbdSetBlockCount = 0xab07
	nbdDisconnect    = 0xab08
	nbdSetFlags      = 0xab0a

	nbdCommandRead       = 0
	nbdCommandWrite      = 1
	nbdCommandDisconnect = 2
	nbdCommandFlush      = 3
	nbdCommandFUA        = 1 << 16

	nbdHasFlags     = 1 << 0
	nbdSendsFlush   = 1 << 2
	nbdSendsFUA     = 1 << 3
	nbdMultiConnect = 1 << 8

	nbdRequestMagic = 0x25609513
	nbdReplyMagic   = 0x67446698
	nbdRequestSize  = 28
	nbdReplySize    = 16

	// nbdMaxRequest is the largest request the kernel may send.
	nbdMaxRequest = 32 << 20
)

// BlockDevice is what an NBD device can be attached to. Flush returns once every
// completed write is durable.
type BlockDevice interface {
	io.ReaderAt
	io.WriterAt
	Size() int64
	Flush() error
}

// nbdRequest is one request from the kernel.
type nbdRequest struct {
	command uint32
	cookie  uint64
	offset  int64
	length  int
	data    []byte // to write
}

// run returns what a read request asked for.
func (r nbdRequest) run(device BlockDevice) ([]byte, error) {
	switch r.command &^ nbdCommandFUA {
	case nbdCommandRead:
		contents := make([]byte, r.length)
		if _, err := device.ReadAt(contents, r.offset); err != nil {
			return nil, err
		}
		return contents, nil
	case nbdCommandWrite:
		if _, err := device.WriteAt(r.data, r.offset); err != nil {
			return nil, err
		}
		if r.command&nbdCommandFUA == 0 {
			return nil, nil
		}
		return nil, device.Flush()
	case nbdCommandFlush:
		return nil, device.Flush()
	default:
		return nil, fmt.Errorf("unsupported NBD command %d", r.command)
	}
}

// nbdConnection serves one of the kernel's sockets. Requests run concurrently
// and are answered in any order.
type nbdConnection struct {
	socket  net.Conn
	device  BlockDevice
	replies sync.Mutex
}

// serve answers requests until the kernel disconnects.
func (c *nbdConnection) serve() error {
	var running sync.WaitGroup
	defer running.Wait()
	for {
		request, err := c.receive()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if request.command == nbdCommandDisconnect {
			return nil
		}
		running.Go(func() {
			if err := c.answer(request); err != nil {
				slog.Error("answer NBD request", "error", err)
			}
		})
	}
}

func (c *nbdConnection) receive() (nbdRequest, error) {
	var header [nbdRequestSize]byte
	if _, err := io.ReadFull(c.socket, header[:]); err != nil {
		return nbdRequest{}, err
	}
	if magic := binary.BigEndian.Uint32(header[:]); magic != nbdRequestMagic {
		return nbdRequest{}, fmt.Errorf("unexpected NBD request magic %#x", magic)
	}
	request := nbdRequest{
		command: binary.BigEndian.Uint32(header[4:]),
		cookie:  binary.BigEndian.Uint64(header[8:]),
		offset:  int64(binary.BigEndian.Uint64(header[16:])),
		length:  int(binary.BigEndian.Uint32(header[24:])),
	}
	if request.length > nbdMaxRequest {
		return nbdRequest{}, fmt.Errorf("NBD request of %d bytes is too large", request.length)
	}
	if request.command&^nbdCommandFUA == nbdCommandWrite {
		request.data = make([]byte, request.length)
		if _, err := io.ReadFull(c.socket, request.data); err != nil {
			return nbdRequest{}, fmt.Errorf("read NBD write: %w", err)
		}
	}
	return request, nil
}

// answer runs a request and replies with EIO if it fails.
func (c *nbdConnection) answer(request nbdRequest) error {
	var header [nbdReplySize]byte
	binary.BigEndian.PutUint32(header[:], nbdReplyMagic)
	binary.BigEndian.PutUint64(header[8:], request.cookie)
	contents, err := request.run(c.device)
	if err != nil {
		slog.Error("NBD request failed",
			"command", request.command, "offset", request.offset, "error", err)
		binary.BigEndian.PutUint32(header[4:], uint32(unix.EIO))
	}
	c.replies.Lock()
	defer c.replies.Unlock()
	reply := net.Buffers{header[:], contents}
	_, err = reply.WriteTo(c.socket)
	return err
}

// ServeNBD attaches device to an NBD node such as /dev/nbd0 until ctx ends. The
// node must not be mounted by then.
func ServeNBD(ctx context.Context, node string, device BlockDevice, connections int) error {
	if err := avoidWritebackDeadlock(); err != nil {
		return err
	}
	nbd, err := os.OpenFile(node, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer func() { _ = nbd.Close() }()

	var kernelEnds []int
	defer func() {
		for _, kernelEnd := range kernelEnds {
			_ = unix.Close(kernelEnd)
		}
	}()
	var serving sync.WaitGroup
	for range connections {
		kernelEnd, socket, err := nbdSocketPair()
		if err != nil {
			return err
		}
		kernelEnds = append(kernelEnds, kernelEnd)
		connection := &nbdConnection{socket: socket, device: device}
		serving.Go(func() {
			// Closing our end makes the kernel fail requests instead of hanging.
			defer func() { _ = socket.Close() }()
			if err := connection.serve(); err != nil {
				slog.Error("NBD connection failed", "error", err)
			}
		})
	}

	stopWatching := context.AfterFunc(ctx, func() {
		if err := nbdControl(nbd, nbdDisconnect, 0); err != nil {
			slog.Error("disconnect NBD device", "error", err)
		}
	})
	defer stopWatching()
	if err := limitRequestSize(node); err != nil {
		return err
	}
	err = runNBD(nbd, device.Size(), kernelEnds)
	for _, kernelEnd := range kernelEnds {
		_ = unix.Shutdown(kernelEnd, unix.SHUT_RDWR)
	}
	serving.Wait()
	return err
}

// runNBD configures the node and blocks while it is attached. The kernel accepts
// all of it from one thread only.
func runNBD(nbd *os.File, size int64, sockets []int) error {
	finished := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		finished <- func() error {
			flags := nbdHasFlags | nbdSendsFlush | nbdSendsFUA | nbdMultiConnect
			for _, setting := range []struct {
				name     string
				request  uint
				argument int
			}{
				{"clear socket", nbdClearSocket, 0},
				{"set block size", nbdSetBlockSize, sectorSize},
				{"set block count", nbdSetBlockCount, int(size / sectorSize)},
				{"set flags", nbdSetFlags, flags},
			} {
				if err := nbdControl(nbd, setting.request, setting.argument); err != nil {
					return fmt.Errorf("NBD %s: %w", setting.name, err)
				}
			}
			for _, socket := range sockets {
				if err := nbdControl(nbd, nbdSetSocket, socket); err != nil {
					return fmt.Errorf("NBD set socket: %w", err)
				}
			}
			runErr := nbdControl(nbd, nbdRun, 0)
			return errors.Join(runErr, nbdControl(nbd, nbdClearSocket, 0))
		}()
	}()
	return <-finished
}

func nbdControl(nbd *os.File, request uint, argument int) error {
	return unix.IoctlSetInt(int(nbd.Fd()), request, argument)
}

// nbdSocketPair returns the kernel's end and ours.
func nbdSocketPair() (int, net.Conn, error) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return 0, nil, fmt.Errorf("create NBD socket: %w", err)
	}
	ours := os.NewFile(uintptr(pair[1]), "nbd")
	defer func() { _ = ours.Close() }()
	socket, err := net.FileConn(ours)
	if err != nil {
		_ = unix.Close(pair[0])
		return 0, nil, fmt.Errorf("use NBD socket: %w", err)
	}
	return pair[0], socket, nil
}

// limitRequestSize bounds the memory for queued writes: the kernel sends up to
// 128 requests on each connection, of megabytes each by default.
func limitRequestSize(node string) error {
	path := filepath.Join("/sys/block", filepath.Base(node), "queue/max_sectors_kb")
	return os.WriteFile(path, []byte("128"), 0)
}

// avoidWritebackDeadlock keeps this process from waiting, when memory is short,
// for the kernel to write pages back to the very device it serves.
func avoidWritebackDeadlock() error {
	_, _, errno := syscall.AllThreadsSyscall(
		unix.SYS_PRCTL, unix.PR_SET_IO_FLUSHER, 1, 0,
	)
	if errno != 0 {
		return fmt.Errorf("become an I/O flusher: %w", errno)
	}
	if err := unix.Mlockall(unix.MCL_CURRENT | unix.MCL_FUTURE | unix.MCL_ONFAULT); err != nil {
		return fmt.Errorf("lock memory: %w", err)
	}
	return nil
}
