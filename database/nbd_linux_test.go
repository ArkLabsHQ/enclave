package database

import (
	"encoding/binary"
	"io"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// TestNBDRequests speaks the kernel's side of the protocol over a socket.
func TestNBDRequests(t *testing.T) {
	disk, store := formatVolume(t, testCheckpoint(10, 0))
	v := openVolume(t, disk, store.client())
	defer func() { require.NoError(t, v.Close(t.Context())) }()
	kernelEndFD, device, err := nbdSocketPair()
	require.NoError(t, err)
	kernelEnd := os.NewFile(uintptr(kernelEndFD), "kernel end")
	defer func() { _ = kernelEnd.Close() }()
	served := make(chan error, 1)
	go func() { served <- (&nbdConnection{socket: device, device: v}).serve() }()

	for _, tc := range []struct {
		name    string
		request nbdRequest
		want    []byte
		errno   uint32
	}{
		{
			name: "write",
			request: nbdRequest{
				command: nbdCommandWrite, cookie: 1, offset: sectorSize, data: stampedHalf(7),
			},
		},
		{
			name: "read it back",
			request: nbdRequest{
				command: nbdCommandRead, cookie: 2, offset: sectorSize, length: sectorSize,
			},
			want: stampedHalf(7),
		},
		{
			name: "write through",
			request: nbdRequest{
				command: nbdCommandWrite | nbdCommandFUA, cookie: 3, data: stampedHalf(8),
			},
		},
		{name: "flush", request: nbdRequest{command: nbdCommandFlush, cookie: 4}},
		{
			name: "read past the end",
			request: nbdRequest{
				command: nbdCommandRead, cookie: 5, offset: 10 * blockSize, length: sectorSize,
			},
			errno: uint32(unix.EIO),
		},
		{
			name:    "unknown command",
			request: nbdRequest{command: 9, cookie: 6},
			errno:   uint32(unix.EIO),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sendNBDRequest(t, kernelEnd, tc.request)
			want := binary.BigEndian.AppendUint32(nil, nbdReplyMagic)
			want = binary.BigEndian.AppendUint32(want, tc.errno)
			want = binary.BigEndian.AppendUint64(want, tc.request.cookie)
			want = append(want, tc.want...)
			reply := make([]byte, len(want))
			_, err := io.ReadFull(kernelEnd, reply)
			require.NoError(t, err)
			require.Equal(t, want, reply)
		})
	}
	sendNBDRequest(t, kernelEnd, nbdRequest{command: nbdCommandDisconnect})
	require.NoError(t, <-served)
}

func sendNBDRequest(t *testing.T, socket io.Writer, request nbdRequest) {
	t.Helper()
	header := binary.BigEndian.AppendUint32(nil, nbdRequestMagic)
	header = binary.BigEndian.AppendUint32(header, request.command)
	header = binary.BigEndian.AppendUint64(header, request.cookie)
	header = binary.BigEndian.AppendUint64(header, uint64(request.offset))
	header = binary.BigEndian.AppendUint32(header, uint32(max(request.length, len(request.data))))
	_, err := socket.Write(append(header, request.data...))
	require.NoError(t, err)
}
