package runtime

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDialDatabase(t *testing.T) {
	pcr0, anotherPCR0 := bytes.Repeat([]byte{0xab}, 48), bytes.Repeat([]byte{0xcd}, 48)
	pki := newFakeNSM(t)
	databasePeer := &PeerIdentity{
		nsm: &nsmW{nsm: pki.withPCRs(map[uint][]byte{0: pcr0})},
		key: testIdentityKey(1),
	}
	appPeer := &PeerIdentity{
		nsm: &nsmW{nsm: pki.peer().withPCRs(map[uint][]byte{0: anotherPCR0})},
		key: testIdentityKey(2),
	}
	address := serveAttestedTLS(t, databasePeer)
	appCertificate, err := appPeer.Certificate()
	require.NoError(t, err)
	tests := []struct {
		name       string
		configured DatabaseEnclave
		want       string
	}{
		{
			name: "the configured database",
			configured: DatabaseEnclave{
				Address: address, PCR0: pcr0, Identity: databasePeer.publicKey(),
			},
		},
		{
			name: "another image",
			configured: DatabaseEnclave{
				Address: address, PCR0: anotherPCR0, Identity: databasePeer.publicKey(),
			},
			want: fmt.Sprintf("the database runs PCR0 %x, not %x", pcr0, anotherPCR0),
		},
		{
			name: "another copy of the image",
			configured: DatabaseEnclave{
				Address: address, PCR0: pcr0, Identity: appPeer.publicKey(),
			},
			want: fmt.Sprintf("the database's identity is %x, not %x",
				databasePeer.publicKey(), appPeer.publicKey()),
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := dialDatabase(t.Context(), appCertificate, test.configured, appPeer)
			require.Equal(t, test.want, errorText(err))
		})
	}
}

// serveAttestedTLS completes handshakes as the database does and returns its address.
func serveAttestedTLS(t *testing.T, databasePeer *PeerIdentity) string {
	t.Helper()
	certificate, err := databasePeer.Certificate()
	require.NoError(t, err)
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{certificate},
		ClientAuth:   tls.RequireAnyClientCert,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			_ = connection.(*tls.Conn).Handshake()
			_ = connection.Close()
		}
	}()
	return listener.Addr().String()
}
