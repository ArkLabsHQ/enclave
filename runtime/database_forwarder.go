package runtime

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
)

// databaseForwarderAddress is where the app connects to its database enclave.
const databaseForwarderAddress = "127.0.0.1:5432"

// forwardDatabase passes the app's connections on databaseForwarderAddress to
// the database enclave, over TLS that proves each enclave to the other.
func forwardDatabase(ctx context.Context, database DatabaseEnclave, identity *PeerIdentity) error {
	certificate, err := identity.Certificate()
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", databaseForwarderAddress)
	if err != nil {
		return err
	}
	context.AfterFunc(ctx, func() { _ = listener.Close() })
	go func() {
		for {
			fromApp, err := listener.Accept()
			if err != nil {
				if !errors.Is(err, net.ErrClosed) {
					slog.Error("database forwarder stopped", "error", err)
				}
				return
			}
			go func() {
				toDatabase, err := dialDatabase(ctx, certificate, database, identity)
				if err != nil {
					slog.Warn("could not reach the database", "error", err)
					_ = fromApp.Close()
					return
				}
				pipe(fromApp, toDatabase)
			}()
		}
	}()
	return nil
}

// dialDatabase opens attested TLS to the database enclave.
func dialDatabase(
	ctx context.Context,
	certificate tls.Certificate,
	database DatabaseEnclave,
	identity *PeerIdentity,
) (net.Conn, error) {
	dialer := &tls.Dialer{Config: &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{certificate},
		// checkDatabase checks the attested certificate instead.
		InsecureSkipVerify: true,
	}}
	connection, err := dialer.DialContext(ctx, "tcp", database.Address)
	if err != nil {
		return nil, err
	}
	if err := checkDatabase(connection.(*tls.Conn), database, identity); err != nil {
		_ = connection.Close()
		return nil, err
	}
	return connection, nil
}

// checkDatabase checks that the peer runs the configured image and holds the
// configured identity.
func checkDatabase(connection *tls.Conn, database DatabaseEnclave, identity *PeerIdentity) error {
	peer, err := identity.VerifyPeer(connection.ConnectionState().PeerCertificates[0])
	if err != nil {
		return err
	}
	if !bytes.Equal(peer.PCR0, database.PCR0) {
		return fmt.Errorf("the database runs PCR0 %x, not %x", peer.PCR0, database.PCR0)
	}
	if !peer.Identity.Equal(database.Identity) {
		return fmt.Errorf("the database's identity is %x, not %x", peer.Identity, database.Identity)
	}
	return nil
}

// pipe copies both ways until one side closes, then closes both.
func pipe(app, database net.Conn) {
	go func() {
		_, _ = io.Copy(database, app)
		_ = database.Close()
	}()
	_, _ = io.Copy(app, database)
	_ = app.Close()
}
