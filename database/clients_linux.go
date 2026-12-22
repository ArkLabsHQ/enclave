package database

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/ArkLabsHQ/enclave/runtime"
)

const (
	// clientAddress is where the owner's attested connections arrive.
	clientAddress = ":5433"
	// ownerPath holds the owner's identity key, on the authenticated volume.
	ownerPath      = mountPath + "/client"
	postgresSocket = socketPath + "/.s.PGSQL.5432"
	// clientSetupTimeout bounds a client's handshake and enrollment.
	clientSetupTimeout = time.Minute
)

var errNotOwner = errors.New("another application owns the database")

// ownership is the one application that may use the database: the first to
// connect with a valid attestation.
type ownership struct {
	path string
	// checkpoint confirms a checkpoint of everything flushed before it.
	checkpoint func(ctx context.Context) error

	mu    sync.Mutex
	owner ed25519.PublicKey // nil until an application enrolls
}

// admit lets the owner in. While there is none, it enrolls identity, which must
// be on disk and in a confirmed checkpoint first.
func (o *ownership) admit(ctx context.Context, identity ed25519.PublicKey) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.owner != nil {
		if !o.owner.Equal(identity) {
			return errNotOwner
		}
		return nil
	}
	if err := o.enroll(ctx, identity); err != nil {
		_ = os.Remove(o.path)
		return fmt.Errorf("enroll the owner: %w", err)
	}
	o.owner = identity
	slog.Info("enrolled the database's owner", "identity", hex.EncodeToString(identity))
	return nil
}

func (o *ownership) enroll(ctx context.Context, identity ed25519.PublicKey) error {
	unfinished := o.path + ".new"
	if err := writeSynced(unfinished, identity); err != nil {
		return err
	}
	if err := os.Rename(unfinished, o.path); err != nil {
		return err
	}
	if err := syncDirectory(filepath.Dir(o.path)); err != nil {
		return err
	}
	return o.checkpoint(ctx)
}

// listenForClients passes the owner's attested connections to PostgreSQL until
// the listener it returns is closed.
func listenForClients(identity *runtime.PeerIdentity, volume *Volume) (net.Listener, error) {
	owners, err := loadOwnership(ownerPath, volume.Checkpoint)
	if err != nil {
		return nil, err
	}
	certificate, err := identity.Certificate()
	if err != nil {
		return nil, err
	}
	listener, err := tls.Listen("tcp", clientAddress, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{certificate},
		// passToPostgres checks the attested certificate instead.
		ClientAuth: tls.RequireAnyClientCert,
	})
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				if !errors.Is(err, net.ErrClosed) {
					slog.Error("stopped accepting clients", "error", err)
				}
				return
			}
			go func() {
				if err := passToPostgres(client.(*tls.Conn), identity, owners); err != nil {
					slog.Warn("refused a client", "address", client.RemoteAddr(), "error", err)
				}
			}()
		}
	}()
	return listener, nil
}

// passToPostgres admits an attested owner and copies its traffic to PostgreSQL.
func passToPostgres(client *tls.Conn, identity *runtime.PeerIdentity, owners *ownership) error {
	defer func() { _ = client.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), clientSetupTimeout)
	defer cancel()
	if err := client.HandshakeContext(ctx); err != nil {
		return err
	}
	peer, err := identity.VerifyPeer(client.ConnectionState().PeerCertificates[0])
	if err != nil {
		return err
	}
	if err := owners.admit(ctx, peer.Identity); err != nil {
		return err
	}
	postgres, err := net.Dial("unix", postgresSocket)
	if err != nil {
		return err
	}
	pipe(client, postgres)
	return nil
}

// loadOwnership reads the owner an earlier boot enrolled, if any.
func loadOwnership(path string, checkpoint func(context.Context) error) (*ownership, error) {
	owner, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return &ownership{path: path, checkpoint: checkpoint}, nil
	}
	if err != nil {
		return nil, err
	}
	if len(owner) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%s holds %d bytes, not an identity key", path, len(owner))
	}
	return &ownership{path: path, checkpoint: checkpoint, owner: owner}, nil
}

// writeSynced writes a file and returns once it is durable.
func writeSynced(path string, contents []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = file.Write(contents)
	return errors.Join(err, file.Sync(), file.Close())
}

func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(directory.Sync(), directory.Close())
}

// pipe copies both ways until one side closes, then closes both.
func pipe(client, postgres net.Conn) {
	go func() {
		_, _ = io.Copy(postgres, client)
		_ = postgres.Close()
	}()
	_, _ = io.Copy(client, postgres)
	_ = client.Close()
}
