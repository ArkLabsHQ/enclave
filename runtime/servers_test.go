package runtime

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/ArkLabsHQ/enclave/internal/migration"
	"github.com/ArkLabsHQ/enclave/internal/signing"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/hf/nsm/request"
	"github.com/hf/nsm/response"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

type migrationControlMigrator struct {
	previous     *PreviousPCR0Info
	previousErr  error
	status       *MigrationStatus
	statusErr    error
	candidate    *CandidateInfo
	candidateErr error
}

func (m *migrationControlMigrator) RunPredecessorHandoff(
	context.Context, PrimaryKMS, []byte, crypto.Signer,
) {
}

func (m *migrationControlMigrator) AwaitCandidateHandoff(context.Context) error { return nil }

func (m *migrationControlMigrator) SetSnapshot(Snapshot) {}

func (m *migrationControlMigrator) GenesisInfo(context.Context) *GenesisInfo { return nil }

func (m *migrationControlMigrator) CurrentPCR0() string { return "" }

func (m *migrationControlMigrator) PreviousPCR0Info(context.Context) (*PreviousPCR0Info, error) {
	return m.previous, m.previousErr
}

func (m *migrationControlMigrator) MigrationStatus(context.Context) (*MigrationStatus, error) {
	return m.status, m.statusErr
}

func (m *migrationControlMigrator) CandidateInfo(context.Context) (*CandidateInfo, error) {
	return m.candidate, m.candidateErr
}

func (m *migrationControlMigrator) MigrationIntentBucket() string {
	return migrationIntentTestBucket
}

func (m *migrationControlMigrator) MigrationGeneration(
	context.Context, string,
) (*MigrationGeneration, error) {
	return nil, nil
}

func (m *migrationControlMigrator) RefreshMigrationGraph(context.Context) error { return nil }

func TestServersStartReturnsBindErrors(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = occupied.Close() }()

	t.Run("private", func(t *testing.T) {
		s := &servers{
			cfg: testCfg,
			int: &http.Server{Addr: occupied.Addr().String()},
			ext: &http.Server{},
			rt:  NewRuntimeState(),
		}
		err := s.Start(context.Background(), Config{})
		require.ErrorContains(t, err, "private listener")
	})

	t.Run("public", func(t *testing.T) {
		port := occupied.Addr().(*net.TCPAddr).Port
		ipv6, _ := net.Listen("tcp6", fmt.Sprintf("[::]:%d", port))
		if ipv6 != nil {
			defer func() { _ = ipv6.Close() }()
		}
		s := &servers{
			cfg: testCfg,
			int: &http.Server{Addr: "127.0.0.1:0"},
			ext: &http.Server{},
			rt:  NewRuntimeState(),
		}
		err := s.Start(context.Background(), Config{ExtPort: uint16(port)})
		require.ErrorContains(t, err, "public listener")
	})
}

func TestPublicServerConnectionLimits(t *testing.T) {
	const timeout = 250 * time.Millisecond
	logger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	t.Cleanup(func() { slog.SetDefault(logger) })
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "first\n")
		w.(http.Flusher).Flush()
		select {
		case <-time.After(2 * timeout):
			_, _ = io.WriteString(w, "second\n")
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(app.Close)
	appURL, err := url.Parse(app.URL)
	require.NoError(t, err)

	rt := NewRuntimeState()
	key := newTestTLSKey(t)
	certPEM := issueTestCertWithKey(t, "localhost", time.Now().Add(time.Hour), key)
	certDER, _ := pem.Decode(certPEM)
	require.NotNil(t, certDER)
	rt.SetTLSCertCallback(func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		return &tls.Certificate{Certificate: [][]byte{certDER.Bytes}, PrivateKey: key}, nil
	})
	rt.NotifyReady()
	s := SetupHttpServers(rt, Config{AppWebSrv: appURL}, &nsmW{},
		NewTelemetry(testCfg, nil), &AttestationData{}, "token").(*servers)
	require.Equal(t, publicReadHeaderTimeout, s.ext.ReadHeaderTimeout)
	require.Equal(t, publicIdleTimeout, s.ext.IdleTimeout)
	require.Equal(t, maxPublicHTTP2Streams, s.ext.HTTP2.MaxConcurrentStreams)
	require.Zero(t, s.ext.ReadTimeout)
	require.Zero(t, s.ext.WriteTimeout)
	s.ext.ReadHeaderTimeout = timeout
	s.em.HandleFunc("/hold", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})

	port, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := port.Addr().String()
	cfg := Config{ExtPort: uint16(port.Addr().(*net.TCPAddr).Port)}
	require.NoError(t, port.Close())
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(func() {
		cancel()
		_ = s.ext.Close()
		_ = s.int.Close()
	})
	require.NoError(t, s.Start(ctx, cfg))

	clientTLS := &tls.Config{
		InsecureSkipVerify: true, // The server uses a test certificate.
		NextProtos:         []string{"http/1.1"},
	}
	dial := func(t *testing.T, useTLS bool) net.Conn {
		t.Helper()
		d := &net.Dialer{Timeout: 2 * time.Second}
		var conn net.Conn
		var err error
		if useTLS {
			conn, err = tls.DialWithDialer(d, "tcp", addr, clientTLS)
		} else {
			conn, err = d.Dial("tcp", addr)
		}
		require.NoError(t, err)
		t.Cleanup(func() { _ = conn.Close() })
		require.NoError(t, conn.SetDeadline(time.Now().Add(2*time.Second)))
		return conn
	}
	get := func(t *testing.T, conn net.Conn, path string) *http.Response {
		t.Helper()
		_, err := fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: localhost\r\n\r\n", path)
		require.NoError(t, err)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		return resp
	}

	t.Run("http2_advertises_stream_limit", func(t *testing.T) {
		conn, err := tls.Dial("tcp", addr, &tls.Config{
			InsecureSkipVerify: true, // The server uses a test certificate.
			NextProtos:         []string{"h2"},
		})
		require.NoError(t, err)
		defer func() { _ = conn.Close() }()
		require.NoError(t, conn.SetDeadline(time.Now().Add(2*time.Second)))
		_, err = io.WriteString(conn, http2.ClientPreface)
		require.NoError(t, err)
		frames := http2.NewFramer(conn, conn)
		require.NoError(t, frames.WriteSettings())
		frame, err := frames.ReadFrame()
		require.NoError(t, err)
		settings, ok := frame.(*http2.SettingsFrame)
		require.True(t, ok, "the first HTTP/2 server frame must contain its settings")
		streams, ok := settings.Value(http2.SettingMaxConcurrentStreams)
		require.True(t, ok)
		require.EqualValues(t, maxPublicHTTP2Streams, streams)
	})

	t.Run("proxy_stream_survives_header_timeout", func(t *testing.T) {
		resp := get(t, dial(t, true), "/stream")
		defer func() { _ = resp.Body.Close() }()
		reader := bufio.NewReader(resp.Body)
		for _, want := range []string{"first\n", "second\n"} {
			got, err := reader.ReadString('\n')
			require.NoError(t, err)
			require.Equal(t, want, got)
		}
	})

	t.Run("connection_cap_releases_a_slot", func(t *testing.T) {
		var first net.Conn
		for i := range maxPublicConnections {
			conn := dial(t, true)
			// An active response holds a slot without a header or idle timeout.
			_ = get(t, conn, "/hold")
			if i == 0 {
				first = conn
			}
		}
		overflow := tls.Client(dial(t, false), clientTLS)
		handshake := make(chan error, 1)
		go func() { handshake <- overflow.HandshakeContext(t.Context()) }()
		select {
		case err := <-handshake:
			t.Fatalf("connection beyond the cap reached TLS; handshake error: %v", err)
		case <-time.After(timeout):
		}
		require.NoError(t, first.Close())
		require.NoError(t, <-handshake, "closing a connection must release its slot")
	})
}

func TestHealthHandler(t *testing.T) {
	tests := []struct {
		name     string
		ready    bool
		exited   bool
		wantCode int
		wantBody string
	}{
		{"initializing", false, false, http.StatusServiceUnavailable, `{"status":"initializing"}`},
		{"ready", true, false, http.StatusOK, `{"status":"ready"}`},
		{
			"ready but exited",
			true,
			true,
			http.StatusServiceUnavailable,
			`{"status":"upstream_exited"}`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rt := NewRuntimeState()
			if tc.ready {
				rt.NotifyReady()
			}
			if tc.exited {
				go func() { <-rt.ChildDone() }()
				rt.NotifyChildExit(errors.New("killed"))
			}

			rr := httptest.NewRecorder()
			healthHandler(rt).ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/health", nil))

			if rr.Code != tc.wantCode {
				t.Fatalf("status: got %d, want %d", rr.Code, tc.wantCode)
			}
			require.JSONEq(t, tc.wantBody, rr.Body.String())
		})
	}
}

func TestWithTokenAuth(t *testing.T) {
	tests := []struct {
		name       string
		token      string
		auth       string
		wantCode   int
		wantCalled bool
	}{
		{"disabled", "", "", http.StatusOK, true},
		{"missing", "secret", "", http.StatusUnauthorized, false},
		{"bad format", "secret", "Token secret", http.StatusUnauthorized, false},
		{"wrong token", "secret", "Bearer wrong", http.StatusForbidden, false},
		{"valid", "secret", "Bearer secret", http.StatusOK, true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			h := withTokenAuth(tc.token, func(w http.ResponseWriter, r *http.Request) {
				called = true
				w.WriteHeader(http.StatusOK)
			})

			rr := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/", nil)
			if tc.auth != "" {
				req.Header.Set("Authorization", tc.auth)
			}
			h.ServeHTTP(rr, req)

			if rr.Code != tc.wantCode {
				t.Fatalf("status: got %d, want %d", rr.Code, tc.wantCode)
			}
			if called != tc.wantCalled {
				t.Fatalf("handler called: got %v, want %v", called, tc.wantCalled)
			}
		})
	}
}

func TestCorsWildcard(t *testing.T) {
	t.Run("preflight", func(t *testing.T) {
		called := false
		h := corsWildcard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			called = true
		}))

		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest(http.MethodOptions, "/enclave/v1/info", nil))

		if rr.Code != http.StatusNoContent {
			t.Fatalf("status: got %d, want %d", rr.Code, http.StatusNoContent)
		}
		if called {
			t.Fatal("preflight called next handler")
		}
		assertCORSHeaders(t, rr.Header())
	})

	t.Run("normal request", func(t *testing.T) {
		h := corsWildcard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusCreated)
		}))

		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/enclave/v1/info", nil))

		if rr.Code != http.StatusCreated {
			t.Fatalf("status: got %d, want %d", rr.Code, http.StatusCreated)
		}
		assertCORSHeaders(t, rr.Header())
	})
}

func TestAttestationHandler(t *testing.T) {
	t.Run("missing nonce", func(t *testing.T) {
		rr := httptest.NewRecorder()
		attestationHandler(&nsmW{nsm: &fakeNSM{}}, (&AttestationData{}).UserData).ServeHTTP(rr,
			httptest.NewRequest(http.MethodGet, "/enclave/attestation", nil))

		if rr.Code != http.StatusBadRequest {
			t.Fatalf("status: got %d, want %d", rr.Code, http.StatusBadRequest)
		}
	})

	t.Run("bad nonce", func(t *testing.T) {
		rr := httptest.NewRecorder()
		attestationHandler(&nsmW{nsm: &fakeNSM{}}, (&AttestationData{}).UserData).ServeHTTP(rr,
			httptest.NewRequest(http.MethodGet, "/enclave/attestation?nonce=not-hex", nil))

		if rr.Code != http.StatusBadRequest {
			t.Fatalf("status: got %d, want %d", rr.Code, http.StatusBadRequest)
		}
	})

	t.Run("returns document bound to nonce and user data", func(t *testing.T) {
		doc := []byte("attestation document")
		session := &fakeNSMSession{responses: []response.Response{attestationDocumentResponse(doc)}}
		attData := &AttestationData{}
		tlsHash := sha256.Sum256([]byte("tls"))
		attData.SetTLSKeyHashSource(staticKeyHash(tlsHash))
		attData.SetMigrationSource(
			staticMigrationStatus(&MigrationStatus{State: migrationStateNone}, nil),
		)
		rawNonce := bytes.Repeat([]byte{0xab}, nonceNumDigits/2)

		rr := httptest.NewRecorder()
		attestationHandler(&nsmW{nsm: &fakeNSM{session: session}}, attData.UserData).ServeHTTP(
			rr,
			httptest.NewRequest(http.MethodGet, "/enclave/attestation?nonce="+hex.EncodeToString(rawNonce), nil),
		)

		if rr.Code != http.StatusOK {
			t.Fatalf("status: got %d, want %d", rr.Code, http.StatusOK)
		}
		if rr.Body.String() != base64.StdEncoding.EncodeToString(doc)+"\n" {
			t.Fatalf("body: got %q", rr.Body.String())
		}
		if len(session.requests) != 1 {
			t.Fatalf("nsm requests: got %d, want 1", len(session.requests))
		}
		req, ok := session.requests[0].(*request.Attestation)
		if !ok {
			t.Fatalf("nsm request type: %T", session.requests[0])
		}
		if !bytes.Equal(req.Nonce, rawNonce) {
			t.Fatalf("nonce: got %x, want %x", req.Nonce, rawNonce)
		}
		want, err := attData.UserData(context.Background())
		require.NoError(t, err)
		if !bytes.Equal(req.UserData, want) {
			t.Fatalf("user_data: got %x, want %x", req.UserData, want)
		}
		require.Len(t, req.UserData, 149)
	})

	t.Run("fails closed while the pending migration is unknown", func(t *testing.T) {
		nonce := strings.Repeat("ab", nonceNumDigits/2)
		unread := &AttestationData{}
		unreadable := &AttestationData{}
		unreadable.SetMigrationSource(
			staticMigrationStatus(nil, errors.New("intent log unavailable")),
		)
		for name, attData := range map[string]*AttestationData{
			"no source": unread, "source fails": unreadable,
		} {
			session := &fakeNSMSession{}
			rr := httptest.NewRecorder()
			attestationHandler(&nsmW{nsm: &fakeNSM{session: session}}, attData.UserData).ServeHTTP(
				rr,
				httptest.NewRequest(http.MethodGet, "/enclave/attestation?nonce="+nonce, nil),
			)
			require.Equal(t, http.StatusInternalServerError, rr.Code, name)
			require.Empty(t, session.requests, "%s: nothing may be attested", name)
		}
	})
}

func TestConfigureEnclaveInfoHandler(t *testing.T) {
	ssm := NewSSM(&fakeSSM{})
	rt := NewRuntimeState()
	s := &servers{cfg: testCfg, rm: http.NewServeMux(), rt: rt}
	nsm := &nsmW{nsm: newFakeNSM(t).withPCRs(map[uint][]byte{
		0: bytes.Repeat([]byte{0xab}, 48),
	})}
	migrator, err := NewMigrator(
		testCfg, nsm, ssm, newFakeS3(), newFakeKMS(), migrationIntentTestBucket,
	)
	require.NoError(t, err)
	migrator.SetSnapshot(Snapshot{
		predecessorPCR0: "previous", transitionReceipt: "attestation",
	})

	wantGenesis := &GenesisInfo{
		PCR0: strings.Repeat("cd", 48),
		Key: migration.KMSKeyStatus{
			ID: "genesis-key", State: keyStateDeleted,
			CheckedAt: time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC),
		},
	}

	require.NoError(t, s.ConfigureEnclaveInfoHandler(migrator))

	serve := func(t *testing.T) []byte {
		t.Helper()
		rr := httptest.NewRecorder()
		s.rm.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/enclave/v1/info", nil))
		require.Equal(t, http.StatusOK, rr.Code)
		return rr.Body.Bytes()
	}
	want := func(t *testing.T, status string, genesis *GenesisInfo) string {
		t.Helper()
		body, err := json.Marshal(RuntimeInfo{
			Version:                  Version,
			Status:                   status,
			CurrentPCR0:              strings.Repeat("ab", 48),
			PreviousPCR0:             "previous",
			PreviousPCR0Attestation:  "attestation",
			MigrationCooldownSeconds: int(testCfg.MigrationCooldown.Seconds()),
			MigrationIntentBucket:    migrationIntentTestBucket,
			Migration: &MigrationStatus{
				State: migrationStateNone, SourcePCR0: strings.Repeat("ab", 48),
			},
			UpstreamApp:  rt.UpstreamAppInfo(),
			KMSKeyLocked: testCfg.KMSLocked,
			Genesis:      genesis,
		})
		require.NoError(t, err)
		return string(body)
	}

	// Genesis is unknown until boot has found it.
	require.JSONEq(t, want(t, runtimeStatusCandidate, nil), string(serve(t)))

	rt.NotifyStarting()
	migrator.SetSnapshot(Snapshot{
		predecessorPCR0: "previous", transitionReceipt: "attestation",
		genesisPCR0: wantGenesis.PCR0, genesisKMSKeyID: wantGenesis.Key.ID,
	})
	genesisInfoOf(migrator).store(wantGenesis.PCR0, wantGenesis, migrationReadTTL)
	require.JSONEq(t, want(t, runtimeStatusStarting, wantGenesis), string(serve(t)))

	rt.NotifyReady()
	body := serve(t)
	require.JSONEq(t, want(t, runtimeStatusReady, wantGenesis), string(body))

	var got map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(body, &got))
	require.NotContains(t, got, "attestation_pubkey")
}

// The endpoint is unauthenticated, so it must not scan the intent log per request.
func TestConfigureEnclaveInfoHandlerReusesTheScannedStatus(t *testing.T) {
	ctx := context.Background()
	fx := newMigrationIntentFixture(t)
	m := &migrator{
		cfg: fx.log.cfg, intent: fx.log, pcr0: fx.source, bucket: fx.log.bucket,
		migrationStatus: newTTLCache[*MigrationStatus](1),
		candidateInfo:   newTTLCache[*CandidateInfo](1),
	}
	s := &servers{cfg: testCfg, rm: http.NewServeMux(), rt: NewRuntimeState()}
	require.NoError(t, s.ConfigureEnclaveInfoHandler(m))
	serve := func(t *testing.T) *MigrationStatus {
		t.Helper()
		rr := httptest.NewRecorder()
		s.rm.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/enclave/v1/info", nil))
		require.Equal(t, http.StatusOK, rr.Code)
		var got RuntimeInfo
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &got))
		return got.Migration
	}
	quiet := &MigrationStatus{State: migrationStateNone, SourcePCR0: fx.source}

	require.Equal(t, quiet, serve(t))

	_, err := fx.log.Request(ctx, fx.source, strings.Repeat("cd", 48))
	require.NoError(t, err)

	require.Equal(t, quiet, serve(t), "a request recorded within the TTL is not served yet")
	live, err := m.scanMigrationStatus(ctx)
	require.NoError(t, err)
	require.Equal(t, migrationStateCoolingDown, live.State,
		"the state machine must still read the log uncached")
}

func TestConfigureEnclaveInfoHandlerReportsInboundHandoff(t *testing.T) {
	requestedAt := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	rt := NewRuntimeState()
	s := &servers{cfg: testCfg, rm: http.NewServeMux(), rt: rt}
	inbound := &CandidateInfo{
		AwaitingHandoffFrom: strings.Repeat("ab", 48), RequestedAt: &requestedAt,
	}
	migrator := &migrationControlMigrator{
		previous:  &PreviousPCR0Info{PCR0: "genesis"},
		status:    &MigrationStatus{State: migrationStateNone},
		candidate: inbound,
	}
	require.NoError(t, s.ConfigureEnclaveInfoHandler(migrator))

	serve := func(t *testing.T) RuntimeInfo {
		t.Helper()
		rr := httptest.NewRecorder()
		s.rm.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/enclave/v1/info", nil))
		require.Equal(t, http.StatusOK, rr.Code)
		var got RuntimeInfo
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &got))
		return got
	}

	got := serve(t)
	require.Equal(t, runtimeStatusCandidate, got.Status)
	require.Equal(t, inbound, got.Candidate)

	// A candidate that cannot read the intent log is still a candidate.
	migrator.candidate, migrator.candidateErr = nil, errors.New("s3 unavailable")
	got = serve(t)
	require.Equal(t, runtimeStatusCandidate, got.Status)
	require.Nil(t, got.Candidate)

	// Only candidates report inbound handoffs.
	migrator.candidate, migrator.candidateErr = inbound, nil
	rt.NotifyStarting()
	got = serve(t)
	require.Equal(t, runtimeStatusStarting, got.Status)
	require.Nil(t, got.Candidate, "only a candidate reports an inbound handoff")
}

// A KMS that answers nothing must cost the endpoint nothing, and is asked again soon.
func TestConfigureEnclaveInfoHandlerServesUnknownGenesisKey(t *testing.T) {
	kms := newFakeKMS()
	kms.describeErr = errors.New("kms unreachable")
	s, m := enclaveInfoTestServer(t, kms)
	m.SetSnapshot(Snapshot{genesisPCR0: strings.Repeat("cd", 48), genesisKMSKeyID: "genesis-key"})
	require.NoError(t, s.ConfigureEnclaveInfoHandler(m))

	rr := httptest.NewRecorder()
	s.rm.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/enclave/v1/info", nil))

	require.Equal(t, http.StatusOK, rr.Code)
	var got RuntimeInfo
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &got))
	require.Equal(t, keyStateUnknown, got.Genesis.Key.State)
	expires := genesisInfoOf(m).entries[strings.Repeat("cd", 48)].expires
	require.WithinDuration(t, time.Now().Add(unknownKeyStateTTL), expires, time.Second)
}

func enclaveInfoTestServer(t *testing.T, kms KMSAPI) (*servers, Migrator) {
	t.Helper()

	s := &servers{
		cfg: testCfg,
		rm:  http.NewServeMux(),
		rt:  NewRuntimeState(),
	}
	nsm := &nsmW{nsm: newFakeNSM(t).withPCRs(map[uint][]byte{
		0: bytes.Repeat([]byte{0xab}, 48),
	})}
	migrator, err := NewMigrator(
		testCfg, nsm, NewSSM(&fakeSSM{}), newFakeS3(), kms, migrationIntentTestBucket,
	)
	require.NoError(t, err)
	return s, migrator
}

func TestConfigureEnclaveInfoHandlerFailsClosedOnStatusError(t *testing.T) {
	statusErr := fmt.Errorf("S3 unavailable: %w", errMigrationIntentStoreUnavailable)
	s := &servers{cfg: testCfg, rm: http.NewServeMux()}
	migrator := &migrationControlMigrator{statusErr: statusErr}
	require.NoError(t, s.ConfigureEnclaveInfoHandler(migrator))

	rr := httptest.NewRecorder()
	s.rm.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/enclave/v1/info", nil))

	require.Equal(t, http.StatusServiceUnavailable, rr.Code)
	require.Equal(t, "could not read migration status\n", rr.Body.String(),
		"the status code is public; the store's error names the deployment")
}

func assertCORSHeaders(t *testing.T, h http.Header) {
	t.Helper()

	for _, name := range []string{
		"Access-Control-Allow-Origin",
		"Access-Control-Allow-Methods",
		"Access-Control-Allow-Headers",
		"Access-Control-Expose-Headers",
	} {
		if h.Get(name) != "*" {
			t.Fatalf("%s: got %q, want *", name, h.Get(name))
		}
	}
	if h.Get("Access-Control-Max-Age") != "600" {
		t.Fatalf("Access-Control-Max-Age: got %q, want 600", h.Get("Access-Control-Max-Age"))
	}
}

// The forwarders are reachable only on the internal listener. The external mux
// sends the same paths to the application, which the test below pins.
func TestInternalMuxRoutesOTLPToTheForwarders(t *testing.T) {
	up := newFakeOTLPEndpoints(t)
	appURL, err := url.Parse("http://127.0.0.1:1")
	require.NoError(t, err)
	s := SetupHttpServers(
		NewRuntimeState(),
		Config{AppWebSrv: appURL},
		&nsmW{},
		NewTelemetry(testCfg, testAWS(t, newFakeCloudWatchLogs(), up.URL)),
		&AttestationData{},
		"token",
	).(*servers)

	for _, path := range []string{"/v1/logs", "/v1/traces", "/v1/metrics"} {
		post := func(authorization string) int {
			req := httptest.NewRequest(http.MethodPost, path, strings.NewReader("{}"))
			req.Header.Set("Content-Type", "application/json")
			if authorization != "" {
				req.Header.Set("Authorization", authorization)
			}
			rr := httptest.NewRecorder()
			s.int.Handler.ServeHTTP(rr, req)
			return rr.Code
		}

		require.Equal(t, http.StatusUnauthorized, post(""), "%s needs the runtime token", path)
		require.Empty(t, up.callsTo(path))
		require.Equal(t, http.StatusOK, post("Bearer token"), path)
		require.Len(t, up.callsTo(path), 1, "%s must reach its AWS endpoint", path)
	}
}

func TestExternalMuxSeparatesRuntimeAndApplicationRoutes(t *testing.T) {
	var proxied []string
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxied = append(proxied, r.URL.Path)
		w.WriteHeader(http.StatusOK)
	}))
	defer app.Close()

	appURL, err := url.Parse(app.URL)
	require.NoError(t, err)

	rt := NewRuntimeState()
	s := SetupHttpServers(
		rt,
		Config{AppWebSrv: appURL},
		&nsmW{},
		NewTelemetry(testCfg, nil),
		&AttestationData{},
		"token",
	).(*servers)
	require.NoError(t, s.ConfigureEnclaveInfoHandler(&migrationControlMigrator{
		previous: &PreviousPCR0Info{},
		status:   &MigrationStatus{},
	}))

	unavailable := func(t *testing.T) {
		nonce := strings.Repeat("ab", nonceNumDigits/2)
		for _, path := range []string{"/anything", "/enclave/attestation?nonce=" + nonce} {
			rr := httptest.NewRecorder()
			s.em.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, path, nil))
			require.Equal(t, http.StatusServiceUnavailable, rr.Code, path)
		}
		require.Empty(t, proxied, "nothing may be proxied before the app starts")
	}
	t.Run("a candidate serves no application and no attestation", unavailable)
	rt.NotifyStarting()
	t.Run("nor does a starting runtime", unavailable)

	rt.NotifyReady()

	t.Run("application routes reach the proxy", func(t *testing.T) {
		for _, route := range []struct {
			method string
			path   string
		}{
			{http.MethodGet, "/v1/info"},
			{http.MethodOptions, "/v1/orders"},
			{http.MethodPost, "/v1/metrics"},
			{http.MethodPost, "/v1/logs"},
			{http.MethodPost, "/v1/traces"},
			{http.MethodGet, "/enclavex/v1"},
			{http.MethodGet, "/anything"},
		} {
			rr := httptest.NewRecorder()
			s.em.ServeHTTP(rr, httptest.NewRequest(route.method, route.path, nil))
			require.Equal(t, http.StatusOK, rr.Code, "%s %s", route.method, route.path)
			require.Contains(t, proxied, route.path)
		}
	})

	t.Run("runtime routes are handled by the runtime", func(t *testing.T) {
		for _, route := range []struct {
			method string
			path   string
			status int
		}{
			{http.MethodGet, "/enclave/v1/info", http.StatusOK},
			// A ready request still requires a nonce.
			{http.MethodGet, "/enclave/attestation", http.StatusBadRequest},
			{http.MethodGet, "/enclave/v1/metrics", http.StatusNotFound},
			{http.MethodGet, "/enclave/v1/logs", http.StatusNotFound},
			{http.MethodGet, "/enclave/v1/traces", http.StatusNotFound},
			{http.MethodPost, "/enclave/v1/metrics", http.StatusNotFound},
			{http.MethodPost, "/enclave/v1/logs", http.StatusNotFound},
			{http.MethodPost, "/enclave/v1/traces", http.StatusNotFound},
		} {
			rr := httptest.NewRecorder()
			s.em.ServeHTTP(rr, httptest.NewRequest(route.method, route.path, nil))
			require.Equal(t, route.status, rr.Code, "%s %s", route.method, route.path)
			require.NotContains(t, proxied, route.path)
			assertCORSHeaders(t, rr.Header())
		}
	})

	t.Run("runtime namespace handles preflight and rejects unknown routes", func(t *testing.T) {
		for _, path := range []string{
			"/enclave/v1/info",
			"/enclave/v1/metrics",
			"/enclave/v1/logs",
			"/enclave/v1/traces",
		} {
			rr := httptest.NewRecorder()
			s.em.ServeHTTP(rr, httptest.NewRequest(http.MethodOptions, path, nil))
			require.Equal(t, http.StatusNoContent, rr.Code, path)
			assertCORSHeaders(t, rr.Header())
		}

		for _, route := range []struct {
			method string
			path   string
		}{
			{http.MethodGet, "/enclave/unknown"},
			{http.MethodGet, "/enclave/v1ish"},
			{http.MethodGet, "/enclave/v1/unknown"},
		} {
			rr := httptest.NewRecorder()
			s.em.ServeHTTP(rr, httptest.NewRequest(route.method, route.path, nil))
			require.Equal(t, http.StatusNotFound, rr.Code, "%s %s", route.method, route.path)
			require.NotContains(t, proxied, route.path)
		}

		rr := httptest.NewRecorder()
		s.em.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/enclave", nil))

		require.Contains(t, []int{
			http.StatusMovedPermanently,
			http.StatusTemporaryRedirect,
		}, rr.Code)
		require.Equal(t, "/enclave/", rr.Header().Get("Location"))
		require.NotContains(t, proxied, "/enclave")
	})
}

func TestProxiedRequestCarriesTheHTTPSScheme(t *testing.T) {
	var scheme string
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scheme = r.Header.Get("X-Forwarded-Proto")
	}))
	defer app.Close()

	appURL, err := url.Parse(app.URL)
	require.NoError(t, err)

	rt := NewRuntimeState()
	s := SetupHttpServers(
		rt, Config{AppWebSrv: appURL}, &nsmW{}, NewTelemetry(testCfg, nil), &AttestationData{}, "token",
	).(*servers)
	rt.NotifyStarting()
	rt.NotifyReady()

	// An https target marks the request as arriving over TLS, as the public listener's do.
	r := httptest.NewRequest(http.MethodGet, "https://enclave.test/anything", nil)
	r.Header.Set("X-Forwarded-Proto", "http")
	rr := httptest.NewRecorder()
	s.em.ServeHTTP(rr, r)

	require.Equal(t, http.StatusOK, rr.Code)
	require.Equal(t, "https", scheme)
}

// A query part Go cannot parse, such as one with a semicolon, still reaches the application.
func TestProxiedRequestKeepsTheQueryAsSent(t *testing.T) {
	var query string
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query = r.URL.RawQuery
	}))
	defer app.Close()

	appURL, err := url.Parse(app.URL)
	require.NoError(t, err)

	rt := NewRuntimeState()
	s := SetupHttpServers(
		rt, Config{AppWebSrv: appURL}, &nsmW{}, NewTelemetry(testCfg, nil), &AttestationData{}, "token",
	).(*servers)
	rt.NotifyStarting()
	rt.NotifyReady()

	r := httptest.NewRequest(http.MethodGet, "https://enclave.test/search?q=a;b&limit=10", nil)
	rr := httptest.NewRecorder()
	s.em.ServeHTTP(rr, r)

	require.Equal(t, []any{http.StatusOK, "q=a;b&limit=10"}, []any{rr.Code, query})
}

// An upgrade needs the client's socket, so the response wrappers the public
// handler adds must not hide http.Hijacker from the proxy.
func TestProxiedUpgradeReachesTheClientSocket(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = conn.Write([]byte("HTTP/1.1 101 Switching Protocols\r\n" +
			"Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n"))
	}))
	defer app.Close()

	appURL, err := url.Parse(app.URL)
	require.NoError(t, err)

	rt := NewRuntimeState()
	s := SetupHttpServers(
		rt, Config{AppWebSrv: appURL}, &nsmW{}, NewTelemetry(testCfg, nil), &AttestationData{}, "token",
	).(*servers)
	rt.NotifyStarting()
	rt.NotifyReady()

	// The real public handler, so every wrapper it installs is in the way.
	public := httptest.NewServer(s.ext.Handler)
	defer public.Close()

	conn, err := net.Dial("tcp", strings.TrimPrefix(public.URL, "http://"))
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	require.NoError(t, conn.SetDeadline(time.Now().Add(10*time.Second)))
	_, err = conn.Write([]byte("GET /ws HTTP/1.1\r\nHost: enclave.test\r\n" +
		"Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n"))
	require.NoError(t, err)
	status, err := bufio.NewReader(conn).ReadString('\n')
	require.NoError(t, err)

	require.Equal(t, "HTTP/1.1 101 Switching Protocols\r\n", status)
}

type recordedSpans struct {
	spans []sdktrace.ReadOnlySpan
}

func (e *recordedSpans) ExportSpans(_ context.Context, spans []sdktrace.ReadOnlySpan) error {
	e.spans = append(e.spans, spans...)
	return nil
}

func (e *recordedSpans) Shutdown(context.Context) error { return nil }

func (e *recordedSpans) named(t *testing.T, name string) sdktrace.ReadOnlySpan {
	t.Helper()
	for _, span := range e.spans {
		if span.Name() == name {
			return span
		}
	}
	require.Failf(t, "span not recorded", "%q", name)
	return nil
}

func spanAttributes(span sdktrace.ReadOnlySpan) map[string]string {
	attrs := map[string]string{}
	for _, kv := range span.Attributes() {
		attrs[string(kv.Key)] = kv.Value.String()
	}
	return attrs
}

func TestRuntimeSpans(t *testing.T) {
	const (
		callerTraceID = "4bf92f3577b34da6a3ce929d0e0e4736"
		callerSpanID  = "00f067aa0ba902b7"
		callerParent  = "00-" + callerTraceID + "-" + callerSpanID + "-01"
	)

	var received http.Header
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	defer app.Close()
	appURL, err := url.Parse(app.URL)
	require.NoError(t, err)

	recorded := &recordedSpans{}
	previous := otel.GetTracerProvider()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSyncer(recorded))
	otel.SetTracerProvider(provider)
	// The global delegate keeps pointing at provider after previous is restored,
	// so shut it down to stop later tests' spans reaching recorded.
	t.Cleanup(func() {
		otel.SetTracerProvider(previous)
		_ = provider.Shutdown(context.Background())
	})

	setup := func(t *testing.T, traced bool, rt *runtimeState) *servers {
		t.Helper()
		s := SetupHttpServers(
			rt,
			Config{AppWebSrv: appURL, ExportTraces: traced},
			&nsmW{},
			NewTelemetry(testCfg, nil),
			&AttestationData{},
			"token",
		).(*servers)
		require.NoError(t, s.ConfigureEnclaveInfoHandler(&migrationControlMigrator{
			previous: &PreviousPCR0Info{},
			status:   &MigrationStatus{},
		}))
		return s
	}
	ready := func() *runtimeState {
		rt := NewRuntimeState()
		rt.NotifyReady()
		return rt
	}
	serve := func(s *servers, r *http.Request) *httptest.ResponseRecorder {
		recorded.spans = nil
		rr := httptest.NewRecorder()
		s.em.ServeHTTP(rr, r)
		return rr
	}
	fromCaller := func() *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/orders/42?token=secret", nil)
		r.Header.Set("Traceparent", callerParent)
		r.Header.Set("Tracestate", "vendor=secret")
		r.Header.Set("User-Agent", "secret-agent")
		r.Header.Set("X-Forwarded-For", "203.0.113.7")
		return r
	}

	t.Run("does nothing unless traces are exported", func(t *testing.T) {
		rr := serve(setup(t, false, ready()), fromCaller())

		require.Equal(t, http.StatusOK, rr.Code)
		require.Empty(t, recorded.spans)
		require.Equal(t, callerParent, received.Get("Traceparent"))
		require.Equal(t, "vendor=secret", received.Get("Tracestate"))
	})

	t.Run("a proxied request is a new root that only links the caller", func(t *testing.T) {
		rr := serve(setup(t, true, ready()), fromCaller())
		require.Equal(t, http.StatusOK, rr.Code)
		require.Len(t, recorded.spans, 2)

		proxy := recorded.named(t, "proxy")
		require.Equal(t, trace.SpanKindServer, proxy.SpanKind())
		require.False(t, proxy.Parent().IsValid())
		require.NotEqual(t, callerTraceID, proxy.SpanContext().TraceID().String())
		require.Len(t, proxy.Links(), 1)
		link := proxy.Links()[0].SpanContext
		require.Equal(t, callerTraceID, link.TraceID().String())
		require.Equal(t, callerSpanID, link.SpanID().String())
		require.Empty(t, link.TraceState().String(), "tracestate must not reach X-Ray")

		upstream := recorded.named(t, "upstream")
		require.Equal(t, trace.SpanKindClient, upstream.SpanKind())
		require.Equal(t, proxy.SpanContext().TraceID(), upstream.SpanContext().TraceID())
		require.Equal(t, proxy.SpanContext().SpanID(), upstream.Parent().SpanID())

		require.Equal(
			t,
			"00-"+upstream.SpanContext().TraceID().String()+"-"+
				upstream.SpanContext().SpanID().String()+"-01",
			received.Get("Traceparent"),
			"the app's spans must become children of the runtime's",
		)
		require.Empty(t, received.Get("Tracestate"))

		// Exact, so a new attribute can't export request data unnoticed.
		require.Equal(t, map[string]string{
			"http.request.method":       http.MethodGet,
			"http.response.status_code": "200",
		}, spanAttributes(proxy))
		require.Equal(t, map[string]string{
			"http.request.method":       http.MethodGet,
			"http.response.status_code": "200",
			"server.address":            appURL.Hostname(),
		}, spanAttributes(upstream))
	})

	t.Run("a request without trace context has no link", func(t *testing.T) {
		serve(setup(t, true, ready()), httptest.NewRequest(http.MethodGet, "/orders", nil))

		require.Empty(t, recorded.named(t, "proxy").Links())
	})

	t.Run("a non-standard method is not exported", func(t *testing.T) {
		serve(setup(t, true, ready()), httptest.NewRequest("BREW", "/orders", nil))

		require.Equal(
			t,
			"_OTHER",
			spanAttributes(recorded.named(t, "proxy"))["http.request.method"],
		)
		require.Equal(
			t,
			"_OTHER",
			spanAttributes(recorded.named(t, "upstream"))["http.request.method"],
		)
	})

	t.Run("runtime routes are named by route class", func(t *testing.T) {
		s := setup(t, true, ready())
		for path, name := range map[string]string{
			"/enclave/v1/info":     "enclave-info",
			"/enclave/attestation": "enclave-attestation",
		} {
			serve(s, httptest.NewRequest(http.MethodGet, path, nil))
			require.Len(t, recorded.spans, 1, path)
			require.Equal(t, name, recorded.spans[0].Name())
			require.Equal(t, trace.SpanKindServer, recorded.spans[0].SpanKind())
		}
	})

	t.Run("polled and unmatched runtime routes have no span", func(t *testing.T) {
		s := setup(t, true, ready())
		for _, r := range []*http.Request{
			httptest.NewRequest(http.MethodGet, "/health", nil),
			httptest.NewRequest(http.MethodGet, "/enclave/unknown", nil),
			httptest.NewRequest(http.MethodOptions, "/enclave/v1/info", nil),
		} {
			serve(s, r)
			require.Empty(t, recorded.spans, r.URL.Path)
		}
	})

	t.Run("the runtime's own 503 is recorded", func(t *testing.T) {
		rr := serve(
			setup(t, true, NewRuntimeState()),
			httptest.NewRequest(http.MethodGet, "/orders", nil),
		)

		require.Equal(t, http.StatusServiceUnavailable, rr.Code)
		require.Len(t, recorded.spans, 1)
		proxy := recorded.named(t, "proxy")
		require.Equal(t, codes.Error, proxy.Status().Code)
		require.Equal(t, "503", spanAttributes(proxy)["http.response.status_code"])
	})

	t.Run("the proxy's own 502 is recorded", func(t *testing.T) {
		app.Close()

		rr := serve(setup(t, true, ready()), fromCaller())

		require.Equal(t, http.StatusBadGateway, rr.Code)
		proxy := recorded.named(t, "proxy")
		require.Equal(t, codes.Error, proxy.Status().Code)
		require.Equal(t, "502", spanAttributes(proxy)["http.response.status_code"])
		upstream := recorded.named(t, "upstream")
		require.Equal(t, codes.Error, upstream.Status().Code)
		require.Equal(t, "upstream request failed", upstream.Status().Description)
		require.NotContains(t, spanAttributes(upstream), "http.response.status_code")
	})
}

func TestSignedProxiedResponse(t *testing.T) {
	var received []byte
	status := http.StatusCreated
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received, _ = io.ReadAll(r.Body)
		out := append([]byte("echo:"), received...)
		// Like typical compression middleware.
		if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			var buf bytes.Buffer
			zw := gzip.NewWriter(&buf)
			_, _ = zw.Write(out)
			_ = zw.Close()
			w.Header().Set("Content-Encoding", "gzip")
			out = buf.Bytes()
		}
		w.WriteHeader(status)
		_, _ = w.Write(out)
	}))
	defer app.Close()
	appURL, err := url.Parse(app.URL)
	require.NoError(t, err)

	rt := NewRuntimeState()
	rt.NotifyReady()
	attData := &AttestationData{}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	s := SetupHttpServers(
		rt, Config{AppWebSrv: appURL}, &nsmW{}, NewTelemetry(testCfg, nil), attData, "token",
	).(*servers)

	nonce := strings.Repeat("ab", nonceNumDigits/2)
	serveURI := func(uri string, header http.Header) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, uri, strings.NewReader("amount=10"))
		maps.Copy(req.Header, header)
		rr := httptest.NewRecorder()
		s.em.ServeHTTP(rr, req)
		return rr
	}
	serve := func(nonce string) *httptest.ResponseRecorder {
		if nonce == "" {
			return serveURI("/orders?x=1", nil)
		}
		return serveURI("/orders?x=1", http.Header{signNonceHeader: {nonce}})
	}

	t.Run("fails closed without a signing key, before the app sees it", func(t *testing.T) {
		require.Equal(t, http.StatusServiceUnavailable, serve(nonce).Code)
		require.Nil(t, received)
	})

	attData.SetResponseSigningKey(key)

	t.Run("rejects a malformed nonce before the app sees it", func(t *testing.T) {
		for name, nonces := range map[string][]string{
			"not 20 bytes": {strings.Repeat("ab", nonceNumDigits/2-1)},
			"not hex":      {strings.Repeat("zz", nonceNumDigits/2)},
			"repeated":     {nonce, nonce},
		} {
			rr := serveURI("/orders", http.Header{signNonceHeader: nonces})
			require.Equal(t, http.StatusBadRequest, rr.Code, name)
		}
		require.Nil(t, received)
	})

	t.Run("signs the response when asked", func(t *testing.T) {
		before := time.Now().Truncate(time.Millisecond)
		rr := serve(nonce)
		require.Equal(t, http.StatusCreated, rr.Code)
		require.Equal(t, "amount=10", string(received), "the app still gets the body")
		require.Equal(t, "echo:amount=10", rr.Body.String())
		requireSigned(
			t, key, rr.Header(),
			http.MethodPost, "/orders?x=1", nonce, []byte("amount=10"), rr.Code, rr.Body.Bytes(),
		)
		ms, err := strconv.ParseInt(rr.Header().Get(timestampHeader), 10, 64)
		require.NoError(t, err)
		require.WithinRange(t, time.UnixMilli(ms), before, time.Now())
		require.Subset(t, rr.Header().Values("Access-Control-Expose-Headers"),
			[]string{signatureHeader, timestampHeader})
		require.Equal(t, "no-store", rr.Header().Get("Cache-Control"))
	})

	// Browsers always decompress and send "/a?" or "/a" interchangeably, so the
	// signature must cover the decoded body and drop an empty query.
	t.Run("signs what a browser sees", func(t *testing.T) {
		rr := serveURI("/orders?", http.Header{
			signNonceHeader: {nonce}, "Accept-Encoding": {"gzip, br"},
		})
		require.Equal(t, http.StatusCreated, rr.Code)
		require.Empty(t, rr.Header().Get("Content-Encoding"))
		require.Equal(t, "echo:amount=10", rr.Body.String())
		requireSigned(
			t, key, rr.Header(),
			http.MethodPost, "/orders", nonce, []byte("amount=10"), rr.Code, rr.Body.Bytes(),
		)
	})

	t.Run("leaves other responses unsigned", func(t *testing.T) {
		rr := serve("")
		require.Equal(t, http.StatusCreated, rr.Code)
		require.Empty(t, rr.Header().Get(signatureHeader))
	})

	t.Run("signs an unsuccessful response like any other", func(t *testing.T) {
		status = http.StatusConflict
		defer func() { status = http.StatusCreated }()
		rr := serve(nonce)
		require.Equal(t, http.StatusConflict, rr.Code)
		require.Equal(t, "echo:amount=10", rr.Body.String())
		requireSigned(
			t, key, rr.Header(),
			http.MethodPost, "/orders?x=1", nonce, []byte("amount=10"), rr.Code, rr.Body.Bytes(),
		)
	})

	t.Run("signs the proxy's own 502 when the app is down", func(t *testing.T) {
		app.Close()
		rr := serve(nonce)
		require.Equal(t, http.StatusBadGateway, rr.Code)
		requireSigned(
			t, key, rr.Header(),
			http.MethodPost, "/orders?x=1", nonce, []byte("amount=10"), rr.Code, rr.Body.Bytes(),
		)
	})
}

func TestSignedGRPCResponse(t *testing.T) {
	const service = "/test.v1.Service/"
	message := []byte{0x0a, 0x03, 'k', 'e', 'y'}
	frame := func(compressed byte, messages ...[]byte) []byte {
		var out []byte
		for _, m := range messages {
			out = append(out, compressed)
			out = binary.BigEndian.AppendUint32(out, uint32(len(m)))
			out = append(out, m...)
		}
		return out
	}
	respond := func(header http.Header, body []byte, trailers http.Header) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/grpc")
			maps.Copy(w.Header(), header)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(body)
			maps.Copy(w.Header(), trailers)
		}
	}
	ok := http.Header{http.TrailerPrefix + "Grpc-Status": {"0"}}
	for _, tc := range []struct {
		rpc        string
		handler    http.HandlerFunc
		body       []byte
		status     string // grpc-status as received, in headers or trailers
		inTrailers bool
		signed     bool
	}{
		{
			// grpc-go's own server sends trailers it never announced.
			rpc: "Unannounced", handler: respond(nil, frame(0, message), ok),
			body: frame(0, message), status: "0", inTrailers: true, signed: true,
		},
		{
			// grpc-go's ServeHTTP announces them in a Trailer header.
			rpc: "Announced", handler: respond(
				http.Header{"Trailer": {"Grpc-Status, Grpc-Message"}},
				frame(0, message), http.Header{"Grpc-Status": {"0"}},
			),
			body: frame(0, message), status: "0", inTrailers: true, signed: true,
		},
		{
			rpc: "TrailersOnly", handler: respond(http.Header{"Grpc-Status": {"5"}}, nil, nil),
			body: []byte{}, status: "5",
		},
		{
			rpc: "Failed", handler: respond(nil, frame(0, message),
				http.Header{http.TrailerPrefix + "Grpc-Status": {"13"}}),
			body: frame(0, message), status: "13", inTrailers: true, signed: true,
		},
		{
			rpc: "Compressed", handler: respond(nil, frame(1, message), ok),
			body: frame(1, message), status: "0", inTrailers: true,
		},
		{
			rpc: "Streamed", handler: respond(nil, frame(0, message, message), ok),
			body: frame(0, message, message), status: "0", inTrailers: true,
		},
	} {
		t.Run(tc.rpc, func(t *testing.T) {
			app := httptest.NewUnstartedServer(tc.handler)
			app.Config.Protocols = new(http.Protocols)
			app.Config.Protocols.SetUnencryptedHTTP2(true)
			app.Start()
			defer app.Close()
			appURL, err := url.Parse(app.URL)
			require.NoError(t, err)

			rt := NewRuntimeState()
			rt.NotifyReady()
			attData := &AttestationData{}
			key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, ed25519.SeedSize))
			attData.SetResponseSigningKey(key)
			s := SetupHttpServers(
				rt, Config{AppWebSrv: appURL}, &nsmW{}, NewTelemetry(testCfg, nil), attData, "token",
			).(*servers)
			front := httptest.NewUnstartedServer(s.ext.Handler)
			front.EnableHTTP2 = true
			front.StartTLS()
			defer front.Close()

			nonce := strings.Repeat("cd", nonceNumDigits/2)
			req, err := http.NewRequest(
				http.MethodPost, front.URL+service+tc.rpc, bytes.NewReader(frame(0, nil)),
			)
			require.NoError(t, err)
			req.Header.Set("Content-Type", "application/grpc")
			req.Header.Set("TE", "trailers")
			req.Header.Set(signNonceHeader, nonce)
			resp, err := front.Client().Do(req)
			require.NoError(t, err)
			defer func() { _ = resp.Body.Close() }()
			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)

			require.Equal(t, 2, resp.ProtoMajor)
			require.Equal(t, http.StatusOK, resp.StatusCode)
			require.Equal(t, tc.body, body)
			if tc.inTrailers {
				require.Equal(t, tc.status, resp.Trailer.Get("Grpc-Status"))
				require.Empty(t, resp.Header.Get("Grpc-Status"), "status sent only once")
			} else {
				require.Equal(t, tc.status, resp.Header.Get("Grpc-Status"))
			}
			if !tc.signed {
				require.Empty(t, resp.Header.Get(signatureHeader))
				return
			}
			code, err := strconv.Atoi(tc.status)
			require.NoError(t, err)
			requireSigned(
				t, key, resp.Header,
				http.MethodPost, service+tc.rpc, nonce, nil, code, message,
			)
		})
	}
}

func TestSignedRequestBodyReadError(t *testing.T) {
	attData := &AttestationData{}
	attData.SetResponseSigningKey(ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)))
	h := signResponses(attData, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("the app must not see a signed request whose body could not be read")
	}))
	body := iotest.ErrReader(errors.New("client went away"))
	req := httptest.NewRequest(http.MethodPost, "/orders", body)
	req.Header.Set(signNonceHeader, strings.Repeat("ab", nonceNumDigits/2))
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	require.Equal(t, http.StatusBadRequest, rr.Code)
}

func TestSignedRequestSizeLimit(t *testing.T) {
	for _, unknownLength := range []bool{false, true} {
		t.Run(fmt.Sprintf("unknown_length=%t", unknownLength), func(t *testing.T) {
			attData := &AttestationData{}
			attData.SetResponseSigningKey(ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)))
			called := false
			h := signResponses(attData, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				called = true
			}))
			body := strings.NewReader(strings.Repeat("x", maxSignedRequestBytes+1))
			req := httptest.NewRequest(http.MethodPost, "/orders", body)
			if unknownLength {
				req.ContentLength = -1
			}
			req.Header.Set(signNonceHeader, strings.Repeat("ab", nonceNumDigits/2))
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, req)
			require.Equal(t, http.StatusRequestEntityTooLarge, rr.Code)
			require.False(t, called, "reject before the app sees the request")
			require.Empty(t, rr.Header().Get(signatureHeader))
		})
	}
}

func TestSignedResponseSizeLimit(t *testing.T) {
	t.Run("bodies at the limit are accepted", func(t *testing.T) {
		attData := &AttestationData{}
		attData.SetResponseSigningKey(ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)))
		h := signResponses(attData, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(r.Body)
			require.NoError(t, err)
			require.Len(t, body, maxSignedRequestBytes)
			n, err := w.Write(make([]byte, maxSignedResponseBytes))
			require.NoError(t, err)
			require.Equal(t, maxSignedResponseBytes, n)
		}))
		req := httptest.NewRequest(http.MethodPost, "/orders",
			bytes.NewReader(make([]byte, maxSignedRequestBytes)))
		req.Header.Set(signNonceHeader, strings.Repeat("ab", nonceNumDigits/2))
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		require.Equal(t, http.StatusOK, rr.Code)
		require.Equal(t, maxSignedResponseBytes, rr.Body.Len())
		require.NotEmpty(t, rr.Header().Get(signatureHeader))
	})

	t.Run("an oversized response that skips the proxy gets a 502", func(t *testing.T) {
		attData := &AttestationData{}
		attData.SetResponseSigningKey(ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)))
		var overflowErr, laterErr error
		h := signResponses(attData, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("prefix"))
			_, overflowErr = w.Write(make([]byte, maxSignedResponseBytes))
			// This fits if overflow merely rejects the previous Write and forgets it.
			_, laterErr = w.Write([]byte("tail"))
		}))
		req := httptest.NewRequest(http.MethodGet, "/orders", nil)
		req.Header.Set(signNonceHeader, strings.Repeat("ab", nonceNumDigits/2))
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		require.Error(t, overflowErr)
		require.Error(t, laterErr, "overflow must persist across writes")
		require.Equal(t, http.StatusBadGateway, rr.Code)
		require.Empty(t, rr.Header().Get(signatureHeader))
		require.NotContains(t, rr.Body.String(), "prefix")
	})

	t.Run("an oversized proxied response drops the connection", func(t *testing.T) {
		app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.Copy(w, strings.NewReader(strings.Repeat("x", maxSignedResponseBytes+1)))
		}))
		t.Cleanup(app.Close)
		appURL, err := url.Parse(app.URL)
		require.NoError(t, err)
		rt := NewRuntimeState()
		rt.NotifyReady()
		attData := &AttestationData{}
		attData.SetResponseSigningKey(ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)))
		s := SetupHttpServers(
			rt, Config{AppWebSrv: appURL}, &nsmW{}, NewTelemetry(testCfg, nil), attData, "token",
		).(*servers)
		// Use a real server: ReverseProxy suppresses ErrAbortHandler in direct unit calls.
		public := httptest.NewServer(s.ext.Handler)
		t.Cleanup(public.Close)
		client := public.Client()
		client.Timeout = 2 * time.Second
		req, err := http.NewRequest(http.MethodGet, public.URL+"/orders", nil)
		require.NoError(t, err)
		req.Header.Set(signNonceHeader, strings.Repeat("ab", nonceNumDigits/2))
		res, err := client.Do(req)
		if res != nil {
			_ = res.Body.Close()
		}
		require.ErrorIs(t, err, io.EOF, "ReverseProxy drops the connection")
		require.Nil(t, res)
	})
}

func TestSignedEnclaveInfo(t *testing.T) {
	attData := &AttestationData{}
	s := &servers{cfg: testCfg, rm: http.NewServeMux(), rt: NewRuntimeState(), attData: attData}
	require.NoError(t, s.ConfigureEnclaveInfoHandler(&migrationControlMigrator{
		previous: &PreviousPCR0Info{},
		status:   &MigrationStatus{},
	}))
	request := func(method, nonce string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/enclave/v1/info", nil)
		if nonce != "" {
			req.Header.Set(signNonceHeader, nonce)
		}
		rr := httptest.NewRecorder()
		s.rm.ServeHTTP(rr, req)
		return rr
	}
	nonce := strings.Repeat("ef", nonceNumDigits/2)

	// A candidate has no signing key yet; plain readers still get the info.
	rr := request(http.MethodGet, "")
	require.Equal(t, http.StatusOK, rr.Code)
	rr = request(http.MethodGet, nonce)
	require.Equal(t, http.StatusServiceUnavailable, rr.Code)

	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{5}, ed25519.SeedSize))
	attData.SetResponseSigningKey(key)
	rr = request(http.MethodGet, nonce)
	require.Equal(t, http.StatusOK, rr.Code)
	requireSigned(
		t, key, rr.Header(),
		http.MethodGet, "/enclave/v1/info", nonce, nil, rr.Code, rr.Body.Bytes(),
	)

	// GET patterns also serve HEAD, whose response reaches the client bodiless;
	// the method keeps it from passing as an empty GET.
	rr = request(http.MethodHead, nonce)
	require.Equal(t, http.StatusOK, rr.Code)
	requireSigned(
		t, key, rr.Header(), http.MethodHead, "/enclave/v1/info", nonce, nil, rr.Code, nil,
	)
}

// requireSigned checks the X-Enclave-Signature in header over status and
// response, for a request with method, target, the hex nonce, and request.
func requireSigned(
	t *testing.T, key ed25519.PrivateKey, header http.Header,
	method, target, nonce string, request []byte, status int, response []byte,
) {
	t.Helper()
	rawNonce, err := hex.DecodeString(nonce)
	require.NoError(t, err)
	sig, err := base64.StdEncoding.DecodeString(header.Get(signatureHeader))
	require.NoError(t, err)
	ms, err := strconv.ParseInt(header.Get(timestampHeader), 10, 64)
	require.NoError(t, err)
	msg := signing.ResponseMessage(
		method, target, rawNonce, time.UnixMilli(ms), request, status, response,
	)
	require.True(t, ed25519.Verify(key.Public().(ed25519.PublicKey), msg, sig))
}

func TestEnclaveMigrationServesStoredRecords(t *testing.T) {
	ctx := context.Background()
	fx := newMigrationIntentFixture(t)
	s3c := &countingS3{S3API: fx.s3}
	fx.log.s3 = s3c
	fx.log.bucket = stateOriginTestMigrationIntentBucket()

	_, err := fx.log.Request(ctx, fx.source, strings.Repeat("cd", 48))
	require.NoError(t, err)
	own := fx.s3.objects[migrationIntentObjectKey(fx.source, 1)][0]

	ancestor := strings.Repeat("12", 48)
	ancestorBytes := mustDecodeHex(t, ancestor)
	ancestorFinPublished := time.Now().Add(-time.Hour).UTC()
	seedHandoff(t, fx.s3, fx.signer, ancestorBytes,
		testGenerationSnapshot(fx.pcr0, ancestorBytes, "ancestor-key"), ancestorFinPublished)
	ancestorReqObj := fx.s3.objects[migrationIntentObjectKey(ancestor, 1)][0]
	ancestorFinObj := fx.s3.objects[migrationIntentObjectKey(ancestor, 2)][0]

	kms := newFakeKMS()
	kms.keyStates = map[string]*kmstypes.KeyMetadata{
		"ancestor-key": {KeyState: kmstypes.KeyStateEnabled},
	}
	m := &migrator{
		cfg: fx.log.cfg, intent: fx.log, pcr0: fx.source, bucket: fx.log.bucket,
		kmsAPI:      kms,
		generations: newTTLCache[*MigrationGeneration](migrationReadCacheEntries),
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{5}, ed25519.SeedSize))
	attData := &AttestationData{}
	attData.SetResponseSigningKey(key)
	s := &servers{cfg: testCfg, rm: http.NewServeMux(), rt: NewRuntimeState(), attData: attData}
	require.NoError(t, s.ConfigureEnclaveInfoHandler(m))
	nonce := strings.Repeat("ef", nonceNumDigits/2)

	t.Run("503 before boot walk without touching S3", func(t *testing.T) {
		readsBefore := s3c.reads.Load()
		req := httptest.NewRequest(http.MethodGet, "/enclave/v1/migration", nil)
		rr := httptest.NewRecorder()
		s.rm.ServeHTTP(rr, req)

		require.Equal(t, http.StatusServiceUnavailable, rr.Code)
		require.Equal(t, readsBefore, s3c.reads.Load())
	})

	m.SetSnapshot(Snapshot{genesisPCR0: ancestor})
	require.NoError(t, m.RefreshMigrationGraph(ctx))

	// Without a PCR0 the enclave serves its own log: each object as stored, with
	// the time S3 published it.
	t.Run("its own log by default", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/enclave/v1/migration", nil)
		req.Header.Set(signNonceHeader, nonce)
		rr := httptest.NewRecorder()
		s.rm.ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code)
		requireSigned(
			t, key, rr.Header(),
			http.MethodGet, req.RequestURI, nonce, nil, rr.Code, rr.Body.Bytes(),
		)
		var got MigrationGeneration
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &got))
		require.Equal(t, MigrationGeneration{
			PCR0:    fx.source,
			Records: []migration.Record{{PublishedAt: own.lastModified, Object: own.body}},
		}, got)
	})

	// Allowlisted ancestor logs are served by PCR0, so a verifier can walk the lineage.
	t.Run("another generation's log by its PCR0", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/enclave/v1/migration?pcr0="+ancestor, nil)
		req.Header.Set(signNonceHeader, nonce)
		rr := httptest.NewRecorder()
		s.rm.ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code)
		requireSigned(
			t, key, rr.Header(),
			http.MethodGet, req.RequestURI, nonce, nil, rr.Code, rr.Body.Bytes(),
		)
		var got MigrationGeneration
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &got))
		require.Equal(t, ancestor, got.PCR0)
		require.Len(t, got.Records, 2)
		if got.Records[0].PublishedAt.After(got.Records[1].PublishedAt) {
			got.Records[0], got.Records[1] = got.Records[1], got.Records[0]
		}
		require.Equal(t, migration.Record{
			PublishedAt: ancestorReqObj.lastModified, Object: ancestorReqObj.body,
		}, got.Records[0])
		require.Equal(t, ancestorFinObj.lastModified, got.Records[1].PublishedAt)
		require.Equal(t, json.RawMessage(ancestorFinObj.body), got.Records[1].Object)
		require.NotNil(t, got.Records[1].Key)
		require.Equal(t, "ancestor-key", got.Records[1].Key.ID)
		require.Equal(t, keyStateExists, got.Records[1].Key.State)
	})

	t.Run("an uppercase PCR0 is lowercased", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet,
			"/enclave/v1/migration?pcr0="+strings.ToUpper(ancestor), nil)
		req.Header.Set(signNonceHeader, nonce)
		rr := httptest.NewRecorder()
		s.rm.ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code)
		requireSigned(
			t, key, rr.Header(),
			http.MethodGet, req.RequestURI, nonce, nil, rr.Code, rr.Body.Bytes(),
		)
		var got MigrationGeneration
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &got))
		require.Equal(t, ancestor, got.PCR0)
		require.Len(t, got.Records, 2)
	})

	t.Run("unknown PCR0 returns 404 without touching S3", func(t *testing.T) {
		unknownPCR0 := strings.Repeat("ff", 48)
		readsBefore := s3c.reads.Load()

		for _, signed := range []bool{false, true} {
			req := httptest.NewRequest(
				http.MethodGet, "/enclave/v1/migration?pcr0="+unknownPCR0, nil,
			)
			if signed {
				req.Header.Set(signNonceHeader, nonce)
			}
			rr := httptest.NewRecorder()
			s.rm.ServeHTTP(rr, req)

			require.Equal(t, http.StatusNotFound, rr.Code)
			if signed {
				requireSigned(
					t, key, rr.Header(),
					http.MethodGet, req.RequestURI, nonce, nil, rr.Code, rr.Body.Bytes(),
				)
			}
		}
		require.Equal(t, readsBefore, s3c.reads.Load())
		m.generations.mu.Lock()
		_, cached := m.generations.entries[unknownPCR0]
		m.generations.mu.Unlock()
		require.False(t, cached)
	})

	t.Run("zero-record allowlisted generation is cached", func(t *testing.T) {
		deadEnd := strings.Repeat("34", 48)
		(*m.generationAllowlist.Load())[deadEnd] = true

		readsBefore := s3c.reads.Load()
		rr1 := httptest.NewRecorder()
		s.rm.ServeHTTP(rr1, httptest.NewRequest(
			http.MethodGet, "/enclave/v1/migration?pcr0="+deadEnd, nil,
		))
		require.Equal(t, http.StatusOK, rr1.Code)
		var got MigrationGeneration
		require.NoError(t, json.Unmarshal(rr1.Body.Bytes(), &got))
		require.Equal(t, MigrationGeneration{PCR0: deadEnd, Records: []migration.Record{}}, got)
		readsAfterFirst := s3c.reads.Load()
		require.Greater(t, readsAfterFirst, readsBefore)

		rr2 := httptest.NewRecorder()
		s.rm.ServeHTTP(rr2, httptest.NewRequest(
			http.MethodGet, "/enclave/v1/migration?pcr0="+deadEnd, nil,
		))
		require.Equal(t, http.StatusOK, rr2.Code)
		require.Equal(t, readsAfterFirst, s3c.reads.Load())
	})

	// A handoff names the key its snapshot hands off, with that key's latest
	// state; the log is reused for migrationReadTTL.
	t.Run("a handoff carries its key's state, cached", func(t *testing.T) {
		targetPCR0 := strings.Repeat("56", 48)
		(*m.generationAllowlist.Load())[targetPCR0] = true
		targetKMSKeyID := "successor-key"
		finalisationRecord := fx.finalised(t, 2,
			fx.handoff(t, strings.Repeat("78", 48), targetKMSKeyID))
		handoffPublished := time.Now().Add(-time.Minute).UTC()
		fx.s3.putRawObjectAt(migrationIntentObjectKey(targetPCR0, 2),
			finalisationRecord, handoffPublished)
		kms.keyStates[targetKMSKeyID] = &kmstypes.KeyMetadata{
			KeyState: kmstypes.KeyStatePendingDeletion,
		}
		serve := func(t *testing.T) MigrationGeneration {
			t.Helper()
			rr := httptest.NewRecorder()
			s.rm.ServeHTTP(rr, httptest.NewRequest(http.MethodGet,
				"/enclave/v1/migration?pcr0="+targetPCR0, nil))
			require.Equal(t, http.StatusOK, rr.Code)
			var got MigrationGeneration
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &got))
			return got
		}
		got := serve(t)
		require.Len(t, got.Records, 1)
		// checked_at is when the log was read.
		checkedAt := got.Records[0].Key.CheckedAt
		require.WithinDuration(t, time.Now(), checkedAt, time.Minute)
		want := MigrationGeneration{
			PCR0: targetPCR0,
			Records: []migration.Record{{
				PublishedAt: handoffPublished, Object: finalisationRecord,
				Key: &migration.KMSKeyStatus{
					ID: targetKMSKeyID, State: keyStatePendingDeletion, CheckedAt: checkedAt,
				},
			}},
		}

		require.Equal(t, want, got)
		fx.s3.putRawObjectAt(migrationIntentObjectKey(targetPCR0, 3),
			fx.object(t, 3, migrationIntentRequested, fx.source, fx.log.bucket,
				mustDecodeHex(t, targetPCR0)), time.Now())
		require.Equal(t, want, serve(t), "a record written within the TTL is not served yet")
	})

	// An unknown key state is usually a failed read, not an answer.
	t.Run("a log with an unknown key state is reused briefly", func(t *testing.T) {
		targetPCR0 := strings.Repeat("9a", 48)
		(*m.generationAllowlist.Load())[targetPCR0] = true
		fx.s3.putRawObjectAt(migrationIntentObjectKey(targetPCR0, 2),
			fx.finalised(t, 2, fx.handoff(t, strings.Repeat("bc", 48), "unreadable-key")),
			time.Now().UTC())
		kms.describeErr = errors.New("kms unreachable")
		t.Cleanup(func() { kms.describeErr = nil })

		_, err := m.MigrationGeneration(ctx, targetPCR0)
		require.NoError(t, err)

		require.WithinDuration(t, time.Now().Add(unknownKeyStateTTL),
			m.generations.entries[targetPCR0].expires, time.Second)
	})

	// A candidate has no signing key yet, so it refuses signed requests.
	t.Run("refused while the enclave has no signing key", func(t *testing.T) {
		candidate := &servers{
			cfg: testCfg, rm: http.NewServeMux(), rt: NewRuntimeState(),
			attData: &AttestationData{},
		}
		require.NoError(t, candidate.ConfigureEnclaveInfoHandler(m))
		req := httptest.NewRequest(http.MethodGet, "/enclave/v1/migration", nil)
		req.Header.Set(signNonceHeader, nonce)
		rr := httptest.NewRecorder()
		candidate.rm.ServeHTTP(rr, req)

		require.Equal(t, http.StatusServiceUnavailable, rr.Code)
	})
}

func TestReportBootFailure(t *testing.T) {
	s := &servers{cfg: testCfg, rm: http.NewServeMux(), rt: NewRuntimeState()}
	s.ReportBootFailure(errors.New("permission preflight: role is missing SSMParams"))

	rr := httptest.NewRecorder()
	s.rm.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/enclave/v1/info", nil))

	require.Equal(t, http.StatusServiceUnavailable, rr.Code)
	var info RuntimeInfo
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &info))
	require.Equal(t, runtimeStatusFailed, info.Status)
	require.Equal(t, "permission preflight: role is missing SSMParams", info.Error)
	require.Equal(t, Version, info.Version)
}

func TestMetricsMiddleware(t *testing.T) {
	before := slog.Default()
	t.Cleanup(func() { slog.SetDefault(before) })

	for _, tc := range []struct {
		public         bool
		status         int
		client, server int64
		level          string
	}{
		{true, http.StatusOK, 0, 0, "INFO"},
		{true, http.StatusNotFound, 1, 0, "DEBUG"},
		{true, http.StatusUnauthorized, 1, 0, "INFO"},
		{true, 499, 1, 0, "INFO"},
		{true, http.StatusInternalServerError, 0, 1, "WARN"},
		{true, http.StatusServiceUnavailable, 0, 1, "WARN"},
		{false, http.StatusNotFound, 1, 0, "INFO"},
		{false, http.StatusForbidden, 1, 0, "INFO"},
	} {
		t.Run(fmt.Sprintf("public=%t/%d", tc.public, tc.status), func(t *testing.T) {
			var logs bytes.Buffer
			slog.SetDefault(slog.New(
				slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}),
			))
			telemetry := NewTelemetry(testCfg, nil)
			reader := testMetrics(t, telemetry)

			app := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
			})
			metricsMiddleware(telemetry, tc.public)(app).ServeHTTP(
				httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/.env", nil),
			)

			require.Equal(t, int64(1), counterValue(t, reader, metricHTTPRequests))
			require.Equal(t, tc.client, counterValue(t, reader, metricHTTPClientErrors))
			require.Equal(t, tc.server, counterValue(t, reader, metricHTTPServerErrors))

			var record map[string]any
			require.NoError(t, json.Unmarshal(logs.Bytes(), &record))
			require.Equal(t, "http request", record["msg"])
			require.Equal(t, tc.level, record["level"])
		})
	}
}

func TestSignedRequestLimitRejectsBeforeReading(t *testing.T) {
	limits := newSignedRequestLimiter()
	limits.slots = make(chan struct{}, 1)
	limits.slots <- struct{}{}
	handler := limits.wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("an unadmitted request must not reach the application")
	}))
	request := httptest.NewRequest(
		http.MethodPost,
		"/orders",
		iotest.ErrReader(io.ErrUnexpectedEOF),
	)
	request.Header.Set(signNonceHeader, strings.Repeat("ab", nonceNumDigits/2))
	recorder := &signedLimitRecorder{ResponseRecorder: httptest.NewRecorder()}
	handler.ServeHTTP(recorder, request)
	require.Equal(t, http.StatusServiceUnavailable, recorder.Code)
	require.Equal(t, "close", recorder.Header().Get("Connection"))
	require.Empty(t, recorder.Header().Get(signatureHeader))
}

func TestSignedRequestLimitIsSharedAcrossConnectionsAndRoutes(t *testing.T) {
	for _, useHTTP2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("http2=%t", useHTTP2), func(t *testing.T) {
			limits := newSignedRequestLimiter()
			limits.slots = make(chan struct{}, 1)
			entered := make(chan struct{})
			release := make(chan struct{})
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/hold" {
					close(entered)
					select {
					case <-release:
					case <-r.Context().Done():
					}
				}
				_, _ = io.WriteString(w, "ok")
			})
			server := newSignedLimitTestServer(t, limits, useHTTP2, handler)
			secondTransport := server.Client().Transport.(*http.Transport).Clone()
			t.Cleanup(secondTransport.CloseIdleConnections)
			secondClient := &http.Client{Transport: secondTransport, Timeout: 3 * time.Second}
			finished := make(chan error, 1)
			firstRequest := newSignedLimitTestRequest(t, server.URL+"/hold", nil)
			go func() {
				response, err := server.Client().Do(firstRequest)
				if err == nil {
					_, err = io.Copy(io.Discard, response.Body)
					_ = response.Body.Close()
				}
				finished <- err
			}()
			t.Cleanup(func() { close(release) })
			select {
			case <-entered:
			case <-time.After(3 * time.Second):
				t.Fatal("first request did not reach the handler")
			}

			response, err := secondClient.Do(
				newSignedLimitTestRequest(t, server.URL+"/enclave/v1/info", nil),
			)
			require.NoError(t, err)
			require.Equal(t, http.StatusServiceUnavailable, response.StatusCode)
			require.Equal(t, useHTTP2, response.ProtoMajor == 2)
			_ = response.Body.Close()

			response, err = secondClient.Get(server.URL + "/unsigned")
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, response.StatusCode)
			_ = response.Body.Close()
			release <- struct{}{}
			require.NoError(t, <-finished)
			require.Eventually(
				t,
				func() bool { return len(limits.slots) == 0 },
				time.Second,
				time.Millisecond,
			)

			response, err = secondClient.Do(
				newSignedLimitTestRequest(t, server.URL+"/enclave/v1/info", nil),
			)
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, response.StatusCode)
			_ = response.Body.Close()
		})
	}
}

func TestSignedRequestUploadDeadline(t *testing.T) {
	for _, useHTTP2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("http2=%t", useHTTP2), func(t *testing.T) {
			limits := newSignedRequestLimiter()
			limits.timeout = 100 * time.Millisecond
			signedHandler := signedLimitTestHandler(
				http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
					t.Error("a stalled upload must not reach the application")
				}),
			)
			reading := make(chan struct{})
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				close(reading)
				signedHandler.ServeHTTP(w, r)
			})
			server := newSignedLimitTestServer(t, limits, useHTTP2, handler)
			reader, writer := io.Pipe()
			t.Cleanup(func() { _ = reader.Close(); _ = writer.Close() })
			request := newSignedLimitTestRequest(t, server.URL, reader)
			finished := make(chan struct{})
			var response *http.Response
			var err error
			go func() {
				response, err = server.Client().Do(request)
				close(finished)
			}()
			select {
			case <-reading:
			case <-time.After(time.Second):
				t.Fatal("request did not reach the body reader")
			}
			require.Eventually(
				t,
				func() bool { return len(limits.slots) == 0 },
				time.Second,
				time.Millisecond,
				"the server must release capacity while the client is still stalled",
			)
			// Let the client's upload goroutine exit after observing the server-side timeout.
			_ = writer.Close()
			<-finished
			// The shared write deadline may expire before a 408 can reach the client.
			if err == nil {
				require.Equal(t, http.StatusRequestTimeout, response.StatusCode)
				require.Empty(t, response.Header.Get(signatureHeader))
				_ = response.Body.Close()
			}
		})
	}
}

func TestSignedRequestDeadlineCancelsUpstream(t *testing.T) {
	for _, useHTTP2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("http2=%t", useHTTP2), func(t *testing.T) {
			canceled := make(chan struct{})
			upstream := httptest.NewServer(
				http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/stall" {
						<-r.Context().Done()
						close(canceled)
						return
					}
					_, _ = io.WriteString(w, "ok")
				}),
			)
			t.Cleanup(upstream.Close)
			upstreamURL, err := url.Parse(upstream.URL)
			require.NoError(t, err)
			limits := newSignedRequestLimiter()
			limits.timeout = 150 * time.Millisecond
			handler := signedLimitTestHandler(httputil.NewSingleHostReverseProxy(upstreamURL))
			server := newSignedLimitTestServer(t, limits, useHTTP2, handler)
			response, err := server.Client().
				Do(newSignedLimitTestRequest(t, server.URL+"/stall", nil))
			if err == nil {
				require.NotEqual(t, http.StatusOK, response.StatusCode)
				_ = response.Body.Close()
			}
			select {
			case <-canceled:
			case <-time.After(time.Second):
				t.Fatal("the signed request deadline did not cancel the upstream request")
			}
			require.Eventually(
				t,
				func() bool { return len(limits.slots) == 0 },
				time.Second,
				time.Millisecond,
			)
			response, err = server.Client().
				Do(newSignedLimitTestRequest(t, server.URL+"/healthy", nil))
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, response.StatusCode)
			require.NotEmpty(t, response.Header.Get(signatureHeader))
			_ = response.Body.Close()
		})
	}
}

func TestSignedRequestDeadlinesDoNotAffectNextRequest(t *testing.T) {
	for _, useHTTP2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("http2=%t", useHTTP2), func(t *testing.T) {
			limits := newSignedRequestLimiter()
			limits.timeout = 150 * time.Millisecond
			handler := signedLimitTestHandler(
				http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Header.Get(signNonceHeader) == "" {
						time.Sleep(2 * limits.timeout)
					}
					_, _ = io.WriteString(w, "ok")
				}),
			)
			server := newSignedLimitTestServer(t, limits, useHTTP2, handler)
			for i := range 2 {
				request := newSignedLimitTestRequest(t, server.URL, strings.NewReader("complete"))
				reused := make(chan bool, 1)
				if i == 1 {
					request.Header.Del(signNonceHeader)
					request = request.WithContext(
						httptrace.WithClientTrace(request.Context(), &httptrace.ClientTrace{
							GotConn: func(info httptrace.GotConnInfo) { reused <- info.Reused },
						}),
					)
				}
				response, err := server.Client().Do(request)
				require.NoError(t, err)
				body, err := io.ReadAll(response.Body)
				_ = response.Body.Close()
				require.NoError(t, err)
				require.Equal(t, http.StatusOK, response.StatusCode)
				require.Equal(t, "ok", string(body))
				if i == 0 {
					require.NotEmpty(t, response.Header.Get(signatureHeader))
				} else {
					require.True(t, <-reused, "exercise the same connection after a signed request")
				}
			}
		})
	}
}

func TestUnsignedStreamingBypassesSignedRequestDeadlines(t *testing.T) {
	for _, useHTTP2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("http2=%t", useHTTP2), func(t *testing.T) {
			limits := newSignedRequestLimiter()
			limits.timeout = 50 * time.Millisecond
			limits.slots = make(chan struct{}, 1)
			limits.slots <- struct{}{}
			handler := signedLimitTestHandler(
				http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_, hasDeadline := r.Context().Deadline()
					if hasDeadline {
						t.Error("unsigned requests must not inherit the signed request deadline")
					}
					_, _ = io.WriteString(w, "first\n")
					w.(http.Flusher).Flush()
					time.Sleep(2 * limits.timeout)
					_, _ = io.WriteString(w, "last\n")
				}),
			)
			server := newSignedLimitTestServer(t, limits, useHTTP2, handler)
			response, err := server.Client().Get(server.URL)
			require.NoError(t, err)
			body, err := io.ReadAll(response.Body)
			_ = response.Body.Close()
			require.NoError(t, err)
			require.Equal(t, "first\nlast\n", string(body))
			require.Equal(t, http.StatusOK, response.StatusCode)
		})
	}
}

func TestSignedResponseDeadlineReleasesBlockedHTTP2Writer(t *testing.T) {
	limits := newSignedRequestLimiter()
	limits.timeout = 250 * time.Millisecond
	wroteResponse := make(chan struct{})
	handler := signedLimitTestHandler(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(bytes.Repeat([]byte("x"), 64<<10))
			close(wroteResponse)
		}),
	)
	server := newSignedLimitTestServer(t, limits, true, handler)
	conn, err := tls.Dial("tcp", server.Listener.Addr().String(), &tls.Config{
		InsecureSkipVerify: true, // The server uses a test certificate.
		NextProtos:         []string{"h2"},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	require.NoError(t, conn.SetDeadline(time.Now().Add(3*time.Second)))
	_, err = io.WriteString(conn, http2.ClientPreface)
	require.NoError(t, err)
	frames := http2.NewFramer(conn, conn)
	require.NoError(
		t,
		frames.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0}),
	)
	var headers bytes.Buffer
	encoder := hpack.NewEncoder(&headers)
	for _, field := range []hpack.HeaderField{
		{Name: ":method", Value: http.MethodGet},
		{Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: server.Listener.Addr().String()},
		{Name: ":path", Value: "/"},
		{Name: strings.ToLower(signNonceHeader), Value: strings.Repeat("ab", nonceNumDigits/2)},
	} {
		require.NoError(t, encoder.WriteField(field))
	}
	require.NoError(t, frames.WriteHeaders(http2.HeadersFrameParam{
		StreamID: 1, BlockFragment: headers.Bytes(), EndHeaders: true, EndStream: true,
	}))
	select {
	case <-wroteResponse:
	case <-time.After(time.Second):
		t.Fatal("request did not reach the application")
	}
	require.Len(t, limits.slots, 1, "retain capacity while the client cannot receive the body")
	require.Eventually(
		t,
		func() bool { return len(limits.slots) == 0 },
		2*time.Second,
		time.Millisecond,
	)
}

type signedLimitRecorder struct {
	*httptest.ResponseRecorder
}

func (r *signedLimitRecorder) SetWriteDeadline(time.Time) error { return nil }

func newSignedLimitTestServer(
	t *testing.T, limits *signedRequestLimiter, useHTTP2 bool, handler http.Handler,
) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(limits.wrap(handler))
	server.EnableHTTP2 = useHTTP2
	server.StartTLS()
	server.Client().Timeout = 3 * time.Second
	t.Cleanup(server.Close)
	return server
}

func newSignedLimitTestRequest(t *testing.T, endpoint string, body io.Reader) *http.Request {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, endpoint, body)
	require.NoError(t, err)
	request.Header.Set(signNonceHeader, strings.Repeat("ab", nonceNumDigits/2))
	return request
}

func signedLimitTestHandler(next http.Handler) http.Handler {
	attestation := &AttestationData{}
	attestation.SetResponseSigningKey(ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)))
	return signResponses(attestation, next)
}

// genesisInfoOf is the genesis cache NewMigrator built for m.
func genesisInfoOf(m Migrator) *ttlCache[*GenesisInfo] { return m.(*migrator).genesisInfo }
