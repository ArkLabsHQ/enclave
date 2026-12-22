package runtime

// servers.go wires public/private muxes, admin handlers, reverse proxy, and listeners.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httputil"
	"strconv"
	"strings"
	"time"

	"github.com/ArkLabsHQ/enclave/internal/migration"
	"github.com/ArkLabsHQ/enclave/internal/signing"
	"github.com/ArkLabsHQ/enclave/runtime/nitriding"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
	"golang.org/x/net/http2"
	"golang.org/x/net/netutil"
)

const (
	nonceNumDigits = 40 // 20-byte nonce, hex-encoded
	enclavePrefix  = "/enclave/"

	signNonceHeader = "X-Enclave-Sign-Nonce"
	signatureHeader = "X-Enclave-Signature"
	timestampHeader = "X-Enclave-Timestamp"

	publicReadHeaderTimeout = 5 * time.Second
	publicIdleTimeout       = 60 * time.Second
	maxPublicConnections    = 1024
	maxPublicHTTP2Streams   = 32

	maxSignedRequestBytes  = 1 << 20
	maxSignedResponseBytes = 4 << 20

	maxBufferedSignedRequests = 128
	signedRequestTimeout      = time.Minute
)

var (
	errBadForm        = "failed to parse POST form data"
	errNoNonce        = "could not find nonce in URL query parameters"
	errBadNonceFormat = fmt.Sprintf(
		"unexpected nonce format; must be %d-digit hex string",
		nonceNumDigits,
	)
	errFailedAttestation = "failed to obtain attestation document from hypervisor"
)

// RuntimeInfo is the JSON body returned by GET /enclave/v1/info.
type RuntimeInfo struct {
	Version                  string           `json:"version"`
	Status                   string           `json:"status"`
	Candidate                *CandidateInfo   `json:"candidate,omitempty"`
	CurrentPCR0              string           `json:"current_pcr0"`
	PreviousPCR0             string           `json:"previous_pcr0"`
	PreviousPCR0Attestation  string           `json:"previous_pcr0_attestation,omitempty"`
	MigrationCooldownSeconds int              `json:"migration_cooldown_seconds"`
	MigrationIntentBucket    string           `json:"migration_intent_bucket"`
	Migration                *MigrationStatus `json:"migration"`
	UpstreamApp              UpstreamAppInfo  `json:"upstream_app"`
	KMSKeyLocked             bool             `json:"kms_key_locked"`
	Genesis                  *GenesisInfo     `json:"genesis,omitempty"`
	// Error says why boot stopped, when Status is failed.
	Error string `json:"error,omitempty"`
}

// GenesisInfo is the chain's first generation and its KMS key's status.
type GenesisInfo struct {
	PCR0 string                 `json:"pcr0"`
	Key  migration.KMSKeyStatus `json:"key"`
}

type Servers interface {
	Start(ctx context.Context, cfg Config) error
	ConfigureEnclaveInfoHandler(migrator Migrator) error
	ConfigureIdentityHandler(identity *PeerIdentity)
	ReportBootFailure(err error)
}

type servers struct {
	cfg *Config
	ext *http.Server
	int *http.Server
	rm  *http.ServeMux
	em  *http.ServeMux
	rt  RuntimeState

	attData *AttestationData
}

func SetupHttpServers(
	rt RuntimeState,
	cfg Config,
	nsm NSM,
	telemetry *Telemetry,
	attData *AttestationData,
	otelToken string,
) Servers {
	http.DefaultTransport.(*http.Transport).MaxIdleConnsPerHost = 500
	http.DefaultTransport.(*http.Transport).MaxIdleConns = 500

	revProxy := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			// Pass the query as sent; Go would drop parts it cannot parse.
			r.Out.URL.RawQuery = r.In.URL.RawQuery
			r.SetURL(cfg.AppWebSrv)
			r.Out.Host = r.In.Host // the app keeps seeing the host the client asked for
			r.SetXForwarded()
		},
	}
	revProxy.BufferPool = nitriding.NewBufPool()
	revProxy.Transport = upstreamTransport(cfg.UpstreamProtocol)
	if cfg.ExportTraces {
		revProxy.Transport = tracedTransport{next: revProxy.Transport}
	}
	revProxy.FlushInterval = -1
	revProxy.ModifyResponse = func(*http.Response) error {
		telemetry.Inc(metricAppProxiedRequests)
		return nil
	}
	revProxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		telemetry.Inc(metricAppProxiedErrors)
		w.WriteHeader(http.StatusBadGateway)
	}

	sm := http.NewServeMux()
	registerRuntimeV1Handlers(sm, "/v1/", telemetry, otelToken)
	sm.Handle("GET /health", healthHandler(rt))

	// OTLP forwarding stays on loopback because requests use instance credentials.
	rm := http.NewServeMux()
	rm.Handle("GET /enclave/attestation", routeSpan(
		cfg.ExportTraces,
		"enclave-attestation",
		whenReady(rt, attestationHandler(nsm, attData.UserData)),
	))

	em := http.NewServeMux()
	em.Handle(enclavePrefix, corsWildcard(rm))

	em.Handle("/health", sm)

	em.Handle("/", routeSpan(
		cfg.ExportTraces, "proxy", whenReady(rt, signResponses(attData, revProxy)),
	))

	im := http.NewServeMux()
	im.Handle("/v1/", sm)
	im.Handle("/health", sm)

	signedRequests := newSignedRequestLimiter()
	ext := &http.Server{
		Handler:           metricsMiddleware(telemetry, true)(signedRequests.wrap(em)),
		ReadHeaderTimeout: publicReadHeaderTimeout,
		IdleTimeout:       publicIdleTimeout,
		HTTP2:             &http.HTTP2Config{MaxConcurrentStreams: maxPublicHTTP2Streams},
		TLSConfig: &tls.Config{
			GetCertificate: certCallback(rt),
			MinVersion:     tls.VersionTLS12,
			NextProtos:     []string{"h2", "http/1.1"},
		},
	}

	int := &http.Server{
		Addr:    fmt.Sprintf("127.0.0.1:%d", cfg.IntPort),
		Handler: metricsMiddleware(telemetry, false)(im),
	}

	return &servers{
		cfg:     &cfg,
		ext:     ext,
		int:     int,
		rm:      rm,
		em:      em,
		rt:      rt,
		attData: attData,
	}
}

func (s *servers) Start(ctx context.Context, cfg Config) error {
	private, err := net.Listen("tcp", s.int.Addr)
	if err != nil {
		return fmt.Errorf("private listener: %w", err)
	}

	public, err := net.Listen("tcp", fmt.Sprintf(":%d", cfg.ExtPort))
	if err != nil {
		_ = private.Close()
		return fmt.Errorf("public listener: %w", err)
	}

	go func() {
		if err := s.int.Serve(private); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.rt.NotifyListenerError(fmt.Errorf("private listener: %w", err))
		}
	}()

	go func() {
		if err := s.ext.ServeTLS(
			netutil.LimitListener(public, maxPublicConnections),
			"",
			"",
		); err != nil &&
			!errors.Is(err, http.ErrServerClosed) {
			s.rt.NotifyListenerError(fmt.Errorf("public listener: %w", err))
		}
	}()

	go func() {
		<-ctx.Done()
		_ = s.int.Close()
		_ = s.ext.Close()
	}()

	return nil
}

func registerRuntimeV1Handlers(
	mux *http.ServeMux,
	prefix string,
	telemetry *Telemetry,
	otelToken string,
) {
	mux.HandleFunc(
		"POST "+prefix+"metrics",
		withTokenAuth(otelToken, telemetry.forwardHandler(otlpMetrics)),
	)
	mux.HandleFunc(
		"POST "+prefix+"logs",
		withTokenAuth(otelToken, telemetry.forwardHandler(otlpLogs)),
	)
	mux.HandleFunc(
		"POST "+prefix+"traces",
		withTokenAuth(otelToken, telemetry.forwardHandler(otlpTraces)),
	)
}

func (s *servers) ConfigureEnclaveInfoHandler(migrator Migrator) error {
	info := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		migrationStatus, err := migrator.MigrationStatus(r.Context())
		if err != nil {
			slog.Warn("could not read migration status", "error", err)
			http.Error(w, "could not read migration status", migrationHTTPStatus(err))
			return
		}

		prevInfo, err := migrator.PreviousPCR0Info(r.Context())
		if err != nil {
			slog.Warn("could not read previous PCR0", "error", err)
			http.Error(w, "could not read previous PCR0", http.StatusInternalServerError)
			return
		}
		status := s.rt.Status()
		var candidate *CandidateInfo
		if status == runtimeStatusCandidate {
			// Candidate details are best-effort.
			if candidate, err = migrator.CandidateInfo(r.Context()); err != nil {
				slog.Warn("could not read inbound migration intent", "error", err)
				candidate = nil
			}
		}

		_ = json.NewEncoder(w).Encode(RuntimeInfo{
			Version:                  Version,
			Status:                   status,
			Candidate:                candidate,
			CurrentPCR0:              migrator.CurrentPCR0(),
			PreviousPCR0:             prevInfo.PCR0,
			PreviousPCR0Attestation:  prevInfo.Attestation,
			MigrationCooldownSeconds: int(s.cfg.MigrationCooldown.Seconds()),
			MigrationIntentBucket:    migrator.MigrationIntentBucket(),
			Migration:                migrationStatus,
			UpstreamApp:              s.rt.UpstreamAppInfo(),
			KMSKeyLocked:             s.cfg.KMSLocked,
			Genesis:                  migrator.GenesisInfo(r.Context()),
		})
	}
	// Signed on request like application responses, once the signing key exists.
	s.rm.Handle("GET /enclave/v1/info", routeSpan(
		s.cfg.ExportTraces, "enclave-info", signResponses(s.attData, http.HandlerFunc(info)),
	))

	migrationLog := func(w http.ResponseWriter, r *http.Request) {
		pcr0 := r.URL.Query().Get("pcr0")
		if pcr0 != "" {
			normalized, _, err := normalizePCR0(pcr0)
			if err != nil {
				http.Error(w, "pcr0 "+err.Error(), http.StatusBadRequest)
				return
			}
			pcr0 = normalized
		}
		generation, err := migrator.MigrationGeneration(r.Context(), pcr0)
		if err != nil {
			http.Error(w, fmt.Sprintf("failed to read migration intents: %v", err),
				migrationHTTPStatus(err))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(generation)
	}
	s.rm.Handle("GET /enclave/v1/migration", routeSpan(
		s.cfg.ExportTraces, "enclave-migration",
		signResponses(s.attData, http.HandlerFunc(migrationLog)),
	))

	return nil
}

// ConfigureIdentityHandler serves an attestation of this deployment's identity.
func (s *servers) ConfigureIdentityHandler(identity *PeerIdentity) {
	s.rm.Handle("GET /enclave/v1/identity", routeSpan(
		s.cfg.ExportTraces,
		"enclave-identity",
		attestationHandler(identity.nsm, identity.identityUserData),
	))
}

// ReportBootFailure exposes startup errors before telemetry is available.
// ReportBootFailure serves err verbatim: these failures happen before telemetry
// starts, so a production enclave has no other channel. Sanitising it would
// leave a misconfigured deployment with no readable reason anywhere.
func (s *servers) ReportBootFailure(err error) {
	s.rm.HandleFunc("GET /enclave/v1/info", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(RuntimeInfo{
			Version:                  Version,
			Status:                   runtimeStatusFailed,
			MigrationCooldownSeconds: int(s.cfg.MigrationCooldown.Seconds()),
			KMSKeyLocked:             s.cfg.KMSLocked,
			Error:                    err.Error(),
		})
	})
}

// migrationHTTPStatus maps the errors /enclave/v1/info and /enclave/v1/migration
// can surface. Migration itself has no HTTP surface; only reading its state does.
func migrationHTTPStatus(err error) int {
	switch {
	case errors.Is(err, errMigrationGenerationNotFound):
		return http.StatusNotFound
	case errors.Is(err, errMigrationIntentStoreUnavailable):
		return http.StatusServiceUnavailable
	default:
		return http.StatusInternalServerError
	}
}

// metricsMiddleware counts and logs each request. On the public listener, a 404
// is almost always a scanner probing for a path, so it is counted but not logged;
// other 4xx, and every 4xx on the internal listener, are real client errors and
// stay logged.
func metricsMiddleware(telemetry *Telemetry, public bool) func(http.Handler) http.Handler {
	inflight := &telemetry.internalInflight
	if public {
		inflight = &telemetry.publicInflight
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			inflight.Add(1)
			defer inflight.Add(-1)
			start := time.Now()
			sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
			next.ServeHTTP(sw, r)
			level := slog.LevelInfo
			switch {
			case sw.status >= 500:
				level = slog.LevelWarn
				telemetry.Inc(metricHTTPServerErrors)
			case sw.status >= 400:
				if public && sw.status == http.StatusNotFound {
					level = slog.LevelDebug
				}
				telemetry.Inc(metricHTTPClientErrors)
			}
			slog.Log(
				r.Context(),
				level,
				"http request",
				"method", r.Method,
				"path", r.URL.Path,
				"status", sw.status,
				"duration_ms", time.Since(start).Milliseconds(),
			)
			telemetry.Inc(metricHTTPRequests)
		})
	}
}

// routeSpan records a server span named for its route. It exports no path, query
// or client header, because the operator can read X-Ray but not this TLS traffic.
// Trace context from the internet is untrusted: it only becomes a link on a new
// root, so a caller cannot join an existing trace or force sampling.
func routeSpan(traced bool, route string, next http.Handler) http.Handler {
	if !traced {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		opts := []trace.SpanStartOption{
			trace.WithNewRoot(),
			trace.WithSpanKind(trace.SpanKindServer),
			trace.WithAttributes(spanMethod(r.Method)),
		}
		incoming := propagation.TraceContext{}.Extract(
			r.Context(), propagation.HeaderCarrier(r.Header),
		)
		if sc := trace.SpanContextFromContext(incoming); sc.IsValid() {
			opts = append(opts, trace.WithLinks(trace.Link{
				SpanContext: sc.WithTraceState(trace.TraceState{}),
			}))
		}
		ctx, span := otel.Tracer(runtimeService).Start(r.Context(), route, opts...)
		defer span.End()

		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		defer func() {
			if p := recover(); p != nil {
				// ReverseProxy panics with http.ErrAbortHandler when the app's response
				// breaks off; re-panic so net/http still cuts the connection.
				setSpanStatus(span, sw.status)
				span.SetStatus(codes.Error, "response aborted")
				panic(p)
			}
		}()
		next.ServeHTTP(sw, r.WithContext(ctx))
		setSpanStatus(span, sw.status)
	})
}

// spanMethod bounds a client-chosen method to the standard ones.
func spanMethod(method string) attribute.KeyValue {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch,
		http.MethodDelete, http.MethodConnect, http.MethodOptions, http.MethodTrace:
	default:
		method = "_OTHER"
	}
	return attribute.String("http.request.method", method)
}

func setSpanStatus(span trace.Span, status int) {
	span.SetAttributes(attribute.Int("http.response.status_code", status))
	if status >= http.StatusInternalServerError {
		span.SetStatus(codes.Error, http.StatusText(status))
	}
}

func withTokenAuth(token string, handler http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if token == "" {
			handler(w, r)
			return
		}
		auth := r.Header.Get("Authorization")
		if auth == "" {
			http.Error(w, "missing Authorization header", http.StatusUnauthorized)
			return
		}
		const prefix = "Bearer "
		if !strings.HasPrefix(auth, prefix) {
			http.Error(
				w,
				"invalid Authorization format, expected Bearer token",
				http.StatusUnauthorized,
			)
			return
		}
		if strings.TrimPrefix(auth, prefix) != token {
			http.Error(w, "invalid management token", http.StatusForbidden)
			return
		}

		handler(w, r)
	}
}

// certCallback blocks each handshake until the runtime's TLS cert source is
// configured. SNI defaulting lives in withDefaultSNI, applied where the
// post-SSM-override FQDN is final.
func certCallback(rt RuntimeState) TLSCertCallback {
	return func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		getCert, err := rt.GetTLSCertCallback(hello.Context())
		if err != nil {
			return nil, nil
		}
		return getCert(hello)
	}
}

// whenReady serves next after the application starts.
func whenReady(rt RuntimeState, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !rt.Ready() {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "initializing"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

// attestationHandler serves NSM attestation of what readUserData returns.
func attestationHandler(
	nsm NSM, readUserData func(context.Context) ([]byte, error),
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, errBadForm, http.StatusBadRequest)
			return
		}
		nonce := strings.ToLower(r.URL.Query().Get("nonce"))
		if nonce == "" {
			http.Error(w, errNoNonce, http.StatusBadRequest)
			return
		}

		rawNonce, err := hex.DecodeString(nonce)
		if err != nil {
			http.Error(w, errBadNonceFormat, http.StatusBadRequest)
			return
		}

		userData, err := readUserData(r.Context())
		if err != nil {
			slog.Error("attestation user_data", "error", err)
			http.Error(w, errFailedAttestation, http.StatusInternalServerError)
			return
		}

		doc, _, err := nsm.BuildAttestationDocument(
			WithNonce(rawNonce),
			WithUserData(userData),
		)
		if err != nil {
			http.Error(w, errFailedAttestation, http.StatusInternalServerError)
			return
		}

		_, _ = fmt.Fprintln(w, base64.StdEncoding.EncodeToString(doc))
	}
}

// signResponses signs the response to a request carrying signNonceHeader with
// the attested response-signing key, over the request's method, target, nonce,
// and body, the time it passed the request to the app, and the response's
// status and body. Other requests pass through unbuffered.
func signResponses(attData *AttestationData, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nonces := r.Header.Values(signNonceHeader)
		if len(nonces) == 0 {
			next.ServeHTTP(w, r)
			return
		}
		// Refuse before the app acts on the request, not after.
		key := attData.responseSigningKey()
		if key == nil {
			http.Error(w, "no response signing key", http.StatusServiceUnavailable)
			return
		}
		// One nonce, shaped like the attestation's, so a caller can bind both.
		if len(nonces) != 1 || len(nonces[0]) != nonceNumDigits {
			http.Error(w, errBadNonceFormat, http.StatusBadRequest)
			return
		}
		nonce, err := hex.DecodeString(nonces[0])
		if err != nil {
			http.Error(w, errBadNonceFormat, http.StatusBadRequest)
			return
		}
		// The request body is signed too, so read it before the app does.
		reqBody, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxSignedRequestBytes))
		if err != nil {
			if r.ProtoMajor == 1 {
				w.Header().Set("Connection", "close")
			}
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
				return
			}
			var timeout net.Error
			if errors.As(err, &timeout) && timeout.Timeout() {
				http.Error(w, "request body timed out", http.StatusRequestTimeout)
				return
			}
			http.Error(w, "read request body", http.StatusBadRequest)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(reqBody))
		target := signing.RequestTarget(r)
		// Sign the decoded body: browsers always decompress and cannot opt out.
		// Without the header, the upstream transport requests gzip itself and
		// decodes it before we see the body.
		r.Header.Del("Accept-Encoding")

		// Taken before the app answers, so the response is no older.
		timestamp := time.Now()
		rec := &bufferedResponse{header: http.Header{}, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		// Only oversized responses that don't go through the proxy, like enclave
		// info, get the 502: ReverseProxy drops the connection when its write fails.
		if rec.tooLarge {
			http.Error(w, "response body too large", http.StatusBadGateway)
			return
		}
		// A HEAD response carries no body on the wire; sign the empty one sent.
		if r.Method == http.MethodHead {
			rec.body.Reset()
		}
		rec.normalizeTrailers()
		maps.Copy(w.Header(), rec.header)
		request, status, response, ok := signedPayload(r, reqBody, rec)
		if ok {
			msg := signing.ResponseMessage(
				r.Method, target, nonce, timestamp, request, status, response,
			)
			signature := base64.StdEncoding.EncodeToString(ed25519.Sign(key, msg))
			w.Header().Set(signatureHeader, signature)
			w.Header().Set(timestampHeader, strconv.FormatInt(timestamp.UnixMilli(), 10))
			// Lets cross-origin browser code read the signature and timestamp.
			w.Header().Add("Access-Control-Expose-Headers", signatureHeader)
			w.Header().Add("Access-Control-Expose-Headers", timestampHeader)
			// The signature answers one nonce; a cached copy could only fail verification.
			w.Header().Set("Cache-Control", "no-store")
		}
		w.WriteHeader(rec.status)
		_, _ = w.Write(rec.body.Bytes())

		if ok {
			path, _, _ := strings.Cut(target, "?")
			slog.Info(
				"signed response",
				"nonce", nonces[0],
				"method", r.Method,
				"path", path,
				"status", rec.status,
			)
		}
	})
}

// signedPayload returns what a signature covers: for HTTP the request body,
// the status code, and the response body; for gRPC the request and response
// messages without their framing and the grpc-status. A gRPC exchange is not
// signed unless each side is exactly one uncompressed message and the
// response has a grpc-status trailer.
func signedPayload(
	r *http.Request, reqBody []byte, rec *bufferedResponse,
) (request []byte, status int, response []byte, ok bool) {
	if !isGRPC(r.Header.Get("Content-Type")) {
		return reqBody, rec.status, rec.body.Bytes(), true
	}
	if request, ok = grpcMessage(reqBody); !ok {
		return nil, 0, nil, false
	}
	if response, ok = grpcMessage(rec.body.Bytes()); !ok {
		return nil, 0, nil, false
	}
	values := rec.header[http.TrailerPrefix+"Grpc-Status"]
	if len(values) != 1 {
		return nil, 0, nil, false
	}
	status, err := strconv.Atoi(values[0])
	if err != nil {
		return nil, 0, nil, false
	}
	return request, status, response, true
}

// grpcMessage returns the message in body if body is exactly one uncompressed
// gRPC message: a zero compressed-flag byte, a 4-byte big-endian length, and
// the message.
func grpcMessage(body []byte) ([]byte, bool) {
	if len(body) < 5 || body[0] != 0 ||
		uint64(binary.BigEndian.Uint32(body[1:5])) != uint64(len(body)-5) {
		return nil, false
	}
	return body[5:], true
}

// isGRPC matches application/grpc and its +codec and ;parameter forms, not
// grpc-web.
func isGRPC(contentType string) bool {
	rest, ok := strings.CutPrefix(strings.ToLower(contentType), "application/grpc")
	return ok && (rest == "" || rest[0] == '+' || rest[0] == ';')
}

// bufferedResponse holds a response until it is signed.
type bufferedResponse struct {
	header   http.Header
	status   int
	body     bytes.Buffer
	tooLarge bool
}

// normalizeTrailers makes trailers go out once, at the end of the response.
// gRPC sends grpc-status as a trailer, a header after the body. Some servers
// name their trailers first in a Trailer header; replayed from the buffer as
// is, grpc-status would also go out with the headers, so it would be sent
// twice. Moving each named trailer to a TrailerPrefix key sends it only at the end.
func (b *bufferedResponse) normalizeTrailers() {
	for _, value := range b.header.Values("Trailer") {
		for name := range strings.SplitSeq(value, ",") {
			name = http.CanonicalHeaderKey(strings.TrimSpace(name))
			if values, ok := b.header[name]; ok {
				trailer := http.TrailerPrefix + name
				b.header[trailer] = append(b.header[trailer], values...)
				delete(b.header, name)
			}
		}
	}
	b.header.Del("Trailer")
}

func (b *bufferedResponse) Header() http.Header    { return b.header }
func (b *bufferedResponse) WriteHeader(status int) { b.status = status }
func (b *bufferedResponse) Write(p []byte) (int, error) {
	if b.tooLarge || len(p) > maxSignedResponseBytes-b.body.Len() {
		b.tooLarge = true
		return 0, errors.New("response body too large")
	}
	return b.body.Write(p)
}

// UpstreamAppInfo reports whether the user app process has exited and, if
// so, the error from its exit. The runtime stays alive after app exit so
// admin endpoints remain reachable.
type UpstreamAppInfo struct {
	Exited bool   `json:"exited"`
	Error  string `json:"error,omitempty"`
}

// healthHandler returns 200 once Ready() is true and the app has not exited,
// 503 otherwise.
func healthHandler(rt RuntimeState) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if !rt.Ready() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "initializing"})
			return
		}
		if rt.UpstreamAppInfo().Exited {
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "upstream_exited"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ready"})
	}
}

// protocolSwitchTransport forwards each proxied request to the user app over
// the same HTTP version the client used — h2c for HTTP/2 inbound, HTTP/1.1 for
// HTTP/1.1 — via the inbound ProtoMajor that ReverseProxy preserves on RoundTrip.
type protocolSwitchTransport struct {
	h1  http.RoundTripper
	h2c http.RoundTripper
}

func (t *protocolSwitchTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.ProtoMajor == 1 {
		return t.h1.RoundTrip(r)
	}
	return t.h2c.RoundTrip(r)
}

// upstreamTransport builds the reverse-proxy transport for the runtime->app
// hop, selected by ENCLAVE_UPSTREAM: "h2c" or "h1" pin a single
// protocol; "auto" (the default) matches the inbound protocol per request.
// h2c is required for gRPC; h1 suits a plain HTTP/1.1 app.
func upstreamTransport(mode string) http.RoundTripper {
	h1 := &http.Transport{}
	h2c := &http2.Transport{
		AllowHTTP: true,
		DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		},
	}
	switch mode {
	case "h2c":
		return h2c
	case "h1":
		return h1
	default:
		return &protocolSwitchTransport{h1: h1, h2c: h2c}
	}
}

// tracedTransport records the runtime->app hop until response headers arrive and
// makes it the parent of the app's spans. The client's tracestate goes too, because
// Inject leaves that header alone when it has nothing to write.
type tracedTransport struct {
	next http.RoundTripper
}

func (t tracedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	ctx, span := otel.Tracer(runtimeService).Start(
		r.Context(), "upstream",
		trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(
			spanMethod(r.Method),
			attribute.String("server.address", r.URL.Hostname()),
		),
	)
	defer span.End()

	r = r.Clone(ctx)
	r.Header.Del("Tracestate")
	propagation.TraceContext{}.Inject(ctx, propagation.HeaderCarrier(r.Header))

	res, err := t.next.RoundTrip(r)
	if err != nil {
		// Not err's text, which could quote the request.
		span.SetStatus(codes.Error, "upstream request failed")
		return nil, err
	}
	setSpanStatus(span, res.StatusCode)
	return res, nil
}

// corsWildcard adds permissive CORS to external runtime API endpoints.
func corsWildcard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Access-Control-Allow-Origin", "*")
		h.Set("Access-Control-Allow-Methods", "*")
		h.Set("Access-Control-Allow-Headers", "*")
		h.Set("Access-Control-Expose-Headers", "*")
		h.Set("Access-Control-Max-Age", "600")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// statusWriter captures status and forwards Flush for streaming responses.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

// Unwrap exposes the real writer for deadlines and proxied upgrades.
func (w *statusWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// signedRequestLimiter shares capacity across all public routes and connections.
type signedRequestLimiter struct {
	slots   chan struct{}
	timeout time.Duration
}

type signedRequestBody struct {
	io.ReadCloser
	controller *http.ResponseController
}

func (l *signedRequestLimiter) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.Header.Values(signNonceHeader)) == 0 {
			next.ServeHTTP(w, r)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), l.timeout)
		defer cancel()
		controller := http.NewResponseController(w)
		deadline, _ := ctx.Deadline()
		if err := controller.SetWriteDeadline(deadline); err != nil {
			http.Error(w, "cannot set signed response deadline", http.StatusInternalServerError)
			return
		}
		defer func() { _ = controller.SetWriteDeadline(time.Time{}) }()

		select {
		case l.slots <- struct{}{}:
			defer func() { <-l.slots }()
		default:
			// Do not drain an unadmitted HTTP/1 body before sending the rejection.
			if r.ProtoMajor == 1 {
				w.Header().Set("Connection", "close")
			}
			http.Error(w, "too many signed requests", http.StatusServiceUnavailable)
			_ = controller.Flush()
			return
		}

		if err := controller.SetReadDeadline(deadline); err != nil {
			http.Error(w, "cannot set signed request deadline", http.StatusInternalServerError)
			return
		}
		r = r.WithContext(ctx)
		r.Body = &signedRequestBody{ReadCloser: r.Body, controller: controller}
		next.ServeHTTP(w, r)
		// Keep the slot and write deadline until buffered output reaches the client.
		_ = controller.Flush()
	})
}

func (b *signedRequestBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF {
		// A completed upload must not time out while the application is working.
		_ = b.controller.SetReadDeadline(time.Time{})
	}
	return n, err
}

func newSignedRequestLimiter() *signedRequestLimiter {
	return &signedRequestLimiter{
		slots:   make(chan struct{}, maxBufferedSignedRequests),
		timeout: signedRequestTimeout,
	}
}
