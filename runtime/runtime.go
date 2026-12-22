// Package runtime boots the in-enclave runtime: networking, servers, TLS, AWS state, and app process.
package runtime

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/codes"
)

// Runtime status moves from candidate to starting to ready.
const (
	runtimeStatusCandidate = "candidate"
	runtimeStatusStarting  = "starting"
	runtimeStatusReady     = "ready"
	runtimeStatusFailed    = "failed"
)

type RuntimeState interface {
	Status() string
	NotifyStarting()
	Ready() bool
	NotifyReady()
	UpstreamAppInfo() UpstreamAppInfo
	SetTLSCertCallback(cb TLSCertCallback)
	GetTLSCertCallback(ctx context.Context) (TLSCertCallback, error)
	NotifyListenerError(err error)
	ListenError() <-chan error
	NotifyChildStart()
	NotifyChildExit(err error)
	ChildDone() <-chan error
}

// InProcessApp is an app that embeds the runtime instead of being its child.
type InProcessApp struct {
	// StartNetworking replaces the runtime's vsock tunnel to the host.
	StartNetworking func(ctx context.Context, cfg Config) error
	// Start runs the app once the enclave holds its state.
	Start func(ctx context.Context, state EstablishedState) (RunningApp, error)
}

// EstablishedState is what the runtime hands an in-process app.
type EstablishedState struct {
	Secrets Secrets
	S3      S3API
	// LockedBucket is the Object Lock bucket named by the verified snapshot.
	LockedBucket string
	PeerIdentity *PeerIdentity
}

// RunningApp is a started in-process app. Wait returns once it has exited.
type RunningApp interface {
	Wait() error
	Stop() error
}

// appLauncher is how Run and RunInProcess differ.
type appLauncher struct {
	check           func(cfg Config) error
	startNetworking func(ctx context.Context, cfg Config) error
	start           func(
		ctx context.Context,
		rt RuntimeState,
		cfg Config,
		otelToken string,
		state EstablishedState,
	) (appProcess, error)
}

// Run boots the enclave and runs the image's app binary as a child process.
func Run(ctx context.Context, cfg Config) error {
	return run(ctx, cfg, appLauncher{
		check:           func(cfg Config) error { return checkAppBinary(cfg.appPath()) },
		startNetworking: StartNetorking,
		start: func(
			_ context.Context,
			rt RuntimeState,
			cfg Config,
			otelToken string,
			state EstablishedState,
		) (appProcess, error) {
			return startApp(rt, cfg, otelToken, state.Secrets)
		},
	})
}

// RunInProcess boots the enclave like Run and runs app in this process.
func RunInProcess(ctx context.Context, cfg Config, app InProcessApp) error {
	return run(ctx, cfg, appLauncher{
		check:           func(Config) error { return nil },
		startNetworking: app.StartNetworking,
		start: func(
			ctx context.Context,
			rt RuntimeState,
			_ Config,
			_ string,
			state EstablishedState,
		) (appProcess, error) {
			return startInProcess(ctx, rt, app, state)
		},
	})
}

func run(ctx context.Context, cfg Config, launcher appLauncher) (err error) {
	// run logs its own failure, before telemetry shuts down, so the record is
	// exported rather than dropped.
	shutdownTelemetry := func() {}
	defer func() {
		if err != nil {
			slog.Error("runtime failed", "error", err)
		}
		shutdownTelemetry()
	}()

	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("invalid config: %w", err)
	}

	if err := launcher.check(cfg); err != nil {
		return fmt.Errorf("invalid config: %w", err)
	}

	ctx, err = StartClockSyncer(ctx, &cfg)
	if err != nil {
		return fmt.Errorf("clock sync failed: %w", err)
	}

	if err := launcher.startNetworking(ctx, cfg); err != nil {
		return fmt.Errorf("starting networking failed: %w", err)
	}

	aws, err := NewAWSClient(ctx, cfg)
	if err != nil {
		return fmt.Errorf("failed to initialize AWS clients: %w", err)
	}
	ssm := NewSSM(aws.SSM)
	if err := cfg.ApplySSMOverlay(ctx, ssm); err != nil {
		return fmt.Errorf("failed to apply env overrides: %w", err)
	}

	cfg.InstanceID = aws.InstanceID
	telemetry := NewTelemetry(&cfg, aws)

	attData := &AttestationData{}

	otelToken, err := generateRuntimeToken()
	if err != nil {
		return fmt.Errorf("generate runtime token: %w", err)
	}

	rt := NewRuntimeState()

	nsm := NewNSM(OpenDefault, WithAttestationUnsigned(cfg.InsecureVerifySkipped))

	servers := SetupHttpServers(
		rt,
		cfg,
		nsm,
		telemetry,
		attData,
		otelToken,
	)

	if err := servers.Start(ctx, cfg); err != nil {
		return fmt.Errorf("failed to start HTTP servers: %w", err)
	}

	// Serve preflight failures over TLS.
	candidateCertCb, err := candidateCertCallback(cfg.FQDN)
	if err != nil {
		return fmt.Errorf("failed to configure candidate TLS: %w", err)
	}
	rt.SetTLSCertCallback(withDefaultSNI(cfg.FQDN, candidateCertCb))

	// Before telemetry starts, the API is the only channel an operator can read.
	bootStopped := func(err error) error {
		slog.Error("boot stopped", "error", err)
		servers.ReportBootFailure(err)
		return waitForRuntime(ctx, rt)
	}

	pcr0, err := nsm.PCR0()
	if err != nil {
		return bootStopped(fmt.Errorf("failed to read PCR0 for permission preflight: %w", err))
	}
	if len(pcr0) != 48 {
		return bootStopped(
			fmt.Errorf("invalid PCR0 length for permission preflight: %d", len(pcr0)),
		)
	}

	// Check permissions before durable writes.
	if err := CheckPermissions(ctx, &cfg, ssm, aws.IAM, aws.STS, pcr0); err != nil {
		return bootStopped(err)
	}

	if err := telemetry.Start(ctx); err != nil {
		return bootStopped(err)
	}

	shutdownTelemetry = telemetry.Shutdown

	ctx, initSpan := otel.Tracer(runtimeService).Start(ctx, "init")
	initSpanEnded := false

	defer func() {
		if !initSpanEnded {
			initSpan.End()
		}
	}()

	boot, err := NewBoot(&cfg, nsm, aws.KMS, aws.STS, ssm, aws.S3)
	if err != nil {
		return fmt.Errorf("failed to establish state: %w", err)
	}

	migrationIntentBucket, err := boot.migrationIntentBucket(ctx)
	if err != nil {
		return fmt.Errorf("failed to resolve migration intent bucket: %w", err)
	}

	migrator, err := NewMigrator(
		&cfg,
		nsm,
		NewSSMTTLCache(ssm, time.Second*5),
		aws.S3,
		aws.KMS,
		migrationIntentBucket,
	)
	if err != nil {
		return fmt.Errorf("failed to initialize migrator: %w", err)
	}

	attData.SetMigrationSource(migrator.MigrationStatus)

	if err := servers.ConfigureEnclaveInfoHandler(migrator); err != nil {
		return fmt.Errorf("failed to configure enclave info handler: %w", err)
	}

	// Candidates wait here until their predecessor commits the handoff.
	if err := migrator.AwaitCandidateHandoff(ctx); err != nil {
		return fmt.Errorf("failed to await migration handoff: %w", err)
	}

	result, err := boot.Boot(ctx)
	if err != nil {
		return fmt.Errorf("failed to establish state: %w", err)
	}

	rt.NotifyStarting()

	if err := ExtendPCRRegistersWithStaticSecrets(nsm, result.secrets.Static); err != nil {
		return fmt.Errorf("failed to extend PCR registers with static secrets: %w", err)
	}

	migrator.SetSnapshot(result.snapshot)

	if err := migrator.RefreshMigrationGraph(ctx); err != nil {
		return fmt.Errorf("failed to walk migration graph: %w", err)
	}

	attData.SetResponseSigningKey(result.responseSigningKey)
	slog.Info(
		"response signing key",
		"public_key", hex.EncodeToString(result.responseSigningKey.Public().(ed25519.PublicKey)),
	)
	identityKey, err := derivePeerIdentityKey(result.masterSeed)
	if err != nil {
		return fmt.Errorf("derive peer identity key: %w", err)
	}
	identity := &PeerIdentity{nsm: nsm, key: identityKey}
	servers.ConfigureIdentityHandler(identity)
	slog.Info("peer identity", "public_key", hex.EncodeToString(identity.publicKey()))

	go migrator.RunPredecessorHandoff(
		ctx,
		result.kms,
		result.masterSeed,
		result.tlsKey,
	)
	go refreshMigrationGraph(ctx, migrator, cfg.MigrationGraphRefreshInterval)

	tlsCertCb, err := ConfigureTLS(
		ctx,
		&cfg,
		aws.S3,
		result.dek,
		ssm,
		aws.Route53,
		result.tlsKey,
		result.acmeAccountKey,
		attData,
	)
	if err != nil {
		return fmt.Errorf("failed to configure TLS: %w", err)
	}
	rt.SetTLSCertCallback(withDefaultSNI(cfg.FQDN, tlsCertCb))

	if cfg.Database != nil {
		if err := forwardDatabase(ctx, *cfg.Database, identity); err != nil {
			return fmt.Errorf("failed to forward the database: %w", err)
		}
	}

	app, err := launcher.start(ctx, rt, cfg, otelToken, EstablishedState{
		Secrets:      result.secrets,
		S3:           aws.S3,
		LockedBucket: result.migrationIntentBucketName,
		PeerIdentity: identity,
	})
	if err != nil {
		return fmt.Errorf("failed to start upstream app: %w", err)
	}

	initSpan.SetStatus(codes.Ok, "")
	initSpan.End()
	initSpanEnded = true

	return supervise(ctx, rt, app)
}

type appProcess interface {
	Stop() error
}

type execApp struct {
	rt        RuntimeState
	cfg       Config
	otelToken string
	secrets   Secrets
	cmd       *exec.Cmd
}

func appEnv(cfg Config, otelToken string, secrets Secrets) []string {
	env := os.Environ()
	// exec.Cmd.Env keeps the last value for duplicate keys, so append overrides.
	for key, value := range cfg.ChildEnv {
		env = append(env, key+"="+value)
	}
	// Secrets take precedence over SSM overrides.
	for _, secret := range secrets.Static {
		env = append(env, secret.EnvVar+"="+secret.Plaintext)
	}
	for _, secret := range secrets.Inherited {
		env = append(env, secret.EnvVar+"="+secret.Plaintext)
	}
	reserved := cfg.reservedEnv()
	env = slices.DeleteFunc(env, func(entry string) bool {
		name, _, _ := strings.Cut(entry, "=")
		return reserved[name]
	})
	return append(
		env,
		"ENCLAVE_APP_PORT="+cfg.AppPort,
		"PORT="+cfg.AppPort,
		cfg.OtelEndpointEnv+"=http://127.0.0.1:"+strconv.Itoa(int(cfg.IntPort)),
		cfg.OtelTokenEnv+"="+otelToken,
	)
}

func startApp(
	rt RuntimeState,
	cfg Config,
	otelToken string,
	secrets Secrets,
) (appProcess, error) {
	app := &execApp{rt: rt, cfg: cfg, otelToken: otelToken, secrets: secrets}
	if err := app.launch(); err != nil {
		return nil, err
	}
	return app, nil
}

func startInProcess(
	ctx context.Context,
	rt RuntimeState,
	app InProcessApp,
	state EstablishedState,
) (appProcess, error) {
	running, err := app.Start(ctx, state)
	if err != nil {
		return nil, err
	}
	rt.NotifyChildStart()
	rt.NotifyReady()
	go func() { rt.NotifyChildExit(running.Wait()) }()
	return running, nil
}

// checkAppBinary fails unless path is a file the runtime can exec.
func checkAppBinary(path string) error {
	if _, err := exec.LookPath(path); err != nil {
		return fmt.Errorf("app binary: %w", err)
	}
	return nil
}

func (a *execApp) launch() error {
	rt, cfg := a.rt, a.cfg
	appPath := cfg.appPath()

	child := exec.Command(appPath)
	child.Stdout = os.Stdout
	child.Stderr = os.Stderr
	child.Env = appEnv(cfg, a.otelToken, a.secrets)

	if err := child.Start(); err != nil {
		return fmt.Errorf("start child %s: %w", appPath, err)
	}
	a.cmd = child

	rt.NotifyChildStart()
	rt.NotifyReady()
	slog.Info("child started", "path", appPath, "pid", child.Process.Pid)

	go func() { rt.NotifyChildExit(child.Wait()) }()

	return nil
}

func stopApp(rt RuntimeState, child *exec.Cmd) error {
	_ = child.Process.Signal(syscall.SIGTERM)

	select {
	case <-rt.ChildDone():
	case <-time.After(time.Second * 10):
		slog.Warn("child did not exit, sending SIGKILL")
		_ = child.Process.Kill()
		<-rt.ChildDone()
	}
	return nil
}

func (a *execApp) Stop() error {
	return stopApp(a.rt, a.cmd)
}

// supervise runs until the runtime stops.
func supervise(
	ctx context.Context,
	rt RuntimeState,
	child appProcess,
) error {
	for {
		select {
		case err := <-rt.ChildDone():
			if err != nil {
				slog.Error("upstream app exited; runtime stays alive", "error", err)
			} else {
				slog.Warn("upstream app exited cleanly; runtime stays alive")
			}
			return waitForRuntime(ctx, rt)

		case err := <-rt.ListenError():
			_ = child.Stop()
			return fmt.Errorf("HTTP listener failed: %w", err)

		case <-ctx.Done():
			if cause := context.Cause(ctx); cause != nil && cause != context.Canceled {
				_ = child.Stop()
				return fmt.Errorf("runtime halted: %w", cause)
			}
			slog.Info("shutting down")
			return child.Stop()
		}
	}
}

// waitForRuntime keeps the runtime alive after the app has exited, so
// health and migration endpoints still answer.
func waitForRuntime(ctx context.Context, rt RuntimeState) error {
	select {
	case err := <-rt.ListenError():
		return fmt.Errorf("HTTP listener failed: %w", err)
	case <-ctx.Done():
		if cause := context.Cause(ctx); cause != nil && cause != context.Canceled {
			return fmt.Errorf("runtime halted: %w", cause)
		}
		slog.Info("shutting down")
		return nil
	}
}

type runtimeState struct {
	status          atomic.Value // one of the runtimeStatus constants
	isExit          atomic.Bool
	exitError       atomic.Value
	tlsReadyOnce    sync.Once
	tlsMu           sync.RWMutex
	tlsCertCallback TLSCertCallback
	tlsReadyCh      chan struct{}
	listenErrCh     chan error
	childDoneCh     chan error
}

func (r *runtimeState) Status() string {
	return r.status.Load().(string)
}

// NotifyStarting records that enclave state is available.
func (r *runtimeState) NotifyStarting() {
	r.status.CompareAndSwap(runtimeStatusCandidate, runtimeStatusStarting)
}

func (r *runtimeState) Ready() bool {
	return r.Status() == runtimeStatusReady
}

func (r *runtimeState) NotifyReady() {
	r.status.Store(runtimeStatusReady)
}

func (r *runtimeState) UpstreamAppInfo() UpstreamAppInfo {
	exitErr := ""
	if v := r.exitError.Load(); v != nil {
		if s, ok := v.(string); ok {
			exitErr = s
		}
	}
	return UpstreamAppInfo{
		Exited: r.isExit.Load(),
		Error:  exitErr,
	}
}

// SetTLSCertCallback replaces the certificate source. Run calls it twice: a
// throwaway certificate while the enclave is a candidate, then the real one once
// state is established. Every call swaps the callback, which each handshake reads
// afresh; only the first unblocks handshakes waiting for one, so it is not a Once.
func (r *runtimeState) SetTLSCertCallback(cb TLSCertCallback) {
	r.tlsMu.Lock()
	r.tlsCertCallback = cb
	r.tlsMu.Unlock()

	r.tlsReadyOnce.Do(func() { close(r.tlsReadyCh) })
}

func (r *runtimeState) GetTLSCertCallback(ctx context.Context) (TLSCertCallback, error) {
	select {
	case <-r.tlsReadyCh:
		r.tlsMu.RLock()
		defer r.tlsMu.RUnlock()
		return r.tlsCertCallback, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (r *runtimeState) NotifyListenerError(err error) {
	r.listenErrCh <- err
}

func (r *runtimeState) ListenError() <-chan error {
	return r.listenErrCh
}

// NotifyChildStart clears the exit record of a previous app process.
func (r *runtimeState) NotifyChildStart() {
	r.isExit.Store(false)
	r.exitError.Store("")
}

func (r *runtimeState) NotifyChildExit(err error) {
	r.isExit.Store(true)
	if err != nil {
		r.exitError.Store(err.Error())
	}
	r.childDoneCh <- err
}

func (r *runtimeState) ChildDone() <-chan error {
	return r.childDoneCh
}

// NewRuntimeState returns the state a runtime starts in, for callers that run
// SetupHttpServers themselves.
func NewRuntimeState() *runtimeState {
	r := &runtimeState{
		tlsReadyCh:  make(chan struct{}),
		listenErrCh: make(chan error, 4),
		childDoneCh: make(chan error),
	}
	r.status.Store(runtimeStatusCandidate)
	return r
}
