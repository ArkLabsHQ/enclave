// Command database is the init of a Nitro Sandbox that runs PostgreSQL on an
// authenticated volume. It embeds the enclave runtime.
package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/ArkLabsHQ/enclave/runtime"
	"github.com/ArkLabsHQ/enclave/runtime/nitriding"
)

const (
	// The image holds its environment and kernel modules in these files.
	environmentPath = "/env"
	modulesPattern  = "/modules/*.ko"

	deviceTimeout = 10 * time.Second

	networkAddress = "192.168.127.2/24"
	networkGateway = "192.168.127.1"
	// vpcResolver is the Amazon DNS server of every VPC.
	vpcResolver = "169.254.169.253"
	// metadataEndpoint is reached directly; the runtime's default is a vsock proxy.
	metadataEndpoint = "http://169.254.169.254"

	// databaseSecret is derived from the master seed, so an upgrade inherits it.
	databaseSecret       = "DatabaseKey"
	databaseSecretConfig = `[{"name":"` + databaseSecret + `","env_var":"DATABASE_KEY"}]`
)

type systemMount struct {
	fileSystem string
	path       string
	options    string
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		slog.Error("database failed", "error", err)
		os.Exit(1) // the kernel then stops the sandbox
	}
}

func run(args []string) error {
	if len(args) > 1 && args[0] == asPostgresCommand {
		return becomePostgres(args[1:])
	}
	if _, err := os.Stat("/proc/self"); errors.Is(err, fs.ErrNotExist) {
		return prepareSystem()
	}

	cfg, err := runtime.LoadConfig()
	if err != nil {
		return fmt.Errorf("load the runtime config: %w", err)
	}
	cfg.StaticSecretConfig = databaseSecretConfig
	cfg.EC2MetadataEndpoint = metadataEndpoint
	// The runtime requires these names, but no child process reads them.
	cfg.OtelEndpointEnv, cfg.OtelTokenEnv = "OTEL_ENDPOINT", "OTEL_TOKEN"
	settings, err := loadSettings()
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return runtime.RunInProcess(ctx, *cfg, runtime.InProcessApp{
		StartNetworking: startNetworking,
		Start: func(
			ctx context.Context, state runtime.EstablishedState,
		) (runtime.RunningApp, error) {
			return startDatabase(ctx, settings, state)
		},
	})
}

// prepareSystem does the work of an init and then starts this program again:
// the runtime looks for /dev/nsm before main runs.
func prepareSystem() error {
	for _, mount := range []systemMount{
		{"proc", "/proc", ""},
		{"sysfs", "/sys", ""},
		{"devtmpfs", "/dev", ""},
		{"tmpfs", "/dev/shm", "mode=1777"},
		{"tmpfs", "/run", "mode=755"},
		{"tmpfs", "/tmp", "mode=1777"},
	} {
		if err := os.MkdirAll(mount.path, 0o755); err != nil {
			return err
		}
		err := unix.Mount(mount.fileSystem, mount.path, mount.fileSystem, 0, mount.options)
		if err != nil {
			return fmt.Errorf("mount %s: %w", mount.path, err)
		}
	}
	modules, err := filepath.Glob(modulesPattern) // sorted, dependencies first
	if err != nil {
		return err
	}
	for _, module := range modules {
		if err := loadModule(module); err != nil {
			return fmt.Errorf("load %s: %w", module, err)
		}
	}
	for _, device := range []string{"/dev/nsm", "/dev/ptp0", diskPath, "/sys/class/net/eth0"} {
		if err := waitForDevice(device); err != nil {
			return err
		}
	}
	environment, err := os.ReadFile(environmentPath)
	if err != nil {
		return err
	}
	settings := strings.Split(strings.TrimSpace(string(environment)), "\n")
	return syscall.Exec("/proc/self/exe", os.Args, settings)
}

func loadModule(path string) error {
	module, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = module.Close() }()
	return unix.FinitModule(int(module.Fd()), "", 0)
}

func waitForDevice(path string) error {
	for deadline := time.Now().Add(deviceTimeout); time.Now().Before(deadline); {
		if _, err := os.Stat(path); err == nil {
			return nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	return fmt.Errorf("%s did not appear", path)
}

// startNetworking sends traffic through the network card the host attached.
func startNetworking(context.Context, runtime.Config) error {
	if err := nitriding.SetFdLimit(0, 0); err != nil {
		slog.Warn("set fd limit", "error", err)
	}
	if err := os.WriteFile("/etc/resolv.conf",
		[]byte("nameserver "+vpcResolver+"\n"), 0o644); err != nil {
		return err
	}
	loopback, err := netlink.LinkByName("lo")
	if err != nil {
		return err
	}
	if err := netlink.LinkSetUp(loopback); err != nil {
		return fmt.Errorf("bring up the loopback interface: %w", err)
	}
	card, err := netlink.LinkByName("eth0")
	if err != nil {
		return err
	}
	address, err := netlink.ParseAddr(networkAddress)
	if err != nil {
		return err
	}
	if err := netlink.AddrAdd(card, address); err != nil {
		return fmt.Errorf("set the network address: %w", err)
	}
	if err := netlink.LinkSetUp(card); err != nil {
		return fmt.Errorf("bring up the network card: %w", err)
	}
	return netlink.RouteAdd(&netlink.Route{
		LinkIndex: card.Attrs().Index, Gw: net.ParseIP(networkGateway),
	})
}
