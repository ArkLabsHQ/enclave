package runtime

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func newTestConfig(namespace, appName string, dev bool) *Config {
	c := &Config{
		Namespace: namespace, AppName: appName,
		AppPort:         "7074",
		LogShipInterval: 10 * time.Millisecond, LogRetentionDays: defaultLogRetentionDays,
		ExportTraces: true, ExportMetrics: true,
		OtelEndpointEnv:               "APP_OTEL_ENDPOINT",
		OtelTokenEnv:                  "APP_OTEL_TOKEN",
		InstanceID:                    "i-0e2ce2ce2ce2ce2ce",
		KMSLocked:                     true,
		VerifyClockSource:             true,
		SnapshotRetention:             prodRetention,
		IntentRetention:               prodRetention,
		IntentWriteTimeout:            prodIntentWriteTimeout,
		MigrationCooldown:             defaultMigrationCooldown,
		MigrationReadTTL:              migrationReadTTL,
		MigrationGraphRefreshInterval: migrationGraphRefreshInterval,
		ClockSyncInterval:             prodClockSyncInterval,
		ChildEnv:                      make(map[string]string),
	}
	if dev {
		c.KMSLocked = false
		c.SnapshotRetention = devSnapshotRetention
		c.IntentRetention = devIntentRetention
		c.IntentWriteTimeout = devIntentWriteTimeout
		c.ClockSyncInterval = devClockSyncInterval
	}
	return c
}

// testConfig is the default: production posture, so the suite exercises locked
// paths and real verification unless a test asks otherwise.
func testConfig() *Config { return newTestConfig("prod", "app", false) }

// testCfg is the package-wide default namespace for tests.
var testCfg = testConfig()

func testConfigWithPreviousPCR0(prev string) *Config {
	cfg := *testCfg
	cfg.PreviousPCR0 = prev
	return &cfg
}

func testConfigWithLogShipInterval(interval time.Duration) *Config {
	cfg := *testCfg
	cfg.LogShipInterval = interval
	return &cfg
}

func setConfigTestEnv(t *testing.T, dev bool) {
	t.Helper()
	t.Setenv(envNamespace, "prod")
	t.Setenv(envAppName, "app")
	t.Setenv(envAppPort, "7074")
	t.Setenv(envPreviousPCR0, genesisPreviousPCR0)
	t.Setenv(envDev, strconv.FormatBool(dev))
	t.Setenv(envMigrationCooldown, "")
	t.Setenv(envMigrationReadTTL, "")
	t.Setenv(envMigrationGraphRefreshInterval, "")
	t.Setenv(envVerifyClockSource, "")
	t.Setenv(envInsecureVerifySkipped, "")
	t.Setenv(envTraces, "")
	t.Setenv(envMetrics, "")
	t.Setenv(envOtelEndpointEnv, "APP_OTEL_ENDPOINT")
	t.Setenv(envOtelTokenEnv, "APP_OTEL_TOKEN")
	t.Setenv(envUseACME, "")
	t.Setenv(envSecretsConfig, "[]")
	t.Setenv(envOverrideAllowList, "")
}

func TestLoadConfigSecurityDefaults(t *testing.T) {
	for _, tc := range []struct {
		name               string
		dev                bool
		snapshotRetention  time.Duration
		intentRetention    time.Duration
		intentWriteTimeout time.Duration
		clockSyncInterval  time.Duration
	}{
		{"prod", false, prodRetention, prodRetention, prodIntentWriteTimeout, prodClockSyncInterval},
		{"dev", true, devSnapshotRetention, devIntentRetention, devIntentWriteTimeout, devClockSyncInterval},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setConfigTestEnv(t, tc.dev)

			cfg, err := LoadConfig()
			require.NoError(t, err)
			require.Equal(t, !tc.dev, cfg.KMSLocked)
			require.False(
				t,
				cfg.InsecureVerifySkipped,
				"skipping verification requires an explicit opt-in",
			)
			require.True(t, cfg.VerifyClockSource)
			require.Equal(t, 24*time.Hour, cfg.MigrationCooldown)
			require.Equal(t, tc.snapshotRetention, cfg.SnapshotRetention)
			require.Equal(t, tc.intentRetention, cfg.IntentRetention)
			require.Equal(t, tc.intentWriteTimeout, cfg.IntentWriteTimeout)
			require.Equal(t, tc.clockSyncInterval, cfg.ClockSyncInterval)
			require.Greater(t, cfg.IntentRetention-cfg.IntentWriteTimeout, time.Minute,
				"the retained window must stay well clear of the tolerance")
		})
	}
}

func TestConfigValidate(t *testing.T) {
	valid := func() *Config {
		c := newTestConfig("prod", "myapp", false)
		c.ExtPort, c.IntPort, c.HostProxyPort, c.FQDN = extPort, intPort, hostProxyPort, "localhost"
		c.PreviousPCR0 = genesisPreviousPCR0
		return c
	}

	for _, tc := range []struct {
		name    string
		mutate  func(*Config)
		wantErr string
	}{
		{name: "all set", mutate: func(*Config) {}},
		{
			name:   "successor naming its predecessor",
			mutate: func(c *Config) { c.PreviousPCR0 = strings.Repeat("AB", 48) },
		},
		{
			// A forgotten setting must not be read as a genesis image.
			name:    "previous PCR0 missing",
			mutate:  func(c *Config) { c.PreviousPCR0 = "" },
			wantErr: "ENCLAVE_PREVIOUS_PCR0 must be",
		},
		{
			name:    "previous PCR0 malformed",
			mutate:  func(c *Config) { c.PreviousPCR0 = "Genesis" },
			wantErr: "ENCLAVE_PREVIOUS_PCR0 must be",
		},
		{
			name:    "namespace missing",
			mutate:  func(c *Config) { c.Namespace = "" },
			wantErr: "ENCLAVE_NAMESPACE must be set",
		},
		{
			name:    "namespace has a leading slash",
			mutate:  func(c *Config) { c.Namespace = "/ark/dev" },
			wantErr: "no leading, trailing or doubled",
		},
		{
			name:    "namespace has a trailing slash",
			mutate:  func(c *Config) { c.Namespace = "ark/dev/" },
			wantErr: "no leading, trailing or doubled",
		},
		{
			name:    "namespace has an empty segment",
			mutate:  func(c *Config) { c.Namespace = "ark//dev" },
			wantErr: "no leading, trailing or doubled",
		},
		{
			name:    "namespace climbs above its root",
			mutate:  func(c *Config) { c.Namespace = "../prod" },
			wantErr: `"." and ".." segments are not allowed`,
		},
		{
			name:    "namespace has a dot segment",
			mutate:  func(c *Config) { c.Namespace = "ark/./prod" },
			wantErr: `"." and ".." segments are not allowed`,
		},
		{
			name:   "dots inside a segment are fine",
			mutate: func(c *Config) { c.Namespace = "ark/..backup/v1.2" },
		},
		{
			name:    "app name is a dot-dot segment",
			mutate:  func(c *Config) { c.AppName = ".." },
			wantErr: `"." and ".." segments are not allowed`,
		},
		{
			name:    "namespace has a character SSM refuses",
			mutate:  func(c *Config) { c.Namespace = "ark/dev#us" },
			wantErr: "allow only letters, digits and _.-",
		},
		{
			name:   "namespace spans path segments",
			mutate: func(c *Config) { c.Namespace = "ark/se7enz/dev" },
		},
		{
			name:    "app name missing",
			mutate:  func(c *Config) { c.AppName = "" },
			wantErr: "ENCLAVE_APP_NAME must be set",
		},
		{
			name:    "app name has a character SSM refuses",
			mutate:  func(c *Config) { c.AppName = "app:one" },
			wantErr: "allow only letters, digits and _.-",
		},
		{
			name:    "app name spans path segments",
			mutate:  func(c *Config) { c.AppName = "org/app" },
			wantErr: "must be a single path segment",
		},
		{
			name:    "namespace starts with a reserved SSM word",
			mutate:  func(c *Config) { c.Namespace = "AWS/team/prod" },
			wantErr: "SSM reserves parameter names",
		},
		{
			name:    "single-segment namespace starts with a reserved SSM word",
			mutate:  func(c *Config) { c.Namespace = "ssm-prod" },
			wantErr: "SSM reserves parameter names",
		},
		{
			name:   "reserved word inside a later segment is fine",
			mutate: func(c *Config) { c.Namespace = "ark/aws" },
		},
		{
			name:    "namespace deeper than SSM allows",
			mutate:  func(c *Config) { c.Namespace = "a/b/c/d/e/f/g/h/i/j" },
			wantErr: "at most 9 fit SSM's hierarchy",
		},
		{
			name:    "namespace longer than the name limits allow",
			mutate:  func(c *Config) { c.Namespace = strings.Repeat("d", 300) },
			wantErr: "fit SSM and CloudWatch name limits",
		},
		{
			name:    "port missing",
			mutate:  func(c *Config) { c.ExtPort = 0 },
			wantErr: "config is missing port",
		},
		{
			name:    "FQDN missing",
			mutate:  func(c *Config) { c.FQDN = "" },
			wantErr: "config is missing FQDN",
		},
		{
			// The public proxy forwards to the application port, so a runtime
			// listener there would answer clients in the application's place.
			name: "application port is the IMDS forwarder to the host",
			mutate: func(c *Config) {
				c.ViproxyInAddr, c.AppPort = defaultViproxyIn, "80"
			},
			wantErr: "application port 80 is the IMDS forwarder to the host",
		},
		{
			name:    "application port is the internal API listener",
			mutate:  func(c *Config) { c.AppPort = strconv.Itoa(intPort) },
			wantErr: "is the internal API listener",
		},
		{
			name:    "application port is the public TLS listener",
			mutate:  func(c *Config) { c.AppPort = strconv.Itoa(extPort) },
			wantErr: "is the public TLS listener",
		},
		{
			// The forwarder reads ":80" as TCP on every interface, loopback included.
			name: "application port is an all-interfaces IMDS forwarder",
			mutate: func(c *Config) {
				c.ViproxyInAddr, c.AppPort = ":80", "80"
			},
			wantErr: "application port 80 is the IMDS forwarder to the host",
		},
		{
			name: "application port is a localhost IMDS forwarder",
			mutate: func(c *Config) {
				c.ViproxyInAddr, c.AppPort = "localhost:80", "80"
			},
			wantErr: "application port 80 is the IMDS forwarder to the host",
		},
		{
			// The forwarder binds port 80 for "080" too.
			name: "application port is an IMDS forwarder port with a leading zero",
			mutate: func(c *Config) {
				c.ViproxyInAddr, c.AppPort = "127.0.0.1:080", "80"
			},
			wantErr: "application port 80 is the IMDS forwarder to the host",
		},
		{
			// And for the service name "http".
			name: "application port is an IMDS forwarder port named by service",
			mutate: func(c *Config) {
				c.ViproxyInAddr, c.AppPort = "127.0.0.1:http", "80"
			},
			wantErr: "application port 80 is the IMDS forwarder to the host",
		},
		{
			// A VSOCK forwarder owns no loopback port.
			name: "application port matching a VSOCK forwarder port is fine",
			mutate: func(c *Config) {
				c.ViproxyInAddr, c.AppPort = "3:8002", "8002"
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := valid()
			tc.mutate(c)

			err := c.Validate()

			if tc.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.wantErr)
		})
	}
}

func TestTelemetryEnvValidation(t *testing.T) {
	for _, tc := range []struct {
		name     string
		endpoint string
		token    string
		wantErr  string
	}{
		{"empty endpoint", "", "TOKEN", envOtelEndpointEnv + " must be set"},
		{"empty token", "ENDPOINT", "", envOtelTokenEnv + " must be set"},
		{"equals", "BAD=NAME", "TOKEN", "invalid environment variable name"},
		{"whitespace", " ENDPOINT", "TOKEN", "invalid environment variable name"},
		{"digit", "ENDPOINT", "1TOKEN", "invalid environment variable name"},
		{"newline", "ENDPOINT", "TOKEN\n", "invalid environment variable name"},
		{"port collision", "PORT", "TOKEN", "reserved"},
		{"application port collision", "ENCLAVE_APP_PORT", "TOKEN", "reserved"},
		{"duplicate names", "SAME", "SAME", "must use different names"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setConfigTestEnv(t, false)
			t.Setenv(envOtelEndpointEnv, tc.endpoint)
			t.Setenv(envOtelTokenEnv, tc.token)
			cfg, err := LoadConfig()
			require.NoError(t, err)
			require.ErrorContains(t, cfg.Validate(), tc.wantErr)
		})
	}
}

func TestLoadConfigTelemetrySettings(t *testing.T) {
	setConfigTestEnv(t, false)
	t.Setenv(envLogShipInterval, "250ms")
	t.Setenv(envLogRetentionDays, "7")

	cfg, err := LoadConfig()
	require.NoError(t, err)
	require.Equal(t, 250*time.Millisecond, cfg.LogShipInterval)
	require.Equal(t, int32(7), cfg.LogRetentionDays)
}

func TestLoadConfigDefaultsInvalidTelemetrySettings(t *testing.T) {
	setConfigTestEnv(t, false)
	t.Setenv(envLogShipInterval, "invalid")
	t.Setenv(envLogRetentionDays, "0")

	cfg, err := LoadConfig()
	require.NoError(t, err)
	require.Equal(t, defaultLogShipInterval, cfg.LogShipInterval)
	require.Equal(t, defaultLogRetentionDays, cfg.LogRetentionDays)
}

func TestConfigNamespace(t *testing.T) {
	cfg := newTestConfig("se7enz", "emulator", false)
	require.Equal(t, "/se7enz/emulator/enclave", cfg.namespace())
	require.Equal(t, "/se7enz/emulator/enclave/env/", cfg.envOverlayPrefix())
	require.Equal(t, "/se7enz/emulator/enclave/inherit/", cfg.inheritSecretPrefix())
	require.Equal(t, "/se7enz/emulator/enclave/CertBucketName", cfg.certBucketParam())
	require.Equal(t, "/se7enz/emulator/enclave/logs/app", cfg.logGroup(signalAppLogs))

	cfg.Namespace = "ark/se7enz"
	require.Equal(t, "/ark/se7enz/emulator/enclave", cfg.namespace())
	require.Equal(t, "/ark/se7enz/emulator/enclave/env/", cfg.envOverlayPrefix())
	require.Equal(t, "/ark/se7enz/emulator/enclave/logs/app", cfg.logGroup(signalAppLogs))
}

func TestLoadConfigNamespace(t *testing.T) {
	setConfigTestEnv(t, false)
	t.Setenv(envNamespace, "ark/se7enz/prod")

	cfg, err := LoadConfig()
	require.NoError(t, err)
	require.Equal(t, "ark/se7enz/prod", cfg.Namespace)
	require.Equal(t, "/ark/se7enz/prod/app/enclave", cfg.namespace())
	require.NoError(t, cfg.Validate())
}

// Identity is taken verbatim, never cleaned: what the operator sets is what gets
// hashed into the intent bucket name, so a value that would need cleaning is refused.
func TestLoadConfigIdentityIsVerbatim(t *testing.T) {
	for _, tc := range []struct{ namespace, app, wantErr string }{
		{"/ark/prod", "app", "no leading, trailing or doubled"},
		{" ark/prod ", "app", "allow only letters"},
		{"ark/prod", " app", "allow only letters"},
	} {
		setConfigTestEnv(t, false)
		t.Setenv(envNamespace, tc.namespace)
		t.Setenv(envAppName, tc.app)

		cfg, err := LoadConfig()
		require.NoError(t, err)
		require.Equal(t, tc.namespace, cfg.Namespace)
		require.Equal(t, tc.app, cfg.AppName)
		require.ErrorContains(t, cfg.Validate(), tc.wantErr)
	}
}

func TestConfigLogGroup(t *testing.T) {
	cfg := newTestConfig("prod", "app", false)
	require.Equal(t, "/prod/app/enclave/logs/app", cfg.logGroup(signalAppLogs))
	require.Equal(t, "/prod/app/enclave/logs/runtime", cfg.logGroup(signalRuntimeLogs))
}

func TestLoadConfigMigrationCooldown(t *testing.T) {
	for _, dev := range []bool{false, true} {
		for _, tc := range []struct {
			name, value string
			want        time.Duration
			wantErr     string
		}{
			{name: "unset", want: 24 * time.Hour},
			{name: "blank", value: "  ", want: 24 * time.Hour},
			{name: "override", value: "48h", want: 48 * time.Hour},
			{name: "padded override", value: " 2s ", want: 2 * time.Second},
			// Explicit zero must stay distinct from an absent value.
			{name: "zero", value: "0s", want: 0},
			{name: "unparseable", value: "nope", wantErr: "invalid ENCLAVE_MIGRATION_COOLDOWN"},
			{name: "negative", value: "-1h", wantErr: "must not be negative"},
		} {
			t.Run("dev="+strconv.FormatBool(dev)+"/"+tc.name, func(t *testing.T) {
				setConfigTestEnv(t, dev)
				t.Setenv(envMigrationCooldown, tc.value)

				cfg, err := LoadConfig()
				if tc.wantErr != "" {
					require.ErrorContains(t, err, tc.wantErr)
					return
				}
				require.NoError(t, err)
				require.Equal(t, tc.want, cfg.MigrationCooldown)
			})
		}
	}
}

func TestTakeMigrationReadTTL(t *testing.T) {
	t.Run("valid", func(t *testing.T) {
		for _, tc := range []struct {
			name, value string
			wantTTL     time.Duration
		}{
			{name: "unset", wantTTL: time.Minute},
			{name: "override", value: " 5m ", wantTTL: 5 * time.Minute},
			{name: "the maximum", value: "10m", wantTTL: 10 * time.Minute},
			{name: "above the maximum is capped", value: "10m1s", wantTTL: 10 * time.Minute},
			{name: "below the minimum is raised", value: "1ns", wantTTL: time.Second},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Setenv(envMigrationReadTTL, tc.value)

				ttl, err := takeBoundedDuration(
					envMigrationReadTTL, migrationReadTTL, minMigrationReadTTL, maxMigrationReadTTL,
				)

				require.NoError(t, err)
				require.Equal(t, tc.wantTTL, ttl)
			})
		}
	})

	t.Run("invalid", func(t *testing.T) {
		for _, tc := range []struct {
			name, value, wantErr string
		}{
			{name: "zero", value: "0s", wantErr: "ENCLAVE_MIGRATION_READ_TTL must be positive"},
			{
				name:    "negative",
				value:   "-1m",
				wantErr: "ENCLAVE_MIGRATION_READ_TTL must be positive",
			},
			{
				name:    "unparseable",
				value:   "nope",
				wantErr: `invalid ENCLAVE_MIGRATION_READ_TTL "nope": time: invalid duration "nope"`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Setenv(envMigrationReadTTL, tc.value)

				ttl, err := takeBoundedDuration(
					envMigrationReadTTL, migrationReadTTL, minMigrationReadTTL, maxMigrationReadTTL,
				)

				require.Zero(t, ttl)
				require.EqualError(t, err, tc.wantErr)
			})
		}
	})
}

func TestLoadConfigMigrationGraphRefreshInterval(t *testing.T) {
	t.Run("valid", func(t *testing.T) {
		for _, tc := range []struct {
			name, value  string
			wantInterval time.Duration
		}{
			{name: "unset", wantInterval: 5 * time.Minute},
			{name: "override", value: " 2m ", wantInterval: 2 * time.Minute},
			{name: "the minimum", value: "10s", wantInterval: 10 * time.Second},
			{name: "the maximum", value: "10m", wantInterval: 10 * time.Minute},
			{name: "below the minimum is raised", value: "1s", wantInterval: 10 * time.Second},
			{name: "above the maximum is capped", value: "10m1s", wantInterval: 10 * time.Minute},
		} {
			t.Run(tc.name, func(t *testing.T) {
				setConfigTestEnv(t, false)
				t.Setenv(envMigrationGraphRefreshInterval, tc.value)

				cfg, err := LoadConfig()

				require.NoError(t, err)
				require.Equal(t, tc.wantInterval, cfg.MigrationGraphRefreshInterval)
			})
		}
	})

	t.Run("invalid", func(t *testing.T) {
		for _, tc := range []struct {
			name, value, wantErr string
		}{
			{
				name:    "zero",
				value:   "0s",
				wantErr: "ENCLAVE_MIGRATION_GRAPH_REFRESH_INTERVAL must be positive",
			},
			{
				name:    "negative",
				value:   "-1m",
				wantErr: "ENCLAVE_MIGRATION_GRAPH_REFRESH_INTERVAL must be positive",
			},
			{
				name:  "unparseable",
				value: "nope",
				wantErr: `invalid ENCLAVE_MIGRATION_GRAPH_REFRESH_INTERVAL "nope": ` +
					`time: invalid duration "nope"`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				setConfigTestEnv(t, false)
				t.Setenv(envMigrationGraphRefreshInterval, tc.value)

				_, err := LoadConfig()

				require.EqualError(t, err, tc.wantErr)
			})
		}
	})
}

func TestLoadConfigVerifyClockSource(t *testing.T) {
	for _, dev := range []bool{false, true} {
		for _, tc := range []struct {
			name, value string
			want        bool
		}{
			{name: "unset", want: true},
			{name: "blank", value: "  ", want: true},
			{name: "enabled", value: "true", want: true},
			{name: "disabled", value: "false", want: false},
			{name: "padded lowercase", value: " false ", want: false},
			{name: "uppercase uses default", value: " FALSE ", want: true},
			{name: "unrecognized uses default", value: "sometimes", want: true},
		} {
			t.Run("dev="+strconv.FormatBool(dev)+"/"+tc.name, func(t *testing.T) {
				setConfigTestEnv(t, dev)
				t.Setenv(envVerifyClockSource, tc.value)

				cfg, err := LoadConfig()
				require.NoError(t, err)
				require.Equal(t, tc.want, cfg.VerifyClockSource)
				require.False(t, cfg.InsecureVerifySkipped,
					"waiving the clock assertion must not skip attestation verification")
				require.Equal(t, !dev, cfg.KMSLocked)
			})
		}
	}
}

// Logs always ship; traces and metrics only when their variable is set true.
func TestLoadConfigTelemetrySignals(t *testing.T) {
	for _, tc := range []struct {
		name, traces, metrics   string
		wantTraces, wantMetrics bool
		wantErr                 string
	}{
		{name: "unset"},
		{name: "blank", traces: "  ", metrics: "  "},
		{name: "traces only", traces: "true", metrics: "false", wantTraces: true},
		{name: "padded uppercase metrics only", metrics: " TRUE ", wantMetrics: true},
		{name: "numeric", traces: "1", metrics: "0", wantTraces: true},
		{name: "traces not a boolean", traces: "yes", wantErr: "invalid ENCLAVE_TRACES"},
		{name: "metrics not a boolean", metrics: "on", wantErr: "invalid ENCLAVE_METRICS"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setConfigTestEnv(t, false)
			t.Setenv(envTraces, tc.traces)
			t.Setenv(envMetrics, tc.metrics)

			cfg, err := LoadConfig()
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.wantTraces, cfg.ExportTraces)
			require.Equal(t, tc.wantMetrics, cfg.ExportMetrics)
		})
	}
}

// Baked ACME settings are boot defaults the SSM overlay may replace, and are
// consumed so they never reach the application.
func TestLoadConfigACME(t *testing.T) {
	for _, tc := range []struct {
		name, value string
		want        bool
		wantErr     string
	}{
		{name: "unset"},
		{name: "blank", value: "  "},
		{name: "enabled", value: "true", want: true},
		{name: "disabled", value: "false"},
		{name: "padded uppercase", value: " TRUE ", want: true},
		{name: "not a boolean", value: "yes", wantErr: "invalid ENCLAVE_USE_ACME"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setConfigTestEnv(t, false)
			t.Setenv(envUseACME, tc.value)

			cfg, err := LoadConfig()
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, cfg.UseACME)
		})
	}

	t.Run("baked values are consumed and the overlay replaces them", func(t *testing.T) {
		setConfigTestEnv(t, false)
		t.Setenv(envUseACME, "true")
		t.Setenv(envACMEDirectory, "https://baked.example.com/directory")
		t.Setenv(envACMEEmail, "baked@example.com")
		t.Setenv(envACMECA, "baked-ca")

		cfg, err := LoadConfig()
		require.NoError(t, err)
		require.True(t, cfg.UseACME)
		require.Equal(t, "https://baked.example.com/directory", cfg.ACMEDirectory)
		require.Equal(t, "baked@example.com", cfg.ACMEEmail)
		require.Equal(t, "baked-ca", cfg.ACMECA)
		require.Empty(t, os.Getenv(envUseACME))
		require.Empty(t, os.Getenv(envACMEDirectory))
		require.Empty(t, os.Getenv(envACMEEmail))
		require.Empty(t, os.Getenv(envACMECA))

		err = cfg.ApplySSMOverlay(context.Background(), NewSSM(&fakeSSM{params: map[string]string{
			"/prod/app/enclave/env/" + envUseACME:   "false",
			"/prod/app/enclave/env/" + envACMEEmail: "ssm@example.com",
		}}))
		require.NoError(t, err)
		require.False(t, cfg.UseACME)
		require.Equal(t, "ssm@example.com", cfg.ACMEEmail)
		require.Equal(t, "https://baked.example.com/directory", cfg.ACMEDirectory)
		require.Equal(t, "baked-ca", cfg.ACMECA)
	})
}

func TestLoadConfigInsecureVerifySkipped(t *testing.T) {
	for _, dev := range []bool{false, true} {
		for _, tc := range []struct {
			name, value string
			want        bool
		}{
			{name: "unset"},
			{name: "blank", value: "  "},
			{name: "enabled", value: "true", want: dev},
			{name: "disabled", value: "false"},
			{name: "padded lowercase", value: " true ", want: dev},
			{name: "uppercase uses default", value: " TRUE "},
			{name: "unrecognized uses default", value: "sometimes"},
		} {
			t.Run("dev="+strconv.FormatBool(dev)+"/"+tc.name, func(t *testing.T) {
				setConfigTestEnv(t, dev)
				t.Setenv(envInsecureVerifySkipped, tc.value)

				cfg, err := LoadConfig()
				require.NoError(t, err)
				require.Equal(t, tc.want, cfg.InsecureVerifySkipped)
				require.True(t, cfg.VerifyClockSource,
					"skipping attestation verification must not waive the clock assertion")
				require.Equal(t, !dev, cfg.KMSLocked)
			})
		}
	}
}

func TestApplySSMOverlay(t *testing.T) {
	t.Setenv(envSecretsConfig, "[]")
	t.Setenv(envDev, "false")
	t.Setenv("APPLY_FOO", "")
	t.Setenv("APPLY_BAR", "")
	t.Setenv("OTHER_PREFIX", "")
	t.Setenv("VALID_KEY", "")
	t.Setenv("nested/IGNORE", "")
	t.Setenv("SAFE_KEY", "")

	ctx := context.Background()
	path := func(key string) string { return "/prod/app/enclave/env/" + key }
	ssmFor := func(params map[string]string) SSM { return NewSSM(&fakeSSM{params: params}) }

	t.Run("no params", func(t *testing.T) {
		err := testCfg.ApplySSMOverlay(ctx, ssmFor(nil))
		require.NoError(t, err)
	})

	t.Run("applies current prefix", func(t *testing.T) {
		cfg := testConfig()
		cfg.OverrideAllowList = map[string]bool{
			"APPLY_FOO": true, "APPLY_BAR": true, "OTHER_PREFIX": true,
		}
		err := cfg.ApplySSMOverlay(ctx, ssmFor(map[string]string{
			path("APPLY_FOO"):                      "one",
			path("APPLY_BAR"):                      "two",
			"/prod/other/enclave/env/OTHER_PREFIX": "wrong-app",
			"/dev/app/enclave/env/OTHER_PREFIX":    "wrong-namespace",
			"/prod/app/env/OTHER_PREFIX":           "outside-namespace",
		}))
		require.NoError(t, err)
		require.Equal(t, map[string]string{"APPLY_FOO": "one", "APPLY_BAR": "two"}, cfg.ChildEnv)
		require.Empty(t, os.Getenv("APPLY_FOO"))
		require.Empty(t, os.Getenv("APPLY_BAR"))
	})

	t.Run("updates mutable runtime config", func(t *testing.T) {
		cfg := *testCfg
		err := cfg.ApplySSMOverlay(ctx, ssmFor(map[string]string{
			path(envAppPort):                       "9090",
			path(envFQDN):                          "app.example.com",
			path(envUseACME):                       "TRUE",
			path(envACMEDirectory):                 "https://acme.example.com/directory",
			path(envACMEEmail):                     "ops@example.com",
			path(envACMECA):                        "test-ca",
			path(envMigrationReadTTL):              "5m",
			path(envMigrationGraphRefreshInterval): "2m",
		}))
		require.NoError(t, err)
		require.Equal(t, "9090", cfg.AppPort)
		require.Equal(t, "http://127.0.0.1:9090", cfg.AppWebSrv.String())
		require.Equal(t, "app.example.com", cfg.FQDN)
		require.True(t, cfg.UseACME)
		require.Equal(t, "https://acme.example.com/directory", cfg.ACMEDirectory)
		require.Equal(t, "ops@example.com", cfg.ACMEEmail)
		require.Equal(t, "test-ca", cfg.ACMECA)
		require.Equal(t, 5*time.Minute, cfg.MigrationReadTTL)
		require.Equal(t, 2*time.Minute, cfg.MigrationGraphRefreshInterval)
	})

	t.Run("rejects invalid application port", func(t *testing.T) {
		cfg := *testCfg
		err := cfg.ApplySSMOverlay(ctx, ssmFor(map[string]string{
			path(envAppPort): "not-a-port",
		}))

		require.ErrorContains(t, err, "invalid application port")
		require.Equal(t, testCfg.AppPort, cfg.AppPort)
	})

	// The overlay is host-written and unmeasured, so it must never aim the public
	// proxy at a runtime listener, least of all the IMDS forwarder to the host.
	t.Run("rejects an application port the runtime owns", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			port string
			want []any
		}{
			{
				name: "the IMDS forwarder to the host",
				port: "80",
				want: []any{"application port 80 is the IMDS forwarder to the host", "7074"},
			},
			{
				name: "the internal API listener",
				port: "8080",
				want: []any{"application port 8080 is the internal API listener", "7074"},
			},
			{
				name: "the public TLS listener",
				port: "443",
				want: []any{"application port 443 is the public TLS listener", "7074"},
			},
			{
				name: "a free port is still applied",
				port: "9090",
				want: []any{"", "9090"},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg := testConfig()
				cfg.ExtPort, cfg.IntPort = extPort, intPort
				cfg.ViproxyInAddr = defaultViproxyIn

				err := cfg.ApplySSMOverlay(ctx, ssmFor(map[string]string{
					path(envAppPort): tc.port,
				}))

				got := ""
				if err != nil {
					got = err.Error()
				}
				require.Equal(t, tc.want, []any{got, cfg.AppPort})
			})
		}
	})

	// The overlay is host-written, so it is held to the image's bounds.
	t.Run("caps a migration read TTL above the maximum", func(t *testing.T) {
		cfg := *testCfg
		err := cfg.ApplySSMOverlay(ctx, ssmFor(map[string]string{
			path(envMigrationReadTTL): "1h",
		}))

		require.NoError(t, err)
		require.Equal(t, maxMigrationReadTTL, cfg.MigrationReadTTL)
	})

	t.Run("bounds migration graph refresh interval", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			value   string
			want    time.Duration
			wantErr string
		}{
			{name: "below floor is raised", value: "1s", want: minMigrationGraphRefreshInterval},
			{name: "above ceiling is capped", value: "1h", want: maxMigrationGraphRefreshInterval},
			{name: "non-positive rejected", value: "0s", wantErr: "must be positive"},
			{name: "invalid rejected", value: "nope", wantErr: "invalid duration"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg := *testCfg
				err := cfg.ApplySSMOverlay(ctx, ssmFor(map[string]string{
					path(envMigrationGraphRefreshInterval): tc.value,
				}))
				if tc.wantErr != "" {
					require.ErrorContains(t, err, tc.wantErr)
					return
				}
				require.NoError(t, err)
				require.Equal(t, tc.want, cfg.MigrationGraphRefreshInterval)
			})
		}
	})

	t.Run("rejects colliding telemetry names", func(t *testing.T) {
		cfg := testConfig()
		err := cfg.ApplySSMOverlay(ctx, ssmFor(map[string]string{
			path(envOtelTokenEnv): cfg.OtelEndpointEnv,
		}))
		require.ErrorContains(t, err, "must use different names")
	})

	t.Run("skips empty and nested keys", func(t *testing.T) {
		cfg := testConfig()
		cfg.OverrideAllowList = map[string]bool{"VALID_KEY": true, "nested/IGNORE": true, "": true}
		err := cfg.ApplySSMOverlay(ctx, ssmFor(map[string]string{
			path("VALID_KEY"):     "ok",
			path("nested/IGNORE"): "bad",
			path(""):              "empty",
		}))
		require.NoError(t, err)
		require.Equal(t, map[string]string{"VALID_KEY": "ok"}, cfg.ChildEnv)
		require.Empty(t, os.Getenv("VALID_KEY"))
	})

	t.Run("skips non overridable keys", func(t *testing.T) {
		for _, dev := range []bool{false, true} {
			t.Run("dev="+strconv.FormatBool(dev), func(t *testing.T) {
				setConfigTestEnv(t, dev)
				t.Setenv(envPreviousPCR0, "original-pcr0")
				t.Setenv(envOverrideAllowList, "SAFE_KEY")
				t.Setenv("SAFE_KEY", "")
				cfg, err := LoadConfig()
				require.NoError(t, err)
				before := *cfg

				err = cfg.ApplySSMOverlay(ctx, ssmFor(map[string]string{
					path(envNamespace):             "dev",
					path(envAppName):               "evil",
					path(envSecretsConfig):         `[{"name":"evil"}]`,
					path(envInheritSecretsConfig):  `[{"name":"evil"}]`,
					path(envDev):                   strconv.FormatBool(!dev),
					path(envMigrationCooldown):     "0s",
					path(envVerifyClockSource):     "false",
					path(envInsecureVerifySkipped): "true",
					path(envTraces):                "true",
					path(envMetrics):               "true",
					path(envPreviousPCR0):          "evil-pcr0",
					path("SAFE_KEY"):               "ok",
				}))
				require.NoError(t, err)
				require.Empty(t, os.Getenv(envNamespace))
				require.Empty(t, os.Getenv(envAppName))
				require.Empty(t, os.Getenv(envSecretsConfig))
				require.Empty(t, os.Getenv(envInheritSecretsConfig),
					"the overlay must not be able to pin an inherited secret of its own")
				require.Empty(t, os.Getenv(envDev))
				require.Empty(t, os.Getenv(envMigrationCooldown))
				require.Empty(t, os.Getenv(envVerifyClockSource))
				require.Empty(t, os.Getenv(envInsecureVerifySkipped),
					"the overlay must not be able to skip attestation verification")
				require.Empty(t, os.Getenv(envPreviousPCR0))
				require.Equal(
					t,
					before,
					*cfg,
					"the overlay must preserve the loaded security settings",
				)
				require.Equal(t, map[string]string{"SAFE_KEY": "ok"}, cfg.ChildEnv)
				require.Empty(t, os.Getenv("SAFE_KEY"))
			})
		}
	})

	t.Run("returns SSM errors", func(t *testing.T) {
		err := testCfg.ApplySSMOverlay(ctx, NewSSM(&fakeSSM{err: errors.New("access denied")}))
		require.Error(t, err)
	})
}

func TestApplySSMOverlayAllowlist(t *testing.T) {
	for _, tc := range []struct {
		name, allowlist, wantAllowed, wantSecond, wantAllowlistEnv string
	}{
		{name: "empty rejects application overrides"},
		{
			name:        "comma separated names are trimmed and deduplicated",
			allowlist:   " APP_ALLOWED , APP_SECOND , APP_ALLOWED ",
			wantAllowed: "one", wantSecond: "two",
		},
		{
			name:        "overlay cannot expand the loaded allowlist",
			allowlist:   "APP_ALLOWED," + envOverrideAllowList,
			wantAllowed: "one", wantAllowlistEnv: "APP_BLOCKED",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setConfigTestEnv(t, false)
			t.Setenv(envOverrideAllowList, tc.allowlist)
			for _, key := range []string{"APP_ALLOWED", "APP_SECOND", "APP_BLOCKED"} {
				t.Setenv(key, "baked")
			}
			cfg, err := LoadConfig()
			require.NoError(t, err)
			_, present := os.LookupEnv(envOverrideAllowList)
			require.False(t, present, "the allowlist must be consumed by LoadConfig")

			err = cfg.ApplySSMOverlay(
				context.Background(),
				NewSSM(&fakeSSM{params: map[string]string{
					"/prod/app/enclave/env/APP_ALLOWED":             "one",
					"/prod/app/enclave/env/APP_SECOND":              "two",
					"/prod/app/enclave/env/APP_BLOCKED":             "changed",
					"/prod/app/enclave/env/" + envOverrideAllowList: "APP_BLOCKED",
					"/prod/app/enclave/env/" + envFQDN:              "overlay.example.com",
				}}),
			)

			require.NoError(t, err)
			require.Equal(t, tc.wantAllowed, cfg.ChildEnv["APP_ALLOWED"])
			require.Equal(t, tc.wantSecond, cfg.ChildEnv["APP_SECOND"])
			require.NotContains(t, cfg.ChildEnv, "APP_BLOCKED")
			require.Equal(t, tc.wantAllowlistEnv, cfg.ChildEnv[envOverrideAllowList])
			for _, key := range []string{"APP_ALLOWED", "APP_SECOND", "APP_BLOCKED"} {
				require.Equal(t, "baked", os.Getenv(key))
			}
			require.Empty(t, os.Getenv(envOverrideAllowList))
			require.False(t, cfg.OverrideAllowList["APP_BLOCKED"])
			require.Equal(t, "overlay.example.com", cfg.FQDN,
				"explicit runtime overrides do not require an application allowlist entry")
		})
	}
}

func TestApplySSMOverlayAllowlistedEnvPreservesLoadedConfig(t *testing.T) {
	setConfigTestEnv(t, true)
	const secrets = `[{"name":"signing-key","env_var":"SIGNING_KEY"}]`
	t.Setenv(envSecretsConfig, secrets)
	t.Setenv(envAppBinaryName, "measured-app")
	t.Setenv(envAWSRegion, "eu-west-1")
	t.Setenv(envOverrideAllowList,
		strings.Join([]string{
			envSecretsConfig, envDev, envNamespace, envAppBinaryName, envAWSRegion,
		}, ","))
	cfg, err := LoadConfig()
	require.NoError(t, err)
	before := *cfg
	metadata, err := LoadStaticSecretMetadata(*cfg)
	require.NoError(t, err)
	require.Equal(t, []StaticSecretMetadata{{Name: "signing-key", EnvVar: "SIGNING_KEY"}}, metadata)

	err = cfg.ApplySSMOverlay(context.Background(), NewSSM(&fakeSSM{params: map[string]string{
		"/prod/app/enclave/env/" + envSecretsConfig: `[{"name":"changed"}]`,
		"/prod/app/enclave/env/" + envDev:           "false",
		"/prod/app/enclave/env/" + envNamespace:     "other",
		"/prod/app/enclave/env/" + envAppBinaryName: "other-app",
		"/prod/app/enclave/env/" + envAWSRegion:     "us-west-2",
	}}))

	require.NoError(t, err)
	require.Equal(t, "other-app", cfg.ChildEnv[envAppBinaryName])
	require.Equal(t, `[{"name":"changed"}]`, cfg.ChildEnv[envSecretsConfig])
	require.Empty(t, os.Getenv(envAppBinaryName))
	require.Empty(t, os.Getenv(envSecretsConfig))
	require.Equal(
		t,
		before,
		*cfg,
		"allowlisted environment writes must not replace captured config",
	)
	after, err := LoadStaticSecretMetadata(*cfg)
	require.NoError(t, err)
	require.Equal(t, metadata, after, "boot must parse the captured secret definitions")
}

func TestLoadConfigWarnsUnrecognizedEnclaveEnv(t *testing.T) {
	setConfigTestEnv(t, false)
	t.Setenv("ENCLAVE_TRACING", "true")

	var buf bytes.Buffer
	origLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(origLogger) })

	cfg, err := LoadConfig()
	require.NoError(t, err)
	require.NotNil(t, cfg)
	require.Equal(t, "true", os.Getenv("ENCLAVE_TRACING"))
	require.Contains(
		t,
		buf.String(),
		"unrecognized ENCLAVE_* environment variable",
	)
	require.Contains(t, buf.String(), "ENCLAVE_TRACING")
}
