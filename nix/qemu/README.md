# Running enclave images under QEMU

This directory lets an application repository run its enclave image on an ordinary
Linux host, preferably with KVM: two enclave slots and an emulated AWS, under plain
`docker compose`, so the blue/green upgrade can be rehearsed with the runtime's own
semantics before it is run on Nitro.

It is a test deployment. The AWS services are emulated: MiniStack for S3, SSM, STS,
KMS and Route53, and `awsmocks` for the attested KMS calls, IMDS, IAM and the
telemetry endpoints. QEMU's NSM has no AWS certificate chain, so images built for
it skip attestation signature verification (`ENCLAVE_INSECURE_VERIFY_SKIPPED`),
KMS holds no real keys, and the enclave cannot obtain a publicly trusted
certificate. Its state lives in the emulator, and losing that state means starting
again from a genesis image.

## Host requirements

- x86_64. QEMU's `nitro-enclave` machine exists only there.
- `/dev/kvm`, writable by the slot containers. A slot refuses to start without it.
  Software emulation exists for a short trial only; see below. No particular
  host clocksource should be needed: images built with `lib.qemuEifEnv` start no
  clock sync and need no `/dev/ptp0`. That has only been run on hosts whose
  clocksource is `tsc`.
- `vsock_loopback`: `modprobe vsock_loopback`, and `vsock_loopback` in
  `/etc/modules-load.d/vsock.conf` to keep it across reboots.
- AF_VSOCK allowed for the containers that use it. Docker's default seccomp profile
  refuses it, so `vsock-host` and the slots run with `seccomp=unconfined`. Docker
  Desktop refuses AF_VSOCK even to privileged containers, so it cannot run this
  stack; use a native Docker engine.
- One stack per host. vsock ports and CIDs are global to the kernel, so a second
  stack would collide with the first's heartbeat (9000) and IMDS (8002) listeners
  and its slot CIDs.
- Memory for two enclaves of 2048 MiB each, the emulator and Docker.

Each service checks what it needs before it starts and exits with a message
naming the missing requirement.

### Without KVM

A slot uses KVM and exits without a usable `/dev/kvm`. `ENCLAVE_QEMU_ACCEL=tcg`
runs it under QEMU's software emulation (TCG) instead. It is never chosen
silently, because of what it costs. A container also cannot start when a device
listed under `devices` is missing, so on such a host add the override that sets
the variable and leaves the slots with `/dev/vsock` only:

```sh
docker compose -f compose.yaml -f compose.no-kvm.yaml up -d
```

The image and its PCR0 are the same either way; the accelerator is not measured.
Software emulation is a fallback for trying the stack, not for running it, because
of what it costs. Measured on one 20-thread x86_64 host:

- About half of all boots hang in the enclave kernel's early TSC calibration
  (`tsc: Marking TSC unstable due to could not calculate TSC khz`), with QEMU
  spinning one core. Nothing restarts a hung slot; stop and start it again.
- A boot that gets through reaches `ready` in about 40 s instead of 7 s, and the
  handoff takes about 100 s instead of 90 s.
- The enclave's clock starts up to 30 s behind the host's and then loses 10 to 15%
  more, because the guest falls back to counting timer ticks and misses them. With
  no clock sync nothing corrects it. Once it is more than two minutes behind,
  about 15 minutes after boot, the Object Lock retention the enclave sets no longer
  covers the dev write budget: its migration records and its successor's snapshot
  are ignored, and an upgrade fails. A software-emulated slot can serve and be
  upgraded only while it is young.

## What the flake provides

| Output | Purpose |
|---|---|
| `lib.qemuEifEnv` | The measured environment for an image that runs here: dev mode, no clock sync and no clock-source check (so it runs on any host clocksource, with or without KVM), a 60 s migration cooldown, and every `AWS_ENDPOINT_URL_*` pointing at the emulator at `10.123.0.10`. |
| `lib.qemuSlotImage { pkgs, eif, name ? "enclave-qemu-slot" }` | One image per EIF: the slot launcher, QEMU, `vhost-device-vsock`, `gvproxy` and the EIF at `/eif`, tagged with the EIF's lower-case PCR0. |
| `packages.x86_64-linux.qemu-host-image` | One image for everything that is not an enclave: the emulator, provisioning, the vsock listeners, the router, the operator tool and the `enclave` CLI. |
| `packages.x86_64-linux.qemu-slot`, `qemu-host` | The same scripts without the images. |
| `nix/qemu/compose.yaml` | The reference stack. Copy it into your repository. |
| `nix/qemu/compose.no-kvm.yaml` | The override for a host without `/dev/kvm`. |

Nothing is published from this repository. Build both images from your own pinned
input of this flake and push them to your own registry, so that one lock file pins
the runtime, the launcher and the emulator together.

## Setting up a consumer repository

Build the image with `lib.qemuEifEnv`, overriding nothing in it:

```nix
mkEif = previousPcr0: enclave.lib.buildEif {
  inherit pkgs;
  app = myApp;
  env = enclave.lib.qemuEifEnv // {
    ENCLAVE_NAMESPACE = "myorg/qemu/dev";
    ENCLAVE_APP_NAME = "myapp";
    ENCLAVE_PREVIOUS_PCR0 = previousPcr0; # "genesis", then the predecessor's PCR0
    ENCLAVE_FQDN = "myapp-enclave.example.com";
    ENCLAVE_OTEL_ENDPOINT_ENV = "MYAPP_OTEL_ENDPOINT";
    ENCLAVE_OTEL_TOKEN_ENV = "MYAPP_OTEL_TOKEN";
  };
};
```

Everything in `env` is measured. `ENCLAVE_AWS_REGION` must stay `us-east-1`,
because `awsmocks` only accepts telemetry signed for that region and the runtime
cannot boot without it. `ENCLAVE_NAMESPACE` must be this deployment's own: two
genesis images in one namespace and application create unrelated keys that share
certificate storage. Add `ENCLAVE_SECRETS_CONFIG`, `ENCLAVE_INHERIT_SECRETS_CONFIG`,
`ENCLAVE_UPSTREAM` and your application's variables as for any other image.

Then expose the two images from your flake, for example
`qemu-host-image = enclave.packages.x86_64-linux.qemu-host-image;` and
`slot-image = enclave.lib.qemuSlotImage { inherit pkgs; eif = mkEif "genesis"; };`,
and build, load and push them:

```sh
nix build .#qemu-host-image && ./result | docker load
nix build .#slot-image && ./result | docker load
```

Copy `compose.yaml` beside a `.env` made from `example.env`, and optionally a
`params/` directory. Provisioning writes every file under `params/` as an SSM
parameter under `/<namespace>/<app>/enclave/`, named by its path:
`params/env/MYAPP_LOG_LEVEL` becomes `/<namespace>/<app>/enclave/env/MYAPP_LOG_LEVEL`,
and `params/inherit/legacy-signer` becomes `.../enclave/inherit/legacy-signer`. A
file's trailing newline is dropped. Any leaf can be a secret file mounted over the
directory.

## Running it

```sh
docker compose up -d
docker compose logs -f slot-a   # the enclave console
```

| Service | What it does |
|---|---|
| `emulator` | MiniStack and `awsmocks` in one container at `10.123.0.10`, state on the `emulator-state` volume. |
| `provision` | One-shot. Creates the certificate, lease and migration-intent buckets, `CertBucketName`, `LeaseBucketName`, `env/ENCLAVE_FQDN` when set, and the `params/` tree. Safe to run again. |
| `vsock-host` | The kernel-wide listeners every enclave dials: the boot heartbeat on vsock port 9000 and the IMDS forwarder on 8002. |
| `slot-a`, `slot-b` | One enclave each: its own `gvproxy`, `vhost-device-vsock` and QEMU, at CID 1024 and 1025, serving TLS on port 8443 of its own container. Enabled through `COMPOSE_PROFILES`. |
| `router` | Forwards host port 8443 to `ACTIVE_SLOT`. The only service exposed outside the stack. |

A slot is healthy once `/enclave/v1/info` answers, not once `/health` does: a
candidate waiting for its handoff answers 503 on `/health` for the whole cooldown.
If the application inside a slot exits after the slot has served, `/health`
reports `upstream_exited`, and the slot stops so that Docker restarts it.

The runtime terminates TLS itself, with a certificate bound into its attestation,
so route to the router with TLS passthrough. With Traefik, for example on a
Dokploy host, add to `router`:

```yaml
    networks: [enclave, dokploy-network]
    labels:
      - traefik.enable=true
      - traefik.tcp.routers.myapp-enclave.rule=HostSNI(`myapp-enclave.example.com`)
      - traefik.tcp.routers.myapp-enclave.entrypoints=websecure
      - traefik.tcp.routers.myapp-enclave.tls.passthrough=true
      - traefik.tcp.services.myapp-enclave.loadbalancer.server.port=8443
```

and declare `dokploy-network` as an external network. `enclave curl` and
`enclave verify-migration` then work through that hostname with their default
certificate pinning. Deploy the stack as a Compose application, not a Swarm stack:
Swarm ignores `devices` and `security_opt`.

A client that cannot pin the enclave's certificate can use a second, HTTP route
whose certificate Traefik obtains, at the cost of the pin. This route has not been
tested:

```yaml
      - traefik.http.routers.myapp-web.rule=Host(`myapp.example.com`)
      - traefik.http.routers.myapp-web.entrypoints=websecure
      - traefik.http.routers.myapp-web.tls.certresolver=letsencrypt
      - traefik.http.services.myapp-web.loadbalancer.server.port=8443
      - traefik.http.services.myapp-web.loadbalancer.server.scheme=https
      - traefik.http.services.myapp-web.loadbalancer.serverstransport=insecure-backend@file
```

Traefik must skip verification of the enclave's self-signed certificate, which
takes a `serversTransport` with `insecureSkipVerify` named `insecure-backend` in
Traefik's file provider, outside the stack. If that is not wanted, a second
listener in `router`, `socat TCP-LISTEN:8080,fork OPENSSL:<slot>:8443,verify=0`,
lets Traefik speak plain HTTP/1.1 to the stack instead. Such a client should set
`InsecureTLS` together with `SignedResponses`, so responses are still checked
against the attested signing key.

## Upgrading

The runtime's protocol does the work; booting the successor is the request. The
operator decides what runs where and when traffic moves. With `slot-a` active:

1. Build the successor's slot image with `ENCLAVE_PREVIOUS_PCR0` set to the active
   image's PCR0, keeping the namespace and application name, and push it.
2. Set `SLOT_B_IMAGE` to it, add `slot-b` to `COMPOSE_PROFILES`, and run
   `docker compose up -d`. Only `slot-b` is created.
3. Run `docker compose exec router enclave-qemu watch` until the handoff, then
   `docker compose exec router enclave-qemu verify b <successor PCR0>`.
4. Set `ACTIVE_SLOT=slot-b` and run `docker compose up -d`. Only `router` is
   recreated.
5. After a soak, retire the predecessor: remove `slot-a` from `COMPOSE_PROFILES`
   and run `docker compose rm -sf slot-a`. Its KMS key stays, so it can still be
   booted again.
6. To abort instead, between steps 2 and 3: run
   `docker compose exec router enclave-qemu abort <successor PCR0>`, then remove
   `slot-b` from `COMPOSE_PROFILES` and run `docker compose rm -sf slot-b`. Both
   are needed: a candidate left running keeps answering the predecessor's challenge.

The next upgrade goes the other way, into `slot-a`.

The states, as `enclave-qemu status` shows them: the successor reports
`candidate`; the predecessor's migration goes `cooling_down` with the successor
as target, then `finalised`; the successor then reports `ready` with
`previous_pcr0` equal to the predecessor's PCR0.

`enclave-qemu` runs inside the stack's network:

| Command | What it does |
|---|---|
| `status` | Each slot's status, `previous_pcr0`, migration state, target and remaining cooldown. `*` marks `ACTIVE_SLOT`. |
| `watch` | Prints each change of state until a slot has handed off to another that reports `ready`; fails if the migration is aborted. |
| `verify <slot> <pcr0>` | `enclave verify-migration` from `ENCLAVE_QEMU_GENESIS_PCR0` (the router takes it from `GENESIS_PCR0`) to the slot, which must be at `<pcr0>`, requiring at least `ENCLAVE_QEMU_MIN_COOLDOWN` (default `60s`) per handoff; then a signed `/enclave/v1/info`. Attestation signatures are skipped; PCR0, the nonce, `user_data` and certificate pinning are still checked. |
| `abort <pcr0>` | Writes the abort for the migration to `<pcr0>` to `/<namespace>/<app>/enclave/MigrationResponse/<predecessor PCR0>/abort`, lower-cased as the runtime reads it. |

Slot endpoints come from `ENCLAVE_QEMU_SLOTS`, by default
`a=https://slot-a:8443 b=https://slot-b:8443`.

Compose recreates a container when its resolved configuration changes. Each slot
reads only its own image variable, so changing one slot, or `ACTIVE_SLOT`, leaves
the other alone. `HOST_IMAGE` is shared by the emulator, the listeners and the
router: do not change it during a cooldown.

Restarting the predecessor during the cooldown is safe: the cooldown runs from the
request's publication in the intent log, which survives the restart. Removing the
predecessor before its handoff is finalised is not: the successor then waits as a
candidate indefinitely.

## Emulator state

The `emulator-state` volume holds everything the deployment's lineage depends on:
MiniStack's buckets, objects, Object Lock retention, SSM parameters and KMS key
material. MiniStack writes the objects as they arrive but the rest only when it
shuts down gracefully, so:

- Stop or restart the emulator only with `docker compose stop` or
  `docker compose restart`, never `docker kill`. Its grace period is two minutes.
- A graceful restart resumes: the slots read their snapshots back with their
  Object Lock headers. Stock MiniStack does not keep those headers across a
  restart; this flake's MiniStack carries a patch,
  `patches/ministack-persist-object-retention.patch`, that does.
- An ungraceful stop (a kill, an out-of-memory kill, a host crash) leaves snapshots
  without their retention and without the keys that encrypt them. The deployment
  cannot boot from that, and the slot's console says so. To recover, remove the
  stack and its volume (`docker compose down -v`) and deploy a genesis image. A new
  genesis has a new seed and TLS key, which a client pinning only PCR0 cannot tell
  apart from the old one.

The dev retentions are five minutes for snapshots and ten for migration intents;
neither shortens or bounds the 60 s cooldown, and both are compared against each
record's publication rather than the current time, so an older deployment still
boots.

`awsmocks` keeps the latest 5000 telemetry records per signal; set
`OTLP_MAX_RECORDS` on the emulator to change that.

## Troubleshooting

- A service exits at start with a message naming a requirement: see
  [Host requirements](#host-requirements).
- `vsock-host` exits at once with `Operation not permitted` or `Function not
  implemented`: AF_VSOCK is blocked for it. `Address already in use`: another
  stack, or another `vsock-host`, already serves this kernel.
- `/enclave/v1/info` reports `status: failed`: its `error` says why. The runtime's
  permission preflight, the clock and IMDS are covered in the main README's
  Troubleshooting section.
- `open /dev/ptp0` in the console: the image re-enables clock sync
  (`ENCLAVE_CLOCK_SYNC_SKIPPED = "false"` over `lib.qemuEifEnv`). That needs KVM on
  a host whose own clocksource is TSC-based, such as `tsc`; `kvm-clock`, usual on a
  cloud VM, does not provide the device. Clock-source verification
  (`ENCLAVE_VERIFY_CLOCK_SOURCE`) additionally needs the enclave to run on
  `kvm-clock`, so it also needs KVM.
- A slot under software emulation prints its kernel boot up to
  `could not calculate TSC khz` and stops: the boot hung. Restart the slot.
- The runtime cannot get credentials: `vsock-host` is down, or the emulator is not
  reachable at `10.123.0.10`.
- A request fails without an HTTP status: `vhost-device-vsock` 0.3 occasionally
  drops a forwarded connection before it reaches the enclave. Retry it. A response
  with a status and body is a genuine failure and should not be retried.

## Differences from production

| | Production | Here |
|---|---|---|
| Hypervisor | Nitro | QEMU `nitro-enclave`, with KVM or software emulation |
| Clock | Synchronised to the PTP clock | No clock sync; the clock is whatever the guest kernel keeps |
| Attestation | NSM with the AWS certificate chain | Emulated NSM, no chain; signature verification skipped |
| AWS | Real services and KMS | MiniStack and `awsmocks` |
| Boot heartbeat | `nitro-cli` | `socat` in `vsock-host` |
| Timings | 10-year retention, 24 h default cooldown | Dev retentions, 60 s cooldown |
| vsock | One enclave per CID on the instance | One loopback shared by the kernel: any container on the host can reach any slot's `gvproxy` |
| Lineage | Durable in S3 and KMS | Durable only across graceful emulator restarts |

## Tests

`nix build .#checks.x86_64-linux.qemu-deployment` runs these scripts as systemd
units on one NixOS node: provisioning, a genesis image in slot `a`, its successor in
slot `b`, the handoff, `enclave-qemu verify`, then a graceful emulator restart
after which the successor resumes with the same secret. The container images and
this Compose file are built but not run in CI.
