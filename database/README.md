# Authenticated storage for PostgreSQL

`database/` lets unmodified PostgreSQL run inside an enclave on a disk the host
controls. Any change the host makes to the disk is detected: the read fails, or
the volume refuses to open.

This is a proof of concept. Applications cannot connect to the database yet, and
the data is not encrypted.

| Program | Purpose |
|---|---|
| `cmd/database` | PostgreSQL in a Nitro Sandbox, with its key from KMS and its checkpoints in S3 |
| `cmd/authblk` | The volume alone on ordinary Linux, with a directory in place of S3. For tests and benchmarks; it protects nothing from a real host |

## How it works

```text
PostgreSQL → ext4 → /dev/nbd0 → authenticated volume → disk (untrusted)
                                          └──────────→ checkpoints (S3)
```

1. Every flush writes data to unused space and appends an authenticated record to
   a commit log on the disk, then syncs both at once. On start, the last record's
   data is checked against its tags, so an unfinished flush is noticed and dropped.
2. Every checkpoint interval (30 s), changed Merkle nodes are saved to the
   disk and a small checkpoint holding the root is published.
3. Space used by the previous checkpoint is reused only once the new one is
   confirmed.
4. If no checkpoint has been confirmed for the maximum unprotected age (60 s),
   flushes wait until publishing works again. Reads continue.
5. On start, the volume takes over from the latest checkpoint and replays the log.

A crash loses nothing that was acknowledged, however long the downtime.

**On the disk:** two segments of the commit log, then a pool of 8 KiB slots for
data blocks and tree nodes. Nothing in use is overwritten.

**Authentication:** each block has an HMAC-SHA256 tag over its index and
contents. The tags are the leaves of a 128-way SHA-256 tree. The keys derive from
one secret and the database's ID, so another database's disk never verifies.

**One writer:** checkpoints are numbered one by one, and only one writer can
publish each number. A new writer claims the next number, waits until the old one
must have stopped acknowledging writes, then replays the log. The wait is skipped
after a clean shutdown. A writer whose disk does not match the latest checkpoint
refuses to start before it claims anything, so it cannot stop a healthy one.

## What the host can and cannot do

| The host | Result |
|---|---|
| Changes, swaps or replaces data, tree nodes or log records | Detected. A bad 8 KiB block can hold parts of two files, and then neither part can be read |
| Puts back a whole older disk | Refused at start |
| Runs two writers at once | One of them stops for good |
| Deletes the latest commit log records, or damages the last commit, while the enclave is down | **Accepted**, as it looks like a crash. Commits since the latest checkpoint can be lost, at most the maximum unprotected age of them |
| Destroys the disk, or blocks the disk or checkpoints | The service stops |
| Reads the disk | Sees everything: the data is not encrypted |

This depends on a checkpoint store that always returns the latest checkpoint and
never lets one be replaced. In S3, each checkpoint is written only if absent, with
a compliance lock. Starting reads every version of it: versions without a lock or
a valid signature are ignored, and the volume refuses to open if a version cannot
be read or if two valid ones differ.

**Retention must be longer than the database is ever off.** Once the lock of its
last checkpoint ends, the host can delete it and roll the disk back.

**Checkpoints are not a backup.** They prove which state is the latest. If the
disk is lost, so is the database. Restoring an older disk snapshot is normally
refused too, because it looks exactly like a rollback. Disaster recovery needs
separate backups, restored under a new database ID.

## PostgreSQL in a Nitro Sandbox

```text
Sandbox                                          Host (untrusted)
  cmd/database (init, contains the runtime)
    ├── runtime: KMS, S3, clock, TLS ─────────►  network card → AWS
    ├── authenticated volume ─ /dev/vda ──────►  EBS volume
    └── PostgreSQL ─ ext4 ─ /dev/nbd0
```

The program sets up the devices and the network, boots the runtime, opens the
volume, mounts it and starts PostgreSQL. `/health` then answers 200. On the first
boot, when S3 holds no checkpoint, it creates the volume and the cluster. If
PostgreSQL or the volume stops, the sandbox stays up and `/health` answers 503.

**Build the image** with `lib.buildDatabaseImage`:

```nix
enclave.lib.buildDatabaseImage {
  inherit pkgs;
  env = {
    ENCLAVE_APP_NAME = "database";
    ENCLAVE_NAMESPACE = "example/prod";
    ENCLAVE_AWS_REGION = "eu-central-1";
    ENCLAVE_PREVIOUS_PCR0 = "genesis";
  };
}
```

It returns `vmlinuz`, `initrd.img`, `cmdline` and `pcr.json`, which has the PCR0 to
allow. `env` takes the runtime's settings and these, all measured:

| Setting | Default |
|---|---|
| `DATABASE_CHECKPOINT_INTERVAL` | `30s` |
| `DATABASE_MAX_UNPROTECTED_AGE` | `1m` |
| `DATABASE_CHECKPOINT_RETENTION` | `8760h` (one year) |

**Start it** with Firecracker 1.18 or later, on an instance type that supports
Nitro Sandboxes:

- Set the drive's `cache_type` to `Writeback`. The default ignores flushes, so a
  power cut on the host would lose acknowledged commits.
- `io_engine: "Async"` about doubles throughput on EBS ([results](#nitro-sandbox-on-ec2)),
  but Firecracker calls it a developer preview, not yet suitable for production.
  It does not change PCR0.
- Pass `cmdline` unchanged as `boot_args`, leave `is_root_device` false, use
  dedicated vCPUs and no hot plugging. Otherwise PCR0 differs.
- Give the tap device the address `192.168.127.1/24`. The sandbox is
  `192.168.127.2` and needs NAT to AWS, the VPC's DNS server `169.254.169.253`
  and the instance metadata service.

**Permissions:** what the runtime needs, plus `PutObject` and `PutObjectRetention`
on `<bucket>/database-checkpoint/*` in its state bucket.

**Stopping:** the host can only kill a sandbox. Nothing acknowledged is lost, but
the next start waits up to the maximum unprotected age.

## The volume on ordinary Linux

Needs root, the `nbd` kernel module and a spare disk. `format` erases the disk.

```sh
nix build .#authblk   # or: cd database && go build ./cmd/authblk
head -c 32 /dev/urandom > key && mkdir checkpoints

volume="-disk /dev/vdb -checkpoints checkpoints -key-file key -database example"
authblk format $volume -volume-mib 10240
authblk serve $volume -device /dev/nbd0 &
mkfs.ext4 /dev/nbd0 && mount /dev/nbd0 /mnt
```

- Stop PostgreSQL and unmount before stopping `serve`, which then publishes a
  final checkpoint.
- `kill -USR1` makes `serve` print its counters as JSON.
- `authblk scrub $volume` verifies every block, with `serve` stopped.
- The disk must be larger than the volume, by whatever is overwritten within
  `-max-unprotected-age`. If the spare space or the log fills, writes wait.

## Tests

```sh
cd database && go test -race ./...
nix build .#checks.x86_64-linux.database-postgres   # ext4, initdb, pgbench, tampering
nix build .#checks.x86_64-linux.database-crash      # kills authblk, then the whole VM
nix build .#checks.x86_64-linux.database-enclave    # the sandbox image in Firecracker
```

The unit tests cut the power at random points on a simulated disk that drops,
tears and reorders writes that were not synced.

`database-enclave` uses AWS mocks and a software security module. It covers
killing the sandbox under load, S3 being unreachable, a second sandbox taking
over, and a changed, rolled-back or forged disk and checkpoint. It does not test
memory isolation.

The same steps passed on EC2 in a confidential sandbox, with the real KMS, S3 and
EBS. The predicted PCR0 matched the one KMS received.

## Results

- **Baseline** is ordinary PostgreSQL on an ordinary ext4 disk. It runs nothing from
  this project.
- **Protected** is PostgreSQL on the authenticated volume: every block is checked,
  every commit is logged, and a checkpoint is published every 30 s.

`pgbench` measures each with 8 clients for 60 s per run:

- **Read-only tps:** lookups of one row, per second.
- **Read-write tps:** small transactions that update a few rows and commit, per
  second. The latency is the average for one of them.
- **Table scan:** reading the whole main table with empty caches, before and after the
  read-write run.
- **Load:** creating and filling the test database, before any of the runs.

### Nitro Sandbox on EC2

On an m7i.2xlarge with a gp3 volume (3,000 IOPS, 500 MiB/s). The sandbox had 4 vCPUs
and 2.5 GiB of memory, and published its checkpoints to S3. The baseline ran directly
on the instance, outside any sandbox, with 4 CPUs and 2 GiB. Each ran once.

**10 GiB database:**

| Setup | Read-only tps | Read-write tps | Read-write latency | Table scan before / after writes | Load |
|---|---|---|---|---|---|
| **Baseline** | 1,763 | 1,095 | 7.3 ms | 27.2 s / 36.0 s | 83 s |
| Protected, `io_engine: "Sync"` (default) | 511 | 389 | 20.6 ms | 80.9 s / 103.2 s | 95 s |
| Protected, `io_engine: "Async"` | 1,052 | 1,076 | 7.4 ms | 30.1 s / 32.8 s | 93 s |

**100 GiB database**, about 40 times the sandbox's memory:

| Setup | Read-only tps | Read-write tps | Read-write latency | Table scan before / after writes | Load |
|---|---|---|---|---|---|
| **Baseline** | 1,488 | 863 | 9.3 ms | 429 s / 428 s | 999 s |
| Protected, `io_engine: "Sync"` (default) | 369 | 283 | 28.2 ms | 948 s / 1,199 s | not measured |
| Protected, `io_engine: "Async"` | 903 | 824 | 9.7 ms | 487 s / 501 s | 1,409 s |

- **With `Async`, writes nearly match the baseline**: 98% of its read-write tps at
  10 GiB and 96% at 100 GiB. Lookups reach about 60% at both sizes.
- **The default `io_engine` is the main limit.** Firecracker then sends the disk one
  request at a time.
- **A restart after a kill** took 74 to 113 s at both sizes, of which up to 60 s is the
  wait for the previous writer.
- **Memory** of the database program peaked at 427 MiB at 10 GiB and 533 MiB at
  100 GiB.

### Cost of the checkpoints

One checkpoint every 30 s is about 1.05 million a year. The total S3 cost for one
database, if none is ever deleted:

| After | Checkpoints | Data | Requests | Storage | Total |
|---|---|---|---|---|---|
| 1 year | 1.05 million | 0.2 GB | $12.26 | $0.15 | **$12** |
| 3 years | 3.2 million | 0.6 GB | $36.77 | $1.33 | **$38** |
| 5 years | 5.3 million | 1.1 GB | $61.28 | $3.68 | **$65** |
| 10 years | 10.5 million | 2.2 GB | $122.57 | $14.74 | **$137** |

This is calculated, not measured, from S3 prices in Frankfurt in December 2026,
before tax. A checkpoint is 221 bytes and takes four requests: a write, a list and
two reads. Storage is counted at 1 KB each, to allow for metadata. Heavy writing adds
checkpoints, because one is also made whenever the commit log fills up.
