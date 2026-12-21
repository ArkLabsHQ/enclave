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

**A checkpoint is 221 bytes, always**, fixed by its format (`Checkpoint.seal` in
`checkpoint.go`):

| Part | Bytes |
|---|---|
| Format marker `enclave database checkpoint\n` | 28 |
| Database ID | 32 |
| Checkpoint number | 8 |
| Writer ID | 16 |
| Merkle root, and the slot holding it | 32 + 8 |
| Start of the commit log: writer ID, sequence, segment, segment size | 16 + 8 + 8 + 8 |
| Block count, slot count | 8 + 8 |
| Maximum unprotected age | 8 |
| Released | 1 |
| HMAC-SHA256 over all of the above | 32 |
| **Total** | **221** |

**Each checkpoint makes four S3 requests:** `PutObject` to write it, then
`ListObjectVersions`, `GetObjectRetention` and `GetObject` to confirm that exactly
this checkpoint is stored, locked.

**Prices** for S3 Standard in Frankfurt, from AWS's price list of 14 December 2026,
before tax:

- PUT and LIST: $0.0054 per 1,000
- GET and all other requests: $0.0043 per 10,000
- Storage: $0.0245 per GB-month

**Requests per checkpoint:** 2 × $0.0000054 + 2 × $0.00000043 = $0.0000117.

**Checkpoints:** one every 30 s is 2,880 a day, or 1,051,200 in a 365-day year.

**Total for one database, if no checkpoint is ever deleted:**

| After | Checkpoints | Data stored | Requests | Storage | Total |
|---|---|---|---|---|---|
| 1 year | 1,051,200 | 232 MB | $12.26 | $0.03 | **$12.29** |
| 3 years | 3,153,600 | 697 MB | $36.77 | $0.31 | **$37.08** |
| 5 years | 5,256,000 | 1.16 GB | $61.28 | $0.85 | **$62.14** |
| 10 years | 10,512,000 | 2.32 GB | $122.57 | $3.42 | **$125.98** |

- **Requests** = checkpoints × $0.0000117.
- **Data stored** = checkpoints × 221 bytes, with 1 GB counted as 10⁹ bytes.
- **Storage:** the data grows by 19.4 MB a month and each month is billed for what
  is stored then, so after *m* months the cost is $0.0245 × 0.0194 × *m*² / 2.
- **Per-object overhead:** S3 may also bill each object's 40-byte key and metadata.
  Even at 1 KB per checkpoint, storage after 10 years would cost $15.45 instead of
  $3.42.
- **Not included:** requests at each start, retries after a failed checkpoint, extra
  checkpoints when heavy writing fills the commit log early, and NAT gateway charges.

**Why 30 s and not 5 minutes:** 5 minutes would save about $11 a year. But the
maximum unprotected age must be longer than the interval, so it would grow to about
6 minutes. A new sandbox must wait that long after a kill, so every restart would
take 6–7 minutes instead of 1–2, and the host could drop up to 6 minutes of commits
instead of 60 s.

### Memory for the Merkle tree

What the volume keeps in memory to check blocks, for a full volume. Measured by
building these structures and reading Go's heap size:

| Volume | Blocks (8 KiB) | Level 0 nodes | Nodes above level 0 | Slot maps | Total |
|---|---|---|---|---|---|
| 10 GiB | 1,310,720 | 10,240 | 81 | 0.8 MiB | **43.3 MiB** |
| 100 GiB | 13,107,200 | 102,400 | 808 | 7.8 MiB | **55.1 MiB** |
| 500 GiB | 65,536,000 | 512,000 | 4,033 | 39.1 MiB | **107.6 MiB** |
| 1 TiB | 134,217,728 | 1,048,576 | 8,257 | 80 MiB | **176.4 MiB** |

What makes up the total:

- **Tree nodes: 5,376 bytes each in memory.** A node holds 128 tags of 32 bytes and
  128 slot numbers of 8 bytes (5,120 bytes), and Go rounds the allocation up to
  5,376.
- **Nodes above level 0 always stay in memory:** 0.4 MiB at 10 GiB, 4.1 MiB at
  100 GiB, 20.7 MiB at 500 GiB and 42.3 MiB at 1 TiB.
- **Level 0 nodes hold the block tags.** At most 8,192 of them are cached (the
  64 MiB tag cache, counted in 8 KiB pages), which is 42 MiB at any size. The others
  are read from the disk and checked against their parent when needed.
- **The slot maps use 1 bit per slot:** the live map, the used map, and one copy per
  checkpoint not yet released. That's four maps when a checkpoint is being
  published, and the disk has 5 slots for every 4 blocks.
- **Lists of level 0 nodes:** 12 bytes per level 0 node, which is 5.9 MiB at 500 GiB
  and 12 MiB at 1 TiB.

The cache holds 80% of the level 0 nodes at 10 GiB, 8% at 100 GiB, 1.6% at 500 GiB
and 0.8% at 1 TiB. When a node isn't in the cache, reading a block takes a second
disk read.

**Not included:** level 0 nodes changed since the last checkpoint (see below), the
8 MiB commit buffer, the runtime and PostgreSQL.

**For comparison:** the whole database program peaked at 427 MiB in the 10 GiB
benchmark and 533 MiB in the 100 GiB one. That is far more than the tree needs, and
what uses the rest hasn't been measured yet.

The size that matters is the volume's size, not how much data is in it. Nodes over
parts of the volume that were never written aren't allocated.

#### If every level 0 node is in memory

A level 0 node that changed since the last checkpoint can't leave the cache until
that checkpoint has saved it. So if writes reach every part of the volume within one
checkpoint interval, the whole tree is in memory at once. Measured the same way:

| Volume | Level 0 nodes | Normal, cache full | All level 0 nodes in memory |
|---|---|---|---|
| 10 GiB | 10,240 | 43.3 MiB | **53.8 MiB** |
| 100 GiB | 102,400 | 55.1 MiB | **538.1 MiB** |
| 500 GiB | 512,000 | 107.6 MiB | **2,690.6 MiB (2.6 GiB)** |
| 1 TiB | 1,048,576 | 176.4 MiB | **5,510.4 MiB (5.4 GiB)** |

- **Each level 0 node covers 1 MiB of the volume** (128 blocks of 8 KiB) and takes
  5,376 bytes in memory. Every distinct MiB written since the last checkpoint keeps
  one node in memory until the next checkpoint has saved it.
- **To reach the worst case,** at least one block in every MiB must change between
  two checkpoints: 4 GiB of scattered writes within 30 s at 500 GiB, and 8 GiB at
  1 TiB.
- **Nothing in the code limits this today.** Eviction skips changed nodes, and the
  only things that make a checkpoint come early are a full commit log and running
  out of free slots.
- **The sandbox in our benchmark had 2.5 GiB**, so at 500 GiB or more, heavy
  scattered writes could make it run out of memory. Before using volumes that large,
  the number of changed nodes should also make a checkpoint come early.
