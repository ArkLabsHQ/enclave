#!/usr/bin/env bash
# Measures PostgreSQL on one storage setup and prints the result as JSON.
# Run as root on Linux, with PostgreSQL, authblk and jq on the PATH, the nbd
# module loaded and a "postgres" user. ERASES <disk>.
set -euo pipefail

if [ $# -lt 3 ]; then
  echo "usage: $0 <disk> <database GiB> plain|passthrough|authenticated" \
    "[seconds per run] [authblk serve flags...]" >&2
  exit 2
fi
disk=$1 gib=$2 mode=$3 seconds=${4:-60}
shift $(($# < 4 ? $# : 4))
serve_flags=("$@")

work=$(mktemp -d)
chmod 755 "$work"
mount_point=$work/mnt
volume=(-disk "$disk" -checkpoints "$work/checkpoints" -key-file "$work/key" -database bench)
volume_mib=$(((gib * 3 / 2 + 4) * 1024))
authblk_pid=

log() { echo "$(date +%T) $*" >&2; }
as_postgres() { (cd / && runuser -u postgres -- "$@"); }
milliseconds() { echo $(($(date +%s%N) / 1000000)); }

attach() {
  authblk "$@" -device /dev/nbd0 >>"$work/reports" 2>>"$work/authblk.log" &
  authblk_pid=$!
  until [ -e /sys/block/nbd0/pid ] && [ "$(blockdev --getsize64 /dev/nbd0)" -gt 0 ]; do
    kill -0 "$authblk_pid" || { cat "$work/authblk.log" >&2; exit 1; }
    sleep 0.1
  done
}

# report prints authblk's counters so far, or null without it.
report() {
  if [ "$mode" != authenticated ]; then
    echo null
    return
  fi
  local before
  before=$(wc -l <"$work/reports")
  kill -USR1 "$authblk_pid"
  until [ "$(wc -l <"$work/reports")" -gt "$before" ]; do sleep 0.1; done
  tail -n 1 "$work/reports"
}

start_postgres() {
  as_postgres pg_ctl -w -D "$mount_point/data" -l "$work/postgres/log" \
    -o "-k /tmp -c listen_addresses=127.0.0.1" start >/dev/null
}
stop_postgres() { as_postgres pg_ctl -w -D "$mount_point/data" -m fast stop >/dev/null; }

forget_caches() {
  stop_postgres
  sync
  echo 3 >/proc/sys/vm/drop_caches
  start_postgres
}

# scan_ms times reading the whole accounts table from disk.
scan_ms() {
  forget_caches
  local start
  start=$(milliseconds)
  as_postgres psql -qAt -h /tmp -d postgres -c \
    'set max_parallel_workers_per_gather = 0; select sum(abalance) from pgbench_accounts' \
    >/dev/null
  echo $(($(milliseconds) - start))
}

# run_pgbench prints {"tps": ..., "latency_ms": ...}.
run_pgbench() {
  as_postgres pgbench -h /tmp -n -c 8 -j 4 -T "$seconds" "$@" postgres 2>/dev/null |
    jq -Rsc '{
      tps: (capture("tps = (?<n>[0-9.]+)").n | tonumber),
      latency_ms: (capture("latency average = (?<n>[0-9.]+)").n | tonumber)
    }'
}

mkdir -p "$mount_point" "$work/checkpoints" "$work/postgres"
chown postgres "$work/postgres"
head -c 32 /dev/urandom >"$work/key"
case $mode in
plain) device=$disk ;;
passthrough)
  device=/dev/nbd0
  attach passthrough -disk "$disk"
  ;;
authenticated)
  device=/dev/nbd0
  authblk format "${volume[@]}" -volume-mib "$volume_mib"
  attach serve "${volume[@]}" "${serve_flags[@]}"
  ;;
*) echo "unknown setup $mode" >&2; exit 2 ;;
esac

log "$mode: creating a $gib GiB database"
# The same size everywhere, so the file system lays files out alike.
mkfs.ext4 -q -F "$device" "${volume_mib}M"
mount "$device" "$mount_point"
install -d -o postgres -m 700 "$mount_point/data"
as_postgres initdb -D "$mount_point/data" >/dev/null
start_postgres
load_start=$(milliseconds)
as_postgres pgbench -h /tmp -i -q -s $((gib * 68)) postgres >/dev/null 2>&1
load_ms=$(($(milliseconds) - load_start))

log "$mode: measuring"
scan_before_ms=$(scan_ms)
forget_caches
read_only=$(run_pgbench -S)
before_writes=$(report)
read_write=$(run_pgbench)
after_writes=$(report)
scan_after_ms=$(scan_ms)

stop_postgres
umount "$mount_point"
scrub=null
if [ "$mode" = authenticated ]; then
  log "$mode: recovering and scrubbing"
  kill -KILL "$authblk_pid"
  wait "$authblk_pid" || true
  scrub=$(authblk scrub "${volume[@]}" 2>>"$work/authblk.log")
elif [ "$mode" = passthrough ]; then
  kill -TERM "$authblk_pid"
  wait "$authblk_pid"
fi

jq -n --arg mode "$mode" --arg flags "${serve_flags[*]}" --argjson gib "$gib" \
  --argjson seconds "$seconds" --argjson load_ms "$load_ms" \
  --argjson scan_before_ms "$scan_before_ms" --argjson scan_after_ms "$scan_after_ms" \
  --argjson read_only "$read_only" --argjson read_write "$read_write" \
  --argjson before_writes "$before_writes" --argjson after_writes "$after_writes" \
  --argjson scrub "$scrub" '$ARGS.named'
rm -rf "$work"
