eif_dir=${ENCLAVE_QEMU_EIF_DIR:?set ENCLAVE_QEMU_EIF_DIR to a directory holding image.eif and pcr.json}
cid=${ENCLAVE_QEMU_CID:-1024}
listen=${ENCLAVE_QEMU_LISTEN:-0.0.0.0:8443}
memory=${ENCLAVE_QEMU_MEMORY_MIB:-2048}
cpus=${ENCLAVE_QEMU_CPUS:-2}

die() {
  echo "enclave-qemu-slot: $*" >&2
  exit 1
}

[ "$(uname -m)" = x86_64 ] || die "host is $(uname -m); QEMU's nitro-enclave machine needs x86_64"
[ -f "$eif_dir/image.eif" ] || die "no image.eif in ENCLAVE_QEMU_EIF_DIR ($eif_dir)"
accel=${ENCLAVE_QEMU_ACCEL:-kvm}
case $accel in
  kvm)
    [ -w /dev/kvm ] || die "/dev/kvm is missing or not writable. The enclave needs KVM;" \
      "ENCLAVE_QEMU_ACCEL=tcg runs it under software emulation for a short trial only (see the README)"
    accel_args=(-enable-kvm -cpu host)
    ;;
  tcg)
    echo "enclave-qemu-slot: warning: software emulation: boots can hang and the clock drifts; for a short trial only" >&2
    accel_args=(-accel tcg -cpu max)
    ;;
  *) die "ENCLAVE_QEMU_ACCEL must be kvm or tcg, not '$accel'" ;;
esac
echo "enclave-qemu-slot: PCR0 $(jq -r .PCR0 "$eif_dir/pcr.json" 2>/dev/null || echo unknown), CID $cid, $accel, listening on $listen" >&2

run=$(mktemp -d)
printf 'stack:\n  forwards:\n    "%s": "192.168.127.2:443"\n' "$listen" >"$run/gvproxy.yml"

gvproxy --listen "vsock://:$cid" --config "$run/gvproxy.yml" &
gvproxy=$!
vhost-device-vsock --vm "guest-cid=$cid,socket=$run/vhost.socket,forward-cid=1,tx-buffer-size=65536,queue-size=1024" &
vhost=$!
for _ in $(seq 1 50); do
  [ -S "$run/vhost.socket" ] && break
  sleep 0.2
done
if [ ! -S "$run/vhost.socket" ]; then
  kill "$gvproxy" "$vhost" 2>/dev/null || true
  die "vhost-device-vsock did not create its socket"
fi

# Process substitution keeps $! on QEMU itself, so TERM reaches it rather than the console filter.
qemu-system-x86_64 \
  -M nitro-enclave,vsock=c,id=enclave \
  -kernel "$eif_dir/image.eif" \
  -m "${memory}M" \
  -smp "$cpus" \
  "${accel_args[@]}" \
  -display none \
  -no-reboot \
  -chardev stdio,id=console,signal=off \
  -serial chardev:console \
  -chardev "socket,id=c,path=$run/vhost.socket" \
  > >(tr -d '\000' | tr '\r' '\n') 2>&1 &
qemu=$!

health_host=${listen%:*}
case $health_host in "" | 0.0.0.0) health_host=127.0.0.1 ;; esac
health_url="https://$health_host:${listen##*:}/health"
# Only a started application reports upstream_exited, so a waiting candidate never trips this.
watch_upstream() {
  while sleep 10; do
    case $(curl -sk --http1.1 --max-time 5 "$health_url" || true) in
      *upstream_exited*)
        echo "enclave-qemu-slot: the application exited; stopping the slot so it restarts" >&2
        return 1
        ;;
    esac
  done
}
watch_upstream &
watcher=$!

stopping=
trap 'stopping=1; kill -TERM "$qemu" 2>/dev/null || true' TERM INT
wait -n || true
if [ -n "$stopping" ]; then
  wait "$qemu" || true
fi
kill "$qemu" "$gvproxy" "$vhost" "$watcher" 2>/dev/null || true
wait || true
rm -rf "$run"
[ -n "$stopping" ] && exit 0
die "a slot process exited; stopping the slot"
