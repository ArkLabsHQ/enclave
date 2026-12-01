imds_target=${ENCLAVE_QEMU_IMDS_TARGET:-10.123.0.10:1338}

die() {
  echo "enclave-qemu-host: $*" >&2
  exit 1
}

[ -e /dev/vsock ] || die "/dev/vsock is missing; load vsock_loopback on the host (modprobe vsock_loopback)"

started=$SECONDS
socat VSOCK-LISTEN:9000,fork EXEC:cat &
heartbeat=$!
socat VSOCK-LISTEN:8002,fork "TCP:$imds_target" &
imds=$!

stopping=
trap 'stopping=1; kill "$heartbeat" "$imds" 2>/dev/null || true' TERM INT
wait -n || true
kill "$heartbeat" "$imds" 2>/dev/null || true
wait || true
[ -n "$stopping" ] && exit 0
if [ $((SECONDS - started)) -lt 5 ]; then
  die "a vsock listener exited at once. If socat reported 'Operation not permitted' or 'Function not" \
    "implemented', AF_VSOCK is blocked: run the container with seccomp=unconfined, and note that Docker" \
    "Desktop blocks AF_VSOCK outright. 'Address already in use' means another enclave-qemu-host already" \
    "serves this kernel."
fi
die "a vsock listener exited"
