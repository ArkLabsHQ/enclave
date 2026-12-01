state=${ENCLAVE_QEMU_STATE_DIR:-/state}
mkdir -p "$state/ministack" "$state/s3" "$state/awsmocks"
cd "$state"

PERSIST_STATE=1 STATE_DIR="$state/ministack" S3_PERSIST=1 S3_DATA_DIR="$state/s3" \
  BIND_HOST=0.0.0.0 GATEWAY_PORT=4566 MINISTACK_REGION=us-east-1 LOG_LEVEL=INFO \
  ministack &
ministack=$!
KMS_PROXY_LISTEN_ADDR=:4000 IMDS_LISTEN_ADDR=:1338 IAM_LISTEN_ADDR=:4001 OTLP_LISTEN_ADDR=:4318 \
  IAM_DENY_FILE="$state/awsmocks/iam-deny" OTLP_MAX_RECORDS="${OTLP_MAX_RECORDS:-5000}" \
  UPSTREAM_KMS_URL=http://127.0.0.1:4566 UPSTREAM_LOGS_URL=http://127.0.0.1:4566 \
  awsmocks &
awsmocks=$!

# MiniStack saves its state only on a graceful shutdown, so it gets exactly one TERM and is waited for.
stopping=
stop() {
  if [ -z "$stopping" ]; then
    stopping=1
    kill -TERM "$ministack" "$awsmocks" 2>/dev/null || true
  fi
}
requested=
trap 'requested=1; stop' TERM INT
wait -n || true
stop
while kill -0 "$ministack" 2>/dev/null; do
  wait "$ministack" || true
done
wait || true
[ -n "$requested" ] && exit 0
echo "enclave-qemu-emulator: MiniStack or awsmocks exited; stopped the other" >&2
exit 1
