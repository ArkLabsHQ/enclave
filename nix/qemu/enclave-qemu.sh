slots=${ENCLAVE_QEMU_SLOTS:-a=https://slot-a:8443 b=https://slot-b:8443}
ssm_endpoint=http://10.123.0.10:4566

die() {
  echo "enclave-qemu: $*" >&2
  exit 1
}

usage() {
  cat >&2 <<'EOF'
usage: enclave-qemu status
       enclave-qemu watch
       enclave-qemu verify <slot> <expected-pcr0>
       enclave-qemu abort <target-pcr0>

ENCLAVE_QEMU_SLOTS         slot endpoints, default "a=https://slot-a:8443 b=https://slot-b:8443"
ACTIVE_SLOT                host name of the slot the router serves, marked * by status
ENCLAVE_QEMU_GENESIS_PCR0  verify: the deployment's genesis PCR0 (required)
ENCLAVE_QEMU_MIN_COOLDOWN  verify: least cooldown a handoff must have waited, default 60s
ENCLAVE_NAMESPACE, ENCLAVE_APP_NAME  abort: the deployment's namespace and application name
EOF
  exit 2
}

slot_url() {
  local entry
  for entry in $slots; do
    if [ "${entry%%=*}" = "$1" ]; then
      echo "${entry#*=}"
      return
    fi
  done
  die "unknown slot '$1' (ENCLAVE_QEMU_SLOTS is '$slots')"
}

slot_info() {
  curl -sk --http1.1 --max-time 5 "$1/enclave/v1/info" || true
}

status_lines() {
  local entry name url body
  for entry in $slots; do
    name=${entry%%=*} url=${entry#*=}
    if [ -n "${ACTIVE_SLOT:-}" ] && [[ $url == *"//$ACTIVE_SLOT:"* ]]; then
      name="$name*"
    fi
    body=$(slot_info "$url")
    if ! jq -er --arg name "$name" '[$name, .status, .previous_pcr0[0:16],
      (.migration.state // "-"), ((.migration.target_pcr0 // "-")[0:16]),
      "\(.migration.remaining_seconds // 0)s"] | @tsv' <<<"$body" 2>/dev/null; then
      printf '%s\tunreachable\n' "$name"
    fi
  done
}

show_status() {
  printf 'slot\tstatus\tprevious\tmigration\ttarget\tremaining\n'
  status_lines
}

handed_off() {
  local entry
  for entry in $slots; do
    slot_info "${entry#*=}"
    echo
  done | jq -se '[.[] | objects] as $infos | any($infos[];
    .migration.state == "finalised" and ((.migration.source_pcr0 | ascii_downcase) as $source
      | any($infos[]; .status == "ready" and (.previous_pcr0 | ascii_downcase) == $source)))' \
    >/dev/null 2>&1
}

watch_handoff() {
  local last='' now states
  while true; do
    now=$(status_lines)
    states=$(cut -f1-5 <<<"$now")
    if [ "$states" != "$last" ]; then
      date -u +%H:%M:%S
      echo "$now"
      last=$states
    fi
    handed_off && return 0
    [[ $now == *aborted* ]] && die "the migration was aborted"
    sleep 5
  done
}

verify() {
  local url pcr0=$2 genesis=${ENCLAVE_QEMU_GENESIS_PCR0:?set ENCLAVE_QEMU_GENESIS_PCR0 to the genesis PCR0}
  url=$(slot_url "$1")
  enclave verify-migration --base-url "$url" --genesis-pcr0 "$genesis" --expected-pcr0 "$pcr0" \
    --min-cooldown "${ENCLAVE_QEMU_MIN_COOLDOWN:-60s}" --insecure-skip-cose-verify
  enclave curl /enclave/v1/info --signed --base-url "$url" --expected-pcr0 "$pcr0" \
    --insecure-skip-cose-verify
}

abort() {
  local target=${1,,} namespace=${ENCLAVE_NAMESPACE:?set ENCLAVE_NAMESPACE}
  local app=${ENCLAVE_APP_NAME:?set ENCLAVE_APP_NAME} entry body source='' parameter
  for entry in $slots; do
    body=$(slot_info "${entry#*=}")
    if [ "$(jq -r '.migration.target_pcr0 // "" | ascii_downcase' <<<"$body" 2>/dev/null)" = "$target" ]; then
      source=$(jq -r '.migration.source_pcr0 | ascii_downcase' <<<"$body")
      break
    fi
  done
  [ -n "$source" ] || die "no slot reports a migration to $target; see enclave-qemu status"
  # The runtime lower-cases both segments; an upper-case path would be a different, ignored parameter.
  parameter="/$namespace/$app/enclave/MigrationResponse/$source/abort"
  curl -fsS -o /dev/null --aws-sigv4 aws:amz:us-east-1:ssm --user 000000000000:test "$ssm_endpoint/" \
    -H 'X-Amz-Target: AmazonSSM.PutParameter' \
    -H 'Content-Type: application/x-amz-json-1.1' \
    --data "$(jq -n --arg name "$parameter" --arg value "$target" \
      '{Name: $name, Value: $value, Type: "String", Overwrite: true}')"
  echo "wrote $parameter = $target; now stop the candidate's slot"
}

case ${1:-} in
  status) show_status ;;
  watch) watch_handoff ;;
  verify)
    [ $# -eq 3 ] || usage
    verify "$2" "$3"
    ;;
  abort)
    [ $# -eq 2 ] || usage
    abort "$2"
    ;;
  *) usage ;;
esac
