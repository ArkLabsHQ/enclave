# default.nix prepends PCR0s, AWS_NODE_IP, and MIGRATION_COOLDOWN_SECONDS.
# default.nix also prepends helpers.py.
# The NixOS test driver injects aws, blue, blue_peer, green, green_peer, and orange.

import base64
import time
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

CERT_KEY = f"ark/e2e/dev/testapp/data/acme/{FQDN}/cert"
SELF_SIGNED_KEY = f"ark/e2e/dev/testapp/data/self-signed/{FQDN}/cert"
CHALLENGE_NAME = f"_acme-challenge.{FQDN}."
LOG_PREFIX = "/ark/e2e/dev/testapp/enclave"
INSTANCE_ID = "i-0e2ce2ce2ce2ce2ce"
BACKDATE_SECONDS = 48 * 3600
INTENT_KEY = f"migration-intent/{BLUE_PCR0}/{1:020d}"
ABORT_PARAM = f"/ark/e2e/dev/testapp/enclave/MigrationResponse/{BLUE_PCR0}/abort"
# Scalar 2 matches Blue's baked publicKey pin in default.nix.
BLUE_THIRD_SECRET = "00" * 31 + "02"
# Scalar 1 matches Green's baked publicKey pin in default.nix.
REPLACEMENT_SECRET = "00" * 31 + "01"
REPLACEMENT_PARAM = "/ark/e2e/dev/testapp/enclave/inherit/e2e-second-key-replacement"


def served_leaf(node, x509_args):
    return node.succeed(
        f"openssl s_client -connect 127.0.0.1:443 -servername {FQDN} "
        f"</dev/null 2>/dev/null | openssl x509 {x509_args}"
    ).strip()


def served_leaf_sha(node):
    return node.succeed(
        f"openssl s_client -connect 127.0.0.1:443 -servername {FQDN} "
        "</dev/null 2>/dev/null | openssl x509 -outform DER "
        "| sha256sum | cut -d' ' -f1"
    ).strip()


def console_has(node, needle):
    status, _ = node.execute(
        "tr -d '\\000' </var/log/enclave-console.log | tr '\\r' '\\n' "
        f"| grep -F {shlex.quote(needle)} >/dev/null"
    )
    return status == 0


def console_owners(nodes, needle):
    return [n.name for n in nodes if console_has(n, needle)]


def enclave_curl(node, pcr0, path="/health", signed=False):
    # QEMU's NSM cannot sign or supply an AWS chain. PCR0, nonce, the exact
    # 149-byte user_data binding, and live certificate pinning remain checked.
    return node.execute(
        f"enclave curl {path} --base-url https://127.0.0.1 "
        f"--expected-pcr0 {pcr0} --insecure-skip-cose-verify "
        f"{'--signed ' if signed else ''}2>&1"
    )


def signing_key(node):
    # Compares the response-signing key across replicas, restarts, and
    # migration. Signatures cover a timestamp, so they differ per request; the
    # attested key follows "ed25519:" in user_data, read without decoding CBOR.
    nonce = "00" * 20
    doc = base64.b64decode(
        node.succeed(
            f"curl -skf --http1.1 'https://127.0.0.1/enclave/attestation?nonce={nonce}'"
        ).strip(),
        validate=True,
    )
    start = doc.index(b"ed25519:") + len(b"ed25519:")
    key = doc[start : start + 32]
    assert key != bytes(32), "no response-signing key attested"

    # The attested key must have signed a response: rebuild the message the
    # runtime signed, in the README's format, and verify its signature.
    body, status, timestamp, signature = node.succeed(
        "curl -skf --http1.1 https://127.0.0.1/test/health "
        f"-H 'X-Enclave-Sign-Nonce: {nonce}' "
        "-w '\\n%{http_code}\\n%header{x-enclave-timestamp}\\n%header{x-enclave-signature}'"
    ).rsplit("\n", 3)
    message = (
        f"enclave-signed-response\nGET /test/health\n{nonce}\n{timestamp}\n"
        f"{hashlib.sha256(b'').hexdigest()}\n{status}\n"
        f"{hashlib.sha256(body.encode()).hexdigest()}"
    )
    Ed25519PublicKey.from_public_bytes(key).verify(
        base64.b64decode(signature, validate=True), message.encode()
    )
    return key.hex()


def kms_key_count():
    return int(cloud("kms list-keys --query 'length(Keys)' --output text"))


def cert_etag():
    return cloud(
        f"s3api head-object --bucket {CERT_BUCKET} --key {CERT_KEY} "
        "--query ETag --output text"
    )


def challenge_event_count():
    return int(
        aws.succeed(
            "test -e /var/lib/route53-dns-proxy/events "
            "&& wc -l < /var/lib/route53-dns-proxy/events || printf 0"
        ).strip()
    )


def challenge_record_count(zone_id):
    return int(
        cloud(
            f"route53 list-resource-record-sets --hosted-zone-id {zone_id} "
            f"--query \"length(ResourceRecordSets[?Name=='{CHALLENGE_NAME}' "
            "&& Type=='TXT'])\" --output text"
        )
    )


def env_value(node, name):
    return node.succeed(
        f"curl -skf --http1.1 https://127.0.0.1/test/env/{name} | jq -r .value"
    ).strip()


def intent_versions():
    out = json.loads(
        cloud(
            f"s3api list-object-versions --bucket {INTENT_BUCKET} "
            f"--prefix {INTENT_KEY} --output json"
        )
    )
    return [v for v in out.get("Versions", []) if v["Key"] == INTENT_KEY]


setup_aws()

# A hostile host starts a multipart upload before any genuine migration intent
# exists. AWS dates completed multipart objects from initiation; the ministack
# patch preserves that behavior. Only the AWS node's clock moves, before any
# enclaves start. The predictable first intent key lets us replay its future
# body and attestation with a timestamp older than the cooldown.
aws.succeed("systemctl stop systemd-timesyncd 2>/dev/null || true")
real_epoch = int(aws.succeed("date +%s").strip())
retain_until = (datetime.now(timezone.utc) + timedelta(days=30)).strftime(
    "%Y-%m-%dT%H:%M:%SZ"
)
aws.succeed(f"date -u -s @{real_epoch - BACKDATE_SECONDS}")
try:
    upload_id = cloud(
        f"s3api create-multipart-upload --bucket {INTENT_BUCKET} "
        f"--key {INTENT_KEY} --content-type application/json "
        "--object-lock-mode COMPLIANCE "
        f"--object-lock-retain-until-date {retain_until} "
        "--query UploadId --output text"
    )
finally:
    aws.succeed(f"date -u -s @{real_epoch}")
assert upload_id, "multipart upload was not initiated"

aws.wait_for_open_port(14000)
aws.wait_for_open_port(8055)
aws.wait_for_open_port(4570)
aws.wait_until_succeeds(
    "curl -fsS --cacert /etc/pebble/ca.crt https://127.0.0.1:14000/dir "
    "| grep -q newOrder"
)

route53_zone_id = cloud(
    f"route53 create-hosted-zone --name {FQDN}. --caller-reference enclave-e2e "
    "--query HostedZone.Id --output text"
).rsplit("/", 1)[-1]
cloud(
    "ssm put-parameter --name /ark/e2e/dev/testapp/enclave/Route53ZoneID "
    f"--type String --value {route53_zone_id}"
)
put_env("E2E_OVERRIDE", "override-from-ssm")
cloud(
    "ssm put-parameter --name /ark/e2e/dev/testapp/enclave/inherit/e2e-third-key "
    f"--type String --value {BLUE_THIRD_SECRET}"
)

BLUES = (blue, blue_peer)
GREENS = (green, green_peer)
kms_keys_before_genesis = kms_key_count()

# Preflight runs before any durable write. With kms:CreateKey denied, both
# blues report the failure over /enclave/v1/info and leave no state behind.
aws.succeed("echo kms:CreateKey > /var/lib/awsmocks/iam-deny")
blue.start()
blue_peer.start()
for node in BLUES:
    node.wait_for_unit("multi-user.target")
    node.wait_for_unit("mock-imds-forward.service")
    node.wait_until_succeeds("curl -fsS http://169.254.169.254/health")
    node.wait_for_unit("enclave-start.service")
    node.wait_until_succeeds(
        "curl --connect-timeout 2 --max-time 5 -sk --http1.1 "
        "https://127.0.0.1/enclave/v1/info | jq -e '.status == \"failed\" "
        "and (.error | contains(\"kms:CreateKey\"))'",
        timeout=900,
    )
assert snapshot_versions(BLUE_PCR0) == []
assert kms_key_count() == kms_keys_before_genesis

# Both blues boot into genesis together: exactly one wins the lease and mints
# the key, the other resumes onto it. Restarting both before any wait is what
# creates the overlap.
aws.succeed("rm /var/lib/awsmocks/iam-deny")
for node in BLUES:
    node.succeed("kill $(cat /run/enclave-qemu.pid)")
    node.succeed("systemctl restart enclave-start")
for node in BLUES:
    wait_enclave_healthy(node)

for node in BLUES:
    assert env_value(node, "E2E_OVERRIDE") == "override-from-ssm"
    assert env_value(node, "E2E_INHERITED") == INHERITED_WITH_CUTOFF
    assert env_value(node, "E2E_THIRD_KEY") == BLUE_THIRD_SECRET
    second = env_value(node, "E2E_SECOND_KEY")
    assert len(second) == 64, second
    assert all(c in "0123456789abcdef" for c in second), second
    node.succeed(
        "curl -skf --http1.1 https://127.0.0.1/enclave/v1/info "
        f"| jq -e --arg p '{BLUE_PCR0}' --arg bucket '{INTENT_BUCKET}' "
        "'.previous_pcr0 == \"genesis\" and .migration.state == \"none\" "
        "and .migration.source_pcr0 == $p "
        "and .migration_intent_bucket == $bucket'"
    )
blue_secret = secret_value(blue)
assert secret_value(blue_peer) == blue_secret
blue_signing_key = signing_key(blue)
assert signing_key(blue_peer) == blue_signing_key
blue_second_secret = env_value(blue, "E2E_SECOND_KEY")
assert env_value(blue_peer, "E2E_SECOND_KEY") == blue_second_secret
assert REPLACEMENT_SECRET != blue_second_secret

for node in BLUES:
    leaf_issuer = served_leaf(node, "-noout -issuer")
    assert "AWS Nitro enclave application" in leaf_issuer, leaf_issuer
    leaf_subject = served_leaf(node, "-noout -subject")
    assert "AWS Nitro enclave application" in leaf_subject, leaf_subject
    leaf_san = served_leaf(node, "-noout -ext subjectAltName")
    assert f"DNS:{FQDN}" in leaf_san, leaf_san

# The fleet shares one self-signed certificate: a client that pinned the leaf
# from either enclave must reach the other.
blue_leaf_sha = served_leaf_sha(blue)
assert served_leaf_sha(blue_peer) == blue_leaf_sha
tls_public_key = served_leaf(blue, "-noout -pubkey")
assert served_leaf(blue_peer, "-noout -pubkey") == tls_public_key
assert len(console_owners(BLUES, "renewed the fleet certificate")) == 1

# One stored object for the whole fleet, not one per enclave.
cache_keys = cloud(
    f"s3api list-objects-v2 --bucket {CERT_BUCKET} "
    "--query 'Contents[].Key' --output text"
)
assert cache_keys == SELF_SIGNED_KEY, cache_keys
for node in BLUES:
    status, out = enclave_curl(node, BLUE_PCR0)
    assert status == 0, out
    assert "WARNING" in out, out
    status, out = enclave_curl(node, BLUE_PCR0, "/test/health", signed=True)
    assert status == 0, out

# Verify the CloudWatch Logs destinations.
log_groups = cloud(
    f"logs describe-log-groups --log-group-name-prefix {LOG_PREFIX} "
    "--query 'logGroups[].logGroupName' --output text"
).split()
assert sorted(log_groups) == [
    f"{LOG_PREFIX}/logs/app",
    f"{LOG_PREFIX}/logs/runtime",
], log_groups
streams = cloud(
    f"logs describe-log-streams --log-group-name {LOG_PREFIX}/logs/app "
    "--query 'logStreams[].logStreamName' --output text"
).split()
assert streams == [INSTANCE_ID], streams

# The buffers are gone, so their read-back endpoints are too.
blue.succeed(
    'test "$(curl -sk -o /dev/null -w %{http_code} --http1.1 '
    'https://127.0.0.1/v1/enclave-logs)" = 404'
)

# Verify application and runtime telemetry reaches each AWS endpoint.
blue.succeed("curl -skf --http1.1 https://127.0.0.1/test/health >/dev/null")


# Filter on the aws node: the driver reads output back as base64 over the VM
# console, and a dump of hundreds of KB can arrive corrupted.
def otlp(signal, jq_filter, **jq_args):
    args = " ".join(f"--arg {name} {shlex.quote(value)}" for name, value in jq_args.items())
    return json.loads(aws.succeed(
        f"curl -fsS http://127.0.0.1:4318/_otlp/{signal} "
        f"| jq -c {args} {shlex.quote(jq_filter)}"
    ))


def wait_for_otlp(signal, needle, group=None, timeout=90):
    deadline = time.time() + timeout
    while True:
        matches = otlp(
            signal,
            '[.[] | select($group == "" or .group == $group) '
            "| select(.body | tojson | contains($needle))][:1]",
            group=group or "",
            needle=needle,
        )
        if matches:
            return matches[0]
        if time.time() > deadline:
            print(aws.execute("journalctl -u awsmocks --no-pager -n 50")[1])
            raise Exception(f"{needle!r} never reached the {signal} endpoint")
        time.sleep(2)


def spans_named(name):
    return otlp(
        "traces",
        "[.[].body.resourceSpans[]?.scopeSpans[]?.spans[]? "
        "| select(.name == $name) | {traceId, spanId, parentSpanId}]",
        name=name,
    )


wait_for_otlp("logs", "handled health", f"{LOG_PREFIX}/logs/app")
wait_for_otlp("logs", "child started", f"{LOG_PREFIX}/logs/runtime")
wait_for_otlp("traces", '"name":"health"')
wait_for_otlp("traces", '"name":"init"')
wait_for_otlp("traces", '"name":"proxy"')
wait_for_otlp("traces", '"name":"upstream"')

# The app's span must be a child of the runtime's. Polled because the two
# processes ship their spans in separate batches.
deadline = time.time() + 90
while True:
    upstream_spans = {(s["traceId"], s["spanId"]) for s in spans_named("upstream")}
    app_spans = spans_named("health")
    if any((s["traceId"], s["parentSpanId"]) in upstream_spans for s in app_spans):
        break
    if time.time() > deadline:
        raise Exception(
            f"no app span is a child of an upstream span: {upstream_spans} {app_spans}"
        )
    time.sleep(2)

wait_for_otlp("metrics", "testapp_requests_total")
wait_for_otlp("metrics", "enclave_http_requests_total")

for signal in ("logs", "traces", "metrics"):
    name = f"enclave_otlp_{signal}_forward_duration_seconds"
    record = wait_for_otlp("metrics", name)
    metric = next(
        m
        for resource in record["body"]["resourceMetrics"]
        for scope in resource["scopeMetrics"]
        for m in scope["metrics"]
        if m["name"] == name
    )
    assert metric["unit"] == "s", metric
    histogram = metric["histogram"]
    assert histogram["aggregationTemporality"] == "AGGREGATION_TEMPORALITY_CUMULATIVE", histogram
    assert histogram["dataPoints"], histogram
    for point in histogram["dataPoints"]:
        assert int(point["count"]) > 0, point
        assert point["sum"] > 0, point
        assert len(point["bucketCounts"]) == len(point["explicitBounds"]) + 1, point
        assert sum(int(n) for n in point["bucketCounts"]) == int(point["count"]), point

misrouted = otlp(
    "logs",
    "[.[] | select(.stream != $stream or (.group == $app and (.body | tojson "
    '| contains("enclave-runtime") or contains("child started"))))]',
    stream=INSTANCE_ID,
    app=f"{LOG_PREFIX}/logs/app",
)
assert misrouted == [], misrouted

# Genesis published blue's whole state as one Object-Locked S3 object and wrote
# nothing about it to SSM. The blues' live migration challenge is the only
# parameter the runtime has written.
blue_snapshot = snapshot_versions(BLUE_PCR0)
assert len(blue_snapshot) == 1, blue_snapshot
blue_lock = json.loads(
    cloud(
        f"s3api get-object-retention --bucket {INTENT_BUCKET} "
        f"--key {snapshot_key(BLUE_PCR0)} --version-id {blue_snapshot[0]} --output json"
    )
)["Retention"]
assert blue_lock["Mode"] == "COMPLIANCE", blue_lock
assert set(runtime_ssm_params()) <= {
    f"/ark/e2e/dev/testapp/enclave/MigrationChallenge/{BLUE_PCR0}"
}, runtime_ssm_params()
assert cloud(
    f"s3api list-object-versions --bucket {INTENT_BUCKET} --prefix deployment-genesis "
    "--query 'length(Versions || `[]`)' --output text"
) == "0"

# Exactly one enclave ran genesis; the other resumed onto its key.
minted = console_owners(BLUES, "created primary KMS key")
resumed = console_owners(BLUES, "genesis completed by a peer")
assert len(minted) == 1, minted
assert len(resumed) <= 1, resumed
assert not set(minted) & set(resumed), (minted, resumed)
assert kms_key_count() == kms_keys_before_genesis + 1
print(f"genesis race: minted={minted} resumed={resumed}")
genesis_key = console_field(
    next(n for n in BLUES if n.name == minted[0]), "created primary KMS key", "key_id"
)

# And it is not a migration intent: the creator's own intent chain stays empty.
intent_records = cloud(
    f"s3api list-object-versions --bucket {INTENT_BUCKET} "
    f"--prefix migration-intent/{BLUE_PCR0}/ "
    "--query 'Versions[].Key' --output text"
).split()
assert intent_records in ([], ["None"]), intent_records

# Exercise both the hard-step and PI-servo paths against the real /dev/ptp0.
host_ts = int(blue.succeed("date +%s").strip())
enclave_ts = int(
    blue.succeed(
        "curl -skf --http1.1 https://127.0.0.1/test/clock | jq .unix"
    ).strip()
)
assert abs(enclave_ts - host_ts) <= 2, (enclave_ts, host_ts)
blue.succeed(
    "grep -q 'clock sync: initial hard-step to hypervisor PTP completed' "
    "/var/log/enclave-console.log"
)

initial_hardsteps = int(
    blue.succeed(
        "grep -c 'clock sync: hard-step' /var/log/enclave-console.log || true"
    ).strip()
)
clock_resp = json.loads(
    blue.succeed(
        "curl -skf --http1.1 -X POST -H 'Content-Type: application/json' "
        "--data '{\"offset_seconds\":5}' https://127.0.0.1/test/clock"
    )
)
skewed_ts = clock_resp["after"]["unix"]
host_ts_after = int(blue.succeed("date +%s").strip())
assert skewed_ts - host_ts_after >= 3, (skewed_ts, host_ts_after)
blue.wait_until_succeeds(
    f"test \"$(grep -c 'clock sync: hard-step' /var/log/enclave-console.log)\" "
    f"-ge {initial_hardsteps + 1}",
    timeout=30,
)
blue.wait_until_succeeds(
    "test $(( $(curl -skf --http1.1 https://127.0.0.1/test/clock | jq .unix) "
    "- $(date +%s) )) -le 2 "
    "&& test $(( $(date +%s) "
    "- $(curl -skf --http1.1 https://127.0.0.1/test/clock | jq .unix) )) -le 2",
    timeout=30,
)
final_hardsteps = int(
    blue.succeed(
        "grep -c 'clock sync: hard-step' /var/log/enclave-console.log || true"
    ).strip()
)
assert final_hardsteps == initial_hardsteps + 1, (initial_hardsteps, final_hardsteps)
wait_enclave_healthy(blue)

hardsteps_before_sub = int(
    blue.succeed(
        "grep -c 'clock sync: hard-step' /var/log/enclave-console.log || true"
    ).strip()
)
log_lines_before = int(blue.succeed("wc -l < /var/log/enclave-console.log").strip())
blue.succeed(
    "curl -skf --http1.1 -X POST -H 'Content-Type: application/json' "
    "--data '{\"offset_ms\":50}' https://127.0.0.1/test/clock"
)
blue.wait_until_succeeds(
    f"tail -n +{log_lines_before + 1} /var/log/enclave-console.log "
    "| grep 'clock sync: disciplined' "
    "| jq -e 'select(.offset_us != null and (.offset_us | fabs) >= 30000)'",
    timeout=15,
)
_, sub_lines = blue.execute(
    f"tail -n +{log_lines_before + 1} /var/log/enclave-console.log "
    "| grep 'clock sync: disciplined' || true"
)
max_offset_us = 0.0
for line in sub_lines.splitlines():
    try:
        entry = json.loads(line)
    except ValueError:
        continue
    max_offset_us = max(max_offset_us, abs(float(entry.get("offset_us", 0))))
assert max_offset_us >= 30000, max_offset_us
hardsteps_after_sub = int(
    blue.succeed(
        "grep -c 'clock sync: hard-step' /var/log/enclave-console.log || true"
    ).strip()
)
assert hardsteps_after_sub == hardsteps_before_sub, (
    hardsteps_before_sub,
    hardsteps_after_sub,
)
wait_enclave_healthy(blue)

# ACME settings are read when the runtime starts. The blues are already up and
# stay self-signed; green reads these as it boots and applies them once it
# promotes.
put_env("ENCLAVE_USE_ACME", "true")
put_env("ENCLAVE_ACME_DIRECTORY", f"https://{AWS_NODE_IP}:14000/dir")
put_env("ENCLAVE_ACME_EMAIL", f"acme-test@{FQDN}")
put_env("ENCLAVE_ACME_CA", aws.succeed("cat /etc/pebble/ca.crt"))
put_env("ENCLAVE_MIGRATION_GRAPH_REFRESH_INTERVAL", "10s")

kms_keys_before_handoff = kms_key_count()

# Booting a candidate is the whole trigger: there is no admin endpoint and no
# request to send. The blues publish a challenge over SSM, the greens answer it,
# and a blue commits once the cooldown elapses. Both greens wait as candidates,
# so both adopt the one handoff and race to publish green's state.
for node in GREENS:
    node.start()
for node in GREENS:
    node.wait_for_unit("multi-user.target")
    node.wait_for_unit("mock-imds-forward.service")
    node.wait_until_succeeds("curl -fsS http://169.254.169.254/health")
    node.wait_for_unit("enclave-start.service")

    # Candidates serve neither the app nor attestation.
    node.wait_until_succeeds(
        "curl -skf --http1.1 https://127.0.0.1/enclave/v1/info "
        f"| jq -e --arg bucket '{INTENT_BUCKET}' "
        "'.status == \"candidate\" and .migration_intent_bucket == $bucket'",
        timeout=900,
    )
health_status, _ = green.execute("curl -skf --http1.1 https://127.0.0.1/health")
assert health_status != 0, "a candidate must not report healthy"
secret_status, _ = green.execute(
    "curl -skf --http1.1 https://127.0.0.1/test/env/E2E_SIGNING_KEY"
)
assert secret_status != 0, "a candidate must serve no application request"
attestation_code = green.succeed(
    "curl -sk -o /dev/null -w '%{http_code}' --http1.1 "
    f"'https://127.0.0.1/enclave/attestation?nonce={'ab' * 20}'"
).strip()
assert attestation_code == "503", attestation_code

# Check transient candidate details before the AWS calls below, while Green
# is still awaiting the handoff.
green.wait_until_succeeds(
    "curl -skf --http1.1 https://127.0.0.1/enclave/v1/info "
    f"| jq -e --arg b '{BLUE_PCR0}' "
    "'.candidate.awaiting_handoff_from == $b'",
    timeout=120,
)

# A blue records an intent naming green, derived from green's attestation. No
# operator wrote that PCR0 anywhere. The blues share one intent chain, so both
# report it whichever of them adopted green's answer.
for node in BLUES:
    node.wait_until_succeeds(
        "curl -skf --http1.1 https://127.0.0.1/enclave/v1/info "
        f"| jq -e --arg p '{GREEN_PCR0}' "
        "'.migration.state == \"cooling_down\" and .migration.target_pcr0 == $p'",
        timeout=180,
    )
# A request releases nothing: the handoff exists only once it is finalised.
assert finalised_handoffs(BLUE_PCR0) == []

with subtest("an aborted candidate stops answering until the abort is deleted"):
    # The operator aborts during the cooldown and leaves the greens running.
    cloud(f"ssm put-parameter --name {ABORT_PARAM} --type String --value {GREEN_PCR0}")
    for node in BLUES:
        node.wait_until_succeeds(
            "curl -skf --http1.1 https://127.0.0.1/enclave/v1/info "
            "| jq -e '.migration.state == \"aborted\"'",
            timeout=60,
        )
    # Each green declines the next challenge while the abort names it.
    for node in GREENS:
        node.wait_until_succeeds(
            "tr -d '\\000' </var/log/enclave-console.log "
            "| grep -F 'migration aborted, not answering the challenge'",
            timeout=180,
        )
    # A blue skips an aborted candidate's answer: six polls add no record.
    time.sleep(30)
    for node in BLUES:
        node.wait_until_succeeds(
            "curl -skf --http1.1 https://127.0.0.1/enclave/v1/info "
            "| jq -e '.migration.state == \"aborted\" and .migration.sequence <= 4'",
            timeout=60,
        )
    # Deleting the abort resumes the same greens: a blue requests them again.
    cloud(f"ssm delete-parameter --name {ABORT_PARAM}")
    for node in BLUES:
        node.wait_until_succeeds(
            "curl -skf --http1.1 https://127.0.0.1/enclave/v1/info "
            f"| jq -e --arg p '{GREEN_PCR0}' "
            "'.migration.state == \"cooling_down\" and .migration.target_pcr0 == $p'",
            timeout=120,
        )

# Both blues may publish the same request. Replay the earliest genuine version
# of the first one, now aborted, byte-for-byte.
genuine = intent_versions()
assert genuine, "no genuine migration intent was published"
first_intent = min(genuine, key=lambda v: datetime.fromisoformat(v["LastModified"]))
genuine_last_modified = datetime.fromisoformat(first_intent["LastModified"])
genuine_ids = {v["VersionId"] for v in genuine}

cloud(
    f"s3api get-object --bucket {INTENT_BUCKET} --key {INTENT_KEY} "
    f"--version-id {first_intent['VersionId']} /tmp/replayed-intent.json >/dev/null"
)
part_etag = cloud(
    f"s3api upload-part --bucket {INTENT_BUCKET} --key {INTENT_KEY} "
    f"--upload-id {upload_id} --part-number 1 "
    "--body /tmp/replayed-intent.json --query ETag --output text"
)
complete_request = json.dumps({"Parts": [{"PartNumber": 1, "ETag": part_etag}]})
cloud(
    f"s3api complete-multipart-upload --bucket {INTENT_BUCKET} "
    f"--key {INTENT_KEY} --upload-id {upload_id} "
    f"--multipart-upload {shlex.quote(complete_request)}"
)

# The replay must really be backdated and identifiable as multipart even with
# one part. Read part 1 of each exact version, as the runtime does when scanning.
versions = intent_versions()
assert len(versions) == len(genuine) + 1, versions
for version in versions:
    metadata = json.loads(
        cloud(
            f"s3api get-object --bucket {INTENT_BUCKET} "
            f"--key {INTENT_KEY} --version-id {version['VersionId']} "
            "--part-number 1 --output json /dev/null"
        )
    )
    is_replay = version["VersionId"] not in genuine_ids
    assert ("PartsCount" in metadata) == is_replay, metadata
    if is_replay:
        assert metadata["PartsCount"] == 1, metadata
        backdated = datetime.fromisoformat(version["LastModified"])
        skew = (genuine_last_modified - backdated).total_seconds()
        assert skew >= BACKDATE_SECONDS - 60, (backdated, genuine_last_modified)

with subtest("both blues reject the multipart replay"):
    try:
        # Rejection is observable even if the genuine cooldown elapsed while
        # the AWS CLI prepared and checked the replay. Only the migration lease
        # holder scans intents on its own ticks, and replicas on synced clocks
        # can lose that race every tick; the info endpoint scans on each call.
        for node in BLUES:
            node.wait_until_succeeds(
                "curl -sk --http1.1 -o /dev/null https://127.0.0.1/enclave/v1/info; "
                "tr -d '\\000' </var/log/enclave-console.log "
                "| grep -F 'ignoring multipart migration intent'",
                timeout=30,
            )
    except Exception:
        for node in (*BLUES, green):
            print_enclave_diagnostics(node)
        raise

print("e2e-summary: both blues rejected the multipart replay")

# A blue commits on its own once eligible: one finalised record in its intent
# log, which every blue then reports.
try:
    for node in BLUES:
        node.wait_until_succeeds(
            "curl -skf --http1.1 https://127.0.0.1/enclave/v1/info "
            f"| jq -e --arg t '{GREEN_PCR0}' "
            "'.migration.state == \"finalised\" and .migration.target_pcr0 == $t'",
            timeout=MIGRATION_COOLDOWN_SECONDS + 120,
        )
except Exception:
    for node in BLUES:
        print_enclave_diagnostics(node)
    raise

migration_key = console_field(
    next(n for n in BLUES if console_has(n, "committed successor KMSKeyID")),
    "committed successor KMSKeyID", "key_id",
)
assert migration_key != genesis_key
# The record is the whole handoff: the snapshot with its ciphertexts, attested
# by blue and locked like every other intent. Nothing went to SSM.
green_handoffs = finalised_handoffs(BLUE_PCR0)
assert len(green_handoffs) == 1, green_handoffs
handoff_version, handoff = green_handoffs[0]
assert handoff["target_pcr0"] == GREEN_PCR0, handoff
assert handoff["finalised_snapshot"] and handoff["attestation"], handoff
handoff_lock = json.loads(
    cloud(
        f"s3api get-object-retention --bucket {INTENT_BUCKET} "
        f"--key {handoff_version['Key']} --version-id {handoff_version['VersionId']} "
        "--output json"
    )
)["Retention"]
assert handoff_lock["Mode"] == "COMPLIANCE", handoff_lock
assert all(
    "/MigrationChallenge/" in name or "/MigrationResponse/" in name
    for name in runtime_ssm_params()
), runtime_ssm_params()
# The handoff writes only into green's scope: blue's state is untouched, which
# is what lets blue keep serving and reboot without any rollback machinery.
assert snapshot_versions(BLUE_PCR0) == blue_snapshot
# Blue is genesis-born, so its own lineage is unchanged by handing off.
blue.succeed(
    "curl -skf --http1.1 https://127.0.0.1/enclave/v1/info "
    "| jq -e '.previous_pcr0 == \"genesis\"'"
)
# The migration key admits green alone: blue can write under it but not read.
aws.succeed(
    f"{CLOUD} kms get-key-policy --key-id {migration_key} --policy-name default "
    "--query Policy --output text > /tmp/migration-key-policy.json"
)
aws.succeed(
    f"jq -e --arg g {shlex.quote(GREEN_PCR0)} "
    "'[.Statement[].Condition.StringEqualsIgnoreCase"
    '."kms:RecipientAttestation:PCR0"] | map(select(. != null)) | flatten '
    "| . == [$g]' /tmp/migration-key-policy.json"
)

# `blue_peer` shares BLUE_PCR0, so both blues run the control loop against the
# same intent chain. The migration lease lets one finalise; the other observes
# an already-finalised migration and releases nothing more.
assert len(console_owners(BLUES, "committed successor KMSKeyID")) == 1

# The blue fleet outlives the handoff it performed. Exactly one generation is
# committed for green; `blue_peer` keeps serving from state it established under
# the original key. The handoff writes predecessor information only into green's
# scope, so both blue nodes retain their genesis ancestry while reporting the
# migration intent targeting green.
for node in BLUES:
    wait_enclave_healthy(node)
    assert secret_value(node) == blue_secret
    assert env_value(node, "E2E_SECOND_KEY") == blue_second_secret
    assert env_value(node, "E2E_THIRD_KEY") == BLUE_THIRD_SECRET
    assert served_leaf_sha(node) == blue_leaf_sha
    node.wait_until_succeeds(
        "curl -skf --http1.1 https://127.0.0.1/enclave/v1/info "
        f"| jq -e --arg t '{GREEN_PCR0}' "
        "'.previous_pcr0 == \"genesis\" and .migration.state == \"finalised\" "
        "and .migration.target_pcr0 == $t'"
    )
# A replica that lost the lease mid-handoff mints a key it never releases. It
# is an orphan, never referenced, but it does exist.
assert kms_key_count() in (
    kms_keys_before_handoff + 1,
    kms_keys_before_handoff + 2,
), (kms_key_count(), kms_keys_before_handoff)

# Green promotes in-process the moment a blue commits: no restart, and the host
# does nothing. Its real TLS configuration, with DNS-01 issuance, is applied then.
aws.wait_until_succeeds(
    "test -s /var/lib/route53-dns-proxy/events",
    timeout=900,
)
for node in GREENS:
    wait_enclave_healthy(node)
# However the two adoptions interleaved, green has exactly one published state.
green_snapshot = snapshot_versions(GREEN_PCR0)
assert len(green_snapshot) == 1, green_snapshot
assert console_owners(GREENS, "published adopted snapshot"), "no green published its snapshot"
# Green adopted exactly what blue released: its published snapshot carries the
# handoff's snapshot, with blue's attestation of it as the transition receipt.
cloud(
    f"s3api get-object --bucket {INTENT_BUCKET} --key {snapshot_key(GREEN_PCR0)} "
    f"--version-id {green_snapshot[0]} /tmp/green-snapshot.json >/dev/null"
)
green_object = json.loads(aws.succeed("cat /tmp/green-snapshot.json"))
assert green_object["snapshot"] == handoff["finalised_snapshot"]
assert green_object["transition_attestation"] == handoff["attestation"]
print(
    "e2e-summary: green snapshot race: "
    f"published={console_owners(GREENS, 'published adopted snapshot')} "
    f"verified_peer={console_owners(GREENS, 'snapshot already published')}"
)
assert secret_value(green_peer) == secret_value(green)
assert served_leaf(green_peer, "-noout -pubkey") == served_leaf(green, "-noout -pubkey")
# Health and status share one lifecycle.
green.succeed(
    "curl -skf --http1.1 https://127.0.0.1/enclave/v1/info "
    "| jq -e '.status == \"ready\"'"
)
assert secret_value(green) == blue_secret
assert env_value(green, "E2E_SECOND_KEY") == ""
green_third_secret = env_value(green, "E2E_THIRD_KEY")
assert len(green_third_secret) == 64, green_third_secret
assert all(c in "0123456789abcdef" for c in green_third_secret), green_third_secret
# Green derives its own value even while Blue's inherited value remains in SSM.
assert green_third_secret not in (blue_secret, blue_second_secret, BLUE_THIRD_SECRET)
assert served_leaf(green, "-noout -pubkey") == tls_public_key
green.succeed(
    "curl -skf --http1.1 https://127.0.0.1/enclave/v1/info "
    f"| jq -e --arg prev '{BLUE_PCR0}' --arg current '{GREEN_PCR0}' "
    f"--arg bucket '{INTENT_BUCKET}' "
    "'.previous_pcr0 == $prev "
    "and (.previous_pcr0_attestation | length) > 0 "
    "and .migration.state == \"none\" "
    "and .migration.source_pcr0 == $current "
    "and .migration_intent_bucket == $bucket'"
)

# Green's genesis is blue, with blue's key live: it was never deleted, so
# anything else -- and "deleted" above all -- would be a false retirement receipt.
green.wait_until_succeeds(
    "curl -skf --http1.1 https://127.0.0.1/enclave/v1/info "
    f"| jq -e --arg prev '{BLUE_PCR0}' --arg key {shlex.quote(genesis_key)} "
    "'.genesis.pcr0 == $prev "
    "and .genesis.key.id == $key "
    "and .genesis.key.state == \"exists\"'",
    timeout=60,
)

# Third parties verify the lineage from the records themselves. Green serves
# any generation's log by PCR0, its own by default: blue's holds its request and
# handoff exactly as stored, each attested by blue.
green_log = json.loads(
    green.succeed("curl -skf --http1.1 https://127.0.0.1/enclave/v1/migration")
)
assert green_log["pcr0"] == GREEN_PCR0, green_log
blue_log = json.loads(
    green.succeed(
        f"curl -skf --http1.1 'https://127.0.0.1/enclave/v1/migration?pcr0={BLUE_PCR0}'"
    )
)
assert blue_log["pcr0"] == BLUE_PCR0, blue_log
assert handoff in [record["object"] for record in blue_log["records"]], blue_log
# Beside the attested handoff, green reports the state of the key blue created for it.
handoff_key = next(r["key"] for r in blue_log["records"] if r["object"] == handoff)
assert (handoff_key["id"], handoff_key["state"]) == (migration_key, "exists"), handoff_key
verify_migration = (
    f"--genesis-pcr0 {BLUE_PCR0} --expected-pcr0 {GREEN_PCR0} --insecure-skip-cose-verify "
    f"--min-cooldown {MIGRATION_COOLDOWN_SECONDS}s"
)
verified = green.succeed(
    f"enclave verify-migration --base-url https://127.0.0.1 {verify_migration}"
)
assert f"{BLUE_PCR0}: handed off to {GREEN_PCR0}," in verified, verified
assert f", key {migration_key} exists (checked " in verified, verified
assert f"genesis {BLUE_PCR0}: key {genesis_key} exists (checked " in verified, verified
assert "1 handed off, 0 pending, 0 ignored, 0 failed" in verified, verified

unknown_pcr0 = "ff" * 48
assert unknown_pcr0 not in (BLUE_PCR0, GREEN_PCR0, ORANGE_PCR0)
unknown_code = green.succeed(
    "curl -sk -o /dev/null -w '%{http_code}' --http1.1 "
    f"'https://127.0.0.1/enclave/v1/migration?pcr0={unknown_pcr0}'"
).strip()
assert unknown_code == "404", unknown_code

leaf_issuer = served_leaf(green, "-noout -issuer")
assert "Pebble" in leaf_issuer, leaf_issuer
leaf_san = served_leaf(green, "-noout -ext subjectAltName")
assert f"DNS:{FQDN}" in leaf_san, leaf_san
assert leaf_san.count("DNS:") == 1, leaf_san
chain_certs = int(
    green.succeed(
        f"openssl s_client -connect 127.0.0.1:443 -servername {FQDN} -showcerts "
        "</dev/null 2>/dev/null | grep -c 'BEGIN CERTIFICATE'"
    ).strip()
)
assert chain_certs >= 2, chain_certs
aws.succeed("curl -ks https://127.0.0.1:15000/roots/0 -o /tmp/pebble-root.pem")
aws.succeed(
    f"openssl s_client -connect {FQDN}:443 -servername {FQDN} "
    "-CAfile /tmp/pebble-root.pem -verify_return_error </dev/null 2>/dev/null"
)

leaf_serial = served_leaf(green, "-noout -serial").split("=", 1)[1].lower()
cert_status = json.loads(
    aws.succeed(
        f"curl -ks https://127.0.0.1:15000/cert-status-by-serial/{leaf_serial}"
    )
)
assert cert_status["Status"] == "Valid", cert_status
aws.succeed(
    f"printf %s {shlex.quote(cert_status['Certificate'])} > /tmp/mgmt-leaf.pem"
)
mgmt_sha = aws.succeed(
    "openssl x509 -in /tmp/mgmt-leaf.pem -outform DER "
    "| sha256sum | cut -d' ' -f1"
).strip()
assert mgmt_sha == served_leaf_sha(green)

status, out = enclave_curl(green, GREEN_PCR0)
assert status == 0, out
status, _ = aws.execute(
    f"openssl s_client -connect {FQDN}:443 -servername other.example "
    "-verify_hostname other.example -verify_return_error "
    "-CAfile /tmp/pebble-root.pem </dev/null >/dev/null 2>&1"
)
assert status != 0

cache_keys = cloud(
    f"s3api list-objects-v2 --bucket {CERT_BUCKET} "
    "--query 'Contents[].Key' --output text"
).split()
# The ACME account key is derived; only encrypted certificates are stored.
assert sorted(cache_keys) == sorted([CERT_KEY, SELF_SIGNED_KEY]), cache_keys
aws.succeed("rm -rf /tmp/tls-cache")
cloud(f"s3 cp s3://{CERT_BUCKET} /tmp/tls-cache --recursive")
_, pem_hits = aws.execute(
    "grep -rl 'BEGIN CERTIFICATE' /tmp/tls-cache 2>/dev/null; "
    "grep -rl 'PRIVATE KEY' /tmp/tls-cache 2>/dev/null; true"
)
assert pem_hits.strip() == "", pem_hits
assert challenge_record_count(route53_zone_id) == 0

# The greens omitted inherited B because its replacement was not available at
# boot. Populate it before the peer rejoins and green resumes; a running green
# keeps the omitted value until it resumes its established state.
assert get_param(REPLACEMENT_PARAM) == ""
for node in GREENS:
    assert env_value(node, "E2E_SECOND_KEY") == ""
cloud(
    f"ssm put-parameter --name {REPLACEMENT_PARAM} "
    f"--type String --value {REPLACEMENT_SECRET}"
)
assert env_value(green, "E2E_SECOND_KEY") == ""

# Snapshot the established fleet state before a same-EIF peer rejoins.
green_signing_key = signing_key(green)
assert green_signing_key != blue_signing_key, "migration must change the signing key"
leaf_sha_before = served_leaf_sha(green)
leaf_serial_before = leaf_serial
cert_etag_before = cert_etag()
challenge_events_before = challenge_event_count()
kms_keys_before = kms_key_count()

green_peer.succeed("kill $(cat /run/enclave-qemu.pid)")
green_peer.succeed("systemctl restart enclave-start")
wait_enclave_healthy(green_peer)

# Joining must resume the published state, not adopt again, perform genesis or
# issue a cert.
assert finalised_handoffs(BLUE_PCR0) == green_handoffs
assert snapshot_versions(GREEN_PCR0) == green_snapshot
assert kms_key_count() == kms_keys_before
assert secret_value(green_peer) == blue_secret
assert env_value(green_peer, "E2E_SECOND_KEY") == REPLACEMENT_SECRET
assert env_value(green_peer, "E2E_THIRD_KEY") == green_third_secret
assert served_leaf(green_peer, "-noout -pubkey") == tls_public_key
assert env_value(green_peer, "E2E_OVERRIDE") == "override-from-ssm"
assert env_value(green_peer, "E2E_INHERITED") == INHERITED_WITH_CUTOFF
green_peer.succeed(
    "curl -skf --http1.1 https://127.0.0.1/enclave/v1/info "
    f"| jq -e --arg prev '{BLUE_PCR0}' --arg current '{GREEN_PCR0}' "
    f"--arg bucket '{INTENT_BUCKET}' "
    "'.previous_pcr0 == $prev "
    "and (.previous_pcr0_attestation | length) > 0 "
    "and .migration.state == \"none\" "
    "and .migration.source_pcr0 == $current "
    "and .migration_intent_bucket == $bucket'"
)
assert served_leaf_sha(green_peer) == leaf_sha_before
assert served_leaf_sha(green) == leaf_sha_before
assert cert_etag() == cert_etag_before
assert challenge_event_count() == challenge_events_before
assert challenge_record_count(route53_zone_id) == 0

for node in GREENS:
    status, out = enclave_curl(node, GREEN_PCR0, "/test/health")
    assert status == 0, out
    # The migrated master seed and current PCR0 determine the signing key.
    assert signing_key(node) == green_signing_key
    status, out = enclave_curl(node, GREEN_PCR0, "/test/health", signed=True)
    assert status == 0, out
    status, out = enclave_curl(node, GREEN_PCR0, "/enclave/v1/info", signed=True)
    assert status == 0, out
    for _ in range(5):
        node.succeed(
            "curl -skf --http1.1 https://127.0.0.1/test/health >/dev/null; "
            "curl -skf --http1.1 https://127.0.0.1/test/env/E2E_SIGNING_KEY >/dev/null; "
            "curl -skf --http1.1 https://127.0.0.1/test/env/E2E_OVERRIDE >/dev/null"
        )
    node.succeed(
        "pids=''; for _ in $(seq 1 5); do "
        "curl -skf --http1.1 https://127.0.0.1/test/health >/dev/null & "
        "pids=\"$pids $!\"; done; "
        "for pid in $pids; do wait \"$pid\"; done"
    )

# Scale one node in while its peer remains live, then rejoin the same fleet.
green.succeed("kill $(cat /run/enclave-qemu.pid)")
green.wait_until_fails(
    "curl --connect-timeout 1 --max-time 2 -skf https://127.0.0.1/health",
    timeout=60,
)
wait_enclave_healthy(green_peer)
assert secret_value(green_peer) == blue_secret
assert env_value(green_peer, "E2E_SECOND_KEY") == REPLACEMENT_SECRET
assert env_value(green_peer, "E2E_THIRD_KEY") == green_third_secret
assert served_leaf_sha(green_peer) == leaf_sha_before
status, out = enclave_curl(green_peer, GREEN_PCR0, "/test/health")
assert status == 0, out

green.succeed("systemctl restart enclave-start")
wait_enclave_healthy(green)
assert signing_key(green) == green_signing_key
assert served_leaf_sha(green) == leaf_sha_before
assert served_leaf(green, "-noout -serial").split("=", 1)[1].lower() == leaf_serial_before
assert secret_value(green) == blue_secret
assert env_value(green, "E2E_SECOND_KEY") == REPLACEMENT_SECRET
assert env_value(green, "E2E_THIRD_KEY") == green_third_secret
assert finalised_handoffs(BLUE_PCR0) == green_handoffs
assert snapshot_versions(GREEN_PCR0) == green_snapshot
assert kms_key_count() == kms_keys_before
assert cert_etag() == cert_etag_before
assert challenge_event_count() == challenge_events_before
assert challenge_record_count(route53_zone_id) == 0
status, out = enclave_curl(green, GREEN_PCR0, "/test/health", signed=True)
assert status == 0, out

# Green and green_peer were checked immediately above. Recheck that their
# kill/rejoin did not disturb the still-running blue fleet.
for node in (blue, blue_peer, green, green_peer):
    wait_enclave_healthy(node)

for node in BLUES:
    assert served_leaf_sha(node) == blue_leaf_sha
    assert secret_value(node) == blue_secret
    assert env_value(node, "E2E_SECOND_KEY") == blue_second_secret
    assert env_value(node, "E2E_THIRD_KEY") == BLUE_THIRD_SECRET

with subtest("blue hands off again, to orange, without a restart"):
    # The abort names green only, so it can stay while orange answers.
    cloud(f"ssm put-parameter --name {ABORT_PARAM} --type String --value {GREEN_PCR0}")
    orange.start()
    for node in BLUES:
        node.wait_until_succeeds(
            "curl -skf --http1.1 https://127.0.0.1/enclave/v1/info "
            f"| jq -e --arg t '{ORANGE_PCR0}' "
            "'.migration.state == \"finalised\" and .migration.target_pcr0 == $t'",
            timeout=900,
        )
    wait_enclave_healthy(orange)
    assert secret_value(orange) == blue_secret
    blue_handoffs = finalised_handoffs(BLUE_PCR0)
    targets = [record["target_pcr0"] for _, record in blue_handoffs]
    assert targets == [GREEN_PCR0, ORANGE_PCR0], targets
    orange.shutdown()
    # The handoff to orange minted its migration key.
    kms_keys_before = kms_key_count()
    # Green's periodic graph refresh discovers the blue -> orange fork and serves
    # orange's empty log so verify-migration sees both handoffs.
    green.wait_until_succeeds(
        "curl -skf --http1.1 "
        f"'https://127.0.0.1/enclave/v1/migration?pcr0={ORANGE_PCR0}' "
        f"| jq -e --arg p '{ORANGE_PCR0}' '.pcr0 == $p and .records == []'",
        timeout=60,
    )
    verified_fork = green.succeed(
        f"enclave verify-migration --base-url https://127.0.0.1 {verify_migration}"
    )
    assert f"{BLUE_PCR0}: handed off to {GREEN_PCR0}," in verified_fork, verified_fork
    assert f"{BLUE_PCR0}: handed off to {ORANGE_PCR0}," in verified_fork, verified_fork
    assert "2 handed off, 0 pending, 0 ignored, 0 failed" in verified_fork, verified_fork

# Blue reboots onto its own untouched key long after handing off to green. This
# is what makes rollback machinery unnecessary: a failed successor is survived by
# leaving the predecessor running, and the predecessor is always restartable.
blue.succeed("kill $(cat /run/enclave-qemu.pid)")
blue.succeed("systemctl restart enclave-start")
wait_enclave_healthy(blue)
assert signing_key(blue) == blue_signing_key
assert secret_value(blue) == blue_secret
assert env_value(blue, "E2E_SECOND_KEY") == blue_second_secret
assert env_value(blue, "E2E_THIRD_KEY") == BLUE_THIRD_SECRET
assert snapshot_versions(BLUE_PCR0) == blue_snapshot
assert served_leaf(blue, "-noout -pubkey") == tls_public_key
blue.succeed(
    "curl -skf --http1.1 https://127.0.0.1/enclave/v1/info "
    "| jq -e '.previous_pcr0 == \"genesis\"'"
)
status, out = enclave_curl(blue, BLUE_PCR0)
assert status == 0, out

for node in (blue, blue_peer, green, green_peer):
    wait_enclave_healthy(node)

# Later declarations and the inherited replacement cannot change earlier fleets.
for node in (*BLUES, *GREENS):
    wait_enclave_healthy(node)
    assert env_value(node, "E2E_SIGNING_KEY") == blue_secret
    assert env_value(node, "E2E_SECOND_KEY") == (
        blue_second_secret if node in BLUES else REPLACEMENT_SECRET
    )
    assert env_value(node, "E2E_THIRD_KEY") == (
        BLUE_THIRD_SECRET if node in BLUES else green_third_secret
    )
    assert served_leaf(node, "-noout -pubkey") == tls_public_key
assert snapshot_versions(BLUE_PCR0) == blue_snapshot
assert snapshot_versions(GREEN_PCR0) == green_snapshot
assert finalised_handoffs(BLUE_PCR0) == blue_handoffs

# Object Lock protects versions, not the key. Stack garbage and blue's genuine
# state on top of green's, then try to delete it. The emulator refuses a plain
# delete of a locked key, where AWS would add a delete marker; the newer
# versions carry no lock headers because the emulator keeps retention per key,
# not per version. Either way green's first version is the one that verifies.
aws.succeed("echo garbage > /tmp/garbage-state")
cloud(
    f"s3api put-object --bucket {INTENT_BUCKET} --key {snapshot_key(GREEN_PCR0)} "
    "--body /tmp/garbage-state"
)
cloud(
    f"s3api get-object --bucket {INTENT_BUCKET} --key {snapshot_key(BLUE_PCR0)} "
    f"--version-id {blue_snapshot[0]} /tmp/blue-state >/dev/null"
)
cloud(
    f"s3api put-object --bucket {INTENT_BUCKET} --key {snapshot_key(GREEN_PCR0)} "
    "--body /tmp/blue-state"
)
aws.execute(f"{CLOUD} s3api delete-object --bucket {INTENT_BUCKET} --key {snapshot_key(GREEN_PCR0)}")
assert snapshot_versions(GREEN_PCR0)[0] == green_snapshot[0]
assert len(snapshot_versions(GREEN_PCR0)) == 3

for node in GREENS:
    node.succeed("kill $(cat /run/enclave-qemu.pid)")
    node.succeed("systemctl restart enclave-start")
for node in GREENS:
    wait_enclave_healthy(node)
    assert secret_value(node) == blue_secret
    assert env_value(node, "E2E_SECOND_KEY") == REPLACEMENT_SECRET
    assert env_value(node, "E2E_THIRD_KEY") == green_third_secret
    assert served_leaf(node, "-noout -pubkey") == tls_public_key
    node.wait_until_succeeds(
        "curl -skf --http1.1 https://127.0.0.1/enclave/v1/info "
        f"| jq -e --arg prev '{BLUE_PCR0}' "
        "'.status == \"ready\" and .previous_pcr0 == $prev "
        "and (.previous_pcr0_attestation | length) > 0 "
        "and .genesis.pcr0 == $prev'",
        timeout=60,
    )
assert kms_key_count() == kms_keys_before
# The console log spans every boot of a node: only each green's first waited.
for node in GREENS:
    waits = int(node.succeed(
        "tr -d '\\000' </var/log/enclave-console.log | tr '\\r' '\\n' "
        "| grep -cF 'candidate: awaiting migration handoff' || true"
    ).strip())
    assert waits == 1, (node.name, waits)

# KMS deletion has a mandatory waiting period. Scheduling the retired blue key
# must therefore appear as pending_deletion in green's genesis.
cloud(
    f"kms schedule-key-deletion --key-id {shlex.quote(genesis_key)} "
    "--pending-window-in-days 7"
)
green.succeed("kill $(cat /run/enclave-qemu.pid)")
green.succeed("systemctl restart enclave-start")
wait_enclave_healthy(green)
green.wait_until_succeeds(
    "curl -skf --http1.1 https://127.0.0.1/enclave/v1/info "
    f"| jq -e --arg key {shlex.quote(genesis_key)} "
    "'.genesis.key.id == $key "
    "and .genesis.key.state == \"pending_deletion\"'",
    timeout=60,
)

# The deletion is reversible. Blue cannot cold-start while its key is pending
# deletion, nor once cancelled, since cancelling leaves the key disabled; enabling
# it brings blue back on the same key and secret. The emulator does not evaluate
# key policies, so this proves the recovery, not the role's right to perform it.
restart_expecting_boot_failure(blue, "KMSInvalidStateException")
# The fatal error is exported before telemetry shuts down, not only printed.
wait_for_otlp("logs", "runtime failed", f"{LOG_PREFIX}/logs/runtime")
cloud(f"kms cancel-key-deletion --key-id {shlex.quote(genesis_key)}")
restart_expecting_boot_failure(blue, "DisabledException")
cloud(f"kms enable-key --key-id {shlex.quote(genesis_key)}")
blue.succeed("kill $(cat /run/enclave-qemu.pid) 2>/dev/null || true")
blue.succeed("systemctl restart enclave-start")
wait_enclave_healthy(blue)
assert secret_value(blue) == blue_secret
assert snapshot_versions(BLUE_PCR0) == blue_snapshot
