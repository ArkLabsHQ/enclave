# test.nix prepends BLUE_PCR0, GREEN_PCR0 and PARAMS_DIR. The driver injects machine.

import hashlib
import json

CLOUD = "aws --no-cli-pager --endpoint-url http://10.123.0.10:4566 --region us-east-1"
ROOT = "/ark/qemu/dev/testapp/enclave"
INTENT_DIGEST = hashlib.sha256(b"ark/qemu/dev\x00testapp").digest()[:8].hex()
INTENT_BUCKET = f"enclave-000000000000-{INTENT_DIGEST}-migration-intents"
SLOT_A = ("https://127.0.0.1:8443", "enclave-qemu-slot-a")
SLOT_B = ("https://127.0.0.1:8444", "enclave-qemu-slot-b")


def get_json(url, path):
    return json.loads(machine.succeed(f"curl -skf --http1.1 --max-time 5 {url}{path}"))


def wait_slot(slot, command, timeout=900):
    url, unit = slot
    try:
        machine.wait_until_succeeds(
            f"curl -skf --http1.1 --max-time 5 {url}{command}", timeout=timeout
        )
    except Exception:
        print(machine.execute(f"journalctl -u {unit} --no-pager -n 200")[1])
        print(machine.execute("journalctl -u enclave-qemu-emulator --no-pager -n 100")[1])
        raise


def wait_serving(slot):
    wait_slot(slot, "/health | jq -e '.status == \"ready\"'")
    wait_slot(slot, "/test/health | jq -e '.status == \"ok\"'", timeout=300)


def env_value(slot, name):
    return get_json(slot[0], f"/test/env/{name}")["value"]


def secret(slot):
    value = env_value(slot, "E2E_SIGNING_KEY")
    assert len(value) == 64, value
    return value


def wait_emulator():
    machine.wait_for_unit("enclave-qemu-emulator.service")
    machine.wait_until_succeeds("curl -fsS http://10.123.0.10:4566/_ministack/health")
    machine.wait_until_succeeds("curl -fsS http://10.123.0.10:4318/_otlp/logs")


machine.start()
wait_emulator()

provision = f"ENCLAVE_FQDN=enclave.test ENCLAVE_QEMU_PARAMS_DIR={PARAMS_DIR} enclave-qemu-provision"
machine.succeed(provision)
machine.succeed(provision)
machine.succeed(
    f"{CLOUD} s3api get-object-lock-configuration --bucket {INTENT_BUCKET} "
    "| jq -e '.ObjectLockConfiguration.ObjectLockEnabled == \"Enabled\"'"
)
machine.succeed(
    f"{CLOUD} s3api get-bucket-versioning --bucket {INTENT_BUCKET} | jq -e '.Status == \"Enabled\"'"
)
parameters = {
    p["Name"]: p["Value"]
    for p in json.loads(
        machine.succeed(
            f"{CLOUD} ssm get-parameters-by-path --path {ROOT} --recursive "
            "--query Parameters --output json"
        )
    )
}
assert parameters[f"{ROOT}/env/ENCLAVE_FQDN"] == "enclave.test", parameters
assert parameters[f"{ROOT}/env/E2E_OVERRIDE"] == "from-params-dir", parameters
assert parameters[f"{ROOT}/CertBucketName"].endswith("-certificates"), parameters
assert parameters[f"{ROOT}/LeaseBucketName"].endswith("-leases"), parameters

machine.wait_for_unit("enclave-qemu-host.service")
machine.succeed("systemctl start enclave-qemu-slot-a")
wait_serving(SLOT_A)
blue_secret = secret(SLOT_A)
assert env_value(SLOT_A, "E2E_OVERRIDE") == "from-params-dir"

# Booting green is the whole trigger: it is a candidate until blue hands off.
machine.succeed("systemctl start enclave-qemu-slot-b")
wait_slot(SLOT_B, "/enclave/v1/info | jq -e '.status == \"candidate\"'")
machine.succeed("timeout 900 enclave-qemu watch >&2")
wait_serving(SLOT_B)
assert get_json(SLOT_B[0], "/enclave/v1/info")["previous_pcr0"].lower() == BLUE_PCR0
assert get_json(SLOT_A[0], "/enclave/v1/info")["migration"]["state"] == "finalised"
assert secret(SLOT_B) == blue_secret

verified = machine.succeed(f"enclave-qemu verify b {GREEN_PCR0} 2>&1")
assert "1 handed off, 0 pending, 0 ignored, 0 failed" in verified, verified
print(machine.succeed("enclave-qemu status"))

# MiniStack saves on a graceful stop; the retention patch lets green resume from it.
machine.succeed("systemctl stop enclave-qemu-emulator")
machine.succeed(
    "cd /var/lib/enclave-qemu-emulator/ministack && test -s s3.json && test -s kms.json && test -s ssm.json"
)
machine.succeed("systemctl start enclave-qemu-emulator")
wait_emulator()
machine.succeed("systemctl restart enclave-qemu-slot-b")
wait_serving(SLOT_B)
assert get_json(SLOT_B[0], "/enclave/v1/info")["previous_pcr0"].lower() == BLUE_PCR0
assert secret(SLOT_B) == blue_secret
