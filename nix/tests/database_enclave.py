# database-enclave.nix prepends UPGRADED_PCR0, DATABASE_IDENTITY and helpers.py. The
# driver supplies aws, client and host.

DISK = "/dev/vdb"
CHECKPOINTS = "database-checkpoint/"
SECOND = "ip netns exec second "
# The sandbox that runs the upgraded image, in the main network.
UPGRADED = "upgraded-sandbox"
# The app on the client node, a deployment of its own.
CLIENT_APP = "databaseclient"


def sql(statement, where="", timeout=30):
    return host.succeed(
        f"{where}timeout {timeout} psql -qAt -h 192.168.127.2 -U postgres -c {shlex.quote(statement)}"
    ).strip()


def sql_fails(statement, where="", timeout=5):
    return host.fail(
        f"{where}timeout {timeout} psql -qAt -h 192.168.127.2 -U postgres "
        f"-c {shlex.quote(statement)} 2>&1"
    )


def wait_ready(where="", unit="sandbox", timeout=180):
    healthy = f"{where}curl -skf --max-time 5 https://192.168.127.2/health"
    failed = (
        f"journalctl _SYSTEMD_INVOCATION_ID=$(systemctl show -P InvocationID {unit}) -o cat "
        "| grep -q 'database failed'"
    )
    try:
        host.wait_until_succeeds(f"{healthy} || {failed}", timeout=timeout)
        host.succeed(healthy)
    except Exception:
        print(host.execute(f"journalctl -u {unit} --no-pager -o cat | tail -n 150")[1])
        raise


def kill(unit="sandbox"):
    host.succeed(f"systemctl kill -s KILL {unit}; systemctl reset-failed {unit} || true")
    host.wait_until_fails(f"systemctl is-active {unit}")


def start(unit="sandbox", where=""):
    host.succeed(f"systemctl start {unit}")
    wait_ready(where, unit)


def expect_refusal(reason, unit="sandbox"):
    host.succeed(f"systemctl start {unit}")
    host.wait_until_succeeds(
        f"journalctl -u {unit} -o cat | grep 'database failed' | grep -qF {shlex.quote(reason)}",
        timeout=180,
    )


def check_rows():
    """Every row a client was told is committed is there, and pgbench adds up."""
    acknowledged = int(host.succeed("cat /root/acknowledged"))
    present = int(sql(f"select count(*) from acknowledged where n <= {acknowledged}"))
    assert present == acknowledged, f"{present} of {acknowledged} acknowledged rows survived"
    sums = sql(
        "select (select sum(abalance) from pgbench_accounts), "
        "(select sum(tbalance) from pgbench_tellers), "
        "(select sum(bbalance) from pgbench_branches), "
        "(select coalesce(sum(delta), 0) from pgbench_history)"
    ).split("|")
    assert len(set(sums)) == 1, f"pgbench tables disagree: {sums}"
    return acknowledged


def setup_client_deployment():
    """What the app's runtime needs: none of it is shared with the database."""
    root = f"/ark/e2e/dev/{CLIENT_APP}/enclave"
    for name, value in (
        ("CertBucketName", CERT_BUCKET),
        ("LeaseBucketName", LEASE_BUCKET),
        ("inherit/e2e-inherited", INHERITED_WITH_CUTOFF),
    ):
        cloud(f"ssm put-parameter --name {root}/{name} --type String --value {value}")
    digest = hashlib.sha256(f"ark/e2e/dev\x00{CLIENT_APP}".encode()).digest()[:8].hex()
    bucket = f"enclave-{AWS_ACCOUNT_ID}-{digest}-migration-intents"
    cloud(f"s3api create-bucket --bucket {bucket} --object-lock-enabled-for-bucket")
    cloud(
        f"s3api put-bucket-versioning --bucket {bucket} "
        "--versioning-configuration Status=Enabled"
    )


def app_sql(statement):
    """Runs a statement in the app, which reaches the database through its runtime."""
    return client.succeed(
        f"curl -skf --http1.1 --max-time 60 --data-binary {shlex.quote(statement)} "
        "https://127.0.0.1/test/sql | jq -r .result"
    ).strip()


def newest_checkpoint_key():
    return cloud(
        f"s3api list-object-versions --bucket {INTENT_BUCKET} --prefix {CHECKPOINTS} "
        "--max-items 1 --query 'Versions[0].Key' --output text"
    ).splitlines()[0]


setup_aws()
setup_client_deployment()
client.start()
host.start()
host.wait_for_unit("mock-imds.service")

with subtest("the first boot creates the database"):
    start()
    sql("create table acknowledged (n bigint primary key)")
    sql("create table secret (word text)")
    sql("insert into secret values ('tamper-with-me')")
    host.succeed("pgbench -h 192.168.127.2 -U postgres -i -q -s 5 postgres")
    host.succeed("echo 0 > /root/acknowledged")

with subtest("the first attested app owns the database"):
    wait_enclave_healthy(client)
    assert app_sql("create table from_app (word text)") == "CREATE TABLE"
    assert app_sql("insert into from_app values ('enrolled')") == "INSERT 0 1"
    assert sql("select word from from_app") == "enrolled"
    # Without an attested certificate, the host gets no further than TLS.
    host.fail("timeout 10 psql -h 192.168.127.2 -p 5433 -U postgres -c 'select 1'")
    host.wait_until_succeeds(
        "journalctl -u sandbox -o cat | grep -q 'refused a client'", timeout=30
    )

with subtest("a sandbox killed under load loses nothing it acknowledged"):
    # Each number is recorded only after PostgreSQL acknowledged its row.
    host.succeed(
        "systemd-run --unit inserts -E PATH --expand-environment=no bash -c '"
        "n=0; while true; do n=$((n + 1)); "
        'psql -q -h 192.168.127.2 -U postgres -c "insert into acknowledged values ($n)" || exit; '
        "echo $n > /root/acknowledged; done'"
    )
    host.succeed(
        "systemd-run --unit load pgbench -h 192.168.127.2 -U postgres -n -c 4 -T 600 postgres"
    )
    host.sleep(10)
    kill()
    start()
    assert check_rows() > 20

with subtest("the owner still connects after a restart"):
    assert app_sql("insert into from_app values ('after a restart')") == "INSERT 0 1"

with subtest("a power cut on the host loses nothing the sandbox acknowledged"):
    # Only what the sandbox writes from here on is at risk.
    host.succeed("sync")
    host.succeed(
        "systemd-run --unit power-cut-load "
        "pgbench -h 192.168.127.2 -U postgres -n -c 4 -T 600 postgres"
    )
    # The driver outlives the host, so it knows which rows were acknowledged.
    first_row = int(sql("select max(n) from acknowledged")) + 1
    rows_before_cut = range(first_row, first_row + 50)
    for n in rows_before_cut:
        sql(f"insert into acknowledged values ({n})")
    host.crash()
    host.start()
    host.wait_for_unit("mock-imds.service")
    start()
    survived = int(sql(f"select count(*) from acknowledged where n >= {first_row}"))
    assert survived == len(rows_before_cut), f"{survived} of {len(rows_before_cut)} rows survived"
    check_rows()

with subtest("writes wait while S3 is unreachable"):
    block = "FORWARD -p tcp --dport 4566 -j DROP"
    host.succeed(f"iptables -I {block}")
    host.sleep(12)
    sql_fails("create table late ()")
    assert sql("select word from secret") == "tamper-with-me"
    host.succeed(f"iptables -D {block}")
    host.wait_until_succeeds(
        "timeout 5 psql -h 192.168.127.2 -U postgres -c 'create table if not exists resumed ()'",
        timeout=60,
    )

with subtest("a second sandbox takes over and the first stops"):
    host.succeed("make-second-network")
    start("second-sandbox", SECOND)
    assert sql("select word from secret", SECOND) == "tamper-with-me"
    sql("insert into secret values ('from the second')", SECOND)
    host.wait_until_fails("curl -skf --max-time 5 https://192.168.127.2/health", timeout=30)
    sql_fails("select word from secret")
    kill()
    kill("second-sandbox")

with subtest("an upgraded image takes the database over from the running one"):
    # The old image moves to the second network: the new one runs in the main one.
    start("second-sandbox", SECOND)
    # The new image waits as a candidate until the old one hands over, after the cooldown.
    host.succeed(f"systemctl start {UPGRADED}")
    try:
        wait_ready(unit=UPGRADED, timeout=420)
    except Exception:
        print(host.execute("journalctl -u second-sandbox --no-pager -o cat | tail -n 150")[1])
        raise
    host.wait_until_fails(f"{SECOND}curl -skf --max-time 5 https://192.168.127.2/health", timeout=30)
    assert sql("select count(*) from secret") == "2"
    check_rows()
    # The identity outlives the upgrade, so the app's pinned identity still holds.
    identity = host.succeed(
        f"enclave identity --base-url https://192.168.127.2 --expected-pcr0 {UPGRADED_PCR0} "
        "--insecure-skip-cose-verify"
    ).strip()
    assert identity == DATABASE_IDENTITY, identity
    kill("second-sandbox")
    kill(UPGRADED)

with subtest("forged checkpoints change nothing"):
    # The mock refuses the delete that would add a delete marker on S3.
    newest = newest_checkpoint_key()
    ahead = f"{CHECKPOINTS}{int(newest.removeprefix(CHECKPOINTS)) - 10**6:020d}"  # keys count down
    for key in (newest, ahead):
        cloud(f"s3api put-object --bucket {INTENT_BUCKET} --key {key} --body /etc/hostname")
    start(UPGRADED)
    assert sql("select count(*) from secret") == "2"
    check_rows()
    sql("checkpoint")
    kill(UPGRADED)

host.succeed(f"dd if={DISK} of=/root/older bs=4M conv=sparse")

with subtest("a changed row cannot be read"):
    # PostgreSQL stores the word as it is, in every version of its block.
    places = host.succeed(
        f"tr '\\0' '\\n' < {DISK} | grep -abo tamper-with-me | cut -d: -f1"
    ).split()
    for place in places:
        host.succeed(f"printf T | dd of={DISK} bs=1 seek={place} conv=notrunc status=none")
    host.succeed(f"sync {DISK}")
    start(UPGRADED)
    assert "could not read blocks" in sql_fails("select word from secret")
    kill(UPGRADED)

with subtest("an older copy of the disk is refused"):
    host.succeed(f"dd if=/root/older of={DISK} bs=4M conv=fsync")
    expect_refusal("does not match checkpoint", UPGRADED)
