# Runs PostgreSQL on an authenticated volume in a VM, where NBD and mount have
# the root access they need.
{
  pkgs,
  authblk,
}:
let
  lib = pkgs.lib;
  postgresql = pkgs.postgresql;

  # database create|start|stop, on /dev/vdb with short intervals for testing.
  databaseScript = pkgs.writeShellApplication {
    name = "database";
    runtimeInputs = [
      authblk
      postgresql
      pkgs.e2fsprogs
      pkgs.util-linux
    ];
    text = ''
      volume=(-disk /dev/vdb -checkpoints /var/lib/checkpoints -key-file /var/lib/key -database test)
      as_postgres() { (cd / && runuser -u postgres -- "$@"); }
      attach() {
        systemd-run --quiet --collect --unit authblk authblk serve "''${volume[@]}" \
          -device /dev/nbd0 -checkpoint-interval 2s -max-unprotected-age 5s
        for _ in $(seq 300); do
          if [ -e /sys/block/nbd0/pid ] && [ "$(blockdev --getsize64 /dev/nbd0)" -gt 0 ]; then
            return
          fi
          sleep 0.1
        done
        journalctl -u authblk >&2
        exit 1
      }
      start_postgres() {
        as_postgres pg_ctl -w -D /mnt/data -l /tmp/postgres.log \
          -o "-k /tmp -c listen_addresses=127.0.0.1" start
      }
      case $1 in
      create)
        mkdir -p /var/lib/checkpoints /mnt
        head -c 32 /dev/urandom > /var/lib/key
        sync
        authblk format "''${volume[@]}" -volume-mib 1024 -log-mib 16
        attach
        mkfs.ext4 -q /dev/nbd0
        mount /dev/nbd0 /mnt
        install -d -o postgres -m 700 /mnt/data
        as_postgres initdb -D /mnt/data
        start_postgres
        as_postgres pgbench -h /tmp -i -q -s 5 postgres
        as_postgres psql -h /tmp -d postgres -c 'create table acknowledged (n bigint primary key)'
        ;;
      start)
        attach
        mount /dev/nbd0 /mnt
        start_postgres
        ;;
      stop)
        as_postgres pg_ctl -w -D /mnt/data -m fast stop
        umount /mnt
        systemctl stop authblk
        ;;
      scrub)
        authblk scrub "''${volume[@]}"
        ;;
      esac
    '';
  };

  # Inserts rows one by one, and records each on the VM's own disk only after
  # PostgreSQL has acknowledged it.
  acknowledgeScript = pkgs.writeShellApplication {
    name = "acknowledge-inserts";
    runtimeInputs = [
      pkgs.coreutils
      postgresql
    ];
    text = ''
      n=$(cat /var/lib/acknowledged 2>/dev/null || echo 0)
      while true; do
        n=$((n + 1))
        psql -q -h /tmp -U postgres -d postgres -c "insert into acknowledged values ($n)"
        echo "$n" > /var/lib/acknowledged.new
        sync /var/lib/acknowledged.new
        mv /var/lib/acknowledged.new /var/lib/acknowledged
        sync /var/lib
      done
    '';
  };

  databaseNode =
    { disk, cores }:
    {
      boot.kernelModules = [ "nbd" ];
      virtualisation.cores = cores;
      virtualisation.memorySize = 2048;
      virtualisation.emptyDiskImages = [ disk ];
      environment.systemPackages = [
        authblk
        postgresql
        pkgs.jq
        databaseScript
        acknowledgeScript
      ];
      users.groups.postgres = { };
      users.users.postgres = {
        isSystemUser = true;
        group = "postgres";
      };
    };

  # Every row a client was told is committed must be there, and the pgbench
  # tables must agree with each other.
  checkDatabase = ''
    def query(sql):
        return machine.succeed(f"psql -qAt -h /tmp -U postgres -d postgres -c '{sql}'").strip()

    def check_database(acknowledged):
        present = int(query("select count(*) from acknowledged where n <= %d" % acknowledged))
        assert present == acknowledged, f"{present} of {acknowledged} acknowledged rows survived"
        sums = {
            query(f"select coalesce(sum({column}), 0) from {table}")
            for column, table in [
                ("abalance", "pgbench_accounts"),
                ("tbalance", "pgbench_tellers"),
                ("bbalance", "pgbench_branches"),
                ("delta", "pgbench_history"),
            ]
        }
        assert len(sums) == 1, f"pgbench tables disagree: {sums}"

  '';

  # bench.sh's arguments after the size. The authenticated run is repeated at the
  # end to show how much results drift.
  benchmarkRuns = [
    "plain 60"
    "passthrough 60"
    "authenticated 60"
    "authenticated 60 -checkpoint-interval 5s"
    "authenticated 60 -single-sync=false"
    "authenticated 60"
  ];

  benchmark =
    gib:
    pkgs.testers.runNixOSTest {
      name = "database-bench-${toString gib}g";
      globalTimeout = 24 * 60 * 60;
      nodes.machine = {
        imports = [
          (databaseNode {
            # The volume, a quarter more for copy-on-write, and the commit log.
            # Reads must reach the real disk, so the host must not cache it.
            disk = {
              size = (gib * 3 / 2 + 4) * 1024 * 5 / 4 + 1024;
              driveConfig.driveExtraOpts.cache = "none";
            };
            cores = 4;
          })
        ];
        # NixOS tests default to acpi_pm, which leaves the VM to read the clock.
        boot.kernelParams = lib.mkAfter [
          "clocksource=tsc"
          "tsc=reliable"
        ];
      };
      testScript = ''
        import json

        machine.wait_for_unit("multi-user.target")
        # Allocates the disk image, so that no run pays for growing it.
        machine.execute("dd if=/dev/zero of=/dev/vdb bs=4M oflag=direct", timeout=None)
        results = []
        for run in json.loads('${builtins.toJSON benchmarkRuns}'):
            output = machine.succeed(
                f"PATH=${postgresql}/bin:$PATH bash ${../../database/bench.sh} /dev/vdb ${toString gib} {run}", timeout=None
            )
            results.append(json.loads(output))
            print("RESULT", json.dumps(results[-1]))
        (machine.out_dir / "results.json").write_text(json.dumps(results, indent=2))
      '';
    };
in
{
  checks = {
    database-postgres = pkgs.testers.runNixOSTest {
      name = "database-postgres";
      nodes.machine = databaseNode {
        disk = 2048;
        cores = 2;
      };
      testScript = checkDatabase + ''
        machine.wait_for_unit("multi-user.target")
        machine.succeed("database create")
        machine.succeed(
            "psql -h /tmp -U postgres -d postgres -c \"create table target as select 'change-this-row' as contents\""
        )
        machine.succeed("pgbench -h /tmp -U postgres -c 4 -j 2 -T 15 postgres")
        check_database(0)
        history = query("select count(*) from pgbench_history")
        machine.succeed("database stop")

        with subtest("the data survives a restart"):
            machine.succeed("database start")
            check_database(0)
            assert query("select count(*) from pgbench_history") == history
            machine.succeed("database stop")
            print(machine.succeed("database scrub"))

        with subtest("a row changed on the disk is rejected"):
            # Every copy, as older versions of its block are still on the disk. Not
            # grep -z, whose offsets leave out the zeros it skips.
            offsets = machine.succeed(
                "tr '\\0' '\\n' < /dev/vdb | LC_ALL=C grep -abo change-this-row | cut -d: -f1"
            ).split()
            assert offsets
            for offset in offsets:
                machine.succeed(
                    f"printf C | dd of=/dev/vdb bs=1 seek={offset} conv=notrunc,fsync status=none"
                )
            machine.succeed("database start")
            output = machine.fail("psql -h /tmp -U postgres -d postgres -c 'table target' 2>&1")
            assert "could not read blocks" in output, output
            machine.succeed("database stop")
            output = machine.fail("database scrub 2>&1")
            assert "storage failed authentication" in output, output
      '';
    };

    database-crash = pkgs.testers.runNixOSTest {
      name = "database-crash";
      nodes.machine = databaseNode {
        disk = 2048;
        cores = 2;
      };
      testScript = checkDatabase + ''
        def write_under_load():
            machine.succeed(
                "systemd-run --quiet --collect --unit load pgbench -n -h /tmp -U postgres -c 4 -T 600 postgres",
                "systemd-run --quiet --collect --unit inserts acknowledge-inserts",
            )
            machine.sleep(12)

        def acknowledged():
            return int(machine.succeed("cat /var/lib/acknowledged"))

        machine.wait_for_unit("multi-user.target")
        machine.succeed("database create")

        with subtest("authblk is killed"):
            write_under_load()
            machine.succeed("systemctl kill -s KILL authblk")
            machine.execute("systemctl stop load inserts")
            before = acknowledged()
            assert before > 10, f"only {before} inserts before the crash"
            machine.execute("pkill -KILL postgres")
            machine.wait_until_succeeds("umount /mnt", timeout=30)
            machine.succeed("database start")
            check_database(before)

        with subtest("the whole machine is killed"):
            write_under_load()
            seen = acknowledged()
            machine.crash()
            machine.start()
            machine.wait_for_unit("multi-user.target")
            before = acknowledged()
            assert before >= seen > 0
            machine.succeed("database start")
            check_database(before)
            print(machine.succeed("grep -i -A3 'not properly shut down' /tmp/postgres.log"))

        machine.succeed("database stop")
        print(machine.succeed("database scrub"))
      '';
    };
  };

  benchmarks = lib.genAttrs [ "1" "10" "100" ] (gib: benchmark (lib.toInt gib));
}
