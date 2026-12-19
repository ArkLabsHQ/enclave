# Builds the image of a PostgreSQL sandbox: kernel, initrd, command line and the
# PCR0 to put in the KMS policy. Firecracker assembles the measured image from
# these files at launch; dedicated vCPUs and no hot plug, or PCR0 differs.
{ self }:
{
  pkgs,
  # The runtime's ENCLAVE_* settings and the database's DATABASE_* settings.
  env,
  # Added to postgresql.conf, and replacing the rules of pg_hba.conf.
  postgresqlConfig ? "",
  postgresqlAccess ? "local all all trust",
}:
let
  lib = pkgs.lib;
  database = self.packages.${pkgs.stdenv.hostPlatform.system}.database;
  postgresql = pkgs.postgresql;

  commandLine = "panic=1 initcall_blacklist=i8042_init clocksource=kvm-clock";

  # Confidential sandboxes need the virtio drivers of Amazon's own kernel.
  kernelVersion = "6.18.65-135.195.amzn2023.x86_64";
  kernelPackage = pkgs.fetchurl {
    url = "https://cdn.amazonlinux.com/al2023/blobstore/490badd5c4391883878e2603731051b8ce8da94b1409110b8e172fef032c40c6/kernel6.18-${kernelVersion}.rpm";
    sha256 = "490badd5c4391883878e2603731051b8ce8da94b1409110b8e172fef032c40c6";
  };

  # In loading order: each module's dependencies come before it.
  moduleNames = [
    "net/core/failover"
    "drivers/net/net_failover"
    "drivers/virtio/virtio_ring"
    "drivers/virtio/virtio"
    "drivers/virtio/virtio_pci_legacy_dev"
    "drivers/virtio/virtio_pci_modern_dev"
    "drivers/virtio/virtio_pci"
    "drivers/block/virtio_blk"
    "drivers/net/virtio_net"
    "drivers/char/hw_random/rng-core"
    "drivers/misc/nsm"
    "drivers/ptp/ptp_kvm"
    "lib/crc/crc16"
    "fs/mbcache"
    "fs/jbd2/jbd2"
    "fs/ext4/ext4"
    "drivers/block/nbd"
  ];
  kernel =
    pkgs.runCommand "al2023-kernel"
      {
        nativeBuildInputs = [
          pkgs.rpmextract
          pkgs.zstd
        ];
      }
      ''
        rpmextract ${kernelPackage}
        source=lib/modules/${kernelVersion}
        mkdir -p $out/modules
        cp $source/vmlinuz $out/vmlinuz
        ${lib.concatImapStrings (position: name: ''
          zstd -dq $source/kernel/${name}.ko.zst \
            -o $out/modules/${lib.fixedWidthNumber 2 position}-${baseNameOf name}.ko
        '') moduleNames}
      '';

  # Go opens /dev/null before main can mount /dev if it starts without a console.
  deviceNodes =
    pkgs.runCommand "device-nodes.cpio" { nativeBuildInputs = [ pkgs.python3 ]; }
      ''
        python3 - > $out <<'EOF'
        import sys
        def entry(name, mode, major=0, minor=0):
            name = name.encode() + b"\0"
            fields = [0, mode, 0, 0, 1, 0, 0, 0, 0, major, minor, len(name), 0]
            record = b"070701" + b"".join(b"%08X" % field for field in fields) + name
            return record + bytes(-len(record) % 4)
        sys.stdout.buffer.write(
            entry("dev", 0o040755) + entry("dev/console", 0o020600, 5, 1)
            + entry("dev/null", 0o020666, 1, 3) + entry("TRAILER!!!", 0)
        )
        EOF
      '';

  settings = env // {
    PATH = lib.makeBinPath [
      postgresql
      pkgs.e2fsprogs
    ];
  };
  files = {
    "/env" = pkgs.writeText "env" (lib.generators.toKeyValue { } settings);
    "/etc/passwd" = pkgs.writeText "passwd" ''
      root:x:0:0::/:/none
      postgres:x:70:70::/data:/none
    '';
    "/etc/group" = pkgs.writeText "group" ''
      root:x:0:
      postgres:x:70:
    '';
    "/etc/postgresql/pg_hba.conf" = pkgs.writeText "pg_hba.conf" "${postgresqlAccess}\n";
    "/etc/postgresql/postgresql.conf" = pkgs.writeText "postgresql.conf" ''
      hba_file = '/etc/postgresql/pg_hba.conf'
      listen_addresses = '''
      unix_socket_directories = '/run/postgresql'
      allow_alter_system = off
      ${postgresqlConfig}
    '';
  };
  initrd = pkgs.makeInitrd {
    compressor = "gzip";
    compressorArgs = [ "-9n" ];
    prepend = [ deviceNodes ];
    contents = lib.mapAttrsToList (symlink: object: { inherit symlink object; }) files ++ [
      {
        symlink = "/init";
        object = database;
        suffix = "/bin/database";
      }
      {
        # initdb starts postgres through popen.
        symlink = "/bin/sh";
        object = pkgs.bash;
        suffix = "/bin/sh";
      }
      {
        symlink = "/modules";
        object = kernel;
        suffix = "/modules";
      }
      {
        symlink = "/etc/ssl/certs/ca-certificates.crt";
        object = pkgs.cacert;
        suffix = "/etc/ssl/certs/ca-bundle.crt";
      }
    ];
  };
in
pkgs.runCommand "database-image"
  {
    nativeBuildInputs = [ pkgs.python3 ];
    inherit commandLine;
  }
  ''
    mkdir $out
    cp ${kernel}/vmlinuz $out/vmlinuz
    cp ${initrd}/initrd $out/initrd.img
    printf %s "$commandLine" > $out/cmdline
    python3 ${./database-pcrs.py} $out > $out/pcr.json
  ''
