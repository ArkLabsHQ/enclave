# Runs the database image in Firecracker: one machine has the AWS mocks, the
# other hosts the sandbox and its disk. The NSM is software, so this does not
# test memory isolation.
{
  pkgs,
  self,
  awsNode,
  commonEifEnv,
  # Firecracker's disk engine: "Sync", or "Async" through io_uring.
  ioEngine ? "Sync",
}:
let
  image = self.lib.buildDatabaseImage {
    inherit pkgs;
    env = removeAttrs commonEifEnv [ "ENCLAVE_INHERIT_SECRETS_CONFIG" ] // {
      ENCLAVE_PREVIOUS_PCR0 = "genesis";
      DATABASE_CHECKPOINT_INTERVAL = "2s";
      DATABASE_MAX_UNPROTECTED_AGE = "10s";
      DATABASE_CHECKPOINT_RETENTION = "24h";
    };
    # Only this image lets the host run SQL.
    postgresqlConfig = "listen_addresses = '*'";
    postgresqlAccess = ''
      local all all trust
      host all all 192.168.127.1/32 trust
    '';
  };

  firecracker = pkgs.firecracker.overrideAttrs (old: {
    patches = (old.patches or [ ]) ++ [ ../patches/firecracker-nsm.patch ];
    doCheck = false;
  });

  # Outside a Nitro Sandbox, Firecracker starts only uncompressed kernels.
  kernel = pkgs.runCommand "vmlinux" { nativeBuildInputs = [ pkgs.python3 ]; } ''
    python3 - ${image}/vmlinuz > $out <<'EOF'
    import sys, zlib
    image = open(sys.argv[1], "rb").read()
    # The setup header says where the compressed kernel is.
    start = (image[0x1F1] + 1) * 512 + int.from_bytes(image[0x248:0x24C], "little")
    sys.stdout.buffer.write(zlib.decompressobj(31).decompress(image[start:]))
    EOF
  '';

  sandboxConfig = pkgs.writeText "sandbox.json" (
    builtins.toJSON {
      boot-source = {
        kernel_image_path = "${kernel}";
        initrd_path = "${image}/initrd.img";
        boot_args = builtins.readFile "${image}/cmdline" + " console=ttyS0";
      };
      machine-config = {
        vcpu_count = 2;
        mem_size_mib = 2048;
      };
      drives = [
        {
          drive_id = "data";
          path_on_host = "/dev/vdb";
          is_root_device = false;
          is_read_only = false;
          # The default ignores flushes, and a power cut loses commits.
          cache_type = "Writeback";
          io_engine = ioEngine;
        }
      ];
      network-interfaces = [
        {
          iface_id = "eth0";
          host_dev_name = "tap0";
        }
      ];
      nsm.pcrs_path = "${image}/pcr.json";
    }
  );
  sandbox = pkgs.writeShellScript "sandbox" ''
    exec ${firecracker}/bin/firecracker --no-api --enable-pci --config-file ${sandboxConfig}
  '';

  # A network namespace of its own lets a second sandbox use the same addresses.
  makeSecondNetwork = pkgs.writeShellApplication {
    name = "make-second-network";
    runtimeInputs = [
      pkgs.iproute2
      pkgs.iptables
      pkgs.procps
    ];
    text = ''
      ip netns add second
      ip link add uplink type veth peer name uplink netns second
      ip addr add 10.9.0.1/24 dev uplink
      ip link set uplink up
      in_second() { ip netns exec second "$@"; }
      in_second ip addr add 10.9.0.2/24 dev uplink
      in_second ip link set uplink up
      in_second ip link set lo up
      in_second ip route add default via 10.9.0.1
      in_second ip tuntap add tap0 mode tap
      in_second ip addr add 192.168.127.1/24 dev tap0
      in_second ip link set tap0 up
      in_second sysctl -qw net.ipv4.ip_forward=1
      in_second iptables -t nat -A POSTROUTING -o uplink -j MASQUERADE
    '';
  };

  hostNode =
    { lib, ... }:
    {
      virtualisation.memorySize = 4608;
      virtualisation.cores = 3;
      virtualisation.diskSize = 6144;
      virtualisation.emptyDiskImages = [ 1536 ];
      virtualisation.qemu.options = [ "-cpu host,migratable=off,+invtsc" ];
      # The sandbox's clock needs this machine to keep time with its TSC.
      boot.kernelParams = lib.mkAfter [
        "clocksource=tsc"
        "tsc=reliable"
      ];
      environment.systemPackages = [
        pkgs.curl
        pkgs.iptables
        pkgs.jq
        pkgs.postgresql
        makeSecondNetwork
      ];
      networking.firewall.enable = false;
      networking.interfaces.tap0 = {
        virtual = true;
        ipv4.addresses = [
          {
            address = "192.168.127.1";
            prefixLength = 24;
          }
        ];
      };
      networking.nat = {
        enable = true;
        internalInterfaces = [
          "tap0"
          "uplink"
        ];
      };
      systemd.services = {
        mock-imds = {
          wantedBy = [ "multi-user.target" ];
          after = [ "network.target" ];
          serviceConfig = {
            ExecStartPre = "${pkgs.iproute2}/bin/ip address replace 169.254.169.254/32 dev lo";
            ExecStart = "${pkgs.socat}/bin/socat TCP4-LISTEN:80,bind=169.254.169.254,reuseaddr,fork TCP4:aws:1338";
            Restart = "on-failure";
          };
        };
        sandbox.serviceConfig.ExecStart = sandbox;
        second-sandbox.serviceConfig = {
          ExecStart = sandbox;
          NetworkNamespacePath = "/run/netns/second";
        };
      };
    };
in
pkgs.testers.runNixOSTest {
  name = "database-enclave";
  nodes = {
    aws = awsNode;
    host = hostNode;
  };
  testScript = builtins.readFile ./helpers.py + "\n" + builtins.readFile ./database_enclave.py;
}
