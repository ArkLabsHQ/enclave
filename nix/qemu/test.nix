{
  pkgs,
  self,
  qemuEifEnv,
  scripts,
}:
let
  lib = pkgs.lib;
  inherit (import ./packages.nix { inherit pkgs; }) testApp;

  namespace = "ark/qemu/dev";
  appName = "testapp";

  mkEif =
    previousPCR0:
    self.lib.buildEif {
      inherit pkgs;
      app = testApp;
      overrideAllowlist = [ "E2E_OVERRIDE" ];
      env = qemuEifEnv // {
        ENCLAVE_NAMESPACE = namespace;
        ENCLAVE_APP_NAME = appName;
        ENCLAVE_PREVIOUS_PCR0 = previousPCR0;
        ENCLAVE_UPSTREAM = "h1";
        ENCLAVE_OTEL_ENDPOINT_ENV = "APP_OTEL_ENDPOINT";
        ENCLAVE_OTEL_TOKEN_ENV = "APP_OTEL_TOKEN";
        ENCLAVE_SECRETS_CONFIG = builtins.toJSON [
          {
            name = "e2e-signing-key";
            env_var = "E2E_SIGNING_KEY";
          }
        ];
      };
    };
  eifPCR0 = eif: lib.toLower (builtins.fromJSON (builtins.readFile "${eif}/pcr.json")).PCR0;
  blueEif = mkEif "genesis";
  bluePCR0 = eifPCR0 blueEif;
  greenEif = mkEif bluePCR0;
  greenPCR0 = eifPCR0 greenEif;

  params = pkgs.writeTextDir "env/E2E_OVERRIDE" "from-params-dir\n";

  slotService = eif: cid: listen: {
    description = "Enclave slot at CID ${toString cid}";
    requires = [ "enclave-qemu-host.service" ];
    after = [ "enclave-qemu-host.service" ];
    environment = {
      ENCLAVE_QEMU_EIF_DIR = "${eif}";
      ENCLAVE_QEMU_CID = toString cid;
      ENCLAVE_QEMU_LISTEN = listen;
    };
    serviceConfig.ExecStart = lib.getExe scripts.slot;
  };
in
pkgs.testers.runNixOSTest {
  name = "enclave-qemu-deployment";
  nodes.machine =
    { lib, ... }:
    {
      documentation.enable = false;
      boot.enableContainers = false;
      system.tools.nixos-rebuild.enable = false;
      system.tools.nixos-generate-config.enable = false;
      boot.loader.grub.enable = lib.mkForce false;

      # Two 2048M enclaves plus the emulator.
      virtualisation.memorySize = 6144;
      virtualisation.cores = 4;
      virtualisation.qemu.options = [ "-cpu host,migratable=off,+invtsc" ];

      boot.kernelModules = [ "vsock_loopback" ];
      # ptp_kvm needs the intermediate VM's KVM clock-pairing hypercall.
      boot.kernelParams = lib.mkAfter [
        "clocksource=tsc"
        "tsc=reliable"
      ];

      environment.systemPackages = [
        pkgs.awscli2
        pkgs.curl
        pkgs.jq
        scripts.provision
        scripts.operator
      ];
      environment.variables = {
        AWS_ACCESS_KEY_ID = "000000000000";
        AWS_SECRET_ACCESS_KEY = "test";
        AWS_DEFAULT_REGION = "us-east-1";
        ENCLAVE_NAMESPACE = namespace;
        ENCLAVE_APP_NAME = appName;
        ENCLAVE_QEMU_SLOTS = "a=https://127.0.0.1:8443 b=https://127.0.0.1:8444";
        ENCLAVE_QEMU_GENESIS_PCR0 = bluePCR0;
      };

      systemd.services.enclave-qemu-emulator = {
        description = "MiniStack and awsmocks";
        wantedBy = [ "multi-user.target" ];
        environment.ENCLAVE_QEMU_STATE_DIR = "/var/lib/enclave-qemu-emulator";
        serviceConfig = {
          ExecStartPre = "${pkgs.iproute2}/bin/ip address replace 10.123.0.10/32 dev lo";
          ExecStart = lib.getExe scripts.emulator;
          StateDirectory = "enclave-qemu-emulator";
          # MiniStack must receive one TERM, from the script, to save its state.
          KillMode = "mixed";
          TimeoutStopSec = 60;
        };
      };

      systemd.services.enclave-qemu-host = {
        description = "Enclave heartbeat and IMDS vsock listeners";
        wantedBy = [ "multi-user.target" ];
        after = [ "systemd-modules-load.service" ];
        serviceConfig.ExecStart = lib.getExe scripts.host;
      };

      systemd.services.enclave-qemu-slot-a = slotService blueEif 1024 "0.0.0.0:8443";
      systemd.services.enclave-qemu-slot-b = slotService greenEif 1025 "0.0.0.0:8444";
    };

  testScript = ''
    BLUE_PCR0 = ${builtins.toJSON bluePCR0}
    GREEN_PCR0 = ${builtins.toJSON greenPCR0}
    PARAMS_DIR = ${builtins.toJSON "${params}"}
  ''
  + builtins.readFile ./test.py;
}
