{ self }:
let
  emulatorIP = "10.123.0.10";

  qemuEifEnv = {
    ENCLAVE_DEV = "true";
    ENCLAVE_INSECURE_VERIFY_SKIPPED = "true";
    # Without KVM, or on a kvm-clock host, the guest has neither kvm-clock nor /dev/ptp0.
    ENCLAVE_VERIFY_CLOCK_SOURCE = "false";
    ENCLAVE_CLOCK_SYNC_SKIPPED = "true";
    ENCLAVE_MIGRATION_COOLDOWN = "60s";
    # awsmocks only accepts OTLP uploads signed for us-east-1.
    ENCLAVE_AWS_REGION = "us-east-1";

    AWS_ENDPOINT_URL_SSM = "http://${emulatorIP}:4566";
    AWS_ENDPOINT_URL_S3 = "http://${emulatorIP}:4566";
    AWS_ENDPOINT_URL_STS = "http://${emulatorIP}:4566";
    AWS_ENDPOINT_URL_ROUTE53 = "http://${emulatorIP}:4566";
    AWS_ENDPOINT_URL_KMS = "http://${emulatorIP}:4000";
    AWS_ENDPOINT_URL_IAM = "http://${emulatorIP}:4001";
    AWS_ENDPOINT_URL_LOGS = "http://${emulatorIP}:4318";
    AWS_ENDPOINT_URL_XRAY = "http://${emulatorIP}:4318";
    AWS_ENDPOINT_URL_MONITORING = "http://${emulatorIP}:4318";
    AWS_REQUEST_CHECKSUM_CALCULATION = "when_required";
    AWS_RESPONSE_CHECKSUM_VALIDATION = "when_required";
  };

  scripts =
    pkgs:
    let
      inherit (import ./packages.nix { inherit pkgs; }) awsmocks ministack;
      qemu = pkgs.qemu_test.override { brlttySupport = false; };
      script =
        name: runtimeInputs: file:
        pkgs.writeShellApplication {
          inherit name runtimeInputs;
          text = builtins.readFile file;
        };
    in
    {
      slot = script "enclave-qemu-slot" [
        qemu
        pkgs.vhost-device-vsock
        pkgs.gvproxy
        pkgs.coreutils
        pkgs.curl
        pkgs.jq
      ] ./slot.sh;
      host = script "enclave-qemu-host" [
        pkgs.socat
        pkgs.coreutils
      ] ./host.sh;
      emulator = script "enclave-qemu-emulator" [
        ministack
        awsmocks
        pkgs.coreutils
      ] ./emulator.sh;
      provision = script "enclave-qemu-provision" [
        pkgs.curl
        pkgs.jq
        pkgs.coreutils
        pkgs.findutils
      ] ./provision.sh;
      operator = script "enclave-qemu" [
        pkgs.curl
        pkgs.jq
        pkgs.coreutils
        self.packages.${pkgs.stdenv.hostPlatform.system}.cli
      ] ./enclave-qemu.sh;
    };

  qemuSlotImage =
    {
      pkgs,
      eif,
      name ? "enclave-qemu-slot",
    }:
    pkgs.dockerTools.streamLayeredImage {
      inherit name;
      tag = pkgs.lib.toLower (builtins.fromJSON (builtins.readFile "${eif}/pcr.json")).PCR0;
      contents = [
        (scripts pkgs).slot
        pkgs.curl
        (pkgs.linkFarm "eif" [
          {
            name = "eif";
            path = eif;
          }
        ])
      ];
      extraCommands = "mkdir -m 1777 tmp";
      config = {
        Entrypoint = [ "/bin/enclave-qemu-slot" ];
        Env = [
          "PATH=/bin"
          "ENCLAVE_QEMU_EIF_DIR=/eif"
        ];
      };
    };
in
{
  lib = { inherit qemuEifEnv qemuSlotImage; };

  packages =
    pkgs:
    let
      inherit (scripts pkgs)
        slot
        host
        emulator
        provision
        operator
        ;
      qemu-host = pkgs.symlinkJoin {
        name = "enclave-qemu-host";
        paths = [
          host
          emulator
          provision
          operator
        ];
      };
    in
    {
      qemu-slot = slot;
      inherit qemu-host;
      qemu-host-image = pkgs.dockerTools.streamLayeredImage {
        name = "enclave-qemu-host";
        contents = [
          qemu-host
          self.packages.${pkgs.stdenv.hostPlatform.system}.cli
          pkgs.socat
          pkgs.curl
          pkgs.coreutils
        ];
        extraCommands = "mkdir -m 1777 tmp";
        config.Env = [ "PATH=/bin" ];
      };
    };

  checks = pkgs: {
    qemu-deployment = import ./test.nix {
      inherit pkgs self qemuEifEnv;
      scripts = scripts pkgs;
    };
  };
}
