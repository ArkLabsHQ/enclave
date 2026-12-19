{
  description = "Simple AWS Nitro Enclave Runtime";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    aws-nitro-util.url = "github:monzo/aws-nitro-util";
    # The tag the e2e-upgrade check hands off from, bumped on each new tag: HEAD
    # must adopt from the tag before it, not from older ones.
    previous-release.url = "github:ArkLabsHQ/enclave/v0.2.0";
    # The tag pins the tag before it for its own check; keep that out of the lock.
    previous-release.inputs.previous-release.follows = "";
  };

  outputs =
    {
      nixpkgs,
      aws-nitro-util,
      previous-release,
      self,
    }:
    let
      enclaveSystems = [
        "x86_64-linux"
      ];

      allSystems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];

      # Release version, eif-selftest fails a v* tag that does not match.
      version = "0.4.0";

      forSystems =
        systems: f:
        nixpkgs.lib.genAttrs systems (
          system:
          f {
            inherit system;
            pkgs = import nixpkgs { inherit system; };
          }
        );
    in
    {
      packages =
        nixpkgs.lib.recursiveUpdate
          (forSystems enclaveSystems (
            { pkgs, system, ... }:
            {
              runtime = pkgs.buildGoModule (finalAttrs: {
                pname = "runtime";
                inherit version;

                # Only these directories, so unrelated edits do not rebuild the runtime.
                src = pkgs.lib.fileset.toSource {
                  root = ./.;
                  fileset = pkgs.lib.fileset.unions [
                    ./runtime
                    ./internal/migration
                    ./internal/signing
                  ];
                };
                modRoot = "runtime";
                subPackages = [ "cmd/runtime" ];
                vendorHash = "sha256-ihNEfSUllMjVadAEv1KMPULoVM3DbDmpizZCa5U4uL8=";
                env.CGO_ENABLED = "0";
                buildFlags = [
                  "-trimpath"
                ];
                ldflags = [
                  "-X github.com/ArkLabsHQ/enclave/runtime.Version=${finalAttrs.version}"
                ];
                tags = [ "netgo" ];
              });

              authblk = pkgs.buildGoModule {
                pname = "authblk";
                inherit version;
                src = pkgs.lib.fileset.toSource {
                  root = ./.;
                  fileset = pkgs.lib.fileset.unions [
                    ./database
                    ./runtime
                    ./internal/migration
                    ./internal/signing
                  ];
                };
                modRoot = "database";
                subPackages = [ "cmd/authblk" ];
                vendorHash = "sha256-GrBZYnYiuXti9wKzZ67w7PeuWr4L/Zrl8Jh2cipdNxg=";
                env.CGO_ENABLED = "0";
              };

              # The init of a PostgreSQL sandbox, see lib.buildDatabaseImage.
              database = self.packages.${system}.authblk.overrideAttrs {
                pname = "database";
                subPackages = [ "cmd/database" ];
              };

              # x86_64-linux only, like runtime: aarch64 EIFs measure correctly but
              # cannot boot. Built from nix/tests/test-app, and exposed so this repo can
              # exercise its own eif-build workflow against a real EIF.
              eif-blue = (import ./nix/tests { inherit pkgs system self previous-release; }).eif-blue;
              eif-green = (import ./nix/tests { inherit pkgs system self previous-release; }).eif-green;
            }
          ))
          (
            forSystems allSystems (
              { pkgs, system, ... }:
              {
                cli = pkgs.buildGoModule (finalAttrs: {
                  pname = "enclave-cli";
                  inherit version;

                  src = ./.;
                  subPackages = [ "cmd/enclave" ];
                  vendorHash = "sha256-OfYEEEcmYH7b/HhEbuIw+lklsHuKK5NOdxHHdcm6B8A=";
                  env.GOWORK = "off";
                  buildFlags = [
                    "-trimpath"
                  ];
                  ldflags = [
                    "-X main.Version=${finalAttrs.version}"
                  ];

                  # subPackages installs cmd/enclave as bin/enclave, but nix run derives
                  # the program name from pname and would look for bin/enclave-cli.
                  meta.mainProgram = "enclave";
                });
                default = self.packages.${system}.cli;
              }
            )
          );

      devShells = forSystems allSystems (
        { pkgs, system, ... }:
        {
          default = pkgs.mkShell {
            packages = [
              pkgs.go
              pkgs.gofumpt
              pkgs.golangci-lint
              pkgs.golangci-lint-langserver
              pkgs.golines
              pkgs.gopls
              # examples/proxy/: code generation and the TypeScript caller.
              pkgs.buf
              pkgs.protoc-gen-go
              pkgs.protoc-gen-go-grpc
              pkgs.protoc-gen-es
              pkgs.nodejs_24
            ];
          };
        }
      );

      checks = forSystems enclaveSystems (
        { pkgs, system, ... }:
        (import ./nix/tests {
          inherit
            pkgs
            system
            self
            previous-release
            ;
        }).checks
        // (import ./nix/tests/database.nix {
          inherit pkgs;
          authblk = self.packages.${system}.authblk;
        }).checks
        // {
          database-enclave = import ./nix/tests/database-enclave.nix {
            inherit pkgs self;
            inherit (import ./nix/tests { inherit pkgs system self previous-release; })
              awsNode
              commonEifEnv
              ;
          };
        }
      );

      # nix build .#database-bench.10, for a 10 GiB database
      legacyPackages = forSystems enclaveSystems (
        { pkgs, system, ... }:
        {
          database-bench =
            (import ./nix/tests/database.nix {
              inherit pkgs;
              authblk = self.packages.${system}.authblk;
            }).benchmarks;
        }
      );

      lib = {
        buildEif = import ./nix/build-eif.nix { inherit self aws-nitro-util; };
        buildDatabaseImage = import ./nix/build-database-image.nix { inherit self; };
      };
    };
}
