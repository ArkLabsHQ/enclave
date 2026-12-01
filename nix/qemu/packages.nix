{ pkgs }:
{
  testApp = pkgs.buildGoModule {
    pname = "testapp";
    version = "0.1.0";
    src = ../tests/test-app;
    vendorHash = "sha256-8FrG/O0buFies3nVPhnfLnG7mSUi9XjClpcQ7OBPmlg=";
    env.CGO_ENABLED = "0";
  };

  awsmocks = pkgs.buildGoModule {
    pname = "awsmocks";
    version = "0.1.0";
    src = ../tests/awsmocks;
    vendorHash = "sha256-gPgpKvfLuiO4N/+nJ24GHd5Pukk3Yo2dxwPK9XZfEf8=";
    env.CGO_ENABLED = "0";
    meta.mainProgram = "awsmocks";
  };

  ministack = pkgs.python3Packages.buildPythonApplication rec {
    pname = "ministack";
    version = "1.4.16";
    pyproject = true;

    src = pkgs.fetchFromGitHub {
      owner = "ministackorg";
      repo = "ministack";
      tag = "v${version}";
      hash = "sha256-hqvlrhi/JLV3JCDXsQPmsWA+um/q/GsB/zwtFodxxj0=";
    };

    # AWS assigns a multipart object's creation date at initiation, not
    # completion; stock ministack uses the completion time. The e2e replay
    # check also needs versioned GetObject to honor partNumber and return
    # PartsCount for multipart uploads, including those with one part.
    # The retention patch lets a restarted emulator serve objects with their Object Lock headers.
    patches = [
      ../tests/patches/ministack-multipart-initiation-date.patch
      ./patches/ministack-persist-object-retention.patch
    ];

    build-system = with pkgs.python3Packages; [
      setuptools
      wheel
    ];

    dependencies = with pkgs.python3Packages; [
      hypercorn
      pyyaml
      defusedxml
      cryptography
    ];

    doCheck = false;
    pythonImportsCheck = [ "ministack" ];
    meta.mainProgram = "ministack";
  };
}
