{
  description = "Nox — a capability-mediated runtime for autonomous agents";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = f:
        nixpkgs.lib.genAttrs systems (system:
          f {
            inherit system;
            pkgs = nixpkgs.legacyPackages.${system};
          });

      # This repository does not vendor its dependencies, so the build cannot run
      # `--offline`: a Nix build has no network. `cargoLock` is the answer — it
      # turns every crate in Cargo.lock into a fixed-output derivation fetched
      # before the sandbox starts, so the sandboxed build itself needs no network
      # and the lock file stays the single source of truth.
      noxPackage = pkgs:
        pkgs.rustPlatform.buildRustPackage {
          pname = "nox";
          version = "0.1.0";
          src = self;
          cargoLock.lockFile = ./Cargo.lock;

          nativeBuildInputs = [ pkgs.pkg-config ];

          # proot-backed Nix cannot `cp -p` the flake source, which is what the
          # default unpackPhase does. Copy without preserving permissions and
          # make the tree writable. Harmless on a normal Nix install.
          unpackPhase = ''
            runHook preUnpack
            mkdir -p source
            cp -r "$src"/. source/
            chmod -R u+w source
            runHook postUnpack
          '';
          sourceRoot = "source";

          doCheck = true;

          # Debug info is what exhausted the runner's disk: the test binaries link
          # dozens of rlibs each and a debug build of this workspace is hundreds
          # of megabytes. The check is that the code builds and the tests pass,
          # not that the artifacts are debuggable.
          CARGO_PROFILE_DEV_DEBUG = "0";
          CARGO_PROFILE_DEV_INCREMENTAL = "false";
          CARGO_PROFILE_TEST_DEBUG = "0";

          meta = {
            description = "Capability-mediated runtime for autonomous agents";
            license = pkgs.lib.licenses.asl20;
          };
        };
    in
    {
      packages = forAllSystems ({ pkgs, ... }: {
        default = noxPackage pkgs;
      });

      devShells = forAllSystems ({ pkgs, ... }: {
        default = pkgs.mkShell {
          packages = [
            pkgs.rustc
            pkgs.cargo
            pkgs.clippy
            pkgs.rustfmt
            pkgs.pkg-config
            pkgs.gcc
          ];
        };
      });

      checks = forAllSystems ({ pkgs, system, ... }: {
        workspace = self.packages.${system}.default;
      });
    };
}
