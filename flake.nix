{
  description = "Nox — next generation of Linux system runtime";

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
      noxPackage = pkgs:
        pkgs.stdenv.mkDerivation {
          pname = "nox";
          version = "0.1.0";
          src = self;
          nativeBuildInputs = [ pkgs.cargo pkgs.rustc pkgs.pkg-config ];
          CARGO_NET_OFFLINE = "true";
          # proot-backed Nix cannot cp -p the flake source directory.
          unpackPhase = ''
            runHook preUnpack
            mkdir -p source
            cp -r "$src"/. source/
            chmod -R u+w source
            runHook postUnpack
          '';
          sourceRoot = "source";
          # Debug profile on purpose: with proot the optimising backend of
          # rustc segfaults while compiling cedar-policy-core (T44). The check
          # is about the workspace building and testing, not about codegen
          # quality; release builds happen in the dev shell.
          buildPhase = ''
            runHook preBuild
            cargo test --workspace --offline
            cargo build --workspace --offline
            runHook postBuild
          '';
          installPhase = ''
            runHook preInstall
            mkdir -p "$out/bin"
            for bin in agentd safetyd memoryd modeld toolbroker packaged; do
              cp "target/debug/$bin" "$out/bin/$bin"
            done
            runHook postInstall
          '';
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
