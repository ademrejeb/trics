{
  description = "TRICS — unified engineering intelligence CLI";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" "x86_64-darwin" "aarch64-darwin" ];
      forAll = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in {
      packages = forAll (pkgs: {
        default = pkgs.rustPlatform.buildRustPackage {
          pname = "trics";
          version = "0.1.0";
          src = nixpkgs.lib.cleanSource ./.;
          cargoLock.lockFile = ./Cargo.lock;
          cargoBuildFlags = [ "-p" "trics-cli" ];
          nativeBuildInputs = [ pkgs.pkg-config ];
          doCheck = false;
          installPhase = ''
            runHook preInstall
            install -Dm755 target/release/trics $out/bin/trics
            runHook postInstall
          '';
          meta = with pkgs.lib; {
            description = "Local engineering intelligence: Atlas, Lens and Guard";
            homepage = "https://github.com/ademrejeb/trics";
            license = licenses.mit;
            mainProgram = "trics";
            platforms = platforms.unix;
          };
        };
      });
      devShells = forAll (pkgs: {
        default = pkgs.mkShell {
          packages = with pkgs; [ rustc cargo rustfmt clippy pkg-config ];
        };
      });
      formatter = forAll (pkgs: pkgs.nixpkgs-fmt);
    };
}
