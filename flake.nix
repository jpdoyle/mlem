{
  description = "mlem: a no-nonsense ml-kem key exchanger that feeds passwords to scromble";

  inputs = {
    nixpkgs.url      = github:nixos/nixpkgs/nixos-25.11;
    flake-utils.url  = github:numtide/flake-utils;
  };

  outputs = { self, nixpkgs, flake-utils, ... }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs {
          inherit system;
        };

        # same crates.io fetch fix scromble uses (see scromble's flake.nix
        # for why).
        importCargoLock = pkgs.callPackage ./nix/import-cargo-lock.nix { };
      in
      rec {
        devShells.default = pkgs.mkShell {
          buildInputs = with pkgs; [ cargo rustc rustfmt clippy ];

          RUST_BACKTRACE="full";
        };

        packages.default = (pkgs.rustPlatform.buildRustPackage.override {
          inherit importCargoLock;
        }) rec {
          name = "mlem-${version}";
          version = if (self ? rev) then self.rev else "dirty";
          src = self;
          cargoLock = {
            lockFileContents = builtins.readFile ./Cargo.lock;
          };
          meta = {
            description = "A no-nonsense post-quantum key exchanger that feeds passwords to scromble";
            license = pkgs.lib.licenses.agpl3Plus;
            mainProgram = "mlem";
          };
        };
      }
    );
}
