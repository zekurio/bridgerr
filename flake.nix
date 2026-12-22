{
  description = "bridgerr: OIDC account portal and SCIM provisioning bridge for apps that support neither";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      inherit (nixpkgs) lib;
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = f: lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});

      # No tags yet: derive a version from the flake's revision.
      version = "0.0.0-${self.shortRev or self.dirtyShortRev or "dirty"}";
    in
    {
      overlays.default = final: _prev: {
        bridgerr = final.callPackage ./nix/package.nix { inherit version; };
      };

      packages = forAllSystems (
        pkgs:
        let
          bridgerr = pkgs.callPackage ./nix/package.nix { inherit version; };
        in
        {
          inherit bridgerr;
          bridgerr-web = bridgerr.web;
          default = bridgerr;
        }
      );

      apps = forAllSystems (
        pkgs:
        let
          bridgerr = self.packages.${pkgs.stdenv.hostPlatform.system}.bridgerr;
        in
        {
          default = {
            type = "app";
            program = lib.getExe bridgerr;
            meta.description = bridgerr.meta.description;
          };
        }
      );

      # The module itself (nix/module.nix) uses pkgs.bridgerr; this wrapper
      # defaults it to this flake's package instead of adding an overlay, so it
      # also works with a read-only `nixpkgs.pkgs`.
      nixosModules.default = {
        key = "bridgerr:nixosModules.default";
        imports = [
          ./nix/module.nix
          (
            { lib, pkgs, ... }:
            {
              services.bridgerr.package = lib.mkDefault self.packages.${pkgs.stdenv.hostPlatform.system}.bridgerr;
            }
          )
        ];
      };
      nixosModules.bridgerr = self.nixosModules.default;

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = with pkgs; [
            go
            gopls
            gotools
            go-tools # staticcheck
            delve
            nodejs_24
            # Only the CLIs (sqlite3, psql, pg_ctl, …), not the dev outputs.
            (lib.getBin sqlite)
            (lib.getBin postgresql)
            yq-go
            jq
            curl
            nixfmt
          ];
          env.CGO_ENABLED = "0";
        };
      });

      formatter = forAllSystems (pkgs: pkgs.nixfmt-tree);

      checks = forAllSystems (
        pkgs:
        {
          package = self.packages.${pkgs.stdenv.hostPlatform.system}.bridgerr;
          module-eval = import ./nix/tests/eval.nix { inherit self pkgs; };
          adapters = pkgs.callPackage ./nix/tests/adapters.nix {
            inherit (self.packages.${pkgs.stdenv.hostPlatform.system}) bridgerr;
          };
        }
        // lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          vm = import ./nix/tests/vm.nix { inherit self pkgs; };
        }
      );
    };
}
