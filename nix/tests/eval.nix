# Evaluates the module with the example configuration, builds the system
# closure, and validates the generated config.yaml with the packaged binary
# (with stand-in credentials and environment).
{ self, pkgs }:

let
  system = self.inputs.nixpkgs.lib.nixosSystem {
    modules = [
      self.nixosModules.default
      ./example.nix
      {
        nixpkgs.hostPlatform = pkgs.stdenv.hostPlatform.system;
        boot.loader.grub.enable = false;
        fileSystems."/" = {
          device = "/dev/null";
          fsType = "ext4";
        };
        system.stateVersion = "26.05";
      }
    ];
  };
  inherit (system.config.environment.etc."bridgerr/config.yaml") source;
  unit = system.config.systemd.units."bridgerr.service".unit;

  # The configuration of the same system with one more module.
  extended = module: (system.extendModules { modules = [ module ]; }).config;
  accepted =
    module:
    (builtins.tryEval (extended module).systemd.services.bridgerr.serviceConfig.EnvironmentFile)
    .success;
  aboutTheStore =
    configFile:
    builtins.any (pkgs.lib.hasInfix "configFile is a Nix path")
      (extended { services.bridgerr = { inherit configFile; }; }).warnings;
in
assert
  (extended { systemd.services.bridgerr.serviceConfig.MemoryMax = "2G"; })
  .systemd.services.bridgerr.serviceConfig.MemoryMax == "2G";
# A Nix path would copy the secrets into the store.
assert accepted {
  services.bridgerr.environmentFile = pkgs.lib.mkForce "/run/secrets/bridgerr.env";
};
assert !accepted { services.bridgerr.environmentFile = pkgs.lib.mkForce ./example.nix; };
assert !accepted { services.bridgerr.environmentFile = pkgs.lib.mkForce "${./example.nix}"; };
assert aboutTheStore ./example.nix;
assert !aboutTheStore "/etc/bridgerr.yaml";
pkgs.runCommand "bridgerr-module-eval"
  {
    nativeBuildInputs = [ system.config.services.bridgerr.package ];
    toplevel = system.config.system.build.toplevel;
  }
  ''
    cat ${source}
    unit=${unit}/bridgerr.service
    cat $unit
    grep -q '^LoadCredential=scim-token:/etc/bridgerr-secrets/scim-token$' $unit
    grep -q '^ExecStartPre=.*bridgerr validate --config /etc/bridgerr/config.yaml --connections$' $unit
    grep -q '^ExecReload=.*/kill -HUP $MAINPID$' $unit
    grep -q '^LoadCredential=demo-signing-key:/etc/bridgerr-secrets/demo-signing-key$' $unit
    grep -q '^DynamicUser=true$' $unit
    grep -q '^MemoryMax=1G$' $unit
    grep -q '^Environment="GOMEMLIMIT=700MiB"$' $unit
    grep -q '^StateDirectory=bridgerr$' $unit
    grep -q '^ReadWritePaths=/var/lib/demoapp$' $unit
    grep -q 'script: /nix/store/.*-accounts-pg.js' ${source}
    grep -q 'script: /nix/store/.*-bridgerr-demo-sqlite.js' ${source}
    grep -q 'path: /var/lib/bridgerr/bridgerr.db' ${source}

    # Validate offline: the generated YAML and both adapters (in the sandbox).
    mkdir creds
    echo not-a-real-secret > creds/oidc-client-secret
    echo test-scim-token-0123456789abcdef0123 > creds/scim-token
    echo not-a-real-signing-key > creds/demo-signing-key
    CREDENTIALS_DIRECTORY=$PWD/creds DEMO_PG_DSN=postgres:///demo \
      bridgerr validate --config ${source} | tee report
    grep -q '^valid' report

    # And without any secrets at hand, as a build-time check would.
    bridgerr validate --config ${source} --skip-secrets | grep -q '^valid'
    touch $out
  ''
