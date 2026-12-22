# Nix and NixOS

The flake at the repository root supports `x86_64-linux` and `aarch64-linux`.

| Output | Contents |
| --- | --- |
| `packages.<system>.bridgerr` / `.default` | Static `bridgerr` binary with the Solid web UI embedded. |
| `packages.<system>.bridgerr-web` | Built web UI bundle embedded into the binary. |
| `apps.<system>.default` | Runs `bridgerr` directly (`nix run github:zekurio/bridgerr`). |
| `nixosModules.default` / `.bridgerr` | `services.bridgerr` NixOS module (`nix/module.nix`). |
| `overlays.default` | Adds `pkgs.bridgerr`. |
| `devShells.<system>.default` | Go, gopls, Node.js 24, sqlite3, psql, yq, jq, curl, nixfmt (`CGO_ENABLED=0`). |
| `checks.<system>.*` | The package build with `go test ./...`, the same tests with the docs, the examples and TypeScript present, an evaluation of the module, and a NixOS VM test. |
| `formatter.<system>` | `nixfmt-tree` (`nix fmt`). |

## Binary cache

CI builds and publishes signed outputs for `x86_64-linux` and `aarch64-linux` on every push to `main`. Add the cache to your Nix configuration to skip building from source:

```nix
nix.settings = {
  extra-substituters = [ "https://cache.zekurio.me/zekurio" ];
  extra-trusted-public-keys = [ "zekurio:G+JTWo2guoIkJkulhc/yIuW5iP2HSihgqxYWofoTISg=" ];
};
```

Keep this flake's own `nixpkgs` pin for cache hits. Adding `inputs.bridgerr.inputs.nixpkgs.follows = "nixpkgs";` builds against your nixpkgs instead.

## Build and develop locally

```sh
nix build .#bridgerr        # ./result/bin/bridgerr
./result/bin/bridgerr version

nix develop
cd web && npm ci && npm run build && cd ..
go build ./cmd/bridgerr
go test ./...

nix flake check -L          # package, module eval, and VM test (needs KVM)
nix fmt
```

`nix/web.nix` builds the frontend with `buildNpmPackage`, and `nix/package.nix` copies that output into `internal/webui/dist` before running `buildGoModule`. Two hashes are pinned:

- `vendorHash` in `nix/package.nix`, updated when `go.mod` or `go.sum` changes.
- `npmDeps.hash` in `nix/web.nix`, updated when `web/package-lock.json` changes.

To refresh either hash, set it to `lib.fakeHash`, run `nix build .#bridgerr`, and copy the expected hash from the build error.

## Using the NixOS module

Add the flake to your system inputs and import `bridgerr.nixosModules.default`:

```nix
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    bridgerr.url = "github:zekurio/bridgerr";
  };

  outputs = { nixpkgs, bridgerr, ... }: {
    nixosConfigurations.myhost = nixpkgs.lib.nixosSystem {
      modules = [
        bridgerr.nixosModules.default
        ./configuration.nix
      ];
    };
  };
}
```

`nixosModules.default` defaults `services.bridgerr.package` to this flake's package. If you import `nix/module.nix` directly instead, also apply `overlays.default` or set `services.bridgerr.package`.

### Example configuration

Bridgerr behind Caddy at `https://accounts.example.com`, Pocket ID at `https://id.example.com`, and the Invidious recipe talking to a local PostgreSQL database. Secrets stay outside the Nix store (managed by agenix, sops-nix, or root-owned files) and enter the unit as systemd credentials.

```nix
{ ... }:
{
  services.bridgerr = {
    enable = true;

    settings = {
      server = {
        listen = "127.0.0.1:8080";
        base_url = "https://accounts.example.com";
      };
      oidc = {
        name = "Pocket ID";
        issuer = "https://id.example.com";
        client_id = "00000000-0000-0000-0000-000000000000";
        client_secret.credential = "oidc-client-secret";
      };
      scim = {
        enabled = true;
        token.credential = "scim-token";
      };
      admin_groups = [ "bridgerr_admins" "bridgerr admins" ];
      connections.invidious_db = {
        type = "postgres";
        dsn.credential = "invidious-dsn";
        max_conns = 2;
      };
    };

    services.invidious = {
      name = "Invidious";
      description = "Ad-free YouTube front-end";
      url = "https://invidious.example.com";
      script = ../examples/invidious/invidious.js;
      connections.db = "invidious_db";
      access.groups = [ "invidious" "Invidious" ];
      provision = "manual";
      on_revoke = "suspend";
      settings.api_token = "session";
    };

    credentials = {
      oidc-client-secret = "/run/secrets/bridgerr/oidc-client-secret";
      scim-token = "/run/secrets/bridgerr/scim-token";
      invidious-dsn = "/run/secrets/bridgerr/invidious-dsn";
    };
  };

  systemd.services.bridgerr = {
    after = [ "postgresql.target" ];
    wants = [ "postgresql.target" ];
  };

  services.caddy.virtualHosts."accounts.example.com".extraConfig = ''
    reverse_proxy 127.0.0.1:8080
  '';
}
```

When connecting to local PostgreSQL over a Unix socket with peer authentication, the database role must match the service's system user (`bridgerr` with the default `DynamicUser = true`, or whatever you set in `services.bridgerr.user`).

### How secrets flow

The generated `config.yaml` lives in the Nix store and is symlinked to `/etc/bridgerr/config.yaml`. Keep literal secrets out of it by using references:

| In `settings` or `services` | Resolved from | Module option |
| --- | --- | --- |
| `{ credential = "name"; }` | `$CREDENTIALS_DIRECTORY/name` | `credentials.name = "/path";` (`LoadCredential=`) |
| `{ env = "NAME"; }` | Service environment | `environmentFile = "/path";` (`EnvironmentFile=`) |
| `{ file = "/path"; }` | File read by the service user | Grant read access (for example via `supplementaryGroups`) |

`credential` is the cleanest option because systemd reads root-owned secret files and passes them into a private directory for the service, including during `ExecStartPre` validation.

The module fails evaluation if any `{ credential = "..."; }` reference is missing from `credentials` or if SCIM is enabled without a token. It warns if any secret field contains a plain string or `{ value = "..."; }`, because that would copy the secret into the world-readable Nix store.

### Adapter scripts and signing keys

Each entry under `services.bridgerr.services.<id>` merges into `settings.services.<id>`. Supply the script using one of:

- `script = ./adapters/app.js;` (Nix path or derivation copied into the store)
- `scriptText = '' ... '';` (inline JS written to the store)
- `script = "/srv/bridgerr/app.js";` (absolute host path used as-is)
- neither (bridgerr looks for `<id>.js` in `scripts_dir`, default `/etc/bridgerr/scripts`)

Put non-secret per-service options under `settings`, and put signing secrets under `keys`:

```nix
services.bridgerr.services.invidious = {
  settings.api_token = "signed";
  keys.hmac.credential = "invidious-hmac-key";
};
```

### Unit hardening and app access

The systemd unit runs `bridgerr validate --config /etc/bridgerr/config.yaml` as `ExecStartPre=`, so broken configs or scripts fail startup cleanly with output in `journalctl -u bridgerr`. Set `validateConnections = true;` to pass `--connections` there as well.

`systemctl reload bridgerr` reads the adapter scripts again without signing anybody out. That helps with scripts you keep outside the Nix store. A script that does not load is reported in the log, and the version that was running stays in use.

By default the unit uses `DynamicUser = true`, `StateDirectory = "bridgerr"` (database at `/var/lib/bridgerr/bridgerr.db`), `ProtectSystem = "strict"`, `ProtectHome = true`, and `RestrictAddressFamilies = [ "AF_UNIX" "AF_INET" "AF_INET6" ]`.

The unit may use 1 GiB of memory (`MemoryMax`), and `GOMEMLIMIT` makes bridgerr clean up before it gets there. That is enough for eight hooks at the default `runtime.memory_limit` next to the largest password hash. If you raise that setting, raise both:

```nix
systemd.services.bridgerr = {
  serviceConfig.MemoryMax = "4G";
  environment.GOMEMLIMIT = "3500MiB";
};
```

`MemoryDenyWriteExecute` is intentionally `false`. QuickJS runs on wazero's optimizing WebAssembly compiler, which emits executable code at runtime. Enabling `MemoryDenyWriteExecute` breaks every adapter load with `permission denied`.

Granting access to local app resources:

- **PostgreSQL Unix socket**: works out of the box if `/run/postgresql` is accessible; otherwise add the socket's group to `supplementaryGroups`.
- **App SQLite file**: add the app's group to `supplementaryGroups` and its parent directory to `readWritePaths` (SQLite needs directory write access for WAL and journal files).
- **Fixed system user**: set `services.bridgerr.user` (setting `"bridgerr"` creates the user automatically; any other name must already exist) and optionally `group`.

Additional module options: `logLevel`, `logFormat`, `openFirewall`, `environmentFile`, and `configFile` (replaces generated `settings` with your own YAML file). Give the last two as strings. A Nix path would copy the file into the world-readable store, so `environmentFile` refuses one and `configFile` warns.
