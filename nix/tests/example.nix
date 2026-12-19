# A realistic configuration shared by the eval check and the VM test: Pocket
# ID as the identity provider, one Postgres-backed and one SQLite-backed
# service, secrets via LoadCredential and the environment.
{ config, pkgs, ... }:
{
  services.bridgerr = {
    enable = true;
    settings = {
      server = {
        listen = "[::]:8080";
        base_url = "https://accounts.example.com";
      };
      oidc = {
        issuer = "https://id.example.com";
        client_id = "bridgerr";
        client_secret.credential = "oidc-client-secret";
        name = "Pocket ID";
      };
      scim = {
        enabled = true;
        token.credential = "scim-token";
      };
      admin_groups = [ "admins" ];
      runtime.timeout = "15s";
      connections = {
        demo_pg = {
          type = "postgres";
          # Peer authentication over the unix socket as the dynamic user
          # "bridgerr"; a password-based DSN would be { credential = …; }.
          dsn.env = "DEMO_PG_DSN";
        };
        demo_sqlite = {
          type = "sqlite";
          path = "/var/lib/demoapp/app.db";
        };
      };
    };
    services = {
      demo-pg = {
        name = "Demo (Postgres)";
        url = "https://pg.example.com";
        script = ./adapters/accounts-pg.js;
        connections.db = "demo_pg";
        access.groups = [ "users" ];
        provision = "manual";
        on_revoke = "suspend";
      };
      demo-sqlite = {
        name = "Demo (SQLite)";
        scriptText = builtins.readFile ./adapters/accounts-sqlite.js;
        connections.db = "demo_sqlite";
        settings.greeting = "hello";
        keys.signing.credential = "demo-signing-key";
      };
    };
    credentials = {
      oidc-client-secret = "/etc/bridgerr-secrets/oidc-client-secret";
      scim-token = "/etc/bridgerr-secrets/scim-token";
      demo-signing-key = "/etc/bridgerr-secrets/demo-signing-key";
    };
    environmentFile = "/etc/bridgerr-secrets/env";
    supplementaryGroups = [ "demoapp" ];
    readWritePaths = [ "/var/lib/demoapp" ];
    validateConnections = true;
    openFirewall = true;
  };

  systemd.services.bridgerr = {
    after = [
      "postgresql.target"
      "demoapp-setup.service"
    ];
    requires = [
      "postgresql.target"
      "demoapp-setup.service"
    ];
  };

  # Test secrets. In a real deployment these come from agenix/sops-nix and
  # never from the Nix store.
  environment.etc = {
    "bridgerr-secrets/oidc-client-secret" = {
      text = "not-a-real-secret";
      mode = "0400";
    };
    "bridgerr-secrets/scim-token" = {
      text = "test-scim-token-0123456789abcdef0123";
      mode = "0400";
    };
    "bridgerr-secrets/demo-signing-key" = {
      text = "not-a-real-signing-key";
      mode = "0400";
    };
    "bridgerr-secrets/env" = {
      text = "DEMO_PG_DSN=postgres:///demo?host=/run/postgresql&user=bridgerr";
      mode = "0400";
    };
  };

  # The Postgres-backed app.
  services.postgresql = {
    enable = true;
    ensureDatabases = [ "demo" ];
    ensureUsers = [ { name = "bridgerr"; } ];
  };

  # The SQLite-backed app: its database belongs to another user; bridgerr
  # gets in through the demoapp group and readWritePaths.
  users.users.demoapp = {
    isSystemUser = true;
    group = "demoapp";
  };
  users.groups.demoapp = { };

  systemd.services.demoapp-setup = {
    after = [ "postgresql.target" ];
    requires = [ "postgresql.target" ];
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
    };
    path = [
      pkgs.sqlite
      config.services.postgresql.package
    ];
    script = ''
      install -d -m 0770 -o demoapp -g demoapp /var/lib/demoapp
      if [ ! -e /var/lib/demoapp/app.db ]; then
        sqlite3 /var/lib/demoapp/app.db \
          'CREATE TABLE accounts (name TEXT PRIMARY KEY, email TEXT, password TEXT, disabled INTEGER NOT NULL DEFAULT 0);'
        chown demoapp:demoapp /var/lib/demoapp/app.db
        chmod 0660 /var/lib/demoapp/app.db
      fi
      ${pkgs.util-linux}/bin/runuser -u postgres -- psql -v ON_ERROR_STOP=1 -d demo <<'SQL'
      CREATE TABLE IF NOT EXISTS accounts (name text PRIMARY KEY, email text, disabled boolean NOT NULL DEFAULT false);
      GRANT SELECT, INSERT, UPDATE, DELETE ON accounts TO bridgerr;
      SQL
    '';
  };
}
