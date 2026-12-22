{
  config,
  lib,
  pkgs,
  ...
}:

let
  inherit (lib)
    mkOption
    mkEnableOption
    mkPackageOption
    mkIf
    types
    literalExpression
    ;

  cfg = config.services.bridgerr;
  yaml = pkgs.formats.yaml { };

  configPath = "/etc/bridgerr/config.yaml";
  stateDir = "/var/lib/bridgerr";

  # A secret in bridgerr's YAML: a literal string (discouraged: it ends up in
  # the world-readable Nix store) or { file | env | credential | value = … }.
  secretType = types.nullOr (
    types.either types.str (
      types.addCheck (types.attrsOf types.str) (
        s:
        builtins.length (builtins.attrNames s) == 1
        && builtins.elem (builtins.head (builtins.attrNames s)) [
          "file"
          "env"
          "credential"
          "value"
        ]
      )
      // {
        description = "secret reference ({ file | env | credential | value = \"…\"; })";
      }
    )
  );

  # A file that systemd reads on the machine. As a Nix path it would be copied
  # into the world-readable store together with its secrets.
  runtimeFileType =
    types.addCheck types.str (s: lib.hasPrefix "/" s && !lib.hasPrefix "${builtins.storeDir}/" s)
    // {
      description = "absolute path outside the Nix store, as a string";
    };

  # Drop nulls so unset typed options fall back to bridgerr's own defaults.
  filterNulls =
    v:
    if builtins.isAttrs v && !(lib.isDerivation v) then
      lib.mapAttrs (_: filterNulls) (lib.filterAttrs (_: x: x != null) v)
    else if builtins.isList v then
      map filterNulls v
    else
      v;

  scriptFor =
    id: svc:
    if svc.scriptText != null then
      "${pkgs.writeText "bridgerr-${id}.js" svc.scriptText}"
    else if svc.script != null then
      # A Nix path is copied into the store; a string path is used as is.
      "${svc.script}"
    else
      null;

  renderService =
    id: svc:
    filterNulls (
      builtins.removeAttrs svc [
        "script"
        "scriptText"
      ]
      // {
        script = scriptFor id svc;
      }
    );

  settingsFile = yaml.generate "bridgerr-config.yaml" (filterNulls cfg.settings);
  configFile = if cfg.configFile != null then cfg.configFile else settingsFile;

  # Every `{ credential = "name"; }` in the settings.
  collectCredentials =
    v:
    if builtins.isAttrs v && !(lib.isDerivation v) then
      (lib.optional (
        builtins.attrNames v == [ "credential" ] && builtins.isString v.credential
      ) v.credential)
      ++ lib.concatMap collectCredentials (builtins.attrValues v)
    else if builtins.isList v then
      lib.concatMap collectCredentials v
    else
      [ ];
  usedCredentials = lib.unique (collectCredentials cfg.settings);
  missingCredentials = builtins.filter (c: !(cfg.credentials ? ${c})) usedCredentials;

  # Secret fields that hold a plain string end up in the Nix store.
  inlineSecrets =
    let
      s = cfg.settings;
      isInline = v: builtins.isString v || (builtins.isAttrs v && v ? value);
      # The names `bridgerr validate` looks for: a user name in a header or a
      # login is no secret.
      isCredential =
        name: builtins.match ".*(authorization|cookie|key|token|secret|pass).*" (lib.toLower name) != null;
      loginSecrets =
        path: v:
        lib.concatLists (
          lib.mapAttrsToList (
            name: field:
            if builtins.isAttrs field && builtins.attrNames field == [ "value" ] then
              [ "${path}.${name}" ]
            else if builtins.isAttrs field then
              loginSecrets "${path}.${name}" field
            else
              lib.optional (builtins.isString field && isCredential name) "${path}.${name}"
          ) v
        );
      conns = s.connections or { };
      connSecrets = lib.concatLists (
        lib.mapAttrsToList (
          name: c:
          lib.optional (isInline (c.dsn or null)) "connections.${name}.dsn"
          ++ lib.optional (isInline (c.bearer_token or null)) "connections.${name}.bearer_token"
          ++ lib.optional (isInline (c.basic_auth.password or null)) "connections.${name}.basic_auth.password"
          ++ lib.mapAttrsToList (h: _: "connections.${name}.headers.${h}") (
            lib.filterAttrs (h: v: isCredential h && isInline v) (c.headers or { })
          )
          ++ loginSecrets "connections.${name}.login.json" (c.login.json or { })
          ++ loginSecrets "connections.${name}.login.form" (c.login.form or { })
        ) (lib.filterAttrs (_: builtins.isAttrs) conns)
      );
      keySecrets = lib.concatLists (
        lib.mapAttrsToList (
          id: svc:
          lib.mapAttrsToList (k: _: "services.${id}.keys.${k}") (
            lib.filterAttrs (_: isInline) (svc.keys or { })
          )
        ) (lib.filterAttrs (_: builtins.isAttrs) (s.services or { }))
      );
    in
    lib.optional (isInline s.oidc.client_secret) "oidc.client_secret"
    ++ lib.optional (isInline s.scim.token) "scim.token"
    ++ connSecrets
    ++ keySecrets;

  listenPort =
    let
      parts = lib.splitString ":" cfg.settings.server.listen;
    in
    lib.toInt (lib.last parts);

  serviceModule =
    { name, ... }:
    {
      freeformType = yaml.type;
      options = {
        name = mkOption {
          type = types.nullOr types.str;
          default = null;
          description = "Display name in the portal (defaults to the id).";
        };
        description = mkOption {
          type = types.nullOr types.str;
          default = null;
          description = "Short description shown on the service card.";
        };
        url = mkOption {
          type = types.nullOr types.str;
          default = null;
          description = "Where users open the app.";
        };
        script = mkOption {
          type = types.nullOr types.path;
          default = null;
          example = literalExpression "./adapters/${name}.js";
          description = ''
            The adapter script: a Nix path or derivation (copied into the
            store), or an absolute path on the host. Rendered as an absolute
            path into `script:`. Mutually exclusive with
            {option}`scriptText`. With neither, bridgerr looks for
            `${name}.js` in `scripts_dir`.
          '';
        };
        scriptText = mkOption {
          type = types.nullOr types.lines;
          default = null;
          description = "The adapter script inline; written to the Nix store.";
        };
        connections = mkOption {
          type = types.nullOr (types.either (types.listOf types.str) (types.attrsOf types.str));
          default = null;
          example = literalExpression ''{ db = "invidious_db"; }'';
          description = ''
            Connections the script may use: a list of connection names, or an
            attrset alias → connection name (`ctx.conn.<alias>`).
          '';
        };
        access.groups = mkOption {
          type = types.listOf types.str;
          default = [ ];
          description = "Groups allowed to use the service; empty means every active user.";
        };
        provision = mkOption {
          type = types.nullOr (
            types.enum [
              "manual"
              "auto"
            ]
          );
          default = null;
          description = "`manual`: users register themselves; `auto`: accounts are created for everyone with access.";
        };
        on_revoke = mkOption {
          type = types.nullOr (
            types.enum [
              "suspend"
              "delete"
              "ignore"
            ]
          );
          default = null;
          description = "What happens to the app account when a user loses access.";
        };
        delete_after = mkOption {
          type = types.nullOr (types.either types.ints.unsigned types.str);
          default = null;
          example = "30d";
          description = ''
            With `on_revoke = "delete"`: how long the account is only suspended
            before it is deleted. bridgerr's default is `7d`; `0` deletes at once.
          '';
        };
        settings = mkOption {
          type = yaml.type;
          default = { };
          description = "Non-secret, service-specific settings; the script reads them as `ctx.settings`.";
        };
        keys = mkOption {
          type = types.attrsOf secretType;
          default = { };
          example = {
            hmac.credential = "invidious-hmac-key";
          };
          description = ''
            Signing keys the script may use but never read: `ctx.keys.<name>`
            is a handle that `ctx.crypto.hmacSha256` accepts as the key.
            Secret references like everywhere else.
          '';
        };
      };
    };
in
{
  options.services.bridgerr = {
    enable = mkEnableOption "bridgerr, an OIDC account portal and SCIM provisioning bridge";

    package = mkPackageOption pkgs "bridgerr" { };

    settings = mkOption {
      default = { };
      description = ''
        bridgerr's `config.yaml`, as Nix. Any key bridgerr understands may be
        set; the common ones are typed below. The file is installed as
        `${configPath}`, so relative paths in it (`scripts/`, `services.d/`)
        resolve under `/etc/bridgerr`.

        Secrets are references, never values:
        `{ credential = "name"; }` (see {option}`services.bridgerr.credentials`),
        `{ file = "/run/secrets/x"; }` or `{ env = "NAME"; }` (see
        {option}`services.bridgerr.environmentFile`).
      '';
      type = types.submodule {
        freeformType = yaml.type;
        options = {
          server = {
            listen = mkOption {
              type = types.str;
              default = "127.0.0.1:8080";
              description = "Address to listen on, `host:port`.";
            };
            base_url = mkOption {
              type = types.nullOr types.str;
              default = null;
              example = "https://accounts.example.com";
              description = "The externally visible origin (required, no path).";
            };
          };
          database.path = mkOption {
            type = types.str;
            default = "${stateDir}/bridgerr.db";
            description = "bridgerr's own SQLite database; keep it inside the state directory.";
          };
          oidc = {
            issuer = mkOption {
              type = types.nullOr types.str;
              default = null;
              example = "https://id.example.com";
              description = "OIDC issuer URL (required).";
            };
            client_id = mkOption {
              type = types.nullOr types.str;
              default = null;
              description = "OIDC client id (required).";
            };
            client_secret = mkOption {
              type = secretType;
              default = null;
              example = {
                credential = "oidc-client-secret";
              };
              description = "OIDC client secret reference.";
            };
            name = mkOption {
              type = types.nullOr types.str;
              default = null;
              example = "Pocket ID";
              description = "How the identity provider is called in the UI.";
            };
          };
          scim = {
            enabled = mkOption {
              type = types.bool;
              default = false;
              description = "Accept SCIM pushes from the identity provider at `/scim/v2`.";
            };
            token = mkOption {
              type = secretType;
              default = null;
              example = {
                credential = "scim-token";
              };
              description = "Bearer token the identity provider must send (required with SCIM).";
            };
          };
          admin_groups = mkOption {
            type = types.listOf types.str;
            default = [ ];
            description = "Groups whose members may open the admin panel.";
          };
          groups_source = mkOption {
            type = types.nullOr (
              types.enum [
                "auto"
                "oidc"
                "scim"
              ]
            );
            default = null;
            description = "Where group memberships come from (bridgerr's default: `auto`).";
          };
          connections = mkOption {
            type = types.attrsOf yaml.type;
            default = { };
            example = literalExpression ''
              {
                invidious_db = {
                  type = "postgres";
                  dsn.credential = "invidious-dsn";
                };
              }
            '';
            description = "Named connections (`postgres`, `sqlite`, `http`) scripts may use.";
          };
        };
      };
    };

    services = mkOption {
      type = types.attrsOf (types.submodule serviceModule);
      default = { };
      example = literalExpression ''
        {
          invidious = {
            name = "Invidious";
            url = "https://yt.example.com";
            script = ./adapters/invidious.js;
            connections.db = "invidious_db";
            access.groups = [ "media" ];
          };
        }
      '';
      description = ''
        Services, rendered into `services:` of the config. Unlike plain
        `settings.services`, the adapter can be given as a Nix path,
        derivation or inline text, which ends up as an absolute store path
        in `script:`. Other keys are passed through as they are.
      '';
    };

    configFile = mkOption {
      type = types.nullOr types.path;
      default = null;
      description = ''
        Use this config file instead of generating one from
        {option}`settings` and {option}`services`. Give the path as a string.
        A Nix path is copied into the world-readable store, secrets included.
      '';
    };

    credentials = mkOption {
      type = types.attrsOf types.str;
      default = { };
      example = {
        oidc-client-secret = "/run/secrets/bridgerr/oidc-client-secret";
        scim-token = "/run/secrets/bridgerr/scim-token";
      };
      description = ''
        systemd credentials, name → absolute path of a file readable by
        root (`LoadCredential=`). Reference them in the settings as
        `{ credential = "name"; }`. The files are not copied into the store.
      '';
    };

    environmentFile = mkOption {
      type = types.nullOr runtimeFileType;
      default = null;
      example = "/run/secrets/bridgerr.env";
      description = ''
        File with `NAME=value` lines loaded into the service environment
        (`EnvironmentFile=`), for secrets referenced as `{ env = "NAME"; }`.
        A string: a Nix path would put the secrets into the store.
      '';
    };

    user = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = ''
        Static user to run as. `null` (the default) uses systemd's
        `DynamicUser=`. Set it when bridgerr must own or be granted access to
        other apps' files by name; the user `bridgerr` is created
        automatically, any other must exist.
      '';
    };

    group = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Primary group for a static {option}`user` (defaults to the user's name).";
    };

    supplementaryGroups = mkOption {
      type = types.listOf types.str;
      default = [ ];
      example = [ "invidious" ];
      description = ''
        Extra groups, e.g. to read another app's SQLite database or reach a
        unix socket that is not world-accessible. Works with
        `DynamicUser=` too.
      '';
    };

    readWritePaths = mkOption {
      type = types.listOf types.str;
      default = [ ];
      example = [ "/var/lib/someapp" ];
      description = ''
        Paths outside the state directory bridgerr must write to, such as
        the directory of another app's SQLite database (SQLite writes
        journal/WAL files next to it). `ProtectSystem=strict` makes
        everything else read-only. Other overrides go into
        `systemd.services.bridgerr.serviceConfig`.
      '';
    };

    logLevel = mkOption {
      type = types.enum [
        "debug"
        "info"
        "warn"
        "error"
      ];
      default = "info";
      description = "Log level.";
    };

    logFormat = mkOption {
      type = types.enum [
        "text"
        "json"
      ];
      default = "text";
      description = "Log format.";
    };

    validateConnections = mkOption {
      type = types.bool;
      default = false;
      description = ''
        Also connect to every configured database / API in the pre-start
        validation. Off by default so an app that is down does not keep
        bridgerr from starting.
      '';
    };

    openFirewall = mkOption {
      type = types.bool;
      default = false;
      description = "Open the port of {option}`settings.server.listen` in the firewall.";
    };
  };

  config = mkIf cfg.enable {
    services.bridgerr.settings.services = lib.mkIf (cfg.services != { }) (
      lib.mapAttrs renderService cfg.services
    );

    assertions = [
      {
        assertion = cfg.configFile != null || cfg.settings.server.base_url != null;
        message = "services.bridgerr.settings.server.base_url must be set.";
      }
      {
        assertion =
          cfg.configFile != null || (cfg.settings.oidc.issuer != null && cfg.settings.oidc.client_id != null);
        message = "services.bridgerr.settings.oidc.issuer and .client_id must be set.";
      }
      {
        assertion = cfg.configFile != null || !cfg.settings.scim.enabled || cfg.settings.scim.token != null;
        message = "services.bridgerr.settings.scim.enabled is true but scim.token is not set (use e.g. { credential = \"scim-token\"; }).";
      }
      {
        assertion = cfg.configFile != null || missingCredentials == [ ];
        message = "services.bridgerr: the settings reference credentials that are not in services.bridgerr.credentials: ${lib.concatStringsSep ", " missingCredentials}";
      }
      {
        assertion = builtins.all (lib.hasPrefix "/") (builtins.attrValues cfg.credentials);
        message = "services.bridgerr.credentials must map to absolute paths.";
      }
      {
        assertion = cfg.user != null || cfg.group == null;
        message = "services.bridgerr.group needs services.bridgerr.user (with DynamicUser the group is dynamic too).";
      }
    ]
    ++ lib.mapAttrsToList (id: svc: {
      assertion = svc.script == null || svc.scriptText == null;
      message = "services.bridgerr.services.${id}: set either script or scriptText, not both.";
    }) cfg.services;

    warnings =
      lib.optional (builtins.isPath cfg.configFile) ''
        services.bridgerr.configFile is a Nix path, so the file is copied into the
        world-readable Nix store. If it has secrets in it, give its path on the
        machine as a string: configFile = "/etc/…/config.yaml". If it has none, put
        the path in a string, "''${./config.yaml}", to turn this warning off.
      ''
      ++ lib.optional (cfg.configFile == null && inlineSecrets != [ ]) ''
        services.bridgerr: inline secrets in ${lib.concatStringsSep ", " inlineSecrets}; they end
        up world-readable in the Nix store. Use { credential = "…"; } with
        services.bridgerr.credentials, or { file = "…"; } / { env = "…"; }.
      '';

    environment.etc."bridgerr/config.yaml".source = configFile;
    environment.systemPackages = [ cfg.package ];

    networking.firewall.allowedTCPPorts = lib.optional cfg.openFirewall listenPort;

    users.users = mkIf (cfg.user == "bridgerr") {
      bridgerr = {
        isSystemUser = true;
        group = if cfg.group != null then cfg.group else "bridgerr";
        home = stateDir;
      };
    };
    users.groups = mkIf (cfg.user == "bridgerr" && (cfg.group == null || cfg.group == "bridgerr")) {
      bridgerr = { };
    };

    systemd.services.bridgerr = {
      description = "bridgerr account portal and SCIM bridge";
      wantedBy = [ "multi-user.target" ];
      wants = [
        "network-online.target"
        "time-sync.target"
      ];
      # delete_after counts from a stored time, so a wrong clock deletes too early.
      after = [
        "network-online.target"
        "time-sync.target"
      ];
      restartTriggers = [ configFile ];
      # Restart on failure, but give up on a config that keeps failing
      # validation instead of looping forever.
      startLimitIntervalSec = 300;
      startLimitBurst = 5;

      environment = {
        BRIDGERR_CONFIG = configPath;
        # Collect garbage before MemoryMax= is reached instead of dying at it.
        GOMEMLIMIT = lib.mkDefault "700MiB";
      };

      serviceConfig = {
        Type = "simple";
        ExecStartPre = "${lib.getExe cfg.package} validate --config ${configPath}${lib.optionalString cfg.validateConnections " --connections"}";
        ExecStart = "${lib.getExe cfg.package} serve --config ${configPath} --log-level ${cfg.logLevel} --log-format ${cfg.logFormat}";
        # Reads the adapter scripts again; changed YAML needs a restart.
        ExecReload = "${lib.getExe' pkgs.coreutils "kill"} -HUP $MAINPID";
        Restart = "on-failure";
        RestartSec = "5s";
        TimeoutStopSec = "30s";
        # Running out of memory must not take the machine along. Eight hooks
        # that fill the default runtime.memory_limit next to the largest
        # password hash peak at 800 MiB. Raise this and GOMEMLIMIT together
        # with that setting.
        MemoryMax = lib.mkDefault "1G";

        StateDirectory = "bridgerr";
        StateDirectoryMode = "0700";
        WorkingDirectory = stateDir;
        UMask = "0077";

        LoadCredential = lib.mapAttrsToList (name: path: "${name}:${path}") cfg.credentials;
        EnvironmentFile = lib.optional (cfg.environmentFile != null) cfg.environmentFile;

        DynamicUser = cfg.user == null;
        User = mkIf (cfg.user != null) cfg.user;
        Group = mkIf (cfg.user != null) (if cfg.group != null then cfg.group else cfg.user);
        SupplementaryGroups = cfg.supplementaryGroups;
        ReadWritePaths = cfg.readWritePaths;

        # Hardening. bridgerr needs the network, its state directory and
        # whatever readWritePaths grants; nothing else.
        CapabilityBoundingSet = if listenPort < 1024 then [ "CAP_NET_BIND_SERVICE" ] else [ "" ];
        AmbientCapabilities = lib.optional (listenPort < 1024) "CAP_NET_BIND_SERVICE";
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        PrivateDevices = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectKernelLogs = true;
        ProtectControlGroups = true;
        ProtectClock = true;
        ProtectHostname = true;
        ProtectProc = "invisible";
        ProcSubset = "pid";
        RestrictAddressFamilies = [
          "AF_UNIX"
          "AF_INET"
          "AF_INET6"
        ];
        RestrictNamespaces = true;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        RemoveIPC = true;
        LockPersonality = true;
        SystemCallArchitectures = "native";
        SystemCallFilter = [
          "@system-service"
          "~@privileged"
        ];
        SystemCallErrorNumber = "EPERM";
        # The adapter sandbox runs QuickJS compiled to WebAssembly on
        # wazero, whose compiler maps the generated machine code executable
        # (mprotect PROT_EXEC). MemoryDenyWriteExecute=true forbids that and
        # every service would fail to load its adapter.
        MemoryDenyWriteExecute = false;
      };
    };
  };
}
