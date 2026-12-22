# Boots the example configuration and checks that bridgerr starts under the
# module's hardening: config validation with credentials, connections to
# Postgres (unix socket) and another app's SQLite file, and every adapter
# loaded in the WASM sandbox.
{ self, pkgs }:

pkgs.testers.runNixOSTest {
  name = "bridgerr";

  nodes.machine = {
    imports = [
      self.nixosModules.default
      ./example.nix
    ];
  };

  testScript = ''
    machine.wait_for_unit("bridgerr.service")
    machine.wait_for_open_port(8080)

    machine.succeed("curl -fsS http://127.0.0.1:8080/healthz | grep -qx ok")
    # The embedded, Vite-built UI.
    index = machine.succeed("curl -fsS http://[::1]:8080/")
    assert "/assets/index-" in index, index
    assert "built without the web UI" not in index, index

    # The pre-start validation ran with credentials and live connections.
    journal = machine.succeed("journalctl -u bridgerr.service --no-pager -o cat")
    print(journal)
    assert "service demo-pg" in journal and "service demo-sqlite" in journal, "validate report missing"
    assert "valid" in journal
    # Every adapter loaded in the sandbox despite the hardening.
    assert "service unavailable" not in journal, "an adapter failed to load"
    assert "bridgerr is listening" in journal
    assert "services=2" in journal

    # Hardening actually in effect.
    props = machine.succeed(
      "systemctl show bridgerr.service -p DynamicUser -p ProtectSystem -p NoNewPrivileges "
      "-p PrivateTmp -p RestrictAddressFamilies -p MemoryDenyWriteExecute -p StateDirectory "
      "-p SupplementaryGroups -p ActiveState -p SubState -p MemoryMax"
    )
    print(props)
    for expected in [
      "DynamicUser=yes",
      "ProtectSystem=strict",
      "NoNewPrivileges=yes",
      "MemoryMax=1073741824",
      "PrivateTmp=yes",
      "StateDirectory=bridgerr",
      "SupplementaryGroups=demoapp",
      "ActiveState=active",
      "SubState=running",
    ]:
      assert expected in props, f"{expected} not in {props}"
    for family in ["AF_UNIX", "AF_INET", "AF_INET6"]:
      assert family in props, family

    # The database lives in the state directory, owned by the dynamic user,
    # which also holds the demoapp group.
    pid = machine.succeed("systemctl show -p MainPID --value bridgerr.service").strip()
    uid = machine.succeed(f"stat -c %u /proc/{pid}").strip()
    # (Newer systemd id-maps DynamicUser state directories, so look from
    # inside the service's mount namespace.)
    machine.succeed("test -s /var/lib/private/bridgerr/bridgerr.db")
    machine.succeed(f"test \"$(nsenter -t {pid} -m -- stat -c %u /var/lib/bridgerr/bridgerr.db)\" = {uid}")
    gid = machine.succeed("getent group demoapp | cut -d: -f3").strip()
    machine.succeed(f"grep -E '^Groups:.*\\b{gid}\\b' /proc/{pid}/status")
    # In the service's mount namespace everything but the state directory
    # and readWritePaths is read-only (even for root).
    machine.succeed(f"nsenter -t {pid} -m -- sh -c '! touch /etc/bridgerr-write-test'")
    machine.succeed(f"nsenter -t {pid} -m -- sh -c '! touch /var/lib/bridgerr-write-test'")
    machine.succeed(f"nsenter -t {pid} -m -- sh -c 'touch /var/lib/demoapp/write-test && rm /var/lib/demoapp/write-test'")

    # SCIM is protected by the token loaded from the credential.
    machine.succeed(
      "curl -fsS -H 'Authorization: Bearer test-scim-token-0123456789abcdef0123' "
      "http://127.0.0.1:8080/scim/v2/ServiceProviderConfig"
    )
    machine.fail("curl -fsS -H 'Authorization: Bearer wrong' http://127.0.0.1:8080/scim/v2/ServiceProviderConfig")

    # A reload reads the scripts again without a restart.
    machine.succeed("systemctl reload bridgerr.service")
    machine.wait_until_succeeds(
      "journalctl -u bridgerr.service --no-pager -o cat | grep -q 'reloading adapter scripts'", timeout=20
    )
    assert pid == machine.succeed("systemctl show -p MainPID --value bridgerr.service").strip()
    machine.succeed("curl -fsS http://127.0.0.1:8080/healthz | grep -qx ok")

    # A broken config fails the start with a readable report.
    machine.succeed("systemctl stop bridgerr.service")
    # (An empty credential: systemd loads it, `bridgerr validate` rejects it.)
    machine.succeed("cp --remove-destination /etc/bridgerr-secrets/scim-token /root/scim-token.bak")
    machine.succeed("rm /etc/bridgerr-secrets/scim-token && install -m 0400 /dev/null /etc/bridgerr-secrets/scim-token")
    machine.fail("systemctl start bridgerr.service")
    print(machine.succeed("journalctl -u bridgerr.service --no-pager -o cat | tail -n 20"))
    machine.succeed("journalctl -u bridgerr.service --no-pager -o cat | grep -q 'error.*scim.token.*credential scim-token'")
    machine.succeed("install -m 0400 /root/scim-token.bak /etc/bridgerr-secrets/scim-token")
    machine.succeed("systemctl reset-failed bridgerr.service")
    machine.succeed("systemctl start bridgerr.service")
    machine.wait_for_open_port(8080)

    # Graceful stop on SIGTERM.
    machine.succeed("systemctl stop bridgerr.service")
    machine.succeed("journalctl -u bridgerr.service --no-pager -o cat | grep -q 'shutting down'")
  '';
}
