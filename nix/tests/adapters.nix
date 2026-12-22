# The Go tests again, now with what the package build leaves out: the docs,
# the examples, and Node.js with TypeScript. Without them, the tests that run
# the snippets in docs/ and type-check every adapter we ship are skipped. And
# on Linux with a PostgreSQL server, for the tests of internal/connector.
{
  lib,
  nodejs_24,
  postgresql,
  stdenv,
  bridgerr,
}:

let
  # The compiler comes from the web UI's lock file, so there is one version.
  modules = bridgerr.web.overrideAttrs {
    pname = "bridgerr-web-typescript";
    dontNpmBuild = true;
    installPhase = ''
      # TypeScript looks for its native binary in a directory of this name.
      mkdir -p $out/node_modules
      cp -r node_modules/typescript node_modules/@typescript node_modules/.bin $out/node_modules/
      find $out -xtype l -delete
    '';
  };
in
bridgerr.overrideAttrs (old: {
  src = lib.fileset.toSource {
    root = ../../.;
    fileset = lib.fileset.unions [
      ../../go.mod
      ../../go.sum
      ../../cmd
      ../../internal
      ../../docs
      ../../README.md
      ../../examples
      ./adapters
    ];
  };
  nativeCheckInputs = (old.nativeCheckInputs or [ ]) ++ [ nodejs_24 ] ++ lib.optional stdenv.hostPlatform.isLinux postgresql;
  preCheck = (old.preCheck or "") + ''
    mkdir -p web
    ln -s ${modules}/node_modules web/node_modules
    test -e web/node_modules/typescript/lib/tsc.js
    test -x web/node_modules/.bin/tsc
    test -f docs/adapters.md
  ''
  + lib.optionalString stdenv.hostPlatform.isLinux ''
    pg=$(mktemp -d)
    initdb --auth=trust --username=postgres --encoding=UTF8 --locale=C "$pg/data" > /dev/null
    pg_ctl -D "$pg/data" -l "$pg/log" -w -o "-c listen_addresses= -k $pg" start
    export BRIDGERR_TEST_POSTGRES="postgres:///postgres?host=$pg&user=postgres"
  '';
  postCheck = (old.postCheck or "") + lib.optionalString stdenv.hostPlatform.isLinux ''
    pg_ctl -D "$pg/data" -m immediate stop
  '';
  installPhase = "touch $out";
  # Nothing is installed, so there is nothing to patch or check.
  dontFixup = true;
})
