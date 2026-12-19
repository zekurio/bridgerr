# The web UI (web/), built into the directory the Go binary embeds.
{
  lib,
  buildNpmPackage,
  fetchNpmDeps,
  nodejs_24,
  version,
}:

buildNpmPackage (finalAttrs: {
  pname = "bridgerr-web";
  inherit version;

  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../web/package.json
      ../web/package-lock.json
      ../web/index.html
      ../web/tsconfig.json
      ../web/tsconfig.node.json
      ../web/vite.config.ts
      ../web/src
    ];
  };
  sourceRoot = "source/web";

  nodejs = nodejs_24;
  # Named without the version so a new revision does not refetch the deps.
  # Update the hash after changing web/package-lock.json: set it to
  # lib.fakeHash, build, and copy the hash from the error.
  npmDeps = fetchNpmDeps {
    name = "bridgerr-web-npm-deps";
    inherit (finalAttrs) src sourceRoot;
    hash = "sha256-4S27xEPFhIYkB5l65jx/LVVKbpkPIpxs+pT1+m/aMr8=";
  };

  # vite.config.ts writes to ../internal/webui/dist.
  preBuild = ''
    chmod u+w ..
    mkdir -p ../internal/webui
  '';

  installPhase = ''
    runHook preInstall
    test -f ../internal/webui/dist/index.html
    cp -r ../internal/webui/dist $out
    runHook postInstall
  '';

  meta = {
    description = "Web UI of bridgerr (embedded into the bridgerr binary)";
    license = lib.licenses.mit;
  };
})
