{
  lib,
  buildGoModule,
  callPackage,
  version ? "dev",
  web ? callPackage ./web.nix { inherit version; },
}:

buildGoModule (finalAttrs: {
  pname = "bridgerr";
  inherit version;

  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../go.mod
      ../go.sum
      ../cmd
      ../internal
    ];
  };

  # Update after changing go.mod/go.sum: set to lib.fakeHash, build, and copy
  # the hash from the error.
  vendorHash = "sha256-fvz0tUjsDxEvDxmeBdz7H9aRPQokaq6UkXoMoblhDWg=";

  subPackages = [ "cmd/bridgerr" ];
  env.CGO_ENABLED = "0";
  ldflags = [
    "-s"
    "-w"
    "-X main.version=${finalAttrs.version}"
  ];

  # Embed the freshly built UI (internal/webui embeds all:dist).
  preBuild = ''
    rm -rf internal/webui/dist
    cp -r ${web} internal/webui/dist
    chmod -R u+w internal/webui/dist
  '';

  # Run the whole module's tests, not only those of subPackages.
  checkPhase = ''
    runHook preCheck
    go test ./...
    runHook postCheck
  '';

  passthru = { inherit web; };

  meta = {
    description = "OIDC account portal and SCIM provisioning bridge for apps that support neither";
    homepage = "https://github.com/zekurio/bridgerr";
    license = lib.licenses.mit;
    mainProgram = "bridgerr";
    platforms = lib.platforms.linux ++ lib.platforms.darwin;
  };
})
