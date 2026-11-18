# Pure helpers shared by the Uptight NixOS modules and nix/tests/eval.nix.
{ lib }:
rec {
  # The body of a unit's start script. Secrets arrive as systemd credentials
  # (LoadCredential=, never the Nix store); each credential whose file is set is
  # exported as the UPTIGHT_* variable the binary already reads ("$(< …)" strips
  # the trailing newline, so a file written by echo works), then the binary is
  # exec'd, so it keeps the unit's PID and signals.
  # credentials: [ { env; id; file; } ], file null means not configured.
  startScriptText = { exec, credentials }:
    lib.concatMapStrings
      (c: ''
        export ${c.env}="$(< "$CREDENTIALS_DIRECTORY/${c.id}")"
      '')
      (lib.filter (c: c.file != null) credentials)
    + ''
      exec ${exec}
    '';

  # LoadCredential= entries ("<id>:<file>") for the credentials that are set.
  # The file is a string, so systemd reads it at start and it is never copied.
  loadCredentials = credentials:
    map (c: "${c.id}:${c.file}") (lib.filter (c: c.file != null) credentials);

  # host part of "host:port" or "[v6]:port"
  listenHost = listen:
    if lib.hasPrefix "[" listen
    then lib.head (lib.splitString "]" (lib.removePrefix "[" listen))
    else lib.concatStringsSep ":" (lib.init (lib.splitString ":" listen));

  # port of "host:port" or "[v6]:port"
  listenPort = listen: lib.toInt (lib.last (lib.splitString ":" listen));

  isLoopback = listen:
    let host = listenHost listen;
    in host == "localhost" || host == "::1" || lib.hasPrefix "127." host;

  # Secret file options are strings, not paths: a path literal such as ./token
  # would be copied into the world-readable store. They must be absolute.
  absolutePathAssertions = prefix: files:
    lib.mapAttrsToList
      (name: value: {
        assertion = value == null || lib.hasPrefix "/" value;
        message = "${prefix}.${name} must be an absolute path (a string, so the secret is not copied into the Nix store)";
      })
      files;

  # Drop null values recursively, so a setting left at null is not rendered
  # and the binary's own default applies.
  dropNulls = value:
    if builtins.isAttrs value && !lib.isDerivation value
    then lib.mapAttrs (_: dropNulls) (lib.filterAttrs (_: v: v != null) value)
    else if builtins.isList value then map dropNulls value
    else value;
}
