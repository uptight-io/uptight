# Pure helpers shared by the Uptight NixOS modules and nix/tests/eval.nix.
{ lib }:
rec {
  # The body of a unit's start script. Secrets arrive as systemd credentials
  # (LoadCredential=, never the Nix store); each credential whose file is set is
  # exported as the UPTIGHT_* variable the binary already reads ("$(< …)" strips
  # the trailing newline, so a file written by echo works), then the binary is
  # exec'd, so it keeps the unit's PID and signals.
  # credentials: [ { env; id; file; ifUnset ? false; path ? false; } ], file
  # null means not configured. A path credential exports the credential's
  # file name instead of its contents (UPTIGHT_WEB_TLS_CERT names a file).
  startScriptText = { exec, credentials }:
    exportText (c: "\"$CREDENTIALS_DIRECTORY/${c.id}\"") credentials
    + ''
      exec ${exec}
    '';

  # One export line per credential whose file is set; from gives the shell
  # word of the file to read. An ifUnset credential (a file the module
  # generated, not one the operator named) yields to a value the unit's
  # environmentFile already set, so moving a generated secret into that file
  # works without also clearing the option.
  exportText = from: credentials:
    lib.concatMapStrings
      (c:
        let
          line =
            if c.path or false
            then "export ${c.env}=${from c}"
            else "export ${c.env}=\"$(< ${from c})\"";
        in
        if c.ifUnset or false
        then ''
          if [ -z "''${${c.env}:-}" ]; then ${line}; fi
        ''
        else ''
          ${line}
        '')
      (lib.filter (c: c.file != null) credentials);

  # The body of a oneshot unit that creates each missing (or empty) secret
  # file from its command's output and never replaces one, so a restart keeps
  # the secret. Written to a temporary file first, so an interrupted run never
  # leaves a short key; the unit's UMask= makes the files 0600.
  # generated: [ { path; command; } ]
  keygenScriptText = generated:
    lib.concatMapStrings
      (g: ''
        if [ ! -s ${g.path} ]; then
          ${g.command} > ${g.path}.tmp
          mv ${g.path}.tmp ${g.path}
        fi
      '')
      generated;

  # Bash that reads a systemd EnvironmentFile= into the environment without
  # evaluating it, as systemd does: each KEY=VALUE line is exported with its
  # value taken literally (no $, `, or $(...) expansion, nothing executed).
  # Blank lines and lines starting with # or ; are skipped, an optional
  # leading "export " is dropped, whitespace around the key and value is
  # trimmed, and one pair of matching surrounding quotes ("…" or '…') is
  # removed. A line without = or with an invalid name is skipped with a
  # warning. A missing or unreadable file is an error, as for the unit.
  # Only UPTIGHT_* names are exported, as the CLI's own loadEnvFile
  # (cmd/uptight/userscmd.go: a name starting with UPTIGHT_) reads them: this
  # runs as root before setpriv, so LD_PRELOAD, LD_LIBRARY_PATH, GCONV_PATH,
  # PATH and the like in the file never reach it or the hub binary; any other
  # name is skipped with a warning.
  # file: a shell word (already quoted) naming the file.
  envFileText = file: ''
    if [ ! -r ${file} ]; then
      echo "uptight-hub: cannot read environment file "${file} >&2
      exit 1
    fi
    while IFS= read -r _uptight_env_line || [ -n "$_uptight_env_line" ]; do
      _uptight_env_line="''${_uptight_env_line%$'\r'}"
      _uptight_env_line="''${_uptight_env_line#"''${_uptight_env_line%%[![:space:]]*}"}"
      case "$_uptight_env_line" in
        "" | "#"* | ";"*) continue ;;
      esac
      case "$_uptight_env_line" in
        "export "*) _uptight_env_line="''${_uptight_env_line#export }"; _uptight_env_line="''${_uptight_env_line#"''${_uptight_env_line%%[![:space:]]*}"}" ;;
      esac
      case "$_uptight_env_line" in
        *=*) ;;
        *) echo "uptight-hub: ignoring a line without = in the environment file" >&2; continue ;;
      esac
      _uptight_env_key="''${_uptight_env_line%%=*}"
      _uptight_env_key="''${_uptight_env_key%"''${_uptight_env_key##*[![:space:]]}"}"
      _uptight_env_value="''${_uptight_env_line#*=}"
      _uptight_env_value="''${_uptight_env_value#"''${_uptight_env_value%%[![:space:]]*}"}"
      _uptight_env_value="''${_uptight_env_value%"''${_uptight_env_value##*[![:space:]]}"}"
      case "$_uptight_env_key" in
        "" | [0-9]* | *[!A-Za-z0-9_]*)
          echo "uptight-hub: ignoring an invalid variable name in the environment file" >&2
          continue
          ;;
        UPTIGHT_*) ;;
        *)
          echo "uptight-hub: ignoring $_uptight_env_key in the environment file (only UPTIGHT_* variables are read)" >&2
          continue
          ;;
      esac
      case "$_uptight_env_value" in
        \"*\") _uptight_env_value="''${_uptight_env_value#\"}"; _uptight_env_value="''${_uptight_env_value%\"}" ;;
        \'*\') _uptight_env_value="''${_uptight_env_value#\'}"; _uptight_env_value="''${_uptight_env_value%\'}" ;;
      esac
      export "$_uptight_env_key=$_uptight_env_value"
    done < ${file}
    unset _uptight_env_line _uptight_env_key _uptight_env_value
  '';

  # The environment the root wrapper `uptight-hub` gives the hub binary, set
  # in the unit's order: environment (Environment=) first, then
  # environmentFile (EnvironmentFile=, which systemd lets override
  # Environment=), then the credential exports of startScriptText, which
  # override both (an ifUnset one yields to a value already set). The wrapper
  # reads each credential's file itself (it runs as root, as systemd does).
  # environmentFile: a path string or null.
  hubEnvText = { environment, environmentFile, credentials }:
    lib.concatStrings (lib.mapAttrsToList (name: value: "export ${name}=${lib.escapeShellArg value}\n") environment)
    + lib.optionalString (environmentFile != null) (envFileText (lib.escapeShellArg environmentFile))
    + exportText (c: lib.escapeShellArg c.file) credentials;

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

  # host of an http(s) URL, without the brackets of an IPv6 address
  urlHost = url:
    let
      authority = lib.head (lib.splitString "/" (lib.last (lib.splitString "://" url)));
      hostPort = lib.last (lib.splitString "@" authority);
    in
    if lib.hasPrefix "[" hostPort
    then lib.head (lib.splitString "]" (lib.removePrefix "[" hostPort))
    else lib.head (lib.splitString ":" hostPort);

  # The four octets of a dotted quad as Go's net.ParseIP reads it (each 0-255,
  # no leading zeros, exactly four), or null: 127.1, 0x7f.0.0.1, 2130706433
  # and 127.0.0.01 are not addresses.
  ipv4Octet = "(0|[1-9][0-9]?|1[0-9][0-9]|2[0-4][0-9]|25[0-5])";
  parseIPv4 = s:
    let m = builtins.match (lib.concatStringsSep "[.]" (lib.replicate 4 ipv4Octet)) s;
    in if m == null then null else map lib.toInt m;

  hexDigits = lib.listToAttrs (lib.imap0 (i: c: lib.nameValuePair c i) (lib.stringToCharacters "0123456789abcdef"));
  parseHex = s: lib.foldl' (acc: c: acc * 16 + hexDigits.${c}) 0 (lib.stringToCharacters s);

  # The eight 16-bit groups of a lowercase IPv6 address as Go's net.ParseIP
  # reads it, or null: groups of 1-4 hex digits, at most one "::" standing for
  # at least one zero group, and an optional dotted quad as the last two
  # groups. A zone (%eth0) is not an address, as for net.ParseIP.
  parseIPv6 = s:
    let
      halves = lib.splitString "::" s;
      fieldsOf = part: if part == "" then [ ] else lib.splitString ":" part;
      # the groups of one side of "::", or null; only the address's last
      # field may be a dotted quad
      side = last: fields:
        let
          n = builtins.length fields;
          field = i: f:
            if builtins.match "[0-9a-f]{1,4}" f != null then [ (parseHex f) ]
            else
              let q = if last && i == n - 1 then parseIPv4 f else null;
              in
              if q == null then null
              else [ (lib.elemAt q 0 * 256 + lib.elemAt q 1) (lib.elemAt q 2 * 256 + lib.elemAt q 3) ];
          groups = lib.imap0 field fields;
        in
        if lib.elem null groups then null else lib.concatLists groups;
      whole = side true (fieldsOf s);
      left = side false (fieldsOf (lib.head halves));
      right = side true (fieldsOf (lib.last halves));
      gap = 8 - builtins.length left - builtins.length right;
    in
    if builtins.length halves == 1 then
      (if whole != null && builtins.length whole == 8 then whole else null)
    else if builtins.length halves == 2 && left != null && right != null && gap >= 1 then
      left ++ lib.replicate gap 0 ++ right
    else null;

  # central's loopbackHost (internal/config/auth.go), checked against the
  # transport column of web/test/fixtures/public_urls.json by
  # nix/tests/eval.nix: localhost or *.localhost in any case, 127.0.0.0/8 as a
  # strict dotted quad, ::1 in any spelling, or ::ffff:127.x.y.z (which
  # central refuses in public_url anyway). host has no brackets.
  loopbackHost = host:
    let
      h = lib.toLower host;
      v4 = parseIPv4 h;
      v6 = parseIPv6 h;
    in
    h == "localhost" || lib.hasSuffix ".localhost" h
    || (v4 != null && lib.head v4 == 127)
    || (v6 != null && (v6 == [ 0 0 0 0 0 0 0 1 ]
      || (lib.take 6 v6 == [ 0 0 0 0 0 65535 ] && builtins.div (lib.elemAt v6 6) 256 == 127)));

  # A plain http URL that built-in sign-in refuses without auth.allow_http:
  # a host that is not loopbackHost (central's transport plain_http).
  plainHttpOffHost = url:
    lib.hasPrefix "http://" (lib.toLower url) && !(loopbackHost (urlHost url));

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
