package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"go.yaml.in/yaml/v3"

	"uptight.io/uptight/internal/auth"
	"uptight.io/uptight/internal/config"
)

const authUsage = `usage: uptight auth <command> [flags]

commands:
  init      add a secret key and a relay token to server.yaml's auth block, and
            set UPTIGHT_WEB_TOKEN in this host's web.env. Safe to run again;
            it works before public_url is set
  reseal    seal every stored secret again with auth.secret_key, after a key
            rotation (the old key stays in auth.previous_secret_keys until then)

Both take -c server.yaml (default /etc/uptight/server.yaml).`

// defaultWebEnv is uptight-web's environment file on a packaged host.
const defaultWebEnv = "/etc/uptight/web.env"

// webTokenName is the relay token auth init adds.
const webTokenName = "web"

// runAuth implements `uptight auth <command>`.
func runAuth(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprintln(stderr, authUsage)
		return 2
	}
	switch args[0] {
	case "init":
		return finish(authInit(args[1:], stdout, stderr), stderr)
	case "reseal":
		return runCLICommand(args[1:], authReseal, stdout, stderr)
	}
	fmt.Fprintf(stderr, "unknown command %q\n\n%s\n", args[0], authUsage)
	return 2
}

// authInit implements `uptight auth init`: section 7 of the plan, step one
// for every install. It keeps auth.mode as it is (none means native). It
// loads server.yaml without requiring public_url, so it can run first, and
// says so when public_url is still missing.
func authInit(args []string, stdout, stderr io.Writer) error {
	path, envFile, rest, err := splitCLIFlags(args)
	if err != nil {
		return err
	}
	c := &cli{path: path, stdout: stdout, stderr: stderr}
	fs := newFlags(c, "auth init", "auth init [-c server.yaml] [--web-env web.env]")
	webEnv := fs.String("web-env", defaultWebEnv, "uptight-web's environment file on this host (skipped when missing)")
	pos, err := parseArgs(fs, rest)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		fs.Usage()
		return usageErr("")
	}
	if err := loadEnvFile(envFile); err != nil {
		return configErr("read %s: %v", envFile, err)
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return configErr("server config error: %v", err)
	}
	data, err := os.ReadFile(real)
	if err != nil {
		return configErr("server config error: %v", err)
	}
	// The variables central reads win over server.yaml: do not add what they
	// already set.
	envKey := os.Getenv("UPTIGHT_AUTH_SECRET_KEY") != ""
	envWeb := os.Getenv("UPTIGHT_WEB_TOKEN")
	key, relay := auth.GenerateKey(), auth.NewToken()
	edit, err := editAuthBlock(data, key, relay, !envKey, envWeb == "")
	if err != nil {
		return fail("%s: %v", path, err)
	}

	changed := edit.addedKey || edit.addedToken
	if changed {
		if err := writeValidated(real, path, edit.data); err != nil {
			return err
		}
	}
	sc, err := config.LoadServerConfigWith(real, authInitLoad)
	if err != nil {
		return configErr("server config error: %v; fix %s first", err, path)
	}
	switch {
	case edit.addedKey:
		fmt.Fprintln(stderr, "Added auth.secret_key to "+path+". Back it up: it seals two-factor seeds.")
	case envKey && sc.Auth.SecretKey != "":
		fmt.Fprintln(stderr, "UPTIGHT_AUTH_SECRET_KEY sets the secret key; "+path+" is left without one.")
	default:
		fmt.Fprintln(stderr, "Kept the auth.secret_key in "+path+".")
	}
	token := relay
	switch {
	case edit.addedToken:
		fmt.Fprintf(stderr, "Added the relay token %q to auth.web_tokens in %s.\n", webTokenName, path)
	case envWeb != "" && !edit.hadTokens:
		token = envWeb
		fmt.Fprintln(stderr, "UPTIGHT_WEB_TOKEN sets the relay token; "+path+" is left without one.")
	default:
		token = pickWebToken(sc.Auth.WebTokens)
		fmt.Fprintln(stderr, "Kept the auth.web_tokens in "+path+".")
	}

	envChanged, err := fillWebEnv(*webEnv, token, stderr)
	if errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(stderr, "No %s on this host. On the uptight-web host, set UPTIGHT_WEB_TOKEN in web.env "+
			"to the relay token in %s (auth.web_tokens), then restart uptight-web.\n", *webEnv, path)
		err = nil
	}
	if err != nil {
		return err
	}
	if sc.Auth.Native() && sc.PublicURL == "" {
		mode := "auth.mode native"
		if sc.AuthModeImplicit() {
			mode = "native, the default without auth.mode"
		}
		fmt.Fprintln(stderr, "Set public_url in "+path+" to the address people open, such as https://<host>:8091 "+
			"(uptight-web serves https itself), or http://localhost:8091 when only this machine opens it. "+
			"Built-in sign-in ("+mode+") does not start without it.")
	}
	if changed || envChanged {
		fmt.Fprintln(stderr, "Next: systemctl restart uptight, then systemctl restart uptight-web. "+
			"Give every HA node the same auth block.")
	}
	return nil
}

// authInitLoad is how auth init loads server.yaml: public_url may still be
// missing (its form is checked when set).
var authInitLoad = config.LoadOptions{SkipPublicURLRequired: true}

// pickWebToken is the relay token web.env should send: the one named web,
// else the first.
func pickWebToken(ts []config.WebToken) string {
	for _, t := range ts {
		if t.Name == webTokenName {
			return t.Token
		}
	}
	if len(ts) > 0 {
		return ts[0].Token
	}
	return ""
}

// authEdit is the result of editAuthBlock.
type authEdit struct {
	data                 []byte
	addedKey, addedToken bool
	hadTokens            bool // server.yaml lists at least one relay token
}

// lineEdit replaces line at (when replace) or inserts lines before it.
type lineEdit struct {
	at      int
	replace bool
	lines   []string
}

// editAuthBlock adds auth.secret_key (when addKey and it is unset) and a
// relay token named web to auth.web_tokens (when addToken and there is
// none) to server.yaml's text. It edits lines, so every comment and the
// rest of the layout stay as they are; a flow-style auth block is refused.
func editAuthBlock(data []byte, key, token string, addKey, addToken bool) (authEdit, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return authEdit{}, err
	}
	var root *yaml.Node
	if len(doc.Content) > 0 {
		root = doc.Content[0]
		if root.Kind != yaml.MappingNode {
			return authEdit{}, errors.New("not a YAML mapping")
		}
	}
	keyLine := func(indent int) string { return pad(indent) + `secret_key: "` + key + `"` }
	tokenLines := func(indent int) []string {
		return []string{pad(indent+2) + "- name: " + webTokenName, pad(indent+4) + `token: "` + token + `"`}
	}
	var k, v *yaml.Node
	if root != nil {
		for i := 0; i+1 < len(root.Content); i += 2 {
			if root.Content[i].Value == "auth" {
				k, v = root.Content[i], root.Content[i+1]
			}
		}
	}
	out := authEdit{}
	lines := strings.Split(string(data), "\n")

	if k == nil {
		// No auth block: append one.
		var block []string
		if addKey {
			block = append(block, keyLine(2))
			out.addedKey = true
		}
		if addToken {
			block = append(block, "  web_tokens:")
			block = append(block, tokenLines(2)...)
			out.addedToken = true
		}
		if len(block) == 0 {
			out.data = data
			return out, nil
		}
		text := string(data)
		if text != "" && !strings.HasSuffix(text, "\n") {
			text += "\n"
		}
		text += "\n# Users and roles (README \"Users and roles\"), added by uptight auth init.\n" +
			"# uptight-web sends the relay token as UPTIGHT_WEB_TOKEN.\nauth:\n" + strings.Join(block, "\n") + "\n"
		out.data = []byte(text)
		return out, nil
	}

	authIndent := k.Column - 1
	var edits []lineEdit
	switch {
	case isEmptyNode(v):
		if v.Kind != yaml.ScalarNode && v.Line != k.Line {
			return authEdit{}, errors.New("the auth block is in an unusual layout; add secret_key and web_tokens to it by hand")
		}
		ci := authIndent + 2
		var block []string
		if addKey {
			block = append(block, keyLine(ci))
			out.addedKey = true
		}
		if addToken {
			block = append(block, pad(ci)+"web_tokens:")
			block = append(block, tokenLines(ci)...)
			out.addedToken = true
		}
		if len(block) > 0 {
			edits = append(edits, lineEdit{at: k.Line - 1, replace: true, lines: append([]string{pad(authIndent) + "auth:"}, block...)})
		}
	case v.Kind != yaml.MappingNode || v.Style&yaml.FlowStyle != 0:
		return authEdit{}, errors.New("auth is written in flow style ({...}); add secret_key and web_tokens to it by hand")
	default:
		ci := v.Content[0].Column - 1
		var sk, skv, wt, wtv *yaml.Node
		for i := 0; i+1 < len(v.Content); i += 2 {
			switch v.Content[i].Value {
			case "secret_key":
				sk, skv = v.Content[i], v.Content[i+1]
			case "web_tokens":
				wt, wtv = v.Content[i], v.Content[i+1]
			}
		}
		var insert []string
		switch {
		case !addKey:
		case sk == nil:
			insert = append(insert, keyLine(ci))
			out.addedKey = true
		case skv.Kind == yaml.ScalarNode && (skv.Value == "" || skv.Tag == "!!null"):
			if skv.Line != sk.Line && skv.Tag != "!!null" {
				return authEdit{}, errors.New("auth.secret_key is empty in an unusual layout; set it by hand")
			}
			edits = append(edits, lineEdit{at: sk.Line - 1, replace: true, lines: []string{keyLine(sk.Column - 1)}})
			out.addedKey = true
		}
		switch {
		case wt != nil && wtv.Kind == yaml.SequenceNode && len(wtv.Content) > 0:
			out.hadTokens = true
		case !addToken:
		case wt == nil:
			insert = append(insert, pad(ci)+"web_tokens:")
			insert = append(insert, tokenLines(ci)...)
			out.addedToken = true
		case isEmptyNode(wtv) && (wtv.Line == wt.Line || wtv.Kind == yaml.ScalarNode):
			edits = append(edits, lineEdit{at: wt.Line - 1, replace: true,
				lines: append([]string{pad(wt.Column-1) + "web_tokens:"}, tokenLines(wt.Column-1)...)})
			out.addedToken = true
		default:
			return authEdit{}, errors.New("auth.web_tokens is in an unusual layout; add a relay token to it by hand")
		}
		if len(insert) > 0 {
			edits = append(edits, lineEdit{at: k.Line, lines: insert})
		}
	}
	if len(edits) == 0 {
		out.data = data
		return out, nil
	}
	// Apply from the bottom up, so earlier line numbers stay right.
	for i := 0; i < len(edits); i++ {
		for j := i + 1; j < len(edits); j++ {
			if edits[j].at > edits[i].at {
				edits[i], edits[j] = edits[j], edits[i]
			}
		}
	}
	for _, e := range edits {
		tail := lines[e.at:]
		if e.replace {
			tail = lines[e.at+1:]
		}
		lines = append(append(append([]string{}, lines[:e.at]...), e.lines...), tail...)
	}
	out.data = []byte(strings.Join(lines, "\n"))
	return out, nil
}

// isEmptyNode reports a null value or an empty flow mapping or sequence.
func isEmptyNode(n *yaml.Node) bool {
	switch n.Kind {
	case yaml.ScalarNode:
		return n.Tag == "!!null"
	case yaml.MappingNode, yaml.SequenceNode:
		return len(n.Content) == 0
	}
	return false
}

func pad(n int) string { return strings.Repeat(" ", n) }

// writeValidated replaces real (shown to the user as path) with data when
// data loads as a server.yaml (public_url may be missing), keeping the
// file's owner and mode.
func writeValidated(real, path string, data []byte) error {
	tmp := filepath.Join(filepath.Dir(real), "."+filepath.Base(real)+".uptight-tmp")
	if err := writeLike(real, tmp, data); err != nil {
		return fail("write %s: %v", path, err)
	}
	if _, err := config.LoadServerConfigWith(tmp, authInitLoad); err != nil {
		_ = os.Remove(tmp)
		return configErr("server config error after the edit, so %s is unchanged: %s",
			path, strings.ReplaceAll(err.Error(), tmp, path))
	}
	if err := os.Rename(tmp, real); err != nil {
		_ = os.Remove(tmp)
		return fail("write %s: %v", path, err)
	}
	return nil
}

// writeLike writes data to tmp with the owner and mode of like.
func writeLike(like, tmp string, data []byte) error {
	fi, err := os.Stat(like)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmp, fi.Mode().Perm())
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && err == nil {
		if tfi, terr := os.Stat(tmp); terr == nil {
			if tst, ok := tfi.Sys().(*syscall.Stat_t); ok && (tst.Uid != st.Uid || tst.Gid != st.Gid) {
				err = os.Chown(tmp, int(st.Uid), int(st.Gid))
			}
		}
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}

// fillWebEnv sets UPTIGHT_WEB_TOKEN in uptight-web's env file and removes
// UPTIGHT_API_TOKEN (uptight-web no longer reads it), so the web host no
// longer holds the api_token. A missing file is os.ErrNotExist; a symlink,
// or a different UPTIGHT_WEB_TOKEN already set, is left alone.
func fillWebEnv(path, token string, stderr io.Writer) (bool, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return false, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return false, fail("%s is a symlink, so it is left alone. Set UPTIGHT_WEB_TOKEN in it by hand.", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	lines := strings.Split(string(data), "\n")
	webAt, apiAt := -1, -1
	var current string
	for i, l := range lines {
		name, val, ok := envLine(l)
		switch {
		case !ok:
		case name == "UPTIGHT_WEB_TOKEN" && webAt < 0:
			webAt, current = i, val
		case name == "UPTIGHT_API_TOKEN" && apiAt < 0:
			apiAt = i
		}
	}
	if current != "" && current != token {
		return false, fail("%s sets a different UPTIGHT_WEB_TOKEN, so it is left alone. "+
			"Set it to a relay token from auth.web_tokens, or delete the line and run this again.", path)
	}
	changed, dropped := false, false
	setLine := "UPTIGHT_WEB_TOKEN=" + token
	switch {
	case webAt >= 0 && current == "":
		lines[webAt] = setLine
		changed = true
	case webAt < 0 && apiAt >= 0:
		lines[apiAt] = "# uptight-web's relay token: a token from auth.web_tokens in server.yaml. It replaces UPTIGHT_API_TOKEN.\n" + setLine
		apiAt = -1
		changed, dropped = true, true
	case webAt < 0:
		block := "# uptight-web's relay token: a token from auth.web_tokens in server.yaml.\n" + setLine
		if n := len(lines); n > 0 && lines[n-1] == "" {
			lines[n-1] = block
			lines = append(lines, "")
		} else {
			lines = append(lines, block)
		}
		changed = true
	}
	if apiAt >= 0 {
		lines = append(lines[:apiAt], lines[apiAt+1:]...)
		changed, dropped = true, true
	}
	if !changed {
		fmt.Fprintln(stderr, "UPTIGHT_WEB_TOKEN is set in "+path+" already.")
		return false, nil
	}
	tmp := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".uptight-tmp")
	if err := writeLike(path, tmp, []byte(strings.Join(lines, "\n"))); err != nil {
		return false, fail("write %s: %v", path, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return false, fail("write %s: %v", path, err)
	}
	if webAt < 0 || current == "" {
		fmt.Fprintln(stderr, "Set UPTIGHT_WEB_TOKEN in "+path+".")
	}
	if dropped {
		fmt.Fprintln(stderr, "Removed UPTIGHT_API_TOKEN from "+path+": uptight-web no longer holds the api_token.")
	}
	return true, nil
}

// envLine parses an uncommented NAME=value line of an env file.
func envLine(l string) (name, val string, ok bool) {
	l = strings.TrimSpace(l)
	if l == "" || strings.HasPrefix(l, "#") {
		return "", "", false
	}
	name, val, ok = strings.Cut(strings.TrimPrefix(l, "export "), "=")
	val = strings.TrimSpace(val)
	if len(val) >= 2 && (val[0] == '"' && val[len(val)-1] == '"' || val[0] == '\'' && val[len(val)-1] == '\'') {
		val = val[1 : len(val)-1]
	}
	return strings.TrimSpace(name), val, ok
}

// sealedColumn is a column that holds values sealed with auth.secret_key.
// purpose and the row's id are the additional data (auth.SealAD) that the
// code sealing the column uses; they must match it.
type sealedColumn struct {
	what, of, table, idCol, col, purpose string
}

// sealedColumns lists every sealed column in the database.
var sealedColumns = []sealedColumn{
	{"two-factor seed", "user", "user_totp", "user_id", "secret_enc", "totp"},
	{"IdP ID token", "session", "sessions", "id", "id_token_enc", "id_token"},
	{"IdP refresh token", "session", "sessions", "id", "refresh_token_enc", "refresh_token"},
}

// authReseal implements `uptight auth reseal`: every sealed value that a
// previous key sealed is sealed again with auth.secret_key. Central may keep
// running: each update applies only while the row still holds the value
// that was read.
func authReseal(ctx context.Context, c *cli, args []string) error {
	fs := newFlags(c, "auth reseal", "auth reseal [-c server.yaml]")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		fs.Usage()
		return usageErr("")
	}
	cur, prev, err := c.sc.Auth.Keys()
	if err != nil {
		return configErr("server config error: %v", err)
	}
	if cur == nil {
		return configErr("auth.secret_key is not set in %s, so nothing is sealed. Run: uptight auth init", c.path)
	}
	sealer, err := auth.NewSealer(cur, prev...)
	if err != nil {
		return configErr("server config error: %v", err)
	}
	var resealed, current, raced int
	var failed []string
	for _, sc := range sealedColumns {
		r, err := resealColumn(ctx, c, sealer, sc)
		if err != nil {
			return err
		}
		resealed += r.resealed
		current += r.current
		raced += r.raced
		failed = append(failed, r.failed...)
	}
	if err := c.recordAudit(ctx, "auth.reseal", "auth", "secret_key", map[string]any{
		"resealed": resealed, "current": current, "failed": len(failed)}); err != nil {
		return err
	}
	fmt.Fprintf(c.stderr, "Sealed %s again with auth.secret_key; %s already used it.\n",
		plural(resealed, "value"), plural(current, "value"))
	if raced > 0 {
		fmt.Fprintf(c.stderr, "%s changed while this ran. Run it again.\n", plural(raced, "value"))
	}
	if len(failed) > 0 {
		shown := failed
		if len(shown) > 10 {
			shown = append(shown[:10:10], fmt.Sprintf("and %d more", len(failed)-10))
		}
		return fail("%s could not be opened: %s. A key that is neither auth.secret_key nor in "+
			"auth.previous_secret_keys sealed them, or they are damaged. Add the old key to previous_secret_keys "+
			"and run this again. Without it, reset two-factor (uptight users totp-reset <name>) and end the "+
			"sessions (uptight users revoke-sessions <name>).", plural(len(failed), "value"), strings.Join(shown, ", "))
	}
	if len(prev) > 0 && raced == 0 {
		fmt.Fprintln(c.stderr, "Once every HA node runs with this secret_key, you can remove auth.previous_secret_keys.")
	}
	return nil
}

type resealResult struct {
	resealed, current, raced int
	failed                   []string
}

func resealColumn(ctx context.Context, c *cli, sealer *auth.Sealer, sc sealedColumn) (resealResult, error) {
	var res resealResult
	rows, err := c.st.Pool().Query(ctx, fmt.Sprintf(`SELECT %s, %s FROM %s WHERE %s IS NOT NULL ORDER BY %s`,
		sc.idCol, sc.col, sc.table, sc.col, sc.idCol))
	if err != nil {
		return res, fmt.Errorf("read %s: %w", sc.table, err)
	}
	type row struct {
		id  int64
		val []byte
	}
	var all []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.val); err != nil {
			rows.Close()
			return res, fmt.Errorf("read %s: %w", sc.table, err)
		}
		all = append(all, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return res, fmt.Errorf("read %s: %w", sc.table, err)
	}
	for _, r := range all {
		out, changed, err := sealer.Reseal(r.val, auth.SealAD(sc.purpose, r.id))
		if err != nil {
			res.failed = append(res.failed, fmt.Sprintf("%s of %s %d", sc.what, sc.of, r.id))
			continue
		}
		if !changed {
			res.current++
			continue
		}
		tag, err := c.st.Pool().Exec(ctx, fmt.Sprintf(`UPDATE %s SET %s = $1 WHERE %s = $2 AND %s = $3`,
			sc.table, sc.col, sc.idCol, sc.col), out, r.id, r.val)
		if err != nil {
			return res, fmt.Errorf("update %s: %w", sc.table, err)
		}
		if tag.RowsAffected() == 0 {
			res.raced++
			continue
		}
		res.resealed++
	}
	return res, nil
}
