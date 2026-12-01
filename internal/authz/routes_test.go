package authz

import (
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"go/types"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// serverDir is internal/server, relative to this package. Under -tags pro
// the paid edition's files are copied in, and testBuildTags selects them.
const serverDir = "../server"

// registration is one Handle or HandleFunc call.
type registration struct {
	pattern string // the literal pattern; "" when the argument is not a string literal
	expr    string // the pattern argument as written
	pos     token.Position
}

// muxScan is what scanMuxes found in a package.
type muxScan struct {
	api   []registration // calls on the API mux (apiMux and every method it hands the mux to)
	other []registration // every other Handle or HandleFunc call
	errs  []string       // uses of the API mux the scan cannot follow
}

// TestRouteTableCoversEveryRegisteredRoute is the default-deny build gate:
// every route internal/server registers on the API mux must be a string
// literal with an entry in the table, every served entry must be
// registered, and no API route may be registered outside the API mux
// (where it would skip authorization).
func TestRouteTableCoversEveryRegisteredRoute(t *testing.T) {
	scan := scanServer(t)
	for _, e := range scan.errs {
		t.Error(e)
	}
	for _, e := range checkRegistrations(scan, Routes()) {
		t.Error(e)
	}
	served := map[string]bool{}
	for _, r := range scan.api {
		served[r.pattern] = true
	}
	for _, r := range Routes() {
		if r.Planned != "" && served[r.Pattern] {
			t.Logf("%s is served now: its Planned %q can be cleared", r.Pattern, r.Planned)
		}
	}
}

// scanServer parses internal/server's non-test files for this build's tags.
func scanServer(t *testing.T) muxScan {
	t.Helper()
	ctx := build.Default
	ctx.BuildTags = testBuildTags
	pkg, err := ctx.ImportDir(serverDir, 0)
	require.NoError(t, err)
	fset := token.NewFileSet()
	var files []*ast.File
	for _, name := range pkg.GoFiles {
		f, err := parser.ParseFile(fset, filepath.Join(serverDir, name), nil, 0)
		require.NoError(t, err)
		files = append(files, f)
	}
	scan := scanMuxes(fset, files)
	require.NotEmpty(t, scan.api, "no API routes found in %s", serverDir)
	return scan
}

// allowedOuterPatterns are the non-literal patterns allowed outside the API
// mux, by their source text.
var allowedOuterPatterns = []string{"mcpserver.Path"}

// allowedOuterRoutes are the only literal patterns allowed outside the API
// mux. Each is the API mux itself or authenticates on its own (the agent
// and ingest tokens); a route outside the API mux skips authn, so a new one
// must be reviewed and added here.
var allowedOuterRoutes = []string{
	"/api/",
	"GET /healthz",
	"POST /agent/v1/enroll",
	"POST /agent/v1/push",
	"POST /ingest/v1/sources/{name}",
}

// checkRegistrations compares a scan with a route table and returns the
// problems.
func checkRegistrations(scan muxScan, table []Route) []string {
	var errs []string
	inTable := map[string]Route{}
	for _, r := range table {
		inTable[r.Pattern] = r
	}
	seen := map[string]token.Position{}
	for _, r := range scan.api {
		if r.pattern == "" {
			errs = append(errs, fmt.Sprintf("%s: API route pattern %s is not a string literal; write the pattern inline so the route table can be checked", r.pos, r.expr))
			continue
		}
		if first, dup := seen[r.pattern]; dup {
			errs = append(errs, fmt.Sprintf("%s: %q is also registered at %s", r.pos, r.pattern, first))
		} else {
			seen[r.pattern] = r.pos
		}
		if _, ok := inTable[r.pattern]; !ok {
			errs = append(errs, fmt.Sprintf("%s: %q has no entry in the authz route table (internal/authz/routes.go, or the edition routes file); central would refuse it with 403", r.pos, r.pattern))
		}
	}
	for _, r := range table {
		if _, ok := seen[r.Pattern]; r.Planned == "" && !ok {
			errs = append(errs, fmt.Sprintf("route table entry %q matches no registered route; remove it, or mark it Planned", r.Pattern))
		}
	}
	for _, r := range scan.other {
		if r.pattern == "" {
			if !slices.Contains(allowedOuterPatterns, r.expr) {
				errs = append(errs, fmt.Sprintf("%s: pattern %s is not a string literal", r.pos, r.expr))
			}
			continue
		}
		if slices.Contains(allowedOuterRoutes, r.pattern) {
			continue
		}
		if p := patternPath(r.pattern); strings.HasPrefix(p, "/api/") {
			errs = append(errs, fmt.Sprintf("%s: %q is registered outside the API mux, so it would skip authorization; register it in a route method that apiMux calls", r.pos, r.pattern))
		} else {
			errs = append(errs, fmt.Sprintf("%s: %q is registered outside the API mux, so central would serve it without authentication; register it in a route method that apiMux calls, or, if it checks its own credential, add it to allowedOuterRoutes", r.pos, r.pattern))
		}
	}
	return errs
}

// patternPath is the path of a ServeMux pattern "[METHOD ][HOST]/PATH".
func patternPath(pattern string) string {
	if _, rest, ok := strings.Cut(pattern, " "); ok {
		pattern = strings.TrimSpace(rest)
	}
	if i := strings.Index(pattern, "/"); i > 0 {
		return pattern[i:]
	}
	return pattern
}

// scanMuxes finds the API mux created in (*Server).apiMux and follows it
// through every function it is passed to, recording each Handle and
// HandleFunc call on it. Any use the scan cannot follow (an alias, a
// struct field, a call it cannot resolve) is an error, so no route can be
// registered out of its sight.
func scanMuxes(fset *token.FileSet, files []*ast.File) muxScan {
	s := &scanner{fset: fset, funcs: map[string]*ast.FuncDecl{}, seen: map[string]bool{}, onAPI: map[token.Pos]bool{}}
	for _, f := range files {
		for _, d := range f.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok && fn.Body != nil {
				s.funcs[funcKey(fn)] = fn
			}
		}
	}
	root := s.funcs["Server.apiMux"]
	if root == nil {
		s.errs = append(s.errs, "no (*Server).apiMux in internal/server: the scan has no root")
		return s.muxScan
	}
	mux := ""
	ast.Inspect(root.Body, func(n ast.Node) bool {
		if a, ok := n.(*ast.AssignStmt); ok && a.Tok == token.DEFINE && len(a.Lhs) == 1 && len(a.Rhs) == 1 &&
			types.ExprString(a.Rhs[0]) == "http.NewServeMux()" {
			if id, ok := a.Lhs[0].(*ast.Ident); ok && mux == "" {
				mux = id.Name
			}
		}
		return true
	})
	if mux == "" {
		s.errs = append(s.errs, fmt.Sprintf("%s: apiMux creates no mux with http.NewServeMux()", fset.Position(root.Pos())))
		return s.muxScan
	}
	s.walk(root, mux)
	for _, f := range files {
		ast.Inspect(f, func(n ast.Node) bool {
			if c, ok := n.(*ast.CallExpr); ok && !s.onAPI[c.Pos()] && isHandleCall(c) && len(c.Args) > 0 {
				s.other = append(s.other, s.registration(c.Args[0]))
			}
			return true
		})
	}
	return s.muxScan
}

type scanner struct {
	muxScan
	fset  *token.FileSet
	funcs map[string]*ast.FuncDecl // "Type.Method" or "func"
	seen  map[string]bool          // function key + mux parameter already walked
	onAPI map[token.Pos]bool       // Handle calls on the API mux
}

// funcKey is "Type.Method" for a method, the name for a function.
func funcKey(fn *ast.FuncDecl) string {
	if t := recvType(fn); t != "" {
		return t + "." + fn.Name.Name
	}
	return fn.Name.Name
}

// recvType is the receiver's type name, without the star; "" for a
// function.
func recvType(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return ""
	}
	t := fn.Recv.List[0].Type
	if st, ok := t.(*ast.StarExpr); ok {
		t = st.X
	}
	if id, ok := t.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

// recvName is the receiver's variable name; "" when unnamed.
func recvName(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 || len(fn.Recv.List[0].Names) == 0 {
		return ""
	}
	return fn.Recv.List[0].Names[0].Name
}

func isHandleCall(c *ast.CallExpr) bool {
	sel, ok := c.Fun.(*ast.SelectorExpr)
	return ok && (sel.Sel.Name == "Handle" || sel.Sel.Name == "HandleFunc")
}

func isIdent(e ast.Expr, name string) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == name
}

func (s *scanner) registration(arg ast.Expr) registration {
	r := registration{expr: types.ExprString(arg), pos: s.fset.Position(arg.Pos())}
	if lit, ok := arg.(*ast.BasicLit); ok && lit.Kind == token.STRING {
		if v, err := strconv.Unquote(lit.Value); err == nil {
			r.pattern = v
		}
	}
	return r
}

// walk records the Handle calls on mux in fn and follows mux into every
// function fn passes it to.
func (s *scanner) walk(fn *ast.FuncDecl, mux string) {
	key := funcKey(fn) + "/" + mux
	if s.seen[key] {
		return
	}
	s.seen[key] = true
	allowed := map[token.Pos]bool{}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.AssignStmt:
			if n.Tok == token.DEFINE && len(n.Lhs) == 1 && len(n.Rhs) == 1 && isIdent(n.Lhs[0], mux) &&
				types.ExprString(n.Rhs[0]) == "http.NewServeMux()" {
				allowed[n.Lhs[0].Pos()] = true
			}
		case *ast.ReturnStmt:
			for _, e := range n.Results {
				if isIdent(e, mux) {
					allowed[e.Pos()] = true
				}
			}
		case *ast.CallExpr:
			if isHandleCall(n) && isIdent(n.Fun.(*ast.SelectorExpr).X, mux) {
				allowed[n.Fun.(*ast.SelectorExpr).X.Pos()] = true
				s.onAPI[n.Pos()] = true
				if len(n.Args) > 0 {
					s.api = append(s.api, s.registration(n.Args[0]))
				}
			}
			for i, a := range n.Args {
				if !isIdent(a, mux) {
					continue
				}
				allowed[a.Pos()] = true
				callee := s.resolve(fn, n.Fun)
				if callee == nil {
					s.errs = append(s.errs, fmt.Sprintf("%s: the API mux is passed to %s, which this test cannot follow; register API routes in a *Server method that takes the mux",
						s.fset.Position(n.Pos()), types.ExprString(n.Fun)))
					continue
				}
				if p := paramName(callee, i); p != "" && p != "_" {
					s.walk(callee, p)
				}
			}
		}
		return true
	})
	// Any other use of the mux (an alias, a struct field, a closure that
	// captures it) would hide routes from this scan.
	inspectIdents(fn.Body, func(id *ast.Ident) {
		if id.Name == mux && !allowed[id.Pos()] {
			s.errs = append(s.errs, fmt.Sprintf("%s: the API mux %s is used in a way this test cannot follow",
				s.fset.Position(id.Pos()), mux))
		}
	})
}

// inspectIdents calls f for every identifier in n that names a variable:
// selector fields and composite literal keys are skipped.
func inspectIdents(n ast.Node, f func(*ast.Ident)) {
	ast.Inspect(n, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.SelectorExpr:
			inspectIdents(n.X, f)
			return false
		case *ast.KeyValueExpr:
			if _, ok := n.Key.(*ast.Ident); ok {
				inspectIdents(n.Value, f)
				return false
			}
		case *ast.Ident:
			f(n)
		}
		return true
	})
}

// resolve finds the declaration of the function a call in caller invokes:
// a method on caller's own receiver, or a package-level function.
func (s *scanner) resolve(caller *ast.FuncDecl, fun ast.Expr) *ast.FuncDecl {
	switch f := fun.(type) {
	case *ast.Ident:
		return s.funcs[f.Name]
	case *ast.SelectorExpr:
		if rn := recvName(caller); rn != "" && isIdent(f.X, rn) {
			return s.funcs[recvType(caller)+"."+f.Sel.Name]
		}
	}
	return nil
}

// paramName is the name of fn's i-th parameter (the last one for a
// variadic tail); "" when unnamed.
func paramName(fn *ast.FuncDecl, i int) string {
	var names []string
	for _, field := range fn.Type.Params.List {
		if len(field.Names) == 0 {
			names = append(names, "")
		}
		for _, n := range field.Names {
			names = append(names, n.Name)
		}
	}
	if len(names) == 0 {
		return ""
	}
	return names[min(i, len(names)-1)]
}

// parseSources parses Go sources given as file name → text.
func parseSources(t *testing.T, srcs map[string]string) (*token.FileSet, []*ast.File) {
	t.Helper()
	fset := token.NewFileSet()
	names := make([]string, 0, len(srcs))
	for name := range srcs {
		names = append(names, name)
	}
	slices.Sort(names)
	var files []*ast.File
	for _, name := range names {
		f, err := parser.ParseFile(fset, name, srcs[name], 0)
		require.NoError(t, err)
		files = append(files, f)
	}
	return fset, files
}

const scanHeader = "package server\n\nimport (\n\t\"net/http\"\n\n\t\"example/other\"\n)\n\nvar _ = other.X\n\n"

// scanOf scans one source file whose apiMux body is body, plus extra
// declarations.
func scanOf(t *testing.T, body, extra string) muxScan {
	t.Helper()
	src := scanHeader + "func (s *Server) apiMux() *http.ServeMux {\n" + body + "\n}\n\n" + extra
	fset, files := parseSources(t, map[string]string{"a.go": src})
	return scanMuxes(fset, files)
}

func patterns(rs []registration) []string {
	out := []string{}
	for _, r := range rs {
		out = append(out, r.pattern)
	}
	return out
}

func TestScanFollowsTheMuxIntoRouteMethods(t *testing.T) {
	scan := scanOf(t, `	api := http.NewServeMux()
	api.HandleFunc("GET /api/v1/a", s.h)
	s.more(api)
	s.none(api)
	register(api)
	return api`, `
func (s *Server) more(m *http.ServeMux) {
	m.Handle("POST /api/v1/b", nil)
	s.deeper(m)
}
func (s *Server) deeper(x *http.ServeMux) { x.HandleFunc("DELETE /api/v1/c/{id}", s.h) }
func (s *Server) none(*http.ServeMux) {}
func register(api *http.ServeMux) { api.HandleFunc("PUT /api/v1/d", nil) }
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/api/", s.apiMux())
	mux.HandleFunc("GET /healthz", nil)
	return mux
}`)
	assert.Empty(t, scan.errs)
	assert.Equal(t, []string{"GET /api/v1/a", "POST /api/v1/b", "DELETE /api/v1/c/{id}", "PUT /api/v1/d"}, patterns(scan.api))
	assert.ElementsMatch(t, []string{"/api/", "GET /healthz"}, patterns(scan.other))
}

func TestScanRefusesWhatItCannotFollow(t *testing.T) {
	for name, tc := range map[string]struct {
		body, extra, want string
	}{
		"another package": {
			body: "api := http.NewServeMux()\nother.Register(api)\nreturn api",
			want: "is passed to other.Register, which this test cannot follow",
		},
		"another receiver": {
			body:  "api := http.NewServeMux()\ns.v.routes(api)\nreturn api",
			extra: "func (v *vuln) routes(api *http.ServeMux) {}",
			want:  "is passed to s.v.routes",
		},
		"an alias": {
			body: "api := http.NewServeMux()\nx := api\nx.HandleFunc(\"GET /api/v1/hidden\", nil)\nreturn api",
			want: "the API mux api is used in a way this test cannot follow",
		},
		"a closure": {
			body: "api := http.NewServeMux()\nreg := func() { api.HandleFunc(\"GET /api/v1/ok\", nil) }\nreg()\nreturn api",
		},
		"a struct field": {
			body:  "api := http.NewServeMux()\ns.keep = holder{mux: api}\nreturn api",
			extra: "type holder struct{ mux *http.ServeMux }",
			want:  "used in a way this test cannot follow",
		},
		"no mux": {
			body: "return nil",
			want: "apiMux creates no mux",
		},
	} {
		t.Run(name, func(t *testing.T) {
			scan := scanOf(t, tc.body, tc.extra)
			if tc.want == "" {
				assert.Empty(t, scan.errs)
				return
			}
			require.NotEmpty(t, scan.errs)
			assert.Contains(t, strings.Join(scan.errs, "\n"), tc.want)
		})
	}
}

func TestScanWithoutAPIMux(t *testing.T) {
	fset, files := parseSources(t, map[string]string{"a.go": "package server\n\nfunc (s *Server) Handler() {}\n"})
	scan := scanMuxes(fset, files)
	assert.Equal(t, []string{"no (*Server).apiMux in internal/server: the scan has no root"}, scan.errs)
}

func TestCheckRegistrations(t *testing.T) {
	table := []Route{
		{Pattern: "GET /api/v1/a", Perm: Read},
		{Pattern: "POST /api/v1/gone", Perm: ConfigWrite},
		{Pattern: "GET /api/v1/later", Perm: Self, Planned: "M1a"},
	}
	scan := scanOf(t, `api := http.NewServeMux()
	api.HandleFunc("GET /api/v1/a", nil)
	api.HandleFunc("GET /api/v1/a", nil)
	api.HandleFunc("GET /api/v1/new", nil)
	api.HandleFunc(patternVar, nil)
	api.HandleFunc(pattern+"x", nil)
	return api`, `
const patternVar = "GET /api/v1/const"
var pattern = "GET /api/v1/"
func (s *Server) Handler() {
	mux := http.NewServeMux()
	mux.Handle("/api/", nil)
	mux.Handle(mcpserver.Path, nil)
	mux.Handle(otherPath, nil)
	mux.HandleFunc("GET /api/v1/bypass", nil)
	mux.HandleFunc("example.com/api/v1/hosted", nil)
	mux.HandleFunc("POST /agent/v1/push", nil)
	mux.HandleFunc("POST /api", nil)
	mux.HandleFunc("POST /v1/users", nil)
	mux.HandleFunc("GET /agent/v1/secrets", nil)
}`)
	require.Empty(t, scan.errs)
	errs := strings.Join(checkRegistrations(scan, table), "\n")
	for _, want := range []string{
		`"GET /api/v1/a" is also registered at`,
		`"GET /api/v1/new" has no entry in the authz route table`,
		`API route pattern patternVar is not a string literal`,
		`API route pattern pattern + "x" is not a string literal`,
		`route table entry "POST /api/v1/gone" matches no registered route`,
		`pattern otherPath is not a string literal`,
		`"GET /api/v1/bypass" is registered outside the API mux`,
		`"example.com/api/v1/hosted" is registered outside the API mux`,
		`"POST /api" is registered outside the API mux`,
		`"POST /v1/users" is registered outside the API mux`,
		`"GET /agent/v1/secrets" is registered outside the API mux`,
	} {
		assert.Contains(t, errs, want)
	}
	for _, notWant := range []string{"GET /api/v1/later", "mcpserver.Path", `"/api/"`, "POST /agent/v1/push"} {
		assert.NotContains(t, errs, notWant)
	}
	assert.Len(t, strings.Split(errs, "\n"), 11)
}

func TestUnknownPatternsAreDenied(t *testing.T) {
	for _, p := range []string{
		"", "/api/", "GET /api/v1/nope", "get /api/v1/checks", "GET /api/v1/checks/", "GET  /api/v1/checks",
		"/api/v1/checks", "POST /api/v1/checks", "GET /api/v1/status-pages/{id}/public",
	} {
		_, ok := Required(p)
		assert.False(t, ok, "%q", p)
	}
	perm, ok := Required("GET /api/v1/checks")
	assert.True(t, ok)
	assert.Equal(t, Read, perm)
	perm, ok = Required("POST /api/v1/config/reload")
	assert.True(t, ok)
	assert.Equal(t, ConfigReload, perm)
	perm, ok = Required("GET /api/v1/me")
	assert.True(t, ok, "planned routes have their permission already")
	assert.Equal(t, Self, perm)
}

func TestRouteTableIsWellFormed(t *testing.T) {
	routes := Routes()
	mux := http.NewServeMux()
	seen := map[string]bool{}
	for _, r := range routes {
		assert.False(t, seen[r.Pattern], "%s is listed twice", r.Pattern)
		seen[r.Pattern] = true
		assert.True(t, r.Perm.Valid(), "%s: unknown permission %q", r.Pattern, r.Perm)
		assert.NotEqual(t, ConfigSecrets, r.Perm, "%s: config.secrets is checked by the handlers", r.Pattern)
		method, path, ok := strings.Cut(r.Pattern, " ")
		assert.True(t, ok, "%s has no method", r.Pattern)
		assert.Contains(t, []string{"GET", "POST", "PUT", "PATCH", "DELETE"}, method, r.Pattern)
		assert.True(t, strings.HasPrefix(path, "/api/v1/"), "%s is not under /api/v1/", r.Pattern)
		assert.Contains(t, []string{"", "M1a", "M1b", "M1c", "M2", "M3"}, r.Planned, r.Pattern)
		// Every pattern must register next to the others: a conflict or a
		// bad pattern panics here.
		assert.NotPanics(t, func() { mux.HandleFunc(r.Pattern, func(http.ResponseWriter, *http.Request) {}) }, r.Pattern)
		got, ok := Required(r.Pattern)
		assert.True(t, ok, r.Pattern)
		assert.Equal(t, r.Perm, got, r.Pattern)
	}
	assert.Len(t, routes, len(coreRoutes)+len(editionRoutes))
	assert.True(t, slices.IsSortedFunc(routes, compareRoutes), "Routes is sorted by path, then method")
}

// The maintenance tokens reach exactly the routes they reached before the
// route table (maintenanceTokenRoutes in internal/server/tokens.go).
func TestMaintenanceTokensKeepTheirRoutes(t *testing.T) {
	assert.ElementsMatch(t, []string{
		"GET /api/v1/maintenance",
		"POST /api/v1/maintenance/windows",
		"GET /api/v1/maintenance/windows/{id}",
		"PATCH /api/v1/maintenance/windows/{id}",
		"DELETE /api/v1/maintenance/windows/{id}",
	}, reach(MaintenanceTokenPerms(), false))
}

// The relay token alone reaches the public status page and the login
// endpoints, nothing else.
func TestRelayTokenReach(t *testing.T) {
	assert.Equal(t, []string{"GET /api/v1/auth/config", "POST /api/v1/auth/link", "POST /api/v1/auth/passkey/begin",
		"POST /api/v1/auth/passkey/finish", "POST /api/v1/auth/password", "POST /api/v1/auth/setup", "POST /api/v1/auth/totp", "GET /api/v1/status-pages/{name}/public"},
		reach(RelayPerms(), false))
	for _, p := range reach(RelayPerms(), true) {
		perm, _ := Required(p)
		assert.Contains(t, []Perm{Public, AuthFlow}, perm, p)
	}
	assert.Contains(t, reach(RelayPerms(), true), "POST /api/v1/auth/password")
}

// A server.yaml MCP token reads everything a viewer reads, plus the audit
// log, and changes nothing.
func TestConfigMCPTokenReach(t *testing.T) {
	got := reach(ConfigMCPPerms(), false)
	assert.Contains(t, got, "GET /api/v1/audit")
	assert.Contains(t, got, "GET /api/v1/checks")
	assert.NotContains(t, got, "GET /api/v1/status-pages/{name}/public")
	for _, p := range got {
		if !strings.HasPrefix(p, "GET ") {
			assert.Equal(t, "POST /api/v1/alerting/preview", p, "only the side-effect-free preview is not a GET")
		}
	}
}

// reach is the patterns a permission set opens, sorted; planned routes only
// when withPlanned.
func reach(s PermSet, withPlanned bool) []string {
	out := []string{}
	for _, r := range Routes() {
		if (withPlanned || r.Planned == "") && s.Has(r.Perm) {
			out = append(out, r.Pattern)
		}
	}
	return out
}
