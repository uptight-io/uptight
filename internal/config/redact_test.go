package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func pw(ba *BasicAuth) *string {
	if ba == nil {
		return nil
	}
	return ba.Password
}

func TestRedactCheck(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   *string
		want *string
	}{
		{"literal", new("hunter2"), new(Redacted)},
		{"secret reference", new("${secret:x}"), new("${secret:x}")},
		{"not a whole reference", new("x${secret:x}"), new(Redacted)},
		{"flow variable", new("${tok}"), new("${tok}")},
		{"literal around a flow variable", new("pre${tok}"), new(Redacted)},
		{"empty", new(""), new("")},
		{"missing", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := Check{Name: "f", Type: "http-flow", BasicAuth: &BasicAuth{Username: "u", Password: tc.in},
				Steps: []Step{{Method: "GET", URL: "https://x/0"},
					{Method: "GET", URL: "https://x/1", BasicAuth: &BasicAuth{Username: "s", Password: tc.in}}}}
			out := RedactCheck(in)
			require.Equal(t, tc.want, pw(out.BasicAuth))
			require.Equal(t, tc.want, pw(out.Steps[1].BasicAuth))
			require.Nil(t, out.Steps[0].BasicAuth)
			require.Equal(t, "u", out.BasicAuth.Username)
			require.Equal(t, "s", out.Steps[1].BasicAuth.Username)
			// The input is not modified and shares no pointer with the output.
			require.Equal(t, tc.in, pw(in.BasicAuth))
			require.Equal(t, tc.in, pw(in.Steps[1].BasicAuth))
			if tc.in != nil {
				require.NotSame(t, in.BasicAuth.Password, out.BasicAuth.Password)
				require.NotSame(t, in.Steps[1].BasicAuth.Password, out.Steps[1].BasicAuth.Password)
			}
			require.NotSame(t, in.BasicAuth, out.BasicAuth)
		})
	}

	h := Check{Name: "h", Type: "http", URL: "https://x", BasicAuth: &BasicAuth{Username: "u", Password: new("p")}}
	require.Equal(t, Redacted, *RedactCheck(h).BasicAuth.Password)
	require.Equal(t, "p", *h.BasicAuth.Password)
	plain := Check{Name: "p", Type: "ping", Host: "h"}
	require.Equal(t, plain, RedactCheck(plain))
}

func TestKeepRedactedPasswords(t *testing.T) {
	ba := func(u, p string) *BasicAuth { return &BasicAuth{Username: u, Password: new(p)} }
	flow := func(top, a, b *BasicAuth, urlA, urlB string) Check {
		return Check{Name: "f", Type: "http-flow", BasicAuth: top, Steps: []Step{
			{Method: "GET", URL: urlA, BasicAuth: a},
			{Method: "GET", URL: urlB, BasicAuth: b},
		}}
	}
	const urlA, urlB = "https://a.example/x", "https://b.example:8443/y"
	prev := flow(ba("u", "p0"), ba("a", "pa"), ba("b", "pb"), urlA, urlB)
	r := Redacted
	got := func(c Check) [3]string {
		return [3]string{*c.BasicAuth.Password, *c.Steps[0].BasicAuth.Password, *c.Steps[1].BasicAuth.Password}
	}

	t.Run("all redacted", func(t *testing.T) {
		next := flow(ba("u", r), ba("a", r), ba("b", r), urlA, urlB)
		require.Equal(t, [3]string{"p0", "pa", "pb"}, got(KeepRedactedPasswords(next, prev)))
		require.Equal(t, [3]string{r, r, r}, got(next), "next is not modified")
	})
	t.Run("username changed at the check level", func(t *testing.T) {
		next := flow(ba("u2", r), ba("a", r), ba("b", r), urlA, urlB)
		require.Equal(t, [3]string{r, "pa", "pb"}, got(KeepRedactedPasswords(next, prev)))
	})
	t.Run("steps swapped", func(t *testing.T) {
		next := flow(ba("u", r), ba("b", r), ba("a", r), urlB, urlA)
		require.Equal(t, [3]string{"p0", r, r}, got(KeepRedactedPasswords(next, prev)))
	})
	t.Run("typed password", func(t *testing.T) {
		next := flow(ba("u", "new-pass"), ba("a", r), ba("b", r), urlA, urlB)
		require.Equal(t, [3]string{"new-pass", "pa", "pb"}, got(KeepRedactedPasswords(next, prev)))
	})
	t.Run("prev without basic_auth", func(t *testing.T) {
		next := flow(ba("u", r), ba("a", r), ba("b", r), urlA, urlB)
		bare := flow(nil, nil, nil, urlA, urlB)
		require.Equal(t, [3]string{r, r, r}, got(KeepRedactedPasswords(next, bare)))
		noPw := flow(&BasicAuth{Username: "u"}, &BasicAuth{Username: "a"}, nil, urlA, urlB)
		require.Equal(t, [3]string{r, r, r}, got(KeepRedactedPasswords(next, noPw)))
	})
	t.Run("step moved to another host", func(t *testing.T) {
		next := flow(ba("u", r), ba("a", r), ba("b", r), "https://evil.example/x", urlB)
		require.Equal(t, [3]string{r, r, "pb"}, got(KeepRedactedPasswords(next, prev)))
	})
	t.Run("step scheme or port changed", func(t *testing.T) {
		for _, u := range []string{"http://b.example:8443/y", "https://b.example/y", "https://B.example:9443/y"} {
			next := flow(ba("u", r), ba("a", r), ba("b", r), urlA, u)
			require.Equal(t, r, got(KeepRedactedPasswords(next, prev))[2], u)
		}
	})
	t.Run("unparsable URL", func(t *testing.T) {
		bad := "https://b.example:8443/y\x7f"
		next := flow(ba("u", r), ba("a", r), ba("b", r), urlA, bad)
		require.Equal(t, [3]string{r, "pa", r}, got(KeepRedactedPasswords(next, prev)))
		require.Equal(t, [3]string{r, "pa", r}, got(KeepRedactedPasswords(flow(ba("u", r), ba("a", r), ba("b", r), urlA, urlB),
			flow(ba("u", "p0"), ba("a", "pa"), ba("b", "pb"), urlA, bad))))
	})
	t.Run("only paths and queries changed", func(t *testing.T) {
		next := flow(ba("u", r), ba("a", r), ba("b", r), "https://a.example/z?q=1", "https://b.example:8443/other")
		require.Equal(t, [3]string{"p0", "pa", "pb"}, got(KeepRedactedPasswords(next, prev)))
	})
	t.Run("extra step on another host", func(t *testing.T) {
		next := flow(ba("u", r), ba("a", r), ba("b", r), urlA, urlB)
		next.Steps = append(next.Steps, Step{Method: "GET", URL: "https://c.example/"})
		require.Equal(t, [3]string{r, "pa", "pb"}, got(KeepRedactedPasswords(next, prev)))
	})
	t.Run("http check", func(t *testing.T) {
		h := func(u, p string) Check {
			return Check{Name: "h", Type: "http", URL: u, BasicAuth: ba("u", p)}
		}
		old := h("https://h.example/", "p0")
		require.Equal(t, r, *KeepRedactedPasswords(h("https://other.example/", r), old).BasicAuth.Password)
		require.Equal(t, "p0", *KeepRedactedPasswords(h("https://h.example/health", r), old).BasicAuth.Password)
		require.Equal(t, r, *KeepRedactedPasswords(h("http://h.example/", r), old).BasicAuth.Password)
	})
}

func TestRedactSpecText(t *testing.T) {
	out := RedactSpecText("basic_auth:\n  username: u\n  password: hunter2\n")
	require.Contains(t, out, "password: '[redacted]'")
	require.NotContains(t, out, "hunter2")
	require.Contains(t, out, "username: u")

	out = RedactSpecText("basic_auth: { username: u, password: \"hunter2\" }")
	require.Contains(t, out, "'[redacted]'")
	require.NotContains(t, out, "hunter2")

	out = RedactSpecText("steps:\n  - get: https://x\n    basic_auth:\n      username: u\n      password: 'step pw'\n")
	require.Contains(t, out, "'[redacted]'")
	require.NotContains(t, out, "step pw")

	for _, s := range []string{"password: ${secret:p}\n", "bogus: 1\n", "password: \"\"\n"} {
		require.Equal(t, s, RedactSpecText(s))
	}

	// Text that is not YAML at all: everything after password: on the line.
	out = RedactSpecText("bogus: [\npassword: lit-pass } more\n")
	require.NotContains(t, out, "lit-pass")
	require.Contains(t, out, "password: '[redacted]'")
	require.Equal(t, "bogus: [\npassword: ${secret:p}\n", RedactSpecText("bogus: [\npassword: ${secret:p}\n"))
}
