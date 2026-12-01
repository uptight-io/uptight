package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// publicURLFixture is the table central and uptight-web both test against
// (uptight-web's centralconfig test reads it too), so ParsePublicURL's
// origin and the browser's cannot drift apart.
var publicURLFixture = filepath.Join("..", "..", "web", "test", "fixtures", "public_urls.json")

func TestPublicURLSharedTable(t *testing.T) {
	raw, err := os.ReadFile(publicURLFixture)
	require.NoError(t, err)
	var table struct {
		Cases []struct {
			Input     string `json:"input"`
			OK        bool   `json:"ok"`
			Origin    string `json:"origin"`
			Transport string `json:"transport"`
			AllowHTTP bool   `json:"allow_http"`
		} `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(raw, &table))
	require.Greater(t, len(table.Cases), 100)

	for _, c := range table.Cases {
		t.Run(c.Input, func(t *testing.T) {
			p, err := ParsePublicURL(c.Input, c.AllowHTTP)
			if !c.OK {
				require.Error(t, err)
				require.Equal(t, PublicURL{}, p)
				if strings.Contains(c.Input, "s3cret@") {
					require.NotContains(t, err.Error(), "s3cret", "errors never repeat a password")
				}
				return
			}
			require.NoError(t, err)
			require.Equal(t, c.Origin, p.Origin)
			require.Equal(t, c.Transport, p.Transport)
			require.Contains(t, []string{TransportHTTPS, TransportLocalhost, TransportPlainHTTP}, p.Transport)
		})
	}
}

func TestPublicURLMessages(t *testing.T) {
	for in, want := range map[string]string{
		"http://192.168.1.10:8091":          "use https://192.168.1.10:8091 (uptight-web serves https itself) or auth.allow_http: true",
		"http://uptight.lan":                "use https://uptight.lan:8091",
		"https://uptight.example.com.":      "must not end with a dot",
		"https://[::ffff:127.0.0.1]":        "IPv4-mapped",
		"https://upt%69ght.example.com":     "must not contain %",
		"https://bücher.example":            "punycode",
		"https://uptight.example.com:":      "empty port",
		"https://uptight.example.com:08091": "must not start with 0",
		"https://uptight.example.com/x":     "must have no path",
		"https://uptight.example.com/?":     "no query or fragment",
		"https://user:pw@uptight.lan":       "must not contain a user name or password",
		"http://127.1:8091":                 "ends in a number",
		"ftp://uptight.example.com":         "must start with https:// or http://",
	} {
		t.Run(in, func(t *testing.T) {
			_, err := ParsePublicURL(in, false)
			require.ErrorContains(t, err, want)
		})
	}
}

func TestPublicURLThroughLoad(t *testing.T) {
	clearAuthEnv(t)
	lan := func(body string) string {
		return strings.Replace(body, "https://uptight.example.com", "http://uptight.lan:8091", 1)
	}

	// Native: plain http on a LAN host needs auth.allow_http.
	_, err := loadAuthYAML(t, lan(nativeAuth("")))
	require.ErrorContains(t, err, "auth.allow_http: true")
	c, err := loadAuthYAML(t, lan(nativeAuth("  allow_http: true\n")))
	require.NoError(t, err)
	require.Equal(t, "http://uptight.lan:8091", c.PublicOrigin())
	require.Equal(t, TransportPlainHTTP, c.PublicTransport())
	// Plain http on the network is allowed, and said out loud at start.
	require.Contains(t, strings.Join(c.Auth.Warnings(), "\n"),
		"auth.allow_http: sign-in at http://uptight.lan:8091 runs over plain http")
	// Not on loopback, where nothing crosses the network.
	c, err = loadAuthYAML(t, strings.Replace(nativeAuth("  allow_http: true\n"), "https://uptight.example.com",
		"http://localhost:8091", 1))
	require.NoError(t, err)
	require.NotContains(t, strings.Join(c.Auth.Warnings(), "\n"), "runs over plain http")

	// The old variable is no longer read, only warned about.
	t.Setenv("UPTIGHT_WEB_ALLOW_HTTP", "1")
	_, err = loadAuthYAML(t, lan(nativeAuth("")))
	require.ErrorContains(t, err, "auth.allow_http: true")
	c, err = loadAuthYAML(t, nativeAuth(""))
	require.NoError(t, err)
	require.Contains(t, c.Auth.Warnings(), "UPTIGHT_WEB_ALLOW_HTTP is no longer read; set auth.allow_http in server.yaml")
	t.Setenv("UPTIGHT_WEB_ALLOW_HTTP", "")

	// Header mode accepts plain http anywhere: it has no sessions.
	c, err = loadAuthYAML(t, lan(authBase()+"auth:\n  mode: header\n"))
	require.NoError(t, err)
	require.Equal(t, TransportPlainHTTP, c.PublicTransport())
	require.Equal(t, "http://uptight.lan:8091", c.PublicOrigin())
	// allow_http has no effect there, and says so.
	c, err = loadAuthYAML(t, authBase()+"auth:\n  mode: header\n  allow_http: true\n")
	require.NoError(t, err)
	require.Contains(t, c.Auth.Warnings(), "auth.allow_http has no effect in header mode")

	// But the form is checked in every mode.
	for _, mode := range []string{"header", "native"} {
		body := strings.Replace(nativeAuth(""), "mode: native", "mode: "+mode, 1)
		_, err = loadAuthYAML(t, strings.Replace(body, "https://uptight.example.com", "x", 1))
		require.ErrorContains(t, err, "public_url must start with https:// or http://", mode)
		_, err = loadAuthYAML(t, strings.Replace(body, "https://uptight.example.com", "https://uptight.example.com/uptight", 1))
		require.ErrorContains(t, err, "must have no path", mode)
	}

	// Loopback http needs nothing.
	c, err = loadAuthYAML(t, strings.Replace(nativeAuth(""), "https://uptight.example.com", "http://localhost:8091", 1))
	require.NoError(t, err)
	require.Equal(t, TransportLocalhost, c.PublicTransport())

	// No public_url: no origin and no transport.
	c, err = loadAuthYAML(t, strings.Replace(authBase(), "public_url: https://uptight.example.com\n", "", 1)+"auth:\n  mode: header\n")
	require.NoError(t, err)
	require.Empty(t, c.PublicOrigin())
	require.Empty(t, c.PublicTransport())

	// A config built in Go reads public_url on demand.
	built := &ServerConfig{PublicURL: "HTTPS://Uptight.Example.com:443/"}
	require.Equal(t, "https://uptight.example.com", built.PublicOrigin())
	require.Equal(t, TransportHTTPS, built.PublicTransport())
}

func TestLoadServerConfigWithSkipPublicURLRequired(t *testing.T) {
	clearAuthEnv(t)
	noURL := strings.Replace(nativeAuth(""), "public_url: https://uptight.example.com\n", "", 1)
	_, err := loadAuthYAML(t, noURL)
	require.ErrorContains(t, err, "public_url")

	c, err := LoadServerConfigWith(writeServerYAML(t, noURL), LoadOptions{SkipPublicURLRequired: true})
	require.NoError(t, err)
	require.True(t, c.Auth.Native())
	require.Empty(t, c.PublicOrigin())

	// The form of a public_url that is set is still checked.
	_, err = LoadServerConfigWith(writeServerYAML(t, noURL+"public_url: https://x.example.com/path\n"),
		LoadOptions{SkipPublicURLRequired: true})
	require.ErrorContains(t, err, "must have no path")

	// The other requirements stay.
	_, err = LoadServerConfigWith(writeRawServerYAML(t, strings.Replace(authBase(), "public_url: https://uptight.example.com\n", "", 1)),
		LoadOptions{SkipPublicURLRequired: true})
	require.ErrorContains(t, err, "auth.secret_key")
	require.NotContains(t, err.Error(), "; public_url")
}
