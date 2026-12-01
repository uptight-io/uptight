package config

import (
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// loopbackFixture is the table central and uptight-web both test against
// (web/test/config.test.js reads it too), so loopbackHost and the web's
// isLocalHost cannot drift apart.
var loopbackFixture = filepath.Join("..", "..", "web", "test", "fixtures", "loopback.json")

func TestLoopbackHostSharedTable(t *testing.T) {
	raw, err := os.ReadFile(loopbackFixture)
	require.NoError(t, err)
	var table struct {
		Cases []struct {
			Host     string `json:"host"`
			Loopback bool   `json:"loopback"`
		} `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(raw, &table))
	require.NotEmpty(t, table.Cases)

	for _, c := range table.Cases {
		t.Run(c.Host, func(t *testing.T) {
			public := "http://" + c.Host + ":8091/"
			u, err := url.Parse(public)
			require.NoError(t, err)
			require.Equal(t, c.Loopback, loopbackHost(u.Hostname()))

			t.Setenv("UPTIGHT_WEB_ALLOW_HTTP", "")
			err = checkPublicURL(public)
			if c.Loopback {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, "public_url must be https")
			}

			t.Setenv("UPTIGHT_WEB_ALLOW_HTTP", "1")
			require.NoError(t, checkPublicURL(public))
		})
	}
}

// UPTIGHT_WEB_ALLOW_HTTP reads as uptight-web's TRUE_RE does: 1, true, yes
// or on, in any case, with surrounding spaces ignored.
func TestAllowHTTPEnvParsing(t *testing.T) {
	const lan = "http://uptight.lan:8091"
	for _, v := range []string{"1", "true", "TRUE", "True", "yes", "YES", "on", "On", " 1 ", "\ttrue\n"} {
		t.Run("on "+strings.TrimSpace(v), func(t *testing.T) {
			t.Setenv("UPTIGHT_WEB_ALLOW_HTTP", v)
			require.True(t, envTrue("UPTIGHT_WEB_ALLOW_HTTP"))
			require.NoError(t, checkPublicURL(lan))
		})
	}
	for _, v := range []string{"", "0", "false", "no", "off", "y", "t", "enable", "11", "yes please"} {
		t.Run("off "+v, func(t *testing.T) {
			t.Setenv("UPTIGHT_WEB_ALLOW_HTTP", v)
			require.False(t, envTrue("UPTIGHT_WEB_ALLOW_HTTP"))
			require.ErrorContains(t, checkPublicURL(lan), "UPTIGHT_WEB_ALLOW_HTTP=1")
		})
	}
}

func TestAllowHTTPEnvThroughLoad(t *testing.T) {
	clearAuthEnv(t)
	t.Setenv("UPTIGHT_WEB_ALLOW_HTTP", "true")
	_, err := loadAuthYAML(t, strings.Replace(nativeAuth(""), "https://uptight.example.com", "http://uptight.lan", 1))
	require.NoError(t, err)
	t.Setenv("UPTIGHT_WEB_ALLOW_HTTP", "no")
	_, err = loadAuthYAML(t, strings.Replace(nativeAuth(""), "https://uptight.example.com", "http://uptight.lan", 1))
	require.ErrorContains(t, err, "must be https")
}
