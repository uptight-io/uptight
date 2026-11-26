package imageref

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNormalize(t *testing.T) {
	for in, want := range map[string]string{
		"nginx":                                    "nginx",
		"nginx:1.25.4":                             "nginx",
		"NGINX:Latest":                             "nginx",
		"library/nginx":                            "nginx",
		"docker.io/library/nginx:1.25":             "nginx",
		"index.docker.io/library/nginx":            "nginx",
		"registry-1.docker.io/library/redis:7":     "redis",
		"docker.io/datadog/agent:7":                "datadog/agent",
		"datadog/agent@sha256:" + hex64:            "datadog/agent",
		"nginx:1.25@sha256:" + hex64:               "nginx",
		"quay.io/oauth2-proxy/oauth2-proxy:v7.6.0": "oauth2-proxy/oauth2-proxy",
		"quay.io/library/foo":                      "library/foo", // only Docker Hub has library/
		"123456789012.dkr.ecr.eu-west-1.amazonaws.com/shop/api:sha-1a2b": "shop/api",
		"gcr.io/my-project/team/worker@sha256:" + hex64:                  "my-project/team/worker",
		"europe-docker.pkg.dev/proj/repo/img:1":                          "proj/repo/img",
		"ghcr.io/org/app:main":                                           "org/app",
		"localhost:5000/app:dev":                                         "app",
		"localhost/app":                                                  "app",
		"registry.local:5000/team/app":                                   "team/app",
		"user:secret@registry.example.com/team/app:1":                    "team/app",
		"https://user:secret@registry.example.com/team/app":              "team/app",
		"sha256:" + hex64:                                                "",
		hex64:                                                            "",
		"":                                                               "",
		"  nginx  ":                                                      "nginx",
	} {
		require.Equal(t, want, Normalize(in), "%q", in)
	}
}

const hex64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestStripUserinfo(t *testing.T) {
	for in, want := range map[string]string{
		"user:pass@registry.example.com/team/app:1": "registry.example.com/team/app:1",
		"https://u:p@host:5000/app":                 "host:5000/app",
		"nginx@sha256:" + hex64:                     "nginx@sha256:" + hex64,
		"team/app@sha256:" + hex64:                  "team/app@sha256:" + hex64,
		"nginx:1.25":                                "nginx:1.25",
		"u:p@nginx":                                 "nginx",
	} {
		require.Equal(t, want, StripUserinfo(in), "%q", in)
	}
}

func TestMatch(t *testing.T) {
	for _, tc := range []struct {
		pattern, image string
		want           bool
	}{
		{"nginx", "nginx:1.25.4", true},
		{"nginx", "docker.io/library/nginx", true},
		{"nginx", "nginx-proxy", false},
		{"nginx*", "nginx-proxy:1", true},
		{"oauth2-proxy/*", "quay.io/oauth2-proxy/oauth2-proxy:v7.6.0", true},
		{"datadog/agent", "gcr.io/datadoghq/agent:7", false},
		{"datadog*/agent", "gcr.io/datadoghq/agent:7", true},
		{"datadog/agent", "public.ecr.aws/datadog/agent:latest", true},
		// "*" crosses "/".
		{"shop/*", "123456789012.dkr.ecr.us-east-1.amazonaws.com/shop/team/api:1", true},
		{"*/api", "registry.example.com/shop/team/api", true},
		{"*", "anything/at/all", true},
		{"s?op/api", "shop/api", true},
		{"shop/ap", "shop/api", false},
		// An image ID names no image.
		{"*", "sha256:" + hex64, false},
		{"*", "", false},
	} {
		require.Equal(t, tc.want, Match(tc.pattern, tc.image), "%q ~ %q", tc.pattern, tc.image)
	}
}

func TestCheck(t *testing.T) {
	for _, p := range []string{"nginx", "oauth2-proxy/*", "*/agent", "*", "s?op/api", "my-project/team/worker"} {
		require.NoError(t, Check(p), p)
	}
	for p, want := range map[string]string{
		"":                        "empty",
		"nginx:1.25":              `use "nginx"`,
		"quay.io/oauth2-proxy/*":  `use "oauth2-proxy/*"`,
		"docker.io/library/nginx": `use "nginx"`,
		"library/nginx":           `use "nginx"`,
		"Nginx":                   `use "nginx"`,
		"nginx@sha256:" + hex64:   `use "nginx"`,
		"sha256:" + hex64:         "names no image",
		"a b":                     "space or control",
		"*.io/x":                  `use "x"`,
		string(make([]byte, 300)): "longer than 256",
	} {
		err := Check(p)
		require.Error(t, err, "%q", p)
		require.Contains(t, err.Error(), want, "%q", p)
	}
}
