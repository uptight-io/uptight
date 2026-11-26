package agentproto

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestValidateRemediationOrder(t *testing.T) {
	ok := RemediationOrder{ID: "12", Packages: []RemediationPackage{{"openssl", "3.0.13-0ubuntu3.2"}, {"libssl3t64", "3.0.13-0ubuntu3.2"}, {"g++-13", "1:13.2.0-23ubuntu4"}}}
	require.NoError(t, ValidateRemediationOrder(ok))

	many := RemediationOrder{ID: "1"}
	for i := range MaxRemediationPackages + 1 {
		many.Packages = append(many.Packages, RemediationPackage{Name: "p" + strings.Repeat("x", i+1), Version: "1"})
	}
	for _, tc := range []struct {
		o    RemediationOrder
		want string
	}{
		{RemediationOrder{ID: "", Packages: ok.Packages}, "invalid request id"},
		{RemediationOrder{ID: "a/b", Packages: ok.Packages}, "invalid request id"},
		{RemediationOrder{ID: strings.Repeat("a", 65), Packages: ok.Packages}, "invalid request id"},
		{RemediationOrder{ID: "1"}, "no packages"},
		{many, "more than 50 packages"},
		{RemediationOrder{ID: "1", Packages: []RemediationPackage{{"OpenSSL", "1"}}}, "invalid package name"},
		{RemediationOrder{ID: "1", Packages: []RemediationPackage{{"openssl:amd64", "1"}}}, "invalid package name"},
		{RemediationOrder{ID: "1", Packages: []RemediationPackage{{"-o", "1"}}}, "invalid package name"},
		{RemediationOrder{ID: "1", Packages: []RemediationPackage{{"a", "1"}}}, "invalid package name"},
		{RemediationOrder{ID: "1", Packages: []RemediationPackage{{"openssl", "1 2"}}}, "openssl: invalid version"},
		{RemediationOrder{ID: "1", Packages: []RemediationPackage{{"openssl", "$(reboot)"}}}, "openssl: invalid version"},
		{RemediationOrder{ID: "1", Packages: []RemediationPackage{{"openssl", ""}}}, "openssl: invalid version"},
		{RemediationOrder{ID: "1", Packages: []RemediationPackage{{"openssl", "1"}, {"openssl", "2"}}}, "openssl: named twice"},
	} {
		require.EqualError(t, ValidateRemediationOrder(tc.o), tc.want)
	}
}

func TestIsKernelPackage(t *testing.T) {
	for _, n := range []string{"linux-image-generic", "linux-image-6.8.0-45-generic", "linux-modules-6.8.0-45-generic",
		"linux-headers-generic", "linux-generic-hwe-22.04", "linux-aws", "linux-firmware", "linux-image-amd64"} {
		require.True(t, IsKernelPackage(n), n)
	}
	for _, n := range []string{"linux-libc-dev", "linux-base", "linux-tools-common", "openssl", "util-linux"} {
		require.False(t, IsKernelPackage(n), n)
	}
}

func TestRemediationWireCompat(t *testing.T) {
	// An old central's response decodes in a new agent without the fields,
	// and a new response in an old agent's types is ignored (no
	// DisallowUnknownFields on the push response).
	var resp PushResponse
	require.NoError(t, json.Unmarshal([]byte(`{"assignment_version":"x","push_interval_ms":15000}`), &resp))
	require.Nil(t, resp.Remediation)
	b, err := json.Marshal(PushRequest{AgentID: "a"})
	require.NoError(t, err)
	require.NotContains(t, string(b), "remediation", "omitted when unset")
	b, err = json.Marshal(PushResponse{})
	require.NoError(t, err)
	require.NotContains(t, string(b), "remediation")
}

func TestSanitizeRemediationResult(t *testing.T) {
	r := RemediationResult{ID: "1", State: RemediationFailed, Reason: strings.Repeat("é", 400), Output: "a" + strings.Repeat("b", MaxRemediationOutput+10),
		Packages: []RemediationPackageResult{{Name: "openssl", Target: "3.1", From: "bad version", To: "3.2", State: PkgUpgraded}}, At: time.Now()}
	got, err := SanitizeRemediationResult(r)
	require.NoError(t, err)
	require.LessOrEqual(t, len(got.Reason), MaxRemediationText)
	require.True(t, strings.HasPrefix(got.Reason, "é"))
	require.Len(t, got.Output, MaxRemediationOutput)
	require.Empty(t, got.Packages[0].From)
	require.Equal(t, "3.2", got.Packages[0].To)

	for _, bad := range []RemediationResult{
		{ID: "../x", State: RemediationFailed},
		{ID: "1", State: "done"},
		{ID: "1", State: RemediationFailed, Packages: []RemediationPackageResult{{Name: "openssl", State: "exploded"}}},
		{ID: "1", State: RemediationFailed, Packages: []RemediationPackageResult{{Name: "a b", State: PkgFailed}}},
	} {
		_, err := SanitizeRemediationResult(bad)
		require.Error(t, err)
	}
}
