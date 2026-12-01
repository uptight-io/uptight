package selfupdate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// testKey is a fixed Ed25519 key pair for the tests.
func testKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(bytes.NewReader(bytes.Repeat([]byte{7}, 64)))
	require.NoError(t, err)
	return pub, priv
}

// keyList is a key list.
func keyList(k ...ed25519.PublicKey) []ed25519.PublicKey { return k }

func sumHex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// signed is the .sig file of bin as rel (its SHA256 filled in).
func signed(priv ed25519.PrivateKey, rel Release, bin []byte) []byte {
	rel.SHA256 = sumHex(bin)
	return FormatSig(rel, ed25519.Sign(priv, rel.Message()))
}

func TestMessageIsCanonical(t *testing.T) {
	r := Release{Version: "1.2.3", GOOS: "darwin", GOARCH: "arm64", SHA256: strings.Repeat("ab", 32)}
	require.Equal(t, "uptight-agent-release-v1\n1.2.3\ndarwin\narm64\n"+strings.Repeat("ab", 32)+"\n", string(r.Message()))
	require.Equal(t, "uptight-agent-1.2.3-darwin-arm64", BinaryName("1.2.3", "darwin", "arm64"))
	require.Equal(t, "uptight-agent-1.2.3-windows-amd64.exe", BinaryName("1.2.3", "windows", "amd64"))
}

func TestSignatureVerify(t *testing.T) {
	pub, priv := testKey(t)
	bin := []byte("the agent binary")
	rel := Release{Version: "1.2.3", GOOS: "linux", GOARCH: "amd64"}
	raw := signed(priv, rel, bin)
	sig, err := ParseSig(raw)
	require.NoError(t, err)
	want := rel
	want.SHA256 = sumHex(bin)
	require.Equal(t, want, sig.Release)
	require.NoError(t, sig.Check(keyList(pub), want), "good")

	t.Run("tampered binary", func(t *testing.T) {
		w := want
		w.SHA256 = sumHex([]byte("the agent binary!"))
		require.ErrorContains(t, sig.Check(keyList(pub), w), "does not match the signed")
	})
	t.Run("wrong version", func(t *testing.T) {
		w := want
		w.Version = "1.2.4"
		require.ErrorContains(t, sig.Check(keyList(pub), w), "the signature is for version 1.2.3, not 1.2.4")
	})
	t.Run("wrong os", func(t *testing.T) {
		w := want
		w.GOOS = "darwin"
		require.ErrorContains(t, sig.Check(keyList(pub), w), "the signature is for linux/amd64, not darwin/amd64")
	})
	t.Run("wrong arch", func(t *testing.T) {
		w := want
		w.GOARCH = "arm64"
		require.ErrorContains(t, sig.Check(keyList(pub), w), "not linux/arm64")
	})
	t.Run("fields edited after signing", func(t *testing.T) {
		// Relabelling a linux release as darwin breaks the signature.
		edited := bytes.Replace(raw, []byte("\nlinux\n"), []byte("\ndarwin\n"), 1)
		s, err := ParseSig(edited)
		require.NoError(t, err)
		w := want
		w.GOOS = "darwin"
		require.ErrorContains(t, s.Check(keyList(pub), w), "does not verify")
	})
	t.Run("another key", func(t *testing.T) {
		other, _, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		require.ErrorContains(t, sig.Check(keyList(other), want), "does not verify with this build's release key")
		require.ErrorContains(t, sig.Check(keyList(other, other[:31]), want), "not an Ed25519 public key")
		require.ErrorContains(t, sig.Check(nil, want), "this build has no release key")
	})
	t.Run("any key of the list", func(t *testing.T) {
		a, _, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		b, _, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		require.NoError(t, sig.Check(keyList(a, pub), want), "the signing key second")
		require.NoError(t, sig.Check(keyList(a, b, pub), want), "the signing key last of three")
		require.ErrorContains(t, sig.Check(keyList(a, b), want), "does not verify with any of this build's 2 release keys")
	})
}

func TestParseSigIsStrict(t *testing.T) {
	_, priv := testKey(t)
	good := signed(priv, Release{Version: "1.2.3", GOOS: "linux", GOARCH: "amd64"}, []byte("x"))
	lines := strings.Split(strings.TrimSuffix(string(good), "\n"), "\n")
	join := func(ls ...string) []byte { return []byte(strings.Join(ls, "\n") + "\n") }
	with := func(i int, v string) []byte {
		ls := append([]string(nil), lines...)
		ls[i] = v
		return join(ls...)
	}
	for name, tc := range map[string]struct {
		raw  []byte
		want string
	}{
		"oversized":            {append(good, bytes.Repeat([]byte("x"), MaxSigBytes)...), "larger than"},
		"empty":                {nil, "does not end with a newline"},
		"no final newline":     {good[:len(good)-1], "does not end with a newline"},
		"carriage returns":     {bytes.ReplaceAll(good, []byte("\n"), []byte("\r\n")), "carriage return"},
		"extra line":           {append(append([]byte(nil), good...), "extra\n"...), "7 lines, want 6"},
		"missing line":         {join(lines[:5]...), "5 lines, want 6"},
		"wrong format line":    {with(0, "uptight-agent-release-v2"), "does not start with"},
		"prerelease version":   {with(1, "1.2.3-rc1"), "is not x.y.z"},
		"v prefix":             {with(1, "v1.2.3"), "is not x.y.z"},
		"bad goos":             {with(2, "Linux"), "goos"},
		"bad goarch":           {with(3, "amd 64"), "goarch"},
		"upper-case sha":       {with(4, strings.ToUpper(lines[4])), "sha256"},
		"short sha":            {with(4, lines[4][:62]), "sha256"},
		"short signature":      {with(5, base64.StdEncoding.EncodeToString(make([]byte, 63))), "not 64 bytes"},
		"signature not base64": {with(5, strings.Repeat("!", 88)), "not 64 bytes"},
		"signature with space": {with(5, " "+lines[5]), "not 64 bytes"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseSig(tc.raw)
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func TestParsePublicKey(t *testing.T) {
	pub, _ := testKey(t)
	got, err := ParsePublicKey(base64.StdEncoding.EncodeToString(pub))
	require.NoError(t, err)
	require.True(t, pub.Equal(got))
	for _, bad := range []string{"", "abc", base64.StdEncoding.EncodeToString(pub[:31]), base64.URLEncoding.EncodeToString(bytes.Repeat([]byte{0xff}, 32))} {
		_, err := ParsePublicKey(bad)
		require.Error(t, err, bad)
	}
}

func TestParsePublicKeys(t *testing.T) {
	var ks []ed25519.PublicKey
	var b64 []string
	for i := range 4 {
		pub, _, err := ed25519.GenerateKey(bytes.NewReader(bytes.Repeat([]byte{byte(i + 1)}, 64)))
		require.NoError(t, err)
		ks = append(ks, pub)
		b64 = append(b64, base64.StdEncoding.EncodeToString(pub))
	}
	for _, n := range []int{1, 2, 3} {
		list := strings.Join(b64[:n], ",")
		got, err := ParsePublicKeys(list + "\n")
		require.NoError(t, err, list)
		require.Len(t, got, n)
		for i := range n {
			require.True(t, ks[i].Equal(got[i]))
		}
		require.Equal(t, list, FormatPublicKeys(got), "round trip")
	}
	for in, want := range map[string]string{
		"":                                   "no release key",
		" \n":                                "no release key",
		strings.Join(b64, ","):               "4 release keys, at most 3",
		b64[0] + ",":                         "release key 2 of 2 is empty",
		"," + b64[0]:                         "release key 1 of 2 is empty",
		b64[0] + ", " + b64[1]:               "release key 2 of 2 is empty or has spaces",
		b64[0] + ",abc":                      "release key 2 of 2: not a base64 Ed25519 public key",
		b64[0] + "," + b64[1] + "," + b64[0]: "release key 3 of 3 is listed twice",
		b64[0] + ";" + b64[1]:                "not a base64 Ed25519 public key",
	} {
		_, err := ParsePublicKeys(in)
		require.ErrorContains(t, err, want, in)
	}
}

func TestValidateBaseURL(t *testing.T) {
	for raw, want := range map[string]string{
		"https://dl.example.com/uptight-agent/": "https://dl.example.com/uptight-agent",
		"https://dl.example.com":                "https://dl.example.com",
		"HTTPS://dl.example.com/a":              "HTTPS://dl.example.com/a",
	} {
		got, err := ValidateBaseURL(raw, false)
		require.NoError(t, err, raw)
		require.Equal(t, want, got)
	}
	for raw, want := range map[string]string{
		"http://dl.example.com":          "must use https (set allow_insecure_http: true to override)",
		"ftp://dl.example.com":           "must be an https URL",
		"dl.example.com/x":               "must be an https URL",
		"https:///path":                  "has no host",
		"https://u:p@dl.example.com":     "credentials",
		"https://dl.example.com/?v=1":    "query",
		"https://dl.example.com/#frag":   "fragment",
		"https://dl.example.com/x?":      "query",
		"https://dl.example.com/%zz/bad": "not a URL",
	} {
		_, err := ValidateBaseURL(raw, false)
		require.ErrorContains(t, err, want, raw)
	}
	got, err := ValidateBaseURL("http://mirror.lab:8080/a", true)
	require.NoError(t, err)
	require.Equal(t, "http://mirror.lab:8080/a", got)
}
