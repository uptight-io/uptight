package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// imdsAnswer is a canned IMDS answer for one path in imdsFake's meta map.
type imdsAnswer struct {
	status int
	body   string
	hang   bool
}

// imdsFake is a fake IMDSv2. meta, keyed by the full request path, overrides
// the built-in answers after the token check.
func imdsFake(t *testing.T, tagsStatus int, tags map[string]string, tokenStatus int, placement int, meta map[string]imdsAnswer) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && r.URL.Path == "/latest/api/token" {
			if r.Header.Get("X-aws-ec2-metadata-token-ttl-seconds") != "300" {
				http.Error(w, "bad ttl", 400)
				return
			}
			if tokenStatus != 200 {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write([]byte("tok123"))
			return
		}
		if r.Method != http.MethodGet || r.Header.Get("X-aws-ec2-metadata-token") != "tok123" {
			http.Error(w, "unauthorized", 401)
			return
		}
		if a, ok := meta[r.URL.Path]; ok {
			if a.hang {
				<-r.Context().Done()
				return
			}
			w.WriteHeader(a.status)
			_, _ = w.Write([]byte(a.body))
			return
		}
		switch r.URL.Path {
		case "/latest/meta-data/instance-id":
			_, _ = w.Write([]byte("i-0abc"))
		case "/latest/meta-data/placement/region":
			_, _ = w.Write([]byte("us-east-1"))
		case "/latest/meta-data/instance-type", "/latest/meta-data/placement/availability-zone":
			if placement != 200 {
				http.Error(w, "nope", placement)
				return
			}
			if r.URL.Path == "/latest/meta-data/instance-type" {
				_, _ = w.Write([]byte("t3.large"))
				return
			}
			_, _ = w.Write([]byte("us-east-1b\n"))
		case "/latest/meta-data/tags/instance":
			if tagsStatus != 200 {
				http.Error(w, "nope", tagsStatus)
				return
			}
			s := ""
			for k := range tags {
				s += k + "\n"
			}
			_, _ = w.Write([]byte(s))
		default:
			const p = "/latest/meta-data/tags/instance/"
			if len(r.URL.Path) > len(p) && r.URL.Path[:len(p)] == p {
				if v, ok := tags[r.URL.Path[len(p):]]; ok {
					_, _ = w.Write([]byte(v))
					return
				}
			}
			http.NotFound(w, r)
		}
	})
	s := httptest.NewServer(mux)
	t.Cleanup(s.Close)
	return s
}

func TestAWSTags(t *testing.T) {
	s := imdsFake(t, 200, map[string]string{"Name": "web-1", "Team": "Ops"}, 200, 200, nil)
	got := AWSTags(context.Background(), s.Client(), s.URL)
	require.Equal(t, map[string]string{
		"cloud": "aws", "region": "us-east-1", "instance_id": "i-0abc",
		"instance_type": "t3.large", "availability_zone": "us-east-1b",
		"ec2.name": "web-1", "ec2.team": "Ops",
	}, got)
}

// An IMDS without the instance type or availability zone still gives the
// rest of the set.
func TestAWSTagsPlacementMissing(t *testing.T) {
	s := imdsFake(t, 200, map[string]string{"Name": "web-1"}, 200, 404, nil)
	got := AWSTags(context.Background(), s.Client(), s.URL)
	require.Equal(t, map[string]string{
		"cloud": "aws", "region": "us-east-1", "instance_id": "i-0abc", "ec2.name": "web-1",
	}, got)
}

func TestAWSTagsDisabled(t *testing.T) {
	for _, code := range []int{404, 403} {
		s := imdsFake(t, code, nil, 200, 200, nil)
		got := AWSTags(context.Background(), s.Client(), s.URL)
		require.Equal(t, map[string]string{"cloud": "aws", "region": "us-east-1", "instance_id": "i-0abc",
			"instance_type": "t3.large", "availability_zone": "us-east-1b"}, got)
	}
}

func TestAWSTagsNotAWS(t *testing.T) {
	s := imdsFake(t, 200, nil, 404, 200, nil)
	require.Nil(t, AWSTags(context.Background(), s.Client(), s.URL))
}

const (
	metaLocalIPv4  = "/latest/meta-data/local-ipv4"
	metaPublicIPv4 = "/latest/meta-data/public-ipv4"
)

func TestAWSTagsIPv4(t *testing.T) {
	s := imdsFake(t, 200, map[string]string{"Name": "web-1", "Team": "Ops"}, 200, 200, map[string]imdsAnswer{
		metaLocalIPv4:  {status: 200, body: "10.20.30.106"},
		metaPublicIPv4: {status: 200, body: "54.1.2.3\n"},
	})
	got := AWSTags(context.Background(), s.Client(), s.URL)
	require.Equal(t, map[string]string{
		"cloud": "aws", "region": "us-east-1", "instance_id": "i-0abc",
		"instance_type": "t3.large", "availability_zone": "us-east-1b",
		"ec2.name": "web-1", "ec2.team": "Ops",
		"ec2.local_ipv4": "10.20.30.106", "ec2.public_ipv4": "54.1.2.3",
	}, got)
}

// A private instance has no public address: IMDS answers 404.
func TestAWSTagsNoPublicIPv4(t *testing.T) {
	s := imdsFake(t, 200, nil, 200, 200, map[string]imdsAnswer{
		metaLocalIPv4:  {status: 200, body: "10.20.30.106"},
		metaPublicIPv4: {status: 404, body: "not found"},
	})
	got := AWSTags(context.Background(), s.Client(), s.URL)
	require.Equal(t, "aws", got["cloud"])
	require.Equal(t, "10.20.30.106", got["ec2.local_ipv4"])
	require.NotContains(t, got, "ec2.public_ipv4")
}

func TestAWSTagsIPv4Invalid(t *testing.T) {
	for _, tc := range []struct{ local, public string }{
		{"not-an-ip", "2600:1f18::1"},
		{"<script>", "010.1.2.3"},
		{"", "10.0.0.1 10.0.0.2"},
	} {
		t.Run(tc.local+"|"+tc.public, func(t *testing.T) {
			s := imdsFake(t, 200, nil, 200, 200, map[string]imdsAnswer{
				metaLocalIPv4:  {status: 200, body: tc.local},
				metaPublicIPv4: {status: 200, body: tc.public},
			})
			got := AWSTags(context.Background(), s.Client(), s.URL)
			require.Equal(t, "i-0abc", got["instance_id"])
			require.NotContains(t, got, "ec2.local_ipv4")
			require.NotContains(t, got, "ec2.public_ipv4")
		})
	}
}

// A hanging address read fails the whole lookup, so the caller keeps its
// previous full set.
func TestAWSTagsIPv4Hang(t *testing.T) {
	s := imdsFake(t, 200, nil, 200, 200, map[string]imdsAnswer{
		metaLocalIPv4: {hang: true},
	})
	start := time.Now()
	require.Nil(t, AWSTags(context.Background(), s.Client(), s.URL))
	require.Less(t, time.Since(start), 1500*time.Millisecond)
}

// Instance tags are written after the facts, so an instance tag named
// local_ipv4 wins over the metadata address.
func TestAWSTagsInstanceTagBeatsIPv4Fact(t *testing.T) {
	s := imdsFake(t, 200, map[string]string{"local_ipv4": "custom"}, 200, 200, map[string]imdsAnswer{
		metaLocalIPv4: {status: 200, body: "10.0.0.5"},
	})
	got := AWSTags(context.Background(), s.Client(), s.URL)
	require.Equal(t, "custom", got["ec2.local_ipv4"])
}

func TestAWSTagsHang(t *testing.T) {
	done := make(chan struct{})
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-done:
		case <-r.Context().Done():
		}
	}))
	defer s.Close()
	defer close(done)
	start := time.Now()
	require.Nil(t, AWSTags(context.Background(), s.Client(), s.URL))
	require.Less(t, time.Since(start), 1500*time.Millisecond)
}

func TestIMDSClientNoProxy(t *testing.T) {
	tr, ok := IMDSClient().Transport.(*http.Transport)
	require.True(t, ok)
	require.Nil(t, tr.Proxy)
	require.True(t, tr.DisableKeepAlives)
}

// F26: a failed IMDS read at boot is retried after a minute, and a refresh in
// which any read fails keeps the previous full tag set.
func TestRefreshAWSRetriesAndKeepsFullSet(t *testing.T) {
	captureLogs(t)
	var failToken, failTag atomic.Bool
	failToken.Store(true)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest/api/token":
			if failToken.Swap(false) {
				http.Error(w, "boom", 500)
				return
			}
			_, _ = w.Write([]byte("tok"))
		case "/latest/meta-data/instance-id":
			_, _ = w.Write([]byte("i-0abc"))
		case "/latest/meta-data/placement/region":
			_, _ = w.Write([]byte("us-east-1"))
		case "/latest/meta-data/tags/instance":
			_, _ = w.Write([]byte("Env\nTeam\n"))
		case "/latest/meta-data/tags/instance/Env":
			_, _ = w.Write([]byte("prod"))
		case "/latest/meta-data/tags/instance/Team":
			if failTag.Load() {
				http.Error(w, "boom", 500)
				return
			}
			_, _ = w.Write([]byte("ops"))
		default:
			http.NotFound(w, r)
		}
	})
	imds := httptest.NewServer(mux)
	defer imds.Close()

	fx := newFixture(t, "https://127.0.0.1:1", "")
	on := true
	fx.cfg.AWSMetadata = &on
	fx.deps.IMDSBase = imds.URL
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	fx.deps.Now = func() time.Time { return now }
	a, err := New(fx.cfg, "1.0.0", fx.deps)
	require.NoError(t, err)

	a.refreshAWS(context.Background())
	require.NotContains(t, a.tags(), "cloud", "the first read fails")
	now = now.Add(30 * time.Second)
	a.refreshAWS(context.Background())
	require.NotContains(t, a.tags(), "cloud", "not retried before a minute")
	now = now.Add(30 * time.Second)
	a.refreshAWS(context.Background())
	full := map[string]string{"cloud": "aws", "instance_id": "i-0abc", "region": "us-east-1",
		"ec2.env": "prod", "ec2.team": "ops", "role": "web"}
	require.Equal(t, full, a.tags(), "retried after a minute")

	failTag.Store(true)
	now = now.Add(time.Hour)
	a.refreshAWS(context.Background())
	require.Equal(t, full, a.tags(), "a partial read keeps the previous full set")
}
