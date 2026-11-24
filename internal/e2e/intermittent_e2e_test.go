package e2e

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/alert"
	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/server"
)

// flakyTarget serves /one, /two and /plain-ok with 200 always, and /three
// and /plain with 502 on every other request while flaky is true (200
// otherwise). Each flaky path has its own counter, so a flow's step 3 and a
// plain http check alternate independently.
func flakyTarget(t *testing.T) (url string, flaky *atomic.Bool) {
	t.Helper()
	flaky = &atomic.Bool{}
	flaky.Store(true)
	var three, plain atomic.Int64
	alternate := func(n *atomic.Int64, w http.ResponseWriter) {
		if flaky.Load() && n.Add(1)%2 == 0 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/three":
			alternate(&three, w)
		case "/plain":
			alternate(&plain, w)
		default:
			_, _ = w.Write([]byte("ok"))
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL, flaky
}

// intermittentConfig is the git config of TestIntermittentFlowEndToEnd;
// byType is inserted under defaults.
func intermittentConfig(hook, target, byType string) string {
	return fmt.Sprintf(`defaults:
  config_quiet: 0s # these tests expect alerts at once after a reload
  interval: 200ms
  timeout: 2s
  fail_threshold: 4
  recovery_threshold: 1
%[3]schannels:
  - name: hook
    type: webhook
    url: %[1]s
alert_rules:
  - name: all
    channels: [hook]
checks:
  - name: im-flow
    type: http-flow
    env: prod
    severity: warning
    steps:
      - get: %[2]s/one
      - get: %[2]s/two
      - get: %[2]s/three
  - name: im-plain
    type: http
    env: prod
    severity: warning
    url: %[2]s/plain
`, hook, target, byType)
}

// TestIntermittentFlowEndToEnd: an http-flow check whose step 3 returns 502
// on every other run opens exactly one INTERMITTENT warning and never a down
// incident; a plain http check against the same kind of flaky path gets
// nothing until by_type opts http in; once the target is healthy both
// resolve, im-flow after exactly 10 clean runs.
func TestIntermittentFlowEndToEnd(t *testing.T) {
	rc := newReceiver(t)
	target, flaky := flakyTarget(t)
	c := startWebCentral(t, rc.URL)

	c.writeRaw(t, intermittentConfig(c.hookURL, target, ""))
	c.reload(t)

	results := func(name string) []server.ResultView {
		var list webList[server.ResultView]
		require.True(t, c.webGet(t, "/api/v1/checks/"+name+"/results?limit=100", &list))
		return list.Items
	}
	noDown := func() {
		t.Helper()
		rc.mu.Lock()
		defer rc.mu.Unlock()
		for _, n := range rc.got {
			if n.Check == "im-flow" || n.Check == "im-plain" {
				require.NotEqual(t, check.StatusDown, n.Level, "%s %s: %s", n.Check, n.Event, n.Message)
			}
		}
	}

	// Phase 1: flaky. im-flow opens one INTERMITTENT warning.
	eventually(t, func() bool { return len(rc.events("im-flow", alert.EventOpened)) == 1 },
		"im-flow opens an INTERMITTENT warning")
	opened := rc.events("im-flow", alert.EventOpened)[0]
	require.True(t, opened.Intermittent)
	require.Equal(t, check.StatusWarning, opened.Level)
	require.True(t, strings.HasPrefix(opened.Message, "INTERMITTENT: im-flow [prod] "), opened.Message)
	require.Contains(t, opened.Message, "failed (")

	base := len(results("im-flow"))
	eventually(t, func() bool { return len(results("im-flow")) >= base+20 }, "20 more im-flow results")

	require.Len(t, rc.events("im-flow", alert.EventOpened), 1)
	noDown()
	rc.mu.Lock()
	for _, n := range rc.got {
		require.NotEqual(t, "im-plain", n.Check, "plain http has intermittent detection off by default: %s", n.Message)
	}
	rc.mu.Unlock()

	var detail server.CheckDetail
	require.True(t, c.webGet(t, "/api/v1/checks/im-flow", &detail))
	require.Equal(t, check.StatusWarning, detail.Check.Status)
	require.True(t, detail.Check.Intermittent)
	require.NotNil(t, detail.Intermittent)
	require.Equal(t, opened.IncidentID, detail.Intermittent.IncidentID)

	var incidents webList[server.IncidentView]
	require.True(t, c.webGet(t, "/api/v1/incidents?check=im-flow&state=all", &incidents))
	require.Len(t, incidents.Items, 1)
	require.Equal(t, "intermittent", incidents.Items[0].Kind)

	// Phase 2: opt plain http in through by_type.
	c.writeRaw(t, intermittentConfig(c.hookURL, target, `  by_type:
    http: { intermittent: { enabled: true } }
`))
	c.reload(t)
	eventually(t, func() bool { return len(rc.events("im-plain", alert.EventOpened)) == 1 },
		"im-plain opens an INTERMITTENT warning once opted in")
	require.True(t, rc.events("im-plain", alert.EventOpened)[0].Intermittent)
	noDown()

	// Phase 3: healthy. Both resolve; im-flow after exactly 10 clean runs.
	flaky.Store(false)
	eventually(t, func() bool {
		return len(rc.events("im-flow", alert.EventResolved)) == 1 &&
			len(rc.events("im-plain", alert.EventResolved)) == 1
	}, "both INTERMITTENT warnings resolve")
	resolved := rc.events("im-flow", alert.EventResolved)[0]
	require.True(t, resolved.Intermittent)
	require.True(t, rc.events("im-plain", alert.EventResolved)[0].Intermittent)

	clean := 0
	for _, r := range results("im-flow") { // newest first
		if r.Time.After(resolved.At) {
			continue
		}
		if r.Status == check.StatusDown {
			break
		}
		clean++
	}
	require.Equal(t, 10, clean, "im-flow resolves after exactly 10 clean runs")

	var open webList[server.IncidentView]
	require.True(t, c.webGet(t, "/api/v1/incidents?state=open", &open))
	require.Empty(t, open.Items)
	require.Len(t, rc.events("im-flow", alert.EventOpened), 1)
	noDown()
}
