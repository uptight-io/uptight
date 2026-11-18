package e2e

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/server"
)

// TestCheckHistoryEndToEnd runs a UI check through an incident and reads
// its history the way uptight-web does: the summary agrees with the
// buckets, p95 is computed within raw retention only, the incident is in
// the range, and a results window pages without leaving the window.
func TestCheckHistoryEndToEnd(t *testing.T) {
	rc := newReceiver(t)
	tg := newTarget(t, http.StatusOK)
	c := startWebCentral(t, rc.URL)
	eventually(t, func() bool {
		var list webList[server.ConfigObjectView]
		return c.webGet(t, "/api/v1/config/channels", &list) && len(list.Items) == 1
	}, "central applies its config")

	// 1. A UI http check against tg (interval 200ms, fail_threshold 2).
	code, body := c.webAPI(t, http.MethodPost, "/api/v1/config/checks",
		map[string]string{"spec": "name: hist-api\ntype: http\nenv: prod\nseverity: critical\nurl: " + tg.URL + "\n"})
	require.Equal(t, http.StatusCreated, code, string(body))

	// 2. At least 10 results.
	eventually(t, func() bool {
		var list webList[server.ResultView]
		return c.webGet(t, "/api/v1/checks/hist-api/results?limit=10", &list) && len(list.Items) == 10
	}, "hist-api has 10 results")

	// 3. Down: an incident opens; ack it.
	tg.code.Store(http.StatusInternalServerError)
	var inc server.IncidentView
	eventually(t, func() bool {
		var ok bool
		inc, ok = c.openIncident(t, "hist-api")
		return ok
	}, "hist-api opens an incident")
	code, body = c.webAPI(t, http.MethodPost, "/api/v1/incidents/"+strconv.FormatInt(inc.ID, 10)+"/ack", nil)
	require.Equal(t, http.StatusOK, code, string(body))

	// 4. Up again: the incident resolves.
	tg.code.Store(http.StatusOK)
	eventually(t, func() bool {
		var d struct {
			Incident server.IncidentView `json:"incident"`
		}
		return c.webGet(t, "/api/v1/incidents/"+strconv.FormatInt(inc.ID, 10), &d) && d.Incident.ResolvedAt != nil
	}, "the incident resolves")

	// The oldest result bounds monitored_since.
	var oldest time.Time
	for path := "/api/v1/checks/hist-api/results?limit=500"; ; {
		var list webList[server.ResultView]
		require.True(t, c.webGet(t, path, &list))
		if n := len(list.Items); n > 0 {
			oldest = list.Items[n-1].Time
		}
		if list.NextCursor == nil {
			break
		}
		path = "/api/v1/checks/hist-api/results?limit=500&before=" + url.QueryEscape(*list.NextCursor)
	}
	require.False(t, oldest.IsZero())

	// 5. The 24h history.
	var h server.HistoryView
	require.True(t, c.webGet(t, "/api/v1/checks/hist-api/history?range=24h", &h))
	require.True(t, h.Latency)
	sum := 0
	for _, b := range h.Buckets {
		sum += b.Total
	}
	require.Equal(t, sum, h.Summary.Total, "summary agrees with the buckets")
	require.GreaterOrEqual(t, h.Summary.Down, 2)
	require.NotNil(t, h.Summary.P95MS)
	require.NotNil(t, h.Summary.AvgMS)
	require.GreaterOrEqual(t, *h.Summary.AvgMS, 0)
	require.Equal(t, 1, h.Summary.IncidentsOpened)
	require.Equal(t, 1, h.IncidentsOverlapping)
	require.Len(t, h.Incidents, 1)
	hi := h.Incidents[0]
	require.Equal(t, inc.ID, hi.ID)
	require.Equal(t, check.StatusDown, hi.Level)
	require.Equal(t, webUser, hi.AckedBy)
	require.NotNil(t, hi.ResolvedAt)
	require.False(t, h.MonitoredSince.After(oldest), "monitored_since %s, oldest result %s", h.MonitoredSince, oldest)
	require.WithinDuration(t, h.To.Add(-720*time.Hour), h.RawSince, 5*time.Second)
	require.True(t, h.From.Equal(h.To.Truncate(time.Hour).Add(-23*time.Hour)), "from %s, to %s", h.From, h.To)

	// 6. A window around the incident pages inside the window.
	from, to := hi.OpenedAt.Add(-2*time.Second), hi.ResolvedAt.Add(2*time.Second)
	q := url.Values{"limit": {"2"}, "from": {from.Format(time.RFC3339Nano)}, "to": {to.Format(time.RFC3339Nano)}}
	seen := map[time.Time]bool{}
	down := 0
	for pages := 0; ; pages++ {
		require.Less(t, pages, 1000, "paging ends")
		var list webList[server.ResultView]
		require.True(t, c.webGet(t, "/api/v1/checks/hist-api/results?"+q.Encode(), &list))
		for _, it := range list.Items {
			require.False(t, it.Time.Before(from), "%s before %s", it.Time, from)
			require.True(t, it.Time.Before(to), "%s not before %s", it.Time, to)
			require.False(t, seen[it.Time.UTC()], "%s repeated", it.Time)
			seen[it.Time.UTC()] = true
			if it.Status == check.StatusDown {
				down++
			}
		}
		if list.NextCursor == nil {
			break
		}
		q.Set("before", *list.NextCursor)
	}
	require.NotEmpty(t, seen)
	require.GreaterOrEqual(t, down, 1)

	// 7. 90d is beyond raw retention: no p95, but avg from the roll-ups.
	var h90 server.HistoryView
	require.True(t, c.webGet(t, "/api/v1/checks/hist-api/history?range=90d", &h90))
	require.Nil(t, h90.Summary.P95MS)
	require.NotNil(t, h90.Summary.AvgMS)
	var h7 server.HistoryView
	require.True(t, c.webGet(t, "/api/v1/checks/hist-api/history?range=7d", &h7))
	require.NotNil(t, h7.Summary.P95MS)

	// 8. Invalid windows are refused.
	code, body = c.webAPI(t, http.MethodGet, "/api/v1/checks/hist-api/results?from=bad", nil)
	require.Equal(t, http.StatusBadRequest, code, string(body))
	rev := url.Values{"from": {to.Format(time.RFC3339Nano)}, "to": {from.Format(time.RFC3339Nano)}}
	code, body = c.webAPI(t, http.MethodGet, "/api/v1/checks/hist-api/results?"+rev.Encode(), nil)
	require.Equal(t, http.StatusBadRequest, code, string(body))
	var e struct {
		Error string `json:"error"`
	}
	require.NoError(t, json.Unmarshal(body, &e))
	require.Equal(t, "from must be before to", e.Error)
}
