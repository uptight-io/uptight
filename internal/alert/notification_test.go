package alert

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
)

var t0 = time.Date(2026, 11, 6, 10, 0, 0, 0, time.UTC)

func note(ev Event, lvl check.Status, dur time.Duration) Notification {
	return Notification{Event: ev, Check: "portal-orders", Env: "prod", Severity: "critical", Level: lvl, OpenedAt: t0, At: t0.Add(dur)}
}

func TestTitles(t *testing.T) {
	require.Equal(t, "DOWN: portal-orders [prod/critical]", Title(note(EventOpened, check.StatusDown, 0)))
	require.Equal(t, "WARNING: portal-orders [prod/critical]", Title(note(EventOpened, check.StatusWarning, 0)))
	require.Equal(t, "DOWN (was WARNING): portal-orders [prod/critical]", Title(note(EventEscalated, check.StatusDown, time.Minute)))
	require.Equal(t, "STILL DOWN (12m): portal-orders [prod/critical]", Title(note(EventReminder, check.StatusDown, 12*time.Minute)))
	require.Equal(t, "RESOLVED after 12m: portal-orders [prod/critical]", Title(note(EventResolved, check.StatusUp, 12*time.Minute)))
}

func TestBodyWithSteps(t *testing.T) {
	n := note(EventOpened, check.StatusDown, 0)
	n.Message = "step 3 failed"
	n.Link = "https://uptight.example/incidents/1"
	n.Steps = []check.StepResult{
		{Index: 1, Method: "GET", URL: "https://x.example/", HTTPStatus: 200, Status: check.StatusUp, Latency: 12 * time.Millisecond},
		{Index: 2, Method: "POST", URL: "https://x.example/login?a=b", HTTPStatus: 200, Status: check.StatusUp, Latency: 80 * time.Millisecond, Body: "ignored"},
		{Index: 3, Method: "GET", URL: "https://x.example/api/orders", HTTPStatus: 500, Status: check.StatusDown, Latency: 40 * time.Millisecond, Body: strings.Repeat("a", 2000)},
	}
	b := Body(n)
	require.True(t, strings.HasPrefix(b, "step 3 failed\nOpened: 2026-11-06 10:00 UTC\n\n"), b)
	require.Contains(t, b, "1  GET /  200  12ms  up\n")
	require.Contains(t, b, "2  POST /login  200  80ms  up\n")
	require.Contains(t, b, "3  GET /api/orders  500  40ms  down")
	require.Contains(t, b, "Response (step 3):\n"+strings.Repeat("a", 500)+"\n")
	require.NotContains(t, b, strings.Repeat("a", 501))
	require.NotContains(t, b, "ignored")
	require.True(t, strings.HasSuffix(b, "\nhttps://uptight.example/incidents/1"))
}

func TestBodyWithoutSteps(t *testing.T) {
	n := note(EventOpened, check.StatusDown, 0)
	n.Message = "connection refused"
	require.Equal(t, "connection refused\nOpened: 2026-11-06 10:00 UTC", Body(n))
}

func TestFormatDuration(t *testing.T) {
	for d, want := range map[time.Duration]string{
		45 * time.Second: "45s",
		12 * time.Minute: "12m",
		time.Hour:        "1h",
		65 * time.Minute: "1h5m",
		48 * time.Hour:   "2d",
		51 * time.Hour:   "2d3h",
	} {
		require.Equal(t, want, FormatDuration(d))
	}
}

func TestTitleEventTest(t *testing.T) {
	require.Equal(t, "TEST: Uptight channel test", Title(Notification{Event: EventTest, Check: "uptight-test"}))
	require.Equal(t, "hello", Body(Notification{Event: EventTest, Message: "hello"}))
}

func stormNote(ev Event, members, count int) Notification {
	g := &GroupInfo{ID: 7, Kind: "storm", Key: "dc", Value: "east", Count: count}
	for i := range members {
		g.Members = append(g.Members, GroupMember{IncidentID: int64(i + 1), Check: fmt.Sprintf("agent-%02d", i),
			Env: "prod", Severity: "critical", Level: check.StatusDown, OpenedAt: t0.Add(time.Duration(i) * time.Second)})
	}
	return Notification{Event: ev, Type: "agent", Severity: "critical", Level: check.StatusDown,
		OpenedAt: t0, At: t0.Add(14 * time.Minute), Link: "https://uptight.example/incidents", Group: g}
}

func TestTitleStorm(t *testing.T) {
	require.Equal(t, "STORM: 23 agent checks DOWN in dc=east", Title(stormNote(EventGrouped, 3, 23)))
	n := stormNote(EventGrouped, 3, 12)
	n.Level = check.StatusWarning
	require.Equal(t, "STORM: 12 agent checks WARNING in dc=east", Title(n))
}

func TestTitleStormResolved(t *testing.T) {
	require.Equal(t, "RESOLVED after 14m: storm of 23 agent checks, dc=east", Title(stormNote(EventResolved, 3, 23)))
}

func TestBodyStormCapsMembers(t *testing.T) {
	b := Body(stormNote(EventGrouped, 60, 60))
	lines := strings.Split(b, "\n")
	require.Len(t, lines, MaxGroupMembers+2, b)
	require.Equal(t, "- agent-00 [prod/critical] DOWN since 10:00 UTC", lines[0])
	require.Equal(t, "- agent-49 [prod/critical] DOWN since 10:00 UTC", lines[49])
	require.Equal(t, "+10 more", lines[50])
	require.Equal(t, "https://uptight.example/incidents", lines[51])

	// Count beyond the members carried (the store caps them) is counted too.
	b = Body(stormNote(EventGrouped, 3, 23))
	require.Equal(t, "- agent-00 [prod/critical] DOWN since 10:00 UTC\n- agent-01 [prod/critical] DOWN since 10:00 UTC\n"+
		"- agent-02 [prod/critical] DOWN since 10:00 UTC\n+20 more\nhttps://uptight.example/incidents", b)

	n := stormNote(EventGrouped, 2, 2)
	n.Link = ""
	require.Equal(t, "- agent-00 [prod/critical] DOWN since 10:00 UTC\n- agent-01 [prod/critical] DOWN since 10:00 UTC", Body(n))
}

func TestBodyStormResolved(t *testing.T) {
	require.Equal(t, "12 agent checks recovered; storm lasted 14m\nhttps://uptight.example/incidents",
		Body(stormNote(EventResolved, 12, 12)))
}

func TestTitleFlappingAndStable(t *testing.T) {
	n := note(EventFlapping, check.StatusDown, 0)
	require.Equal(t, "FLAPPING: portal-orders [prod/critical]", Title(n))
	n = note(EventStable, check.StatusUp, 0)
	require.Equal(t, "STABLE (UP): portal-orders [prod/critical]", Title(n))
	n = note(EventStable, check.StatusWarning, 0)
	require.Equal(t, "STABLE (WARNING): portal-orders [prod/critical]", Title(n))
	n = note(EventStable, check.StatusDown, 0)
	require.Equal(t, "STABLE (DOWN): portal-orders [prod/critical]", Title(n))

	n.Message = "5 changes in 30m"
	n.Link = "https://uptight.example/checks/portal-orders"
	require.Equal(t, "5 changes in 30m\nhttps://uptight.example/checks/portal-orders", Body(n))
	n.Event = EventFlapping
	require.Equal(t, "5 changes in 30m\nhttps://uptight.example/checks/portal-orders", Body(n))
	n.Link = ""
	require.Equal(t, "5 changes in 30m", Body(n))
}

func TestSlackStableUpIsGreen(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]string
		require.NoError(t, json.NewDecoder(r.Body).Decode(&m))
		got = append(got, m["text"])
	}))
	defer srv.Close()
	s := &slackSender{ch: config.Channel{Name: "s", Type: "slack", WebhookURL: srv.URL}, client: http.DefaultClient}
	ctx := context.Background()
	require.NoError(t, s.Send(ctx, note(EventStable, check.StatusUp, 0)))
	require.NoError(t, s.Send(ctx, note(EventStable, check.StatusDown, 0)))
	require.NoError(t, s.Send(ctx, stormNote(EventResolved, 2, 2)))
	require.NoError(t, s.Send(ctx, stormNote(EventGrouped, 2, 2)))
	require.Len(t, got, 4)
	require.True(t, strings.HasPrefix(got[0], ":large_green_circle: *STABLE (UP): "), got[0])
	require.True(t, strings.HasPrefix(got[1], ":red_circle: *STABLE (DOWN): "), got[1])
	require.True(t, strings.HasPrefix(got[2], ":large_green_circle: *RESOLVED after 14m: storm of 2 agent checks"), got[2])
	require.True(t, strings.HasPrefix(got[3], ":red_circle: *STORM: 2 agent checks DOWN in dc=east*"), got[3])
}

func escalationNote() Notification {
	return Notification{Event: EventEscalation, IncidentID: 482, Check: "api", Env: "prod", Severity: "critical",
		Level: check.StatusDown, Message: "connection refused", OpenedAt: t0, At: t0.Add(15 * time.Minute),
		Link:       "https://c.example/incidents/482",
		Escalation: &EscalationInfo{Name: "prod-critical", Step: 2, Steps: 3, UnackedMS: 15 * 60000}}
}

func TestTitleEscalation(t *testing.T) {
	n := escalationNote()
	require.Equal(t, "ESCALATION (step 2, not acknowledged after 15m): DOWN: api [prod/critical]", Title(n))

	n.Escalation = &EscalationInfo{Name: "prod-critical", Step: 3, Steps: 3, Repeat: true, UnackedMS: 90 * 60000}
	require.Equal(t, "ESCALATION (step 3 again, not acknowledged after 1h30m): DOWN: api [prod/critical]", Title(n))

	g := stormNote(EventEscalation, 3, 12)
	g.Type = "http"
	g.Group.Key, g.Group.Value = "dc", "ams"
	g.Escalation = &EscalationInfo{Name: "prod-critical", Step: 2, Steps: 3, UnackedMS: 15 * 60000}
	require.Equal(t, "ESCALATION (step 2, not acknowledged after 15m): STORM: 12 http checks DOWN in dc=ams", Title(g))
}

func TestBodyEscalation(t *testing.T) {
	b := Body(escalationNote())
	lines := strings.Split(b, "\n")
	require.Equal(t, "Escalation prod-critical, step 2 of 3.", lines[0], b)
	require.Contains(t, b, "connection refused")
	require.Equal(t, "https://c.example/incidents/482", lines[len(lines)-1], b)

	g := stormNote(EventEscalation, 2, 2)
	g.Escalation = &EscalationInfo{Name: "prod-critical", Step: 1, Steps: 3}
	b = Body(g)
	require.True(t, strings.HasPrefix(b, "Escalation prod-critical, step 1 of 3.\n- agent-00 [prod/critical] DOWN"), b)
	require.True(t, strings.HasSuffix(b, "\nhttps://uptight.example/incidents"), b)
}

// rnote is note with the check's type and name set.
func rnote(typ, name string, ev Event, lvl check.Status, dur time.Duration) Notification {
	n := note(ev, lvl, dur)
	n.Type, n.Check = typ, name
	return n
}

func TestTitlesResourceTypes(t *testing.T) {
	const disk = "app-01:disk:var"
	require.Equal(t, "CRITICAL: app-01:disk:var [prod/critical]", Title(rnote("disk", disk, EventOpened, check.StatusDown, 0)))
	for _, k := range []string{"cpu", "memory", "io"} {
		require.Equal(t, "CRITICAL: app-01:"+k+" [prod/critical]", Title(rnote(k, "app-01:"+k, EventOpened, check.StatusDown, 0)))
	}
	require.Equal(t, "WARNING: app-01:disk:var [prod/critical]", Title(rnote("disk", disk, EventOpened, check.StatusWarning, 0)))
	require.Equal(t, "WARNING → CRITICAL: app-01:disk:var [prod/critical]",
		Title(rnote("disk", disk, EventEscalated, check.StatusDown, time.Minute)))
	require.Equal(t, "WARNING → CRITICAL: app-01:cpu [prod/critical]",
		Title(rnote("cpu", "app-01:cpu", EventEscalated, check.StatusDown, time.Minute)))

	n := rnote("disk", disk, EventOpened, check.StatusDown, 0)
	n.Severity = "warning"
	require.Equal(t, "CRITICAL: app-01:disk:var [prod/warning]", Title(n))

	require.Equal(t, "STILL CRITICAL (12m): app-01:disk:var [prod/critical]",
		Title(rnote("disk", disk, EventReminder, check.StatusDown, 12*time.Minute)))
	require.Equal(t, "STILL WARNING (12m): app-01:disk:var [prod/critical]",
		Title(rnote("disk", disk, EventReminder, check.StatusWarning, 12*time.Minute)))
	require.Equal(t, "RESOLVED after 12m: app-01:disk:var [prod/critical]",
		Title(rnote("disk", disk, EventResolved, check.StatusDown, 12*time.Minute)))
	require.Equal(t, "STABLE (UP): app-01:disk:var [prod/critical]", Title(rnote("disk", disk, EventStable, check.StatusUp, 0)))
	require.Equal(t, "STABLE (WARNING): app-01:disk:var [prod/critical]", Title(rnote("disk", disk, EventStable, check.StatusWarning, 0)))
	require.Equal(t, "STABLE (CRITICAL): app-01:disk:var [prod/critical]", Title(rnote("disk", disk, EventStable, check.StatusDown, 0)))
	require.Equal(t, "FLAPPING: app-01:disk:var [prod/critical]", Title(rnote("disk", disk, EventFlapping, check.StatusDown, 0)))

	n = rnote("cpu", "app-01:cpu", EventEscalation, check.StatusDown, 15*time.Minute)
	n.Escalation = &EscalationInfo{Name: "prod-critical", Step: 2, Steps: 3, UnackedMS: 15 * 60000}
	require.Equal(t, "ESCALATION (step 2, not acknowledged after 15m): CRITICAL: app-01:cpu [prod/critical]", Title(n))

	// An incident never has level unknown; the non-warning fallback is kept.
	require.Equal(t, "CRITICAL: app-01:disk:var [prod/critical]", Title(rnote("disk", disk, EventOpened, check.StatusUnknown, 0)))
}

func TestTitlesUnchangedForOtherTypes(t *testing.T) {
	for _, typ := range []string{"http", "pm2", "agent", "agent-tcp"} {
		require.Equal(t, "DOWN: c [prod/critical]", Title(rnote(typ, "c", EventOpened, check.StatusDown, 0)), typ)
		require.Equal(t, "DOWN (was WARNING): c [prod/critical]", Title(rnote(typ, "c", EventEscalated, check.StatusDown, time.Minute)), typ)
		require.Equal(t, "STILL DOWN (12m): c [prod/critical]", Title(rnote(typ, "c", EventReminder, check.StatusDown, 12*time.Minute)), typ)
		require.Equal(t, "STABLE (DOWN): c [prod/critical]", Title(rnote(typ, "c", EventStable, check.StatusDown, 0)), typ)
	}
}

func TestStormResourceType(t *testing.T) {
	n := stormNote(EventGrouped, 3, 12)
	n.Type = "disk"
	require.Equal(t, "STORM: 12 disk checks CRITICAL in dc=east", Title(n))
	w := n
	w.Level = check.StatusWarning
	require.Equal(t, "STORM: 12 disk checks WARNING in dc=east", Title(w))

	r := stormNote(EventResolved, 3, 12)
	r.Type = "disk"
	require.Equal(t, "RESOLVED after 14m: storm of 12 disk checks, dc=east", Title(r))

	lines := strings.Split(Body(n), "\n")
	require.Equal(t, "- agent-00 [prod/critical] CRITICAL since 10:00 UTC", lines[0])
	n.Group.Members[1].Level = check.StatusWarning
	lines = strings.Split(Body(n), "\n")
	require.Equal(t, "- agent-01 [prod/critical] WARNING since 10:00 UTC", lines[1])

	e := stormNote(EventEscalation, 2, 2)
	e.Type = "disk"
	e.Escalation = &EscalationInfo{Name: "prod-critical", Step: 1, Steps: 3}
	require.Contains(t, Body(e), "- agent-00 [prod/critical] CRITICAL since 10:00 UTC")
}

func serviceNote(ev Event, status string, total, count int, lvl check.Status) Notification {
	t0 := time.Date(2026, 3, 14, 10, 0, 0, 0, time.UTC)
	members := make([]GroupMember, min(count, MaxGroupMembers))
	for i := range members {
		typ := "http"
		if i == 1 {
			typ = "disk"
		}
		members[i] = GroupMember{
			IncidentID: int64(i + 1),
			Check:      fmt.Sprintf("dsa-check-%d", i+1),
			Type:       typ,
			Env:        "prod",
			Severity:   "critical",
			Level:      check.StatusDown,
			OpenedAt:   t0.Add(time.Duration(i) * time.Minute),
		}
	}
	if len(members) > 0 && lvl == check.StatusWarning {
		members[0].Level = check.StatusWarning
		members[0].Severity = "warning"
	}
	return Notification{
		Event:    ev,
		Severity: "critical",
		Level:    lvl,
		OpenedAt: t0,
		At:       t0.Add(12 * time.Minute),
		Link:     "https://uptight.example/incidents",
		Group: &GroupInfo{
			ID:      9,
			Kind:    "service",
			Service: "dsa",
			Display: "DSA",
			Status:  status,
			Total:   total,
			Count:   count,
			Members: members,
		},
	}
}

func TestServiceGroupTitleAndBody(t *testing.T) {
	n := serviceNote(EventGrouped, "down", 3, 3, check.StatusDown)
	require.Equal(t, "DSA DOWN: 3 of 3 checks failing", Title(n))
	body := Body(n)
	require.Contains(t, body, "- dsa-check-1 [prod/critical] DOWN since 10:00 UTC")
	require.Contains(t, body, "- dsa-check-2 [prod/critical] CRITICAL since 10:01 UTC")
	require.True(t, strings.HasSuffix(body, "\nhttps://uptight.example/incidents"), body)

	deg := serviceNote(EventUpdated, "degraded", 3, 1, check.StatusWarning)
	require.Equal(t, "DSA DEGRADED: 1 of 3 checks failing", Title(deg))
	require.Contains(t, Body(deg), "- dsa-check-1 [prod/warning] WARNING since 10:00 UTC")

	single := serviceNote(EventGrouped, "down", 1, 1, check.StatusDown)
	require.Equal(t, "DSA DOWN: 1 of 1 check failing", Title(single))

	esc := serviceNote(EventEscalation, "down", 3, 3, check.StatusDown)
	esc.Escalation = &EscalationInfo{Name: "primary", Step: 1, Steps: 2, UnackedMS: 12 * 60000}
	require.Equal(t, "ESCALATION (step 1, not acknowledged after 12m): DSA DOWN: 3 of 3 checks failing", Title(esc))

	res := serviceNote(EventResolved, "up", 3, 0, check.StatusUp)
	require.Equal(t, "RESOLVED after 12m: DSA (3 checks)", Title(res))
	require.Equal(t, "All 3 checks recovered; outage lasted 12m\nhttps://uptight.example/incidents", Body(res))

	resOne := serviceNote(EventResolved, "up", 1, 0, check.StatusUp)
	require.Equal(t, "RESOLVED after 12m: DSA (1 check)", Title(resOne))
	require.Equal(t, "Check recovered; outage lasted 12m\nhttps://uptight.example/incidents", Body(resOne))

	lbl := withLevelLabels(n)
	require.Equal(t, "down", lbl.Group.Members[0].LevelLabel)
	require.Equal(t, "critical", lbl.Group.Members[1].LevelLabel)
}
