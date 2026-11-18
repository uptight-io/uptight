package alert

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/brandonmc21/uptight/internal/check"
	"github.com/stretchr/testify/require"
)

func intermittentNote(ev Event, dur time.Duration) Notification {
	return Notification{Event: ev, Check: "f", Env: "prod", Severity: "critical", Type: "http-flow",
		Level: check.StatusWarning, Intermittent: true, OpenedAt: t0, At: t0.Add(dur),
		Message: "INTERMITTENT: f [prod] 3 of the last 10 runs failed (step 3 checkout: status 502, expected 200)"}
}

func TestTitleIntermittent(t *testing.T) {
	require.Equal(t, "INTERMITTENT: f [prod/critical]", Title(intermittentNote(EventOpened, 0)))
	require.Equal(t, "STILL INTERMITTENT (2h): f [prod/critical]", Title(intermittentNote(EventReminder, 2*time.Hour)))

	esc := intermittentNote(EventEscalation, 15*time.Minute)
	esc.Escalation = &EscalationInfo{Name: "ops", Step: 1, Steps: 2, UnackedMS: (15 * time.Minute).Milliseconds()}
	require.Equal(t, "ESCALATION (step 1, not acknowledged after 15m): INTERMITTENT: f [prod/critical]", Title(esc))

	res := intermittentNote(EventResolved, 2*time.Hour)
	res.Level = check.StatusUp
	require.Equal(t, "RESOLVED after 2h: f [prod/critical]", Title(res))

	plain := intermittentNote(EventOpened, 0)
	plain.Intermittent = false
	require.Equal(t, "WARNING: f [prod/critical]", Title(plain))

	down := Notification{Event: EventOpened, Check: "f", Env: "prod", Severity: "critical", Type: "http-flow",
		Level: check.StatusDown, Message: "step 3 checkout: status 502", OpenedAt: t0, At: t0,
		Link: "https://uptight.example/incidents/8", Supersedes: 7}
	require.True(t, strings.HasSuffix(Body(down), "\nReplaces INTERMITTENT incident #7."), Body(down))
	down.Supersedes = 0
	require.NotContains(t, Body(down), "Replaces INTERMITTENT")

	// Only an opened notification names what it replaces.
	rem := down
	rem.Event, rem.Supersedes = EventReminder, 7
	require.NotContains(t, Body(rem), "Replaces INTERMITTENT")
}

func TestWebhookCarriesIntermittent(t *testing.T) {
	n := intermittentNote(EventOpened, 0)
	n.Supersedes = 7
	got := webhookBody(t, n)
	require.Equal(t, true, got["intermittent"])
	require.EqualValues(t, 7, got["supersedes"])

	n.Intermittent, n.Supersedes = false, 0
	got = webhookBody(t, n)
	require.NotContains(t, got, "intermittent")
	require.NotContains(t, got, "supersedes")

	// Stored outbox payloads round-trip both fields.
	n.Intermittent, n.Supersedes = true, 9
	b, err := json.Marshal(n)
	require.NoError(t, err)
	var back Notification
	require.NoError(t, json.Unmarshal(b, &back))
	require.True(t, back.Intermittent)
	require.EqualValues(t, 9, back.Supersedes)
}
