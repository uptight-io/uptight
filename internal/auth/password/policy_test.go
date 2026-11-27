package password

import (
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func reason(t *testing.T, err error) string {
	t.Helper()
	if err == nil {
		return ""
	}
	var pe *PolicyError
	require.True(t, errors.As(err, &pe), "%v", err)
	require.NotEmpty(t, pe.Message)
	return pe.Reason
}

func TestPolicyMin(t *testing.T) {
	require.Equal(t, 12, Policy{}.Min())
	require.Equal(t, 8, Policy{MinLength: 4}.Min())
	require.Equal(t, 8, Policy{MinLength: 8}.Min())
	require.Equal(t, 16, Policy{MinLength: 16}.Min())
}

func TestPolicyCheck(t *testing.T) {
	p := Policy{}
	for _, c := range []struct {
		pw, user, email, want string
	}{
		{"short", "alice", "", ReasonTooShort},
		{"elevenchars", "alice", "", ReasonTooShort},
		{"twelve chars", "alice", "", ""},
		{"no rules at all here", "alice", "", ""},                // no composition rules
		{"ééééééééééé", "alice", "", ReasonTooShort},             // 11 characters, 22 bytes
		{"éééééééééééé", "alice", "", ""},                        // 12 characters
		{"Alice.Example", "alice.example", "", ReasonSameAsName}, // case-insensitive
		{"alice@example.com", "alice", "ALICE@example.com", ReasonSameAsEmail},
		{"qwertyuiopasdfgh", "alice", "", ""},
		{"1qaz2wsx3edc", "alice", "", ReasonCommon},
		{"1QAZ2WSX3EDC", "alice", "", ReasonCommon}, // case-insensitive
		{"leavemealone", "alice", "", ReasonCommon},
		{strings.Repeat("a", MaxBytes+1), "alice", "", ReasonTooLong},
		{"bad utf8 \xff\xfe here", "alice", "", ReasonInvalid},
		{"twelve chars", "", "", ""}, // empty username and email match nothing
	} {
		require.Equal(t, c.want, reason(t, p.Check(c.pw, c.user, c.email)), "%q", c.pw)
	}
}

func TestPolicyFloorUsesCommonList(t *testing.T) {
	// With the floor of 8, the common list does most of the work.
	p := Policy{MinLength: 8}
	require.Equal(t, ReasonCommon, reason(t, p.Check("password", "alice", "")))
	require.Equal(t, ReasonCommon, reason(t, p.Check("12345678", "alice", "")))
	require.Equal(t, ReasonCommon, reason(t, p.Check("iloveyou", "alice", "")))
	require.Equal(t, "", reason(t, p.Check("vk3!pq8z", "alice", "")))
}

func TestCommonList(t *testing.T) {
	m := common()
	require.Len(t, m, 10_000)
	for k := range m {
		require.Equal(t, strings.ToLower(k), k, "entries are lower case")
		require.False(t, strings.HasPrefix(k, "#"))
	}
	require.True(t, IsCommon("123456"))
	require.True(t, IsCommon("Password"))
	require.False(t, IsCommon("# The 10,000 most common passwords, most common first, one per line, lower case."))
	require.False(t, IsCommon(""))
}
