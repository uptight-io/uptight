package store_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/authz"
	"uptight.io/uptight/internal/store"
)

func randBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	_, err := rand.Read(b)
	require.NoError(t, err)
	return b
}

// newPasskey is a passkey of userID named name, with a random credential.
func newPasskey(t *testing.T, userID int64, name string) store.Passkey {
	t.Helper()
	return store.Passkey{UserID: userID, CredentialID: randBytes(t, 32), PublicKey: randBytes(t, 77),
		AAGUID: randBytes(t, 16), Transports: []string{"internal", "hybrid"}, AttestationType: "none",
		Attachment: "platform", RPID: "uptight.example.com", Name: name, BackupEligible: true, BackupState: true,
		UserVerified: true}
}

// mkPasskey adds a passkey of userID named name.
func mkPasskey(t *testing.T, s *store.Store, userID int64, name string) store.Passkey {
	t.Helper()
	p, err := s.AddPasskey(context.Background(), newPasskey(t, userID, name), nil)
	require.NoError(t, err)
	return p
}

// mkPasskeySession creates a session of userID signed in with passkeyID.
func mkPasskeySession(t *testing.T, s *store.Store, userID, passkeyID int64, tok string) store.Session {
	t.Helper()
	sess, err := s.CreateSession(context.Background(), store.NewSession{TokenHash: tokenHash(tok), UserID: userID,
		Method: "passkey", Idle: time.Hour, Absolute: time.Hour, PasskeyID: passkeyID})
	require.NoError(t, err)
	return sess
}

// sessionPasskey returns sessions.passkey_id of session id (0 for NULL).
func sessionPasskey(t *testing.T, s *store.Store, id int64) int64 {
	t.Helper()
	var pk *int64
	require.NoError(t, s.Pool().QueryRow(context.Background(), `SELECT passkey_id FROM sessions WHERE id = $1`, id).Scan(&pk))
	if pk == nil {
		return 0
	}
	return *pk
}

func TestAddPasskey(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	alice := mkUser(t, s, "alice", authz.RoleAdmin)
	bob := mkUser(t, s, "bob", authz.RoleViewer)

	in := newPasskey(t, alice.ID, "Laptop")
	in.SignCount = 4294967295
	in.BackupState = false
	p, err := s.AddPasskey(ctx, in, &store.AuditEntry{Actor: "alice", Action: "auth.passkey_added",
		Detail: json.RawMessage(`{"session_method":"password"}`)})
	require.NoError(t, err)
	require.NotZero(t, p.ID)
	require.Equal(t, alice.ID, p.UserID)
	require.Equal(t, in.CredentialID, p.CredentialID)
	require.Equal(t, in.PublicKey, p.PublicKey)
	require.Equal(t, in.AAGUID, p.AAGUID)
	require.Equal(t, uint32(4294967295), p.SignCount, "the full uint32 range")
	require.Equal(t, []string{"internal", "hybrid"}, p.Transports)
	require.Equal(t, "none", p.AttestationType)
	require.Equal(t, "platform", p.Attachment)
	require.Equal(t, "uptight.example.com", p.RPID)
	require.Equal(t, "Laptop", p.Name)
	require.True(t, p.BackupEligible)
	require.False(t, p.BackupState)
	require.True(t, p.UserVerified)
	require.WithinDuration(t, dbNow(t, s), p.CreatedAt, 5*time.Second)
	require.Nil(t, p.LastUsedAt)
	require.Nil(t, p.CloneWarningAt)

	rows := auditOf(t, s, "auth.passkey_added")
	require.Len(t, rows, 1)
	require.Equal(t, "user", rows[0].TargetKind)
	require.Equal(t, idString(alice.ID), rows[0].Target)
	d := detailOf(t, rows[0])
	require.EqualValues(t, p.ID, d["passkey_id"])
	require.Equal(t, "Laptop", d["name"])
	require.Equal(t, "password", d["session_method"], "the caller's detail is kept")
	require.Equal(t, true, d["backup_eligible"])
	require.Equal(t, []any{"internal", "hybrid"}, d["transports"])
	require.Regexp(t, `^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`, d["aaguid"])

	// A credential id is registered once, to anyone; never replaced.
	dup := newPasskey(t, bob.ID, "Key")
	dup.CredentialID = in.CredentialID
	_, err = s.AddPasskey(ctx, dup, nil)
	require.ErrorIs(t, err, store.ErrPasskeyExists)
	got, _, err := s.PasskeyByCredentialID(ctx, in.CredentialID)
	require.NoError(t, err)
	require.Equal(t, alice.ID, got.UserID)
	require.Equal(t, in.PublicKey, got.PublicKey)

	// Names are unique per user, ignoring case; another user may reuse one.
	_, err = s.AddPasskey(ctx, newPasskey(t, alice.ID, "LAPTOP"), nil)
	require.ErrorIs(t, err, store.ErrPasskeyNameTaken)
	mkPasskey(t, s, bob.ID, "laptop")

	// No transports and no AAGUID are stored as empty and zero.
	bare := newPasskey(t, bob.ID, "Bare")
	bare.Transports, bare.AAGUID = nil, nil
	p, err = s.AddPasskey(ctx, bare, nil)
	require.NoError(t, err)
	require.Equal(t, []string{}, p.Transports)
	require.Equal(t, make([]byte, 16), p.AAGUID)

	_, err = s.AddPasskey(ctx, newPasskey(t, 999999, "x"), nil)
	require.ErrorIs(t, err, store.ErrUserNotFound)
	_, err = s.DisableUser(ctx, bob.ID, "test", nil)
	require.NoError(t, err)
	_, err = s.AddPasskey(ctx, newPasskey(t, bob.ID, "Other"), nil)
	require.ErrorIs(t, err, store.ErrUserDisabled)
	require.Len(t, auditOf(t, s, "auth.passkey_added"), 1, "refusals write no audit row")
}

// At most MaxPasskeys per user, also when the adds race.
func TestAddPasskeyCap(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	u := mkUser(t, s, "alice", authz.RoleViewer)
	for i := range store.MaxPasskeys - 3 {
		mkPasskey(t, s, u.ID, fmt.Sprintf("Passkey %d", i))
	}
	var wins, full atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range 10 {
		p := newPasskey(t, u.ID, fmt.Sprintf("Race %d", i))
		wg.Go(func() {
			<-start
			_, err := s.AddPasskey(ctx, p, nil)
			if err == nil {
				wins.Add(1)
				return
			}
			assert.ErrorIs(t, err, store.ErrTooManyPasskeys)
			full.Add(1)
		})
	}
	close(start)
	wg.Wait()
	require.EqualValues(t, 3, wins.Load())
	require.EqualValues(t, 7, full.Load())
	all, err := s.PasskeysOf(ctx, u.ID)
	require.NoError(t, err)
	require.Len(t, all, store.MaxPasskeys)
}

func TestPasskeysOfAndByCredentialID(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	alice := mkUser(t, s, "alice", authz.RoleViewer)
	bob := mkUser(t, s, "bob", authz.RoleViewer)

	none, err := s.PasskeysOf(ctx, alice.ID)
	require.NoError(t, err)
	require.Empty(t, none)

	a1 := mkPasskey(t, s, alice.ID, "one")
	a2 := mkPasskey(t, s, alice.ID, "two")
	mkPasskey(t, s, bob.ID, "bob's")
	list, err := s.PasskeysOf(ctx, alice.ID)
	require.NoError(t, err)
	require.Len(t, list, 2)
	require.Equal(t, []int64{a1.ID, a2.ID}, []int64{list[0].ID, list[1].ID}, "oldest first")
	require.Equal(t, a1, list[0])

	// The owner's handle comes with the passkey: none until one is stored.
	got, handle, err := s.PasskeyByCredentialID(ctx, a2.CredentialID)
	require.NoError(t, err)
	require.Equal(t, a2, got)
	require.Nil(t, handle)
	h, err := s.WebAuthnHandle(ctx, alice.ID, bytes.Repeat([]byte{1}, 32))
	require.NoError(t, err)
	_, handle, err = s.PasskeyByCredentialID(ctx, a2.CredentialID)
	require.NoError(t, err)
	require.Equal(t, h, handle)

	_, _, err = s.PasskeyByCredentialID(ctx, []byte("unknown"))
	require.ErrorIs(t, err, store.ErrPasskeyNotFound)
}

// A user's handle is stored once and never changes, whoever asks first.
func TestWebAuthnHandle(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	u := mkUser(t, s, "alice", authz.RoleViewer)
	other := mkUser(t, s, "bob", authz.RoleViewer)

	handles := make([][]byte, 20)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range handles {
		fresh := randBytes(t, 32)
		wg.Go(func() {
			<-start
			h, err := s.WebAuthnHandle(ctx, u.ID, fresh)
			assert.NoError(t, err)
			handles[i] = h
		})
	}
	close(start)
	wg.Wait()
	for _, h := range handles {
		require.Len(t, h, 32)
		require.Equal(t, handles[0], h)
	}
	again, err := s.WebAuthnHandle(ctx, u.ID, randBytes(t, 32))
	require.NoError(t, err)
	require.Equal(t, handles[0], again)

	// Another user gets their own.
	oh, err := s.WebAuthnHandle(ctx, other.ID, randBytes(t, 32))
	require.NoError(t, err)
	require.NotEqual(t, handles[0], oh)

	_, err = s.WebAuthnHandle(ctx, 999999, randBytes(t, 32))
	require.ErrorIs(t, err, store.ErrUserNotFound)
}

func TestUsePasskey(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	u := mkUser(t, s, "alice", authz.RoleViewer)

	// A synced passkey: 0 stays 0, every time; backup_state follows.
	synced := mkPasskey(t, s, u.ID, "synced")
	for range 2 {
		ok, err := s.UsePasskey(ctx, synced.ID, 0, false)
		require.NoError(t, err)
		require.True(t, ok)
	}
	p, _, err := s.PasskeyByCredentialID(ctx, synced.CredentialID)
	require.NoError(t, err)
	require.False(t, p.BackupState)
	require.NotNil(t, p.LastUsedAt)
	require.WithinDuration(t, dbNow(t, s), *p.LastUsedAt, 5*time.Second)

	// A counting key moves forward only.
	key := mkPasskey(t, s, u.ID, "key")
	for _, tc := range []struct {
		count uint32
		ok    bool
	}{{5, true}, {5, false}, {4, false}, {0, false}, {6, true}, {4294967295, true}, {4294967295, false}} {
		ok, err := s.UsePasskey(ctx, key.ID, tc.count, true)
		require.NoError(t, err)
		require.Equal(t, tc.ok, ok, "count %d", tc.count)
	}
	p, _, err = s.PasskeyByCredentialID(ctx, key.CredentialID)
	require.NoError(t, err)
	require.Equal(t, uint32(4294967295), p.SignCount)

	// A synced passkey that starts counting may move on from 0.
	ok, err := s.UsePasskey(ctx, synced.ID, 1, false)
	require.NoError(t, err)
	require.True(t, ok)

	// A flagged passkey is refused, whatever the counter.
	flagged := mkPasskey(t, s, u.ID, "flagged")
	require.NoError(t, s.FlagPasskeyClone(ctx, flagged.ID, nil))
	ok, err = s.UsePasskey(ctx, flagged.ID, 100, false)
	require.NoError(t, err)
	require.False(t, ok)
	ok, err = s.UsePasskey(ctx, 999999, 1, false)
	require.NoError(t, err)
	require.False(t, ok, "a removed passkey")

	// Two sign-ins with the same counter race: exactly one wins.
	race := mkPasskey(t, s, u.ID, "race")
	var wins atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 10 {
		wg.Go(func() {
			<-start
			ok, err := s.UsePasskey(ctx, race.ID, 7, false)
			assert.NoError(t, err)
			if ok {
				wins.Add(1)
			}
		})
	}
	close(start)
	wg.Wait()
	require.EqualValues(t, 1, wins.Load())
}

func TestFlagPasskeyClone(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	u := mkUser(t, s, "alice", authz.RoleViewer)
	p := mkPasskey(t, s, u.ID, "key")
	a := &store.AuditEntry{Actor: "system", Action: "auth.passkey_clone_warning"}
	require.NoError(t, s.FlagPasskeyClone(ctx, p.ID, a))
	got, _, err := s.PasskeyByCredentialID(ctx, p.CredentialID)
	require.NoError(t, err)
	require.NotNil(t, got.CloneWarningAt)
	first := *got.CloneWarningAt

	// Flagged once: a second flag keeps the time and writes no audit row.
	require.NoError(t, s.FlagPasskeyClone(ctx, p.ID, a))
	got, _, err = s.PasskeyByCredentialID(ctx, p.CredentialID)
	require.NoError(t, err)
	require.Equal(t, first, *got.CloneWarningAt)
	rows := auditOf(t, s, "auth.passkey_clone_warning")
	require.Len(t, rows, 1)
	require.Equal(t, idString(u.ID), rows[0].Target)
	d := detailOf(t, rows[0])
	require.EqualValues(t, p.ID, d["passkey_id"])
	require.Equal(t, "key", d["name"])

	require.ErrorIs(t, s.FlagPasskeyClone(ctx, 999999, a), store.ErrPasskeyNotFound)
}

func TestRenamePasskey(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	alice := mkUser(t, s, "alice", authz.RoleViewer)
	bob := mkUser(t, s, "bob", authz.RoleViewer)
	p := mkPasskey(t, s, alice.ID, "laptop")
	mkPasskey(t, s, alice.ID, "phone")
	a := &store.AuditEntry{Actor: "alice", Action: "auth.passkey_renamed"}

	got, err := s.RenamePasskey(ctx, alice.ID, p.ID, "Laptop", a)
	require.NoError(t, err, "a change of case only")
	require.Equal(t, "Laptop", got.Name)
	require.Equal(t, p.CredentialID, got.CredentialID)
	_, err = s.RenamePasskey(ctx, alice.ID, p.ID, "PHONE", a)
	require.ErrorIs(t, err, store.ErrPasskeyNameTaken)
	_, err = s.RenamePasskey(ctx, bob.ID, p.ID, "mine", a)
	require.ErrorIs(t, err, store.ErrPasskeyNotFound, "another user's passkey")
	got, err = s.RenamePasskey(ctx, alice.ID, p.ID, "Laptop", a)
	require.NoError(t, err)
	require.Equal(t, "Laptop", got.Name)

	rows := auditOf(t, s, "auth.passkey_renamed")
	require.Len(t, rows, 1, "the unchanged name and the refusals write none")
	d := detailOf(t, rows[0])
	require.EqualValues(t, p.ID, d["passkey_id"])
	require.Equal(t, "laptop", d["from"])
	require.Equal(t, "Laptop", d["name"])
}

func TestDeletePasskey(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	alice := mkUser(t, s, "alice", authz.RoleViewer)
	bob := mkUser(t, s, "bob", authz.RoleViewer)
	laptop := mkPasskey(t, s, alice.ID, "laptop")
	phone := mkPasskey(t, s, alice.ID, "phone")
	current := mkPasskeySession(t, s, alice.ID, laptop.ID, "current")
	mkPasskeySession(t, s, alice.ID, laptop.ID, "other")
	onPhone := mkPasskeySession(t, s, alice.ID, phone.ID, "phone")
	password := mkSession(t, s, alice.ID, "password")
	require.Equal(t, laptop.ID, sessionPasskey(t, s, current.ID))

	// Another user cannot remove it, and nothing changes.
	_, _, err := s.DeletePasskey(ctx, bob.ID, laptop.ID, 0, nil)
	require.ErrorIs(t, err, store.ErrPasskeyNotFound)
	all, err := s.SessionsOf(ctx, alice.ID)
	require.NoError(t, err)
	require.Len(t, all, 4)

	// The kept session stays, no longer tied to the passkey; the other
	// laptop session ends; phone and password sessions stay.
	removed, revoked, err := s.DeletePasskey(ctx, alice.ID, laptop.ID, current.ID,
		&store.AuditEntry{Actor: "alice", Action: "auth.passkey_removed"})
	require.NoError(t, err)
	require.Equal(t, laptop.ID, removed.ID)
	require.Equal(t, "laptop", removed.Name)
	require.EqualValues(t, 1, revoked)
	all, err = s.SessionsOf(ctx, alice.ID)
	require.NoError(t, err)
	ids := map[int64]bool{}
	for _, x := range all {
		ids[x.ID] = true
	}
	require.Equal(t, map[int64]bool{current.ID: true, onPhone.ID: true, password.ID: true}, ids)
	require.Zero(t, sessionPasskey(t, s, current.ID), "ON DELETE SET NULL")
	rows := auditOf(t, s, "auth.passkey_removed")
	require.Len(t, rows, 1)
	d := detailOf(t, rows[0])
	require.EqualValues(t, laptop.ID, d["passkey_id"])
	require.Equal(t, "laptop", d["name"])
	require.EqualValues(t, 1, d["sessions_revoked"])

	_, _, err = s.DeletePasskey(ctx, alice.ID, laptop.ID, 0, nil)
	require.ErrorIs(t, err, store.ErrPasskeyNotFound, "already removed")
	_, err = s.CreateSession(ctx, store.NewSession{TokenHash: tokenHash("late"), UserID: alice.ID, Method: "passkey",
		Idle: time.Hour, Absolute: time.Hour, PasskeyID: laptop.ID})
	require.Error(t, err, "a sign-in finishing after the removal fails")

	// keepSession 0 keeps none.
	_, revoked, err = s.DeletePasskey(ctx, alice.ID, phone.ID, 0, nil)
	require.NoError(t, err)
	require.EqualValues(t, 1, revoked)
	left, err := s.PasskeysOf(ctx, alice.ID)
	require.NoError(t, err)
	require.Empty(t, left)
}

func TestDeletePasskeys(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	alice := mkUser(t, s, "alice", authz.RoleViewer)
	bob := mkUser(t, s, "bob", authz.RoleViewer)
	a := &store.AuditEntry{Actor: "cli:root", Action: "auth.passkeys_reset", Auth: "cli"}

	removed, revoked, err := s.DeletePasskeys(ctx, alice.ID, a)
	require.NoError(t, err)
	require.Zero(t, removed)
	require.Zero(t, revoked)
	require.Empty(t, auditOf(t, s, "auth.passkeys_reset"), "nothing to remove, no audit row")

	p1 := mkPasskey(t, s, alice.ID, "one")
	p2 := mkPasskey(t, s, alice.ID, "two")
	mkPasskey(t, s, alice.ID, "three")
	theirs := mkPasskey(t, s, bob.ID, "bob's")
	mkPasskeySession(t, s, alice.ID, p1.ID, "s1")
	mkPasskeySession(t, s, alice.ID, p2.ID, "s2")
	mkSession(t, s, alice.ID, "password")
	mkPasskeySession(t, s, bob.ID, theirs.ID, "bob")

	removed, revoked, err = s.DeletePasskeys(ctx, alice.ID, a)
	require.NoError(t, err)
	require.EqualValues(t, 3, removed)
	require.EqualValues(t, 2, revoked)
	left, err := s.PasskeysOf(ctx, alice.ID)
	require.NoError(t, err)
	require.Empty(t, left)
	sessions, err := s.SessionsOf(ctx, alice.ID)
	require.NoError(t, err)
	require.Len(t, sessions, 1, "the password session stays")
	bobs, err := s.PasskeysOf(ctx, bob.ID)
	require.NoError(t, err)
	require.Len(t, bobs, 1)
	sessions, err = s.SessionsOf(ctx, bob.ID)
	require.NoError(t, err)
	require.Len(t, sessions, 1)

	rows := auditOf(t, s, "auth.passkeys_reset")
	require.Len(t, rows, 1)
	require.Equal(t, idString(alice.ID), rows[0].Target)
	d := detailOf(t, rows[0])
	require.EqualValues(t, 3, d["passkeys_removed"])
	require.EqualValues(t, 2, d["sessions_revoked"])
}

func TestCountPasskeysOutsideRP(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	u := mkUser(t, s, "alice", authz.RoleViewer)
	n, err := s.CountPasskeysOutsideRP(ctx, "uptight.example.com")
	require.NoError(t, err)
	require.Zero(t, n)
	mkPasskey(t, s, u.ID, "here")
	old := newPasskey(t, u.ID, "old")
	old.RPID = "old.example.com"
	_, err = s.AddPasskey(ctx, old, nil)
	require.NoError(t, err)
	n, err = s.CountPasskeysOutsideRP(ctx, "uptight.example.com")
	require.NoError(t, err)
	require.EqualValues(t, 1, n)
	n, err = s.CountPasskeysOutsideRP(ctx, "new.example.com")
	require.NoError(t, err)
	require.EqualValues(t, 2, n)
}

// A user's passkeys show in the Users list; a privacy purge renames them,
// also when a user-chosen name looks like a renamed one.
func TestPasskeysListAndPurge(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	alice := mkUser(t, s, "alice", authz.RoleViewer)
	mkUser(t, s, "bob", authz.RoleViewer)
	p1 := mkPasskey(t, s, alice.ID, "Alice's MacBook")
	p2 := mkPasskey(t, s, alice.ID, fmt.Sprintf("Passkey %d", p1.ID))

	users, err := s.ListUsers(ctx, store.UserFilter{})
	require.NoError(t, err)
	require.Len(t, users, 2)
	require.Equal(t, 2, users[0].Passkeys)
	require.Zero(t, users[1].Passkeys)

	_, err = s.PurgeUserPII(ctx, alice.ID, "test", nil)
	require.NoError(t, err)
	list, err := s.PasskeysOf(ctx, alice.ID)
	require.NoError(t, err)
	require.Len(t, list, 2)
	require.Equal(t, fmt.Sprintf("Passkey %d", p1.ID), list[0].Name)
	require.Equal(t, fmt.Sprintf("Passkey %d", p2.ID), list[1].Name)
}

// Disabling a user removes their passkey ceremonies with their other
// pending rows; the passkeys stay for when they are enabled again.
func TestDisableUserKeepsPasskeys(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	mkUser(t, s, "admin", authz.RoleAdmin)
	u := mkUser(t, s, "alice", authz.RoleViewer)
	p := mkPasskey(t, s, u.ID, "key")
	mkPasskeySession(t, s, u.ID, p.ID, "s")
	_, err := s.CreatePending(ctx, store.Pending{TokenHash: tokenHash("reg"), Kind: store.PendingPasskeyRegister,
		UserID: u.ID, Data: json.RawMessage(`{"session_id":1}`)}, 5*time.Minute)
	require.NoError(t, err)
	_, err = s.DisableUser(ctx, u.ID, "test", nil)
	require.NoError(t, err)
	_, err = s.TakePending(ctx, tokenHash("reg"), store.PendingPasskeyRegister)
	require.ErrorIs(t, err, store.ErrPendingNotFound)
	list, err := s.PasskeysOf(ctx, u.ID)
	require.NoError(t, err)
	require.Len(t, list, 1)
}
