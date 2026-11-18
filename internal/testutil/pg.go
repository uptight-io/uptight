// Package testutil holds helpers shared by tests.
package testutil

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	neturl "net/url"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
)

// pgBase is one shared Postgres container, started once per image.
type pgBase struct {
	once sync.Once
	url  string
	err  error
}

var (
	basesMu sync.Mutex
	bases   = map[string]*pgBase{}
)

func baseFor(image string) *pgBase {
	basesMu.Lock()
	defer basesMu.Unlock()
	b, ok := bases[image]
	if !ok {
		b = &pgBase{}
		bases[image] = b
	}
	return b
}

// NewDB returns the URL of a fresh database in a Postgres 17 container that
// is shared by every test in the binary. It skips the test when Docker is not
// wanted (-short or UPTIGHT_SKIP_DB=1).
func NewDB(t *testing.T) string {
	t.Helper()
	return NewDBImage(t, "postgres:17-alpine")
}

// NewDBImage is NewDB on a container of the given Postgres image; each image
// gets one container shared by every test in the binary.
func NewDBImage(t *testing.T, image string) string {
	t.Helper()
	if testing.Short() || os.Getenv("UPTIGHT_SKIP_DB") == "1" {
		t.Skip("needs docker")
	}
	ctx := context.Background()
	base := baseFor(image)
	base.once.Do(func() {
		c, err := postgres.Run(ctx, image,
			postgres.WithDatabase("uptight"),
			postgres.WithUsername("postgres"),
			postgres.WithPassword("postgres"),
			postgres.BasicWaitStrategies(),
		)
		if err != nil {
			base.err = err
			return
		}
		base.url, base.err = c.ConnectionString(ctx, "sslmode=disable")
	})
	if base.err != nil {
		t.Fatalf("start postgres (%s): %v", image, base.err)
	}

	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	name := "t_" + hex.EncodeToString(b[:])

	conn, err := pgx.Connect(ctx, base.url)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatalf("create database: %v", err)
	}
	u, err := neturl.Parse(base.url)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	return u.String()
}

// TerminateBackends ends every session connected to the database named in
// url (a NewDB or NewDBImage URL), as a database failover or restart would,
// and returns how many it ended. It connects through the admin database of
// url's own container.
func TerminateBackends(t *testing.T, url string) int {
	t.Helper()
	ctx := context.Background()
	u, err := neturl.Parse(url)
	if err != nil {
		t.Fatal(err)
	}
	name := strings.TrimPrefix(u.Path, "/")
	admin := *u
	admin.Path = "/uptight"
	conn, err := pgx.Connect(ctx, admin.String())
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer conn.Close(ctx)
	var n int
	if err := conn.QueryRow(ctx,
		`SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()`,
		name).Scan(&n); err != nil {
		t.Fatalf("terminate backends: %v", err)
	}
	return n
}
