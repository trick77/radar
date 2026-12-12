package enroll

import (
	"bytes"
	"context"
	"encoding/hex"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/trick77/radar/internal/store"
)

var now = time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)

func openStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "app.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func run(t *testing.T, st *store.Store, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := Run(context.Background(), st, args, &out, now)
	return out.String(), err
}

// tokenOf is the token line of add or token output.
func tokenOf(t *testing.T, out string) string {
	t.Helper()
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	if len(lines) != 2 || !tokenRE.MatchString(lines[0]) {
		t.Fatalf("output %q: want the token line and the shown-once line", out)
	}
	return lines[0]
}

func TestAdd(t *testing.T) {
	st := openStore(t)
	out, err := run(t, st, "add", "web1")
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	h, ok, err := st.HostByToken(context.Background(), Hash(tokenOf(t, out)))
	if err != nil || !ok || h.Name != "web1" {
		t.Errorf("HostByToken = %+v, %v, %v", h, ok, err)
	}
	if _, err := run(t, st, "add", "web1"); err == nil {
		t.Error("second add succeeded")
	}
	if _, err := run(t, st, "add", "Web_1"); err == nil {
		t.Error("add Web_1 succeeded")
	}
}

func TestList(t *testing.T) {
	st := openStore(t)
	ctx := context.Background()
	for _, n := range []string{"web1", "db.example.org"} {
		if _, err := run(t, st, "add", n); err != nil {
			t.Fatalf("add %s: %v", n, err)
		}
	}
	h, _, err := st.HostByName(ctx, "web1")
	if err != nil {
		t.Fatalf("HostByName: %v", err)
	}
	seen := time.Date(2026, 12, 3, 8, 30, 0, 0, time.FixedZone("CET", 3600))
	if _, err := st.PutHostReport(ctx, h.ID, store.HostReport{AgentVersion: "0.1.0", OSID: "debian", OSVersion: "13"},
		seen, seen, seen.Add(-7*24*time.Hour)); err != nil {
		t.Fatalf("PutHostReport: %v", err)
	}
	out, err := run(t, st, "list")
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	want := "NAME            LAST SEEN             AGENT  OS\n" +
		"db.example.org  never\n" +
		"web1            2026-12-03T07:30:00Z  0.1.0  debian 13\n"
	if out != want {
		t.Errorf("list =\n%s\nwant\n%s", out, want)
	}
	if strings.Contains(out, hex.EncodeToString(h.TokenHash)) {
		t.Error("list shows the token hash")
	}
}

func TestRm(t *testing.T) {
	st := openStore(t)
	if _, err := run(t, st, "add", "web1"); err != nil {
		t.Fatalf("add: %v", err)
	}
	if _, err := run(t, st, "rm", "web1"); err != nil {
		t.Errorf("rm: %v", err)
	}
	if _, ok, _ := st.HostByName(context.Background(), "web1"); ok {
		t.Error("web1 still enrolled")
	}
	if _, err := run(t, st, "rm", "web1"); err == nil {
		t.Error("rm of a missing host succeeded")
	}
}

// A new token replaces the old one: a leaked token is revoked by reissuing.
func TestToken(t *testing.T) {
	st := openStore(t)
	ctx := context.Background()
	out, err := run(t, st, "add", "web1")
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	old := tokenOf(t, out)
	out, err = run(t, st, "token", "web1")
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	fresh := tokenOf(t, out)
	if _, ok, err := st.HostByToken(ctx, Hash(old)); ok || err != nil {
		t.Errorf("old token still resolves: %v, %v", ok, err)
	}
	if h, ok, err := st.HostByToken(ctx, Hash(fresh)); err != nil || !ok || h.Name != "web1" {
		t.Errorf("new token: %+v, %v, %v", h, ok, err)
	}
}

func TestUsage(t *testing.T) {
	st := openStore(t)
	for _, args := range [][]string{nil, {"frob"}, {"add", "a", "b"}} {
		if out, err := run(t, st, args...); err == nil || out != "" || !strings.Contains(err.Error(), "add <name>") {
			t.Errorf("%q = %q, %v", args, out, err)
		}
	}
}
