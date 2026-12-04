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

const dropAfter = 7 * 24 * time.Hour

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
	if len(lines) != 2 || !tokenRE.MatchString(lines[0]) || !strings.Contains(lines[1], "AGENT_TOKEN") ||
		!strings.Contains(lines[1], "once") {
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
	tok := tokenOf(t, out)
	h, ok, err := st.HostByToken(context.Background(), Hash(tok))
	if err != nil || !ok || h.Name != "web1" || !h.CreatedAt.Equal(now) {
		t.Errorf("HostByToken = %+v, %v, %v", h, ok, err)
	}
	if _, err := run(t, st, "add", "web1"); err == nil ||
		err.Error() != "host web1 exists (radar host token web1 gives it a new token)" {
		t.Errorf("second add: %v", err)
	}
}

func TestAdd_invalidName(t *testing.T) {
	st := openStore(t)
	out, err := run(t, st, "add", "Web_1")
	if err == nil || !strings.Contains(err.Error(), "Web_1") || out != "" {
		t.Errorf("add Web_1 = %q, %v", out, err)
	}
	hosts, err := st.Hosts(context.Background())
	if err != nil || len(hosts) != 0 {
		t.Errorf("Hosts = %v, %v", hosts, err)
	}
}

func TestList(t *testing.T) {
	st := openStore(t)
	ctx := context.Background()
	out, err := run(t, st, "list")
	if err != nil || out != "no hosts\n" {
		t.Errorf("empty list = %q, %v", out, err)
	}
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
		seen, seen, seen.Add(-dropAfter)); err != nil {
		t.Fatalf("PutHostReport: %v", err)
	}
	out, err = run(t, st, "list")
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	want := "NAME            LAST SEEN             AGENT  OS\n" +
		"db.example.org  never\n" +
		"web1            2026-12-03T07:30:00Z  0.1.0  debian 13\n"
	if out != want {
		t.Errorf("list =\n%s\nwant\n%s", out, want)
	}
	hosts, err := st.Hosts(ctx)
	if err != nil {
		t.Fatalf("Hosts: %v", err)
	}
	for _, h := range hosts {
		if strings.Contains(out, hex.EncodeToString(h.TokenHash)) || strings.Contains(out, string(h.TokenHash)) {
			t.Errorf("list shows the hash of %s", h.Name)
		}
	}
	if _, err := run(t, st, "list", "x"); err == nil || !strings.Contains(err.Error(), "usage") {
		t.Errorf("list x: %v", err)
	}
}

func TestRm(t *testing.T) {
	st := openStore(t)
	if _, err := run(t, st, "add", "web1"); err != nil {
		t.Fatalf("add: %v", err)
	}
	out, err := run(t, st, "rm", "web1")
	if err != nil || out != "removed web1\nits versions stop counting within a minute "+
		"(at the next start if the server is down)\n" {
		t.Errorf("rm = %q, %v", out, err)
	}
	if _, ok, _ := st.HostByName(context.Background(), "web1"); ok {
		t.Error("web1 still enrolled")
	}
	if _, err := run(t, st, "rm", "web1"); err == nil || err.Error() != "no host web1" {
		t.Errorf("rm again: %v", err)
	}
}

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
	if fresh == old {
		t.Fatal("token printed the old token")
	}
	if _, ok, err := st.HostByToken(ctx, Hash(old)); ok || err != nil {
		t.Errorf("old token still resolves: %v, %v", ok, err)
	}
	h, ok, err := st.HostByToken(ctx, Hash(fresh))
	if err != nil || !ok || h.Name != "web1" {
		t.Errorf("new token: %+v, %v, %v", h, ok, err)
	}
	if _, err := run(t, st, "token", "db1"); err == nil || err.Error() != "no host db1" {
		t.Errorf("token db1: %v", err)
	}
}

func TestUsage(t *testing.T) {
	st := openStore(t)
	for _, args := range [][]string{nil, {"frob"}, {"add"}, {"add", "a", "b"}, {"rm"}, {"token", "a", "b"}} {
		out, err := run(t, st, args...)
		if err == nil || out != "" {
			t.Errorf("%q = %q, %v", args, out, err)
			continue
		}
		for _, verb := range []string{"add <name>", "list", "rm <name>", "token <name>"} {
			if !strings.Contains(err.Error(), verb) {
				t.Errorf("%q: usage %q lacks %s", args, err, verb)
			}
		}
	}
}
