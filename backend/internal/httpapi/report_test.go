package httpapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/trick77/radar/internal/agentwire"
	"github.com/trick77/radar/internal/store"
)

// post sends body to the report route with the given Authorization and Content-Encoding headers ("" = none).
func (fx *fixture) post(auth, encoding string, body []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, agentwire.Path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	if encoding != "" {
		req.Header.Set("Content-Encoding", encoding)
	}
	rec := httptest.NewRecorder()
	fx.h.ServeHTTP(rec, req)
	return rec
}

// reportOf is a report of a host running litellm at version.
func reportOf(version string) agentwire.Report {
	return agentwire.Report{Schema: agentwire.Schema, AgentVersion: "0.1.0",
		Host:     agentwire.Host{Hostname: "web1.example", OSID: "debian", OSVersion: "12", Arch: "amd64"},
		Packages: []agentwire.Package{{Ecosystem: "PyPI", Name: "litellm", Version: version}}}
}

// agentReport is reportOf as JSON.
func agentReport(version string) []byte {
	b, err := json.Marshal(reportOf(version))
	if err != nil {
		panic(err)
	}
	return b
}

// agentRunning is litellm's running versions reported by agents.
func (fx *fixture) agentRunning(t *testing.T) []store.RunningVersion {
	t.Helper()
	rvs, err := fx.st.Running(ctx, "litellm")
	must(t, err)
	var agent []store.RunningVersion
	for _, rv := range rvs {
		if rv.Source == store.SourceAgent {
			agent = append(agent, rv)
		}
	}
	return agent
}

func TestReport_accepted(t *testing.T) {
	fx := newFixture(t)
	// A newer agent's unknown field must not get its reports refused.
	body := bytes.Replace(agentReport("1.99.0"), []byte(`{`), []byte(`{"future_field":{"x":1},`), 1)
	rec := fx.post("Bearer "+hostToken, "identity", body)
	if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
		t.Fatalf("report = %d %q, want 204 without a body", rec.Code, rec.Body.String())
	}
	if agent := fx.agentRunning(t); len(agent) != 1 || agent[0].Version != "1.99.0" || agent[0].Hosts != 1 ||
		!agent[0].Since.Equal(now) {
		t.Errorf("agent running = %+v", agent)
	}
	h, ok, err := fx.st.HostByName(ctx, "web1")
	must(t, err)
	if !ok || h.ReportedName != "web1.example" || h.LastSeen == nil || !h.LastSeen.Equal(now) {
		t.Errorf("host = %+v", h)
	}
}

func TestReport_unauthorized(t *testing.T) {
	fx := newFixture(t)
	for _, auth := range []string{"", "Basic " + hostToken, "Bearer rda_unknown"} {
		rec := fx.post(auth, "", agentReport("1.99.0"))
		if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") != "Bearer" {
			t.Errorf("auth %q: status = %d", auth, rec.Code)
		}
	}
	if agent := fx.agentRunning(t); len(agent) != 0 {
		t.Errorf("an unauthorized report stored %+v", agent)
	}
}

func TestReport_refusals(t *testing.T) {
	fx := newFixture(t)
	auth := "Bearer " + hostToken

	big := []byte(`{"schema":1,"agent_version":"` + strings.Repeat("a", agentwire.MaxBody) + `"}`)
	wantError(t, fx.post(auth, "", big), http.StatusRequestEntityTooLarge, "")
	wantError(t, fx.post(auth, "gzip", agentReport("1.99.0")), http.StatusUnsupportedMediaType, "")
	rep := bytes.Replace(agentReport("1.99.0"), []byte(`"schema":1`), []byte(`"schema":2`), 1)
	wantError(t, fx.post(auth, "", rep), http.StatusBadRequest, "")
	wantError(t, fx.post(auth, "", []byte(`{"schema":`)), http.StatusBadRequest, "")

	if agent := fx.agentRunning(t); len(agent) != 0 {
		t.Errorf("a refused report reached running_version: %+v", agent)
	}
}

func TestReport_oddEntrySkipped(t *testing.T) {
	fx := newFixture(t)
	rep := reportOf("1.99.0")
	rep.Packages = append(rep.Packages, agentwire.Package{Ecosystem: "PyPI", Name: "", Version: "1.0"})
	body, err := json.Marshal(rep)
	must(t, err)
	if rec := fx.post("Bearer "+hostToken, "", body); rec.Code != http.StatusNoContent {
		t.Fatalf("report with an odd entry = %d %s", rec.Code, rec.Body.String())
	}
	h, _, err := fx.st.HostByName(ctx, "web1")
	must(t, err)
	pkgs, err := fx.st.HostPackages(ctx, fx.host.ID)
	must(t, err)
	if !strings.Contains(h.CollectError, "skipped") || len(pkgs) != 1 || pkgs[0].Version != "1.99.0" {
		t.Errorf("collect error = %q, packages = %+v", h.CollectError, pkgs)
	}
}
