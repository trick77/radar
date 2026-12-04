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

func TestReport_accepted(t *testing.T) {
	fx := newFixture(t)
	rec := fx.post("Bearer "+hostToken, "identity", agentReport("1.99.0"))
	if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
		t.Fatalf("report = %d %q, want 204 without a body", rec.Code, rec.Body.String())
	}
	rvs, err := fx.st.Running(ctx, "litellm")
	must(t, err)
	var agent []store.RunningVersion
	for _, rv := range rvs {
		if rv.Source == store.SourceAgent {
			agent = append(agent, rv)
		}
	}
	if len(agent) != 1 || agent[0].Version != "1.99.0" || agent[0].Hosts != 1 || !agent[0].Since.Equal(now) {
		t.Errorf("agent running = %+v", agent)
	}
	var pd ProductDetail
	fx.getJSON(t, "/api/v1/products/litellm", &pd)
	if len(pd.Product.Running) != 2 || pd.Product.Running[0].Version != "1.99.0" ||
		pd.Product.Running[0].Hosts != 1 {
		t.Errorf("product running = %+v", pd.Product.Running)
	}
	h, ok, err := fx.st.HostByName(ctx, "web1")
	must(t, err)
	if !ok || h.ReportedName != "web1.example" || h.LastSeen == nil || !h.LastSeen.Equal(now) {
		t.Errorf("host = %+v", h)
	}
}

func TestReport_unauthorized(t *testing.T) {
	fx := newFixture(t)
	var bodies []string
	for _, auth := range []string{"", "Basic " + hostToken, "Bearer rda_unknown"} {
		rec := fx.post(auth, "", agentReport("1.99.0"))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("auth %q: status = %d", auth, rec.Code)
		}
		if got := rec.Header().Get("WWW-Authenticate"); got != "Bearer" {
			t.Errorf("auth %q: WWW-Authenticate = %q", auth, got)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Errorf("auth %q: Content-Type = %q", auth, ct)
		}
		bodies = append(bodies, rec.Body.String())
	}
	if bodies[0] != bodies[1] || bodies[1] != bodies[2] || !strings.Contains(bodies[0], `"unauthorized"`) {
		t.Errorf("401 bodies differ or are wrong: %q", bodies)
	}
	if rvs, err := fx.st.HostImages(ctx, 0); err != nil || len(rvs) != 0 {
		t.Errorf("an unauthorized report stored %+v, %v", rvs, err)
	}
}

func TestReport_refusals(t *testing.T) {
	fx := newFixture(t)
	auth := "Bearer " + hostToken

	big := []byte(`{"schema":1,"agent_version":"` + strings.Repeat("a", agentwire.MaxBody) + `"}`)
	wantError(t, fx.post(auth, "", big), http.StatusRequestEntityTooLarge, "")

	wantError(t, fx.post(auth, "gzip", agentReport("1.99.0")), http.StatusUnsupportedMediaType, "")

	rep := agentReport("1.99.0")
	rep = bytes.Replace(rep, []byte(`"schema":1`), []byte(`"schema":2`), 1)
	wantError(t, fx.post(auth, "", rep), http.StatusBadRequest, "unsupported schema 2, want 1")

	wantError(t, fx.post(auth, "", []byte(`{"schema":`)), http.StatusBadRequest, "")

	rvs, err := fx.st.Running(ctx, "litellm")
	must(t, err)
	for _, rv := range rvs {
		if rv.Source == store.SourceAgent {
			t.Errorf("a refused report reached running_version: %+v", rv)
		}
	}
}

func TestReport_unknownFieldTolerated(t *testing.T) {
	fx := newFixture(t)
	body := bytes.Replace(agentReport("1.99.0"), []byte(`{`), []byte(`{"future_field":{"x":1},`), 1)
	if rec := fx.post("Bearer "+hostToken, "", body); rec.Code != http.StatusNoContent {
		t.Fatalf("report with an unknown field = %d %s", rec.Code, rec.Body.String())
	}
}

func TestReport_oddEntrySkipped(t *testing.T) {
	fx := newFixture(t)
	rep := reportOf("1.99.0")
	rep.Packages = append(rep.Packages, agentwire.Package{Ecosystem: "PyPI", Name: "", Version: "1.0"})
	rep.Containers = []agentwire.Container{{Runtime: "lxc", Socket: "/run/lxc.sock", Name: "x", Image: "x:1"}}
	body, err := json.Marshal(rep)
	must(t, err)
	if rec := fx.post("Bearer "+hostToken, "", body); rec.Code != http.StatusNoContent {
		t.Fatalf("report with odd entries = %d %s", rec.Code, rec.Body.String())
	}
	h, _, err := fx.st.HostByName(ctx, "web1")
	must(t, err)
	if !strings.Contains(h.CollectError, "2 entries skipped by the server") {
		t.Errorf("collect error = %q", h.CollectError)
	}
	pkgs, err := fx.st.HostPackages(ctx, fx.host.ID)
	must(t, err)
	if len(pkgs) != 1 || pkgs[0].Version != "1.99.0" {
		t.Errorf("packages = %+v", pkgs)
	}
}

// Odd version variables are dropped without refusing the report; the rest are stored with the image.
func TestReport_versionEnvCleaned(t *testing.T) {
	fx := newFixture(t)
	rep := reportOf("1.99.0")
	rep.Containers = []agentwire.Container{{Runtime: "docker", Socket: "/run/docker.sock", Name: "web",
		Image: "nginx:latest", VersionEnv: map[string]string{
			"NGINX_VERSION":                      "1.31.10",
			"njs_version":                        "0.9.1",
			"EMPTY_VERSION":                      "",
			"LONG_VERSION":                       strings.Repeat("1", 65),
			"PATH":                               "/usr/bin",
			strings.Repeat("A", 57) + "_VERSION": "1.0.0",
		}}}
	body, err := json.Marshal(rep)
	must(t, err)
	if rec := fx.post("Bearer "+hostToken, "", body); rec.Code != http.StatusNoContent {
		t.Fatalf("report with odd version variables = %d %s", rec.Code, rec.Body.String())
	}
	ims, err := fx.st.HostImages(ctx, fx.host.ID)
	must(t, err)
	if len(ims) != 1 || len(ims[0].VersionEnv) != 1 || ims[0].VersionEnv["NGINX_VERSION"] != "1.31.10" {
		t.Errorf("images = %+v", ims)
	}
	h, _, err := fx.st.HostByName(ctx, "web1")
	must(t, err)
	if h.CollectError != "" {
		t.Errorf("collect error = %q, want dropped variables unnoted", h.CollectError)
	}
}

func TestReport_routeOnlyWithInventory(t *testing.T) {
	fx := newFixture(t)
	h := New(Deps{Log: quiet(), Dist: built, Store: fx.st})
	req := httptest.NewRequest(http.MethodPost, agentwire.Path, bytes.NewReader(agentReport("1.99.0")))
	req.Header.Set("Authorization", "Bearer "+hostToken)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code == http.StatusNoContent {
		t.Errorf("report accepted without an inventory service")
	}
}
