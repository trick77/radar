# Radar

Vulnerability watchlist dashboard: tracked OSS products, findings against the running version, push alerts.

## Components

- `backend/cmd/radar`: the hub binary, kept thin (excluded from coverage).
- `backend/cmd/radar-agent`: host agent, reports a host's containers to the hub; own image `radar-agent`.
- `backend/internal/*`: config, HTTP API and the rest of the logic.
- `ui/`: React + Vite, built into `backend/web/dist` and embedded in the binary.

## Rules

- Commit subjects + PR titles: Go style `area: what` (`hub: …`, `agent: …`, `ui: …`, `repo: …`), gated by ship.
- Fresh clone: `make hooks` before the first push (no Makefile: `go run github.com/trick77/ship@master hooks`; check, conform and init install it too); without the pre-push hook a push skips the gate.
- Env vars: `BACKEND_*` (hub), `AGENT_*` (agent), never the project name.
- Agent binary imports only `internal/agent/...` and `internal/agentwire` of this module (shared go.mod: the compiler would link store/yaml in silently); gated by `scripts/agent-imports.sh`.
- `/api/agent/` authenticates by host token: keep it outside the sign-in gate.
- `deploy/agent/` reaches hosts only with a release: the setup script fetches the templates at the newest tag.
- `README.md` is a showcase only: no install, run or development section, never mentions the licence. No INSTALL.md on purpose.
- README screenshots: `make screenshots` (invented data in `ui/screenshots/demo.ts`, API stubbed, no hub); rerun after a visible change to the overview or the vulnerability page. Vuln ids there are `CVE-2099-…`: CVE has no range reserved for examples, a year that far off is never a real one.
- UI name is "Radar" (capital R) wherever it is visible; repo, module and image stay lowercase.
- `docs/schema.md` = `TestSchemaDoc` golden (in `backend/`: `SCHEMADOC_UPDATE=1 go test ./... -run TestSchemaDoc`); regen after a migration or model.go change. model.go holds only row types, each with its `Table:` line.
- Watchlist is `conf/watchlist.yaml`, read once at start. YAML via go.yaml.in/yaml (575 stars 2026-12, under the usual 1k floor; accepted because it is actively maintained).
- Watchlist `running:` seeds only a product new to Radar; afterwards the DB owns it (`running_version` source `manual`), set in the UI. Never re-sync it: a click must survive a restart.
- Mute links are `/m/<token>`: finding id + HMAC with `BACKEND_MUTE_SECRET` (or `data/mute.key`), no expiry on purpose, behind sign-in like the rest of the UI (a signed-out click comes back via the `radar_next` cookie); the page mutes on POST only, because chat apps prefetch link previews with GET.
- Sign-in: `BACKEND_ADMIN_TOKEN` is the fallback login, the `/api/v1` Bearer and the session-cookie key (rotation signs everyone out). OIDC via ship's kit/auth; issuer kept byte for byte (go-oidc compares exactly, Authentik's ends in `/`). An IdP down at start must not stop Radar: token-only until discovery succeeds in the background.
- LLM texts (`llm_output`) are display only: never an input to levels, alerts or matching; advisory text is untrusted prompt input. The `title` kind stands in for a missing source summary in UI rows only: pushes and hook keep the source's words. The hook sends the `plain` text in a delivery of its own (`texts`), after the findings, for the receiver's UI only.
- Registry lookups: the registry host comes from an agent-reported image name, so it is untrusted input; that is why lookups refuse internal addresses and a login goes only to a registry the operator configured.
- `own_images` patterns start with a literal registry host: the host of an agent-reported image is untrusted, SBOMs are fetched only from hosts the operator names. Products made from images carry `origin: image`, so the watchlist sync deletes only `origin: file` ones: they survive restarts with findings, mutes and baseline, gone only once no pattern covers the image.
- Own-image findings go to the hook from state (`hook_finding`), once per running version, not from an alert: alerts are told once per vuln, so a release that still had it never reached the receiver (ship-agent 0.2.0, CVE-2026-97044).
- A package only in programs an own image copies ready-built (cosign, docker-compose in ship-agent) is `nofix`, reason `upstream`, and never goes to the hook: the receiver found nothing to raise in the repo. Not known whose program it is → treated as ours, rather one push too many.
- An own image's finding its newest release no longer has asks to deploy (`finding.deploy`) and never goes to the hook (paradroid 0.1.23 ran with 0.1.25 out: "Update stdlib" read like a code change). Newest = tag `latest`, not the highest version tag: ship pushes that before scan and signature.
- Third-party images of an own compose stack go to the hook as `ecosystem: compose-image` from state (`hook_compose`), not from an alert: findings alerted before still go, once. The push waits until the registry has the fixed version's tag of the running variant (`9-chromium` → `9.19.0-chromium`); the alert does not wait.
- A compose project without an own image that has a repo sends nothing to the hook: owner's decision, no watchlist key for it.
- `BACKEND_MCP_TOKEN` opens only `/mcp` (read-only), never `/api/v1` or the UI; the admin token does not open `/mcp`. Advisory text goes out only as a one-line summary marked untrusted, never `llm_output`.
- Announced-network information (listed neighbours, Spamhaus DROP) is display only, never a listing or an alert, also when a DROP prefix equals a watched subject: the owner ruled that only his own addresses matter.
- Spamhaus blocks clients fetching more than once an hour: DROP is fetched at most daily, the feed cache in `data/feeds` with its sidecar timestamps must survive restarts, a kicked pass never fetches feeds.
