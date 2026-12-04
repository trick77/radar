# Radar

Vulnerability watchlist dashboard: tracked OSS products, findings against the running version, push alerts.

## Components

- `backend/cmd/radar`: the server binary, kept thin (excluded from coverage).
- `backend/cmd/radar-agent`: host agent, reports a host's containers to the server; own image `radar-agent`.
- `backend/internal/*`: config, HTTP API and the rest of the logic.
- `ui/`: React + Vite, built into `backend/web/dist` and embedded in the binary.

## Rules

- Commit subjects + PR titles: Go style `area: what` (`server: …`, `agent: …`, `ui: …`, `repo: …`), gated by ship.
- Fresh clone: `ship hooks` before the first push (check, conform and init install it too); without the pre-push hook a push skips the gate.
- Env vars: `BACKEND_*` (server), `AGENT_*` (agent), never the project name.
- Agent binary imports only `internal/agent/...` and `internal/agentwire` of this module (shared go.mod: the compiler would link store/yaml in silently); gated by `scripts/agent-imports.sh`.
- `/api/agent/` authenticates by host token: keep it outside the sign-in gate.
- `deploy/agent/` reaches hosts only with a release: the setup script fetches the templates at the newest tag.
- No README, no INSTALL.md on purpose.
- UI name is "Radar" (capital R) wherever it is visible; repo, module and image stay lowercase.
- `docs/schema.md` = `TestSchemaDoc` golden (in `backend/`: `SCHEMADOC_UPDATE=1 go test ./... -run TestSchemaDoc`); regen after a migration or model.go change. model.go holds only row types, each with its `Table:` line.
- Watchlist is `conf/watchlist.yaml`, read once at start. YAML via go.yaml.in/yaml (575 stars 2026-12, under the usual 1k floor; accepted because it is actively maintained).
- Mute links are `/m/<token>`: finding id + HMAC with `BACKEND_MUTE_SECRET` (or `data/mute.key`), no expiry on purpose, behind sign-in like the rest of the UI (a signed-out click comes back via the `radar_next` cookie); the page mutes on POST only, because chat apps prefetch link previews with GET.
- Sign-in: `BACKEND_ADMIN_TOKEN` is the fallback login, the `/api/v1` Bearer and the session-cookie key (rotation signs everyone out). OIDC via ship's kit/auth; issuer kept byte for byte (go-oidc compares exactly, Authentik's ends in `/`). An IdP down at start must not stop Radar: token-only until discovery succeeds in the background.
- LLM texts (`llm_output`) are display only: never an input to levels, alerts or matching; advisory text is untrusted prompt input.
- Registry logins (`BACKEND_REGISTRY_AUTH`) go only to the token endpoint of a host the operator configured, looked up by realm host (`auth.docker.io` = `docker.io`; `lscr.io` answers with ghcr.io's realm). A digest's version is kept for good, a miss retried after 6 h.
