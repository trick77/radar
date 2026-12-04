# Radar

Vulnerability watchlist dashboard: tracked OSS products, findings against the running version, push alerts.

## Components

- `backend/cmd/radar`: the server binary, kept thin (excluded from coverage).
- `backend/internal/*`: config, HTTP API and the rest of the logic.
- `ui/`: React + Vite, built into `backend/web/dist` and embedded in the binary.

## Rules

- Commit subjects + PR titles: Go style `area: what` (`server: …`, `ui: …`, `repo: …`), gated by ship.
- Fresh clone: `ship hooks` before the first push (check, conform and init install it too); without the pre-push hook a push skips the gate.
- Env vars: `BACKEND_*`, never the project name.
- No README, no INSTALL.md on purpose.
- UI name is "Radar" (capital R) wherever it is visible; repo, module and image stay lowercase.
- `docs/schema.md` = `TestSchemaDoc` golden (in `backend/`: `SCHEMADOC_UPDATE=1 go test ./... -run TestSchemaDoc`); regen after a migration or model.go change. model.go holds only row types, each with its `Table:` line.
- Watchlist is `conf/watchlist.yaml`, read once at start. YAML via go.yaml.in/yaml (575 stars 2026-12, under the usual 1k floor; accepted because it is actively maintained).
- Mute links are `/m/<token>`: finding id + HMAC with `BACKEND_MUTE_SECRET` (or `data/mute.key`), no expiry on purpose; the page behind the link mutes on POST only, because chat apps prefetch link previews with GET.
- LLM texts (`llm_output`) are display only: never an input to levels, alerts or matching; advisory text is untrusted prompt input.
