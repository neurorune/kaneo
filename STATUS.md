# Kaneo SQLite (Go) status

Verified on 2026-12-18 against the embedded upstream web bundle Kaneo v2.53.0
(upstream revision `eefc0f2cf17d09c5bb6e9edd743ffdae6cf59c73`).

## Summary

This is the SQLite edition of the Kaneo Go port. Only the database engine
changed relative to the PostgreSQL-backed Go port: the API routes, response
shapes, and the unmodified upstream SPA are the same. The server is a single Go
binary using an embedded SQLite file (`modernc.org/sqlite`, no CGO); no external
database or object store is required.

| Area | Status |
| --- | --- |
| Go build / vet / test | pass |
| SQLite schema | 54 tables, 463 columns, 110 indexes (30 unique), 71 foreign keys |
| Migrations | embedded `0000_init` + `0001_backfill_instance_admin`, tracked in `kaneo_go_migrations` |
| Full API/workflow suite | 422/422 checks pass (1 environment-limited skip) |
| Full Playwright route/flow suite | 66/66 steps pass, zero page errors |
| Go tests | unit/integration tests across API, dbx, config pass |
| Web application | upstream v2.53.0 bundle served same-origin, no source changes |
| Packaging | multi-stage Dockerfile, non-root UID/GID 10001:10001, volume `/data` |

## Schema and database layer

- `migrations/sqlite/0000_init.sql` is generated from the upstream Drizzle
  snapshot `0080` and embeds the full schema (tables, columns, indexes, unique
  constraints, foreign keys).
- `migrations/sqlite/0001_backfill_instance_admin.sql` mirrors upstream 0054 so
  existing installations without an instance admin promote the earliest real
  account once.
- The migration runner records each applied version and its content hash in
  `kaneo_go_migrations` and skips already-applied migrations, so startup on an
  existing database is idempotent. `KANEO_SKIP_MIGRATIONS=1` disables it.
- Connections use `busy_timeout(10000)`, `foreign_keys(ON)` and, for file-backed
  databases, `journal_mode(WAL)`.
- PostgreSQL-shaped SQL from the handlers is translated at the driver boundary
  (`$n` → `?`, `ilike` → `like`, `now()` → `strftime`, `gen_random_uuid()` →
  `randomblob`). `jsonb`/`text[]` values are stored as JSON text, booleans as
  `0/1`, and timestamps as fixed-width UTC text, then normalized back to Go
  types on scan.
- The schema was validated with Python `sqlite3` (`foreign_keys=ON`), applied
  twice without error.

## Verified checks

- `go build ./cmd/kaneo`, `go vet ./...`, `go test ./...` pass, including
  dbx, config, websocket, storage, permissions, notification, admin and auth
  integration tests.
- Full API/workflow suite: 422 checks passed, 0 failed, 1 skipped
  (valid-token reset link requires SMTP; email reset/verification flows are
  covered by Go integration tests with a local SMTP stub). Covers auth, OTP,
  invitations, roles, workspaces, projects, tasks, labels, custom fields,
  relations, comments, time entries, workflow rules, notifications,
  preferences, search, calendar feeds, uploads/assets/avatars, admin CRUD and
  actions, integrations, public pages, API keys and WebSocket events.
- Full Playwright suite: 66/66 routes and flows passed, including every
  settings page, all admin pages, auth pages, invitation/device/MCP/public
  pages, onboarding, project/task creation/editing/comments/search and
  sign-out/sign-in, with zero page errors.
- Restart persistence and migration idempotence verified against SQLite.
- The test suites are external artefacts, not part of the repository.

## Known notes

- One benign console/API 400: `GET /api/auth/organization/get-full-organization`
  from the web app on `/dashboard/workspace/create` before an active
  organization exists. This is pre-existing PostgreSQL-edition behaviour and
  does not fail any UI step.
- SQLite `LIKE` is case-insensitive for ASCII only, so search differs from
  PostgreSQL `ILIKE` for non-ASCII text. Default text ordering is binary;
  timestamps sort chronologically because they are fixed-width UTC text.
- A single host/container should own the database file (WAL). Back up with the
  app stopped, or copy the database plus `-wal`/`-shm` consistently.
- Optional integration providers do not perform outbound API calls; their local
  configuration is stored and sync/import actions return "not configured".
  Billing reports `billingEnabled: false` with full entitlement. Email is sent
  only when SMTP is configured.

## Packaging

- `Dockerfile`: multi-stage `golang:1.27-alpine` build, `alpine:3.22` runtime,
  non-root `10001:10001`, workdir `/data`, `DATABASE_PATH=/data/kaneo.db`,
  `UPLOAD_DIR=/data/uploads`, `VOLUME /data`, healthcheck
  `wget /api/health`.
- `docker-compose.yml`: single `kaneo` service from
  `neurorune/kaneo:latest`, named volume `kaneo-data:/data`,
  optional SMTP passthrough, no PostgreSQL service.
- `Makefile` targets: `build`, `test`, `vet`, `run`, `docker`, `push`, `clean`.

## Deployment (live)

- Domain `https://kaneo.mirainikki.xyz` → `104.204.68.190` (synteq), loopback
  port `8004` → container `1337`.
- Running container `kaneo-app-1` from Docker Hub image
  `neurorune/kaneo:latest` (also tagged `2.53.0`), healthy.
- App directory `/home/star/kaneo` with bind mount `./data:/data` owned
  `10001:10001`; SQLite database `/data/kaneo.db` applied `0000_init` once on
  first start. Instance deployed fresh (`hasUsers: false`).
- Caddy site `/etc/caddy/conf.d/kaneo.caddy`, access log
  `/var/log/caddy/kaneo-access.log`; HTTPS verified for `/api/health`,
  `/api/config`, `/api/instance/status`, SPA root and JS assets.
- SMTP configured via `smtp.purelymail.com:587` (STARTTLS) with sender
  `Kaneo <hello@mirainikki.xyz>`; credentials are stored only in the mode-600
  `.env` on synteq and never in the repository. SMTP authentication was
  verified from synteq.
- Live database has `0000_init` and `0001_backfill_instance_admin` applied;
  existing first account promoted to instance admin.
- Source repository: private `https://github.com/neurorune/kaneo`.

## Checks

```text
go build ./cmd/kaneo                          pass
go vet ./...                                  clean
go test ./...                                 pass
SQLite schema apply (twice, foreign_keys=ON)   pass
Full API/workflow suite                       422/422 (1 skipped)
Full Playwright suite                         66/66
Restart on existing database                  no-op migrations, WAL kept
```
