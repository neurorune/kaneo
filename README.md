# Kaneo SQLite (Go)

A compiled Go reimplementation of the [Kaneo](https://github.com/usekaneo/kaneo) project-management API backed by **SQLite**, serving the upstream Kaneo v2.53.0 web application (with only its runtime URL placeholders substituted).

This is the SQLite edition of the Kaneo Go port. The frontend, API contract, and user experience are identical to the PostgreSQL-backed Go port; only the database engine underneath changes. There is no external database server to run: the application uses a single embedded SQLite file (`modernc.org/sqlite`, pure Go, no CGO).

## What is included

- **Go API server** (`cmd/kaneo`) — chi router, SQLite via `modernc.org/sqlite`, bcrypt password hashing, cookie sessions, API keys, WebSocket realtime.
- **Upstream web app** (`web/dist`) — the published v2.53.0 bundle, embedded into the binary. Runtime placeholders point the SPA at the serving origin.
- **SQLite schema** (`migrations/sqlite`) — generated from the final upstream Drizzle schema snapshot (54 tables, 463 columns, 110 indexes including 30 unique ones, and 71 foreign keys), embedded as a single `0000_init` migration and applied automatically on startup.
- **Compatibility layer** — better-auth-compatible auth/organization endpoints, invitations, roles, teams, notifications, search, imports, calendar feeds, labels, custom fields, workflows, time tracking, assets/uploads, and graceful stubs for optional integrations.

## Quick start (Docker)

```bash
cp .env.example .env
# edit AUTH_SECRET (must be at least 32 characters; the example placeholder is
# intentionally too short so the app refuses to start until you replace it)
docker compose up -d
```

Open <http://localhost:1337> and create the first account; that account owns the first workspace. Data is stored in the `kaneo-data` volume (`/data/kaneo.db` and `/data/uploads`).

`docker compose up -d` uses the published `neurorune/kaneo:latest` image when present and otherwise builds the local `Dockerfile`; run `docker compose pull` first to force the published image. Set `KANEO_PORT` to change the host port.

To use a bind mount instead:

```yaml
volumes:
  - ./data:/data
```

Make sure `./data` is writable by UID/GID `10001:10001` (the container's runtime user).

## Local development

Requirements: Go 1.26 or newer (`go.mod` declares 1.26; the container build uses Go 1.27). No database server is needed.

```bash
export AUTH_SECRET='0123456789abcdef0123456789abcdef'
export DATABASE_PATH='./data/kaneo.db'   # optional; this is the default
export KANEO_API_URL='http://localhost:1337'
export KANEO_CLIENT_URL='http://localhost:1337'
go run ./cmd/kaneo
```

The binary creates the database file and its parent directory, then applies the embedded SQLite schema on startup. Set `KANEO_SKIP_MIGRATIONS=1` to skip startup migrations.

Build a static binary:

```bash
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o kaneo ./cmd/kaneo
```

Run the checks:

```bash
go vet ./...
go test ./...
```

`internal/dbx` unit tests cover connection pragmas, PostgreSQL-to-SQLite translation, value conversion/scanning, and CRUD. The API smoke test and browser-flow matrix are summarised in [STATUS.md](STATUS.md).

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `PORT` / `API_PORT` | `1337` | HTTP listen port. |
| `DATABASE_PATH` | `./data/kaneo.db` | SQLite database file. `SQLITE_PATH` and `KANEO_DB_PATH` are accepted aliases. `DATABASE_URL` is accepted as a SQLite path/`file:` DSN (or `sqlite://` form); PostgreSQL URLs are ignored and fall back to the default file. |
| `AUTH_SECRET` / `BETTER_AUTH_SECRET` | random | Session signing secret. Must be at least 32 characters; set it to keep sessions across restarts. `AUTH_SECRET_FILE` / `BETTER_AUTH_SECRET_FILE` may point at a file containing the secret. |
| `KANEO_API_URL` | `http://localhost:1337` | Public API base URL. |
| `KANEO_CLIENT_URL` | `http://localhost:5173` | Public client URL, also used for CORS. |
| `CORS_ORIGINS` | client + API origin | Comma-separated allowed origins. |
| `UPLOAD_DIR` | `./data/uploads` | Local asset/avatar/background storage. |
| `DB_POOL_SIZE` | `10` | Maximum SQLite connections (in-memory databases always use one). |
| `WEB_DIR` | embedded SPA | Optional directory to serve instead of the embedded bundle. |
| `KANEO_CLOUD` | `false` | Enable cloud-only behaviour. |
| `DISABLE_GUEST_ACCESS` | `false` | Disable guest sign-in. |
| `DISABLE_EMAIL_OTP_SIGN_IN` | `false` | Disable email OTP sign-in. |
| `SMTP_HOST`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM` | — | Optional outbound mail. `SMTP_FROM` defaults to `SMTP_USER`. Without `SMTP_HOST`, mail-dependent flows report that delivery is unavailable. |
| `SMTP_PORT` | `587` | SMTP port. |
| `SMTP_SECURE` / `SMTP_REQUIRE_TLS` | `false` / `true` | Implicit TLS versus STARTTLS. Port 587 normally uses STARTTLS (`SMTP_SECURE=false`, `SMTP_REQUIRE_TLS=true`). |
| `GITHUB_OAUTH_CLIENT_ID` / `GITHUB_OAUTH_CLIENT_SECRET` | — | Optional GitHub OAuth (`GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET` also accepted). |
| `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` | — | Optional Google OAuth. |
| `DISCORD_CLIENT_ID` / `DISCORD_CLIENT_SECRET` | — | Optional Discord OAuth. |
| `KANEO_VERSION` | `2.53.0` | Version reported by instance endpoints. |
| `KANEO_SKIP_MIGRATIONS` | unset | Set to `1` to skip startup migrations. |

Also read at runtime but rarely needed: `KANEO_REVISION` (revision reported by instance status) and `KANEO_WEB_API_URL` / `KANEO_WEB_CLIENT_URL` (override the SPA's baked-in API/client URLs).

## Architecture

```
cmd/kaneo            process entrypoint, graceful shutdown
internal/api         HTTP handlers, routing, WebSocket hub, auth
internal/auth        password hashing and token helpers
internal/config      environment configuration
internal/dbx         SQLite pool, PostgreSQL->SQLite SQL translation, scanning
internal/httpx       JSON/error helpers and body decoding
internal/store       SQLite lifecycle and embedded migration runner
migrations/          SQLite schema + retained upstream Drizzle migrations
web/                 embedded SPA and runtime placeholder rewriting
```

Data is stored in a single SQLite database file. Uploaded files are kept in `UPLOAD_DIR`. No external database or object store is required.

## API compatibility

All 205 paths (270 operations) in the upstream OpenAPI document are registered and respond at runtime, matching the PostgreSQL edition; chi also exposes compatibility aliases for better-auth and older clients (256 paths / 327 method+path routes in total). Authentication, workspace/organization semantics, and response shapes are unchanged.

The SQLite layer stores PostgreSQL `jsonb`/`text[]` values as JSON text, booleans as `0/1`, and timestamps as fixed-width UTC text, converting them transparently to the native Go types expected by the API handlers. PostgreSQL placeholders and constructs used by the handlers are translated at the driver boundary (`$1` → `?`, `ilike` → `like`, `now()` → `strftime(...)`, `gen_random_uuid()` → `randomblob`).

## Intended differences

- The database engine is SQLite instead of PostgreSQL. There is no PostgreSQL service, DSN, or Postgres-specific migration history.
- Optional integrations (GitHub, Gitea, GitLab, Slack, Discord, Mattermost, Telegram, generic webhooks, Trello/Linear/Plane/PLANKA importer, MCP, billing, plugins) return empty configuration or a clear "not configured" error instead of performing network calls. Every integration settings page renders and saves its local configuration.
- Billing reports `billingEnabled: false` with full entitlement, matching an instance without a billing provider.
- Email is only delivered when SMTP is configured.
- SQLite's `LIKE` is case-insensitive for ASCII only, so case-insensitive search differs from PostgreSQL `ILIKE` for non-ASCII text; default text ordering is binary, while timestamps are stored as fixed-width UTC text so they sort chronologically.
- The database runs in WAL mode with `busy_timeout=10000` and `foreign_keys=ON`; a single host/container should own the database file.

See [STATUS.md](STATUS.md) for the verification matrix.

## Attribution

Kaneo is MIT-licensed. The upstream project, web bundle, and SQL schema are © Andrej Acevski and the Kaneo contributors. This Go implementation keeps the original [LICENSE](LICENSE) and adds a [NOTICE](NOTICE) describing the relationship to upstream.
