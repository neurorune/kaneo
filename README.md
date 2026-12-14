# Kaneo Go

A compiled Go reimplementation of the [Kaneo](https://github.com/usekaneo/kaneo) project-management API, serving the upstream Kaneo v2.53.0 web application unchanged.

The original backend is a TypeScript/Hono service. This repository replaces it with a single Go binary that speaks the same HTTP contract, runs the same PostgreSQL schema (all 81 upstream Drizzle migrations are embedded and applied automatically), and serves the prebuilt SPA from the same origin.

## What is included

- **Go API server** (`cmd/kaneo`) — chi router, `pgx` connection pool, bcrypt password hashing, cookie sessions, API keys, WebSocket realtime.
- **Upstream web app** (`web/dist`) — the published v2.53.0 bundle, embedded into the binary. At startup, runtime placeholders point the SPA at the serving origin.
- **Upstream migrations** (`migrations/files`) — the 81 Drizzle SQL migrations, embedded and tracked in `kaneo_go_migrations`.
- **Compatibility layer** — better-auth-compatible auth/organization endpoints, invitations, roles, teams, notifications, search, imports, calendar feeds, labels, custom fields, workflows, time tracking, assets/uploads, and graceful stubs for optional integrations.

## Quick start (Docker)

```bash
cp .env.example .env
# edit AUTH_SECRET (must be at least 32 characters) and POSTGRES_PASSWORD
docker compose up -d --build
```

Open <http://localhost:1337> and create the first account; that account owns the first workspace.

## Local development

Requirements: Go 1.25+, PostgreSQL 16 (or any PostgreSQL supported by upstream).

```bash
export DATABASE_URL='postgres://kaneo:kaneo@127.0.0.1:5432/kaneo?sslmode=disable'
export AUTH_SECRET='0123456789abcdef0123456789abcdef'
export KANEO_API_URL='http://localhost:1337'
export KANEO_CLIENT_URL='http://localhost:1337'
go run ./cmd/kaneo
```

The binary applies all migrations on startup. Set `KANEO_SKIP_MIGRATIONS=1` to manage migrations externally.

Build a static binary:

```bash
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o kaneo ./cmd/kaneo
```

Run the checks:

```bash
go vet ./...
go test ./...
```

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `PORT` / `API_PORT` | `1337` | HTTP listen port. |
| `DATABASE_URL` | — | PostgreSQL DSN. Alternatively set `POSTGRES_HOST`, `POSTGRES_PORT`, `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB`, `POSTGRES_SSLMODE`. |
| `AUTH_SECRET` / `BETTER_AUTH_SECRET` | random | Session signing secret. Must be at least 32 characters; set it to keep sessions across restarts. |
| `KANEO_API_URL` | `http://localhost:1337` | Public API base URL. |
| `KANEO_CLIENT_URL` | `http://localhost:5173` | Public client URL, also used for CORS. |
| `CORS_ORIGINS` | client + API origin | Comma-separated allowed origins. |
| `UPLOAD_DIR` | `./data/uploads` | Local asset/avatar/background storage. |
| `WEB_DIR` | embedded SPA | Optional directory to serve instead of the embedded bundle. |
| `KANEO_CLOUD` | `false` | Enable cloud-only behaviour. |
| `DISABLE_GUEST_ACCESS` | `false` | Disable guest sign-in. |
| `DISABLE_EMAIL_OTP_SIGN_IN` | `false` | Disable email OTP sign-in. |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM`, `SMTP_SECURE`, `SMTP_REQUIRE_TLS` | — | Optional outbound mail. Without SMTP, mail-dependent flows report that delivery is unavailable. |
| `GITHUB_OAUTH_CLIENT_ID` / `GITHUB_OAUTH_CLIENT_SECRET` | — | Optional GitHub OAuth. |
| `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` | — | Optional Google OAuth. |
| `DISCORD_CLIENT_ID` / `DISCORD_CLIENT_SECRET` | — | Optional Discord OAuth. |
| `KANEO_VERSION` | `2.53.0` | Version reported by instance endpoints. |
| `KANEO_SKIP_MIGRATIONS` | unset | Set to `1` to skip startup migrations. |

## Architecture

```
cmd/kaneo            process entrypoint, graceful shutdown
internal/api         HTTP handlers, routing, WebSocket hub, auth
internal/auth        password hashing and token helpers
internal/config      environment configuration
internal/httpx       JSON/error helpers and body decoding
internal/store       pgx pool and migration runner
migrations/          embedded upstream SQL migrations
web/                 embedded SPA and runtime placeholder rewriting
```

Data is stored in PostgreSQL. Uploaded files are kept in `UPLOAD_DIR`. No external object store is required.

## API compatibility

All 205 paths (270 operations) in the upstream OpenAPI document are registered and respond at runtime. The only route missing from chi's `Walk` output is `DELETE /api/workflow-rule/{id}`, which is registered and works (chi prints the conflicting route with its sibling path).

Authentication is reimplemented rather than delegated to Better Auth:

- email/password sign-up and sign-in, guest sign-in, session cookies, sign-out, session listing/revocation;
- organizations (workspaces), members, invitations, roles, teams, active organization/team;
- API keys (`x-api-key` or `Authorization: Bearer`), including hashed storage and revocation;
- device authorization and OAuth id-token compatibility endpoints.

## Intended differences

- Optional integrations (GitHub, Gitea, GitLab, Slack, Discord, Mattermost, Telegram, generic webhooks, Trello/Linear/Plane/PLANKA importer, MCP, billing, plugins) return empty configuration or a clear "not configured" error instead of performing network calls. Every integration settings page renders and saves its local configuration.
- Billing reports `billingEnabled: false` with full entitlement, matching an instance without a billing provider.
- Email is only delivered when SMTP is configured.

See [STATUS.md](STATUS.md) for the verification matrix and remaining notes.

## Attribution

Kaneo is MIT-licensed. The upstream project, web bundle, and SQL migrations are © Andrej Acevski and the Kaneo contributors. This Go implementation keeps the original [LICENSE](LICENSE) and adds a [NOTICE](NOTICE) describing the relationship to upstream.
