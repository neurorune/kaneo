# Plane Go (SQLite) on synteq

Deployment record for the Go port of Plane running on `synteq` (`104.204.68.190`).

## Access

- Plane URL: <https://plane.mirainikki.xyz>
- Admin email: `zaearth@proton.me`
- Admin password: stored on synteq in `/home/star/plane-credentials.md` (mode `600`)
- `itsplan.mirainikki.xyz` is **not** Plane: it is the separate **It's a Plan** app (SQLite edition, see `/home/star/itsaplan`, proxy `127.0.0.1:8002`).
- Caddy terminates TLS and proxies each hostname to its own loopback port.

The UI is the unchanged upstream Plane React build bundled in the image (`WEB_DIST=/app/web`). The Python/Django backend is replaced by the single Go binary. The runtime database is **SQLite only**.

## Layout on synteq

```text
/home/star/plane/
  docker-compose.yml      # plane service, loopback 127.0.0.1:8001 -> 8000
  .env                    # secrets/config, mode 600
  data/
    plane.db              # SQLite database (WAL mode)
    uploads/              # assets, avatars, exports
  backups/                # plane-data-<UTC timestamp>.tgz
  backup.sh               # consistent stop -> tar -> start backup
/home/star/plane-credentials.md   # admin login, mode 600
/etc/caddy/conf.d/plane.caddy     # site block for both hostnames
/var/log/caddy/plane-access.log   # access log
```

The container is `plane-plane-1`, image `neurorune/plane-go:latest`, restart policy `unless-stopped`, listening on `127.0.0.1:8001` only. Data is bind-mounted at `/data` and owned by UID/GID `10001:10001` inside the container. No PostgreSQL service or database exists for this deployment.

`/etc/caddy/Caddyfile` imports `/etc/caddy/conf.d/*.caddy`. Only `plane.caddy` belongs to Plane; leave other site files (including ShopNex's `shopify.caddy`) alone.

## Environment

`/home/star/plane/.env` contains:

- `WEB_URL` / `PUBLIC_URL`: `https://plane.mirainikki.xyz`
- `CORS_ALLOWED_ORIGINS`: `https://plane.mirainikki.xyz`
- `PLANE_ADMIN_EMAIL`, `PLANE_ADMIN_PASSWORD` (bootstrap admin; only applied when the database has no users)
- `INSTANCE_NAME=Plane`
- Real SMTP settings (`EMAIL_HOST`, `EMAIL_PORT`, `EMAIL_HOST_USER`, `EMAIL_HOST_PASSWORD`, `EMAIL_USE_TLS`, `EMAIL_USE_SSL`, `EMAIL_FROM`) and `ENABLE_MAGIC_LINK_LOGIN=true` (Purelymail STARTTLS; secrets remain only in mode-600 `.env`).

Compose also sets `DB_DRIVER=sqlite`, `SQLITE_PATH=/data/plane.db`, `UPLOAD_DIR=/data/uploads`, `WEB_DIST=/app/web`, `COOKIE_SECURE=true`, `SESSION_TTL_HOURS=720`, `PLANE_AUTO_SETUP=true`, `DEBUG=false`, and a `/healthz` health check.

To rotate the admin password, change it in the UI (or update the password hash) and update the credentials file. The bootstrap password in `.env` only takes effect on an empty database.

## Operations

All commands run from `/home/star/plane` on synteq:

```bash
cd /home/star/plane

# status / logs
docker compose ps
docker compose logs plane --tail=50

# update to the latest published image
docker compose pull
docker compose up -d

# consistent SQLite + uploads backup (briefly stops the container)
./backup.sh
```

### Restore a backup

```bash
cd /home/star/plane
docker compose stop plane
sudo mv data data.broken-$(date -u +%Y%m%d-%H%M%S)
sudo mkdir -p data
sudo tar xzf backups/plane-data-<stamp>.tgz -C data
sudo chown -R 10001:10001 data
docker compose start plane
curl -fsS http://127.0.0.1:8001/healthz
```

Backups are not scheduled automatically; run `./backup.sh` before upgrades or from a cron job if needed. The script stops the container during archival and starts it again afterwards.

## Caddy / TLS

`/etc/caddy/conf.d/plane.caddy` serves `plane.mirainikki.xyz` through `reverse_proxy 127.0.0.1:8001` with compression, security headers, and `/var/log/caddy/plane-access.log`. `/etc/caddy/conf.d/itsaplan.caddy` serves `itsplan.mirainikki.xyz` through `reverse_proxy 127.0.0.1:8002` (It's a Plan SQLite container `itsaplan-app-1`).

Validate and reload Caddy after changes:

```bash
sudo caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
sudo /usr/bin/caddy reload --config /etc/caddy/Caddyfile --adapter caddyfile --force
```

Caddy's systemd reload path on synteq previously returned `status=226/NAMESPACE`; the direct `caddy reload` above works. Certificates for both hostnames were issued automatically and HTTPS validation passed.

## Verification performed (2026-12-17, later release)

- Backup taken before upgrade: `/home/star/plane/backups/plane-data-20261217-062545.tgz`.
- Pulled and recreated only `plane-plane-1` with `neurorune/plane-go:latest` (`sha256:06426c06c957f3f2da18206114b7fdd06de3449779a354529a0a6b6d449b2498`), healthy.
- Both hostnames return `/healthz` OK; `/api/configs/` reports `is_smtp_configured: true`, `is_magic_login_enabled: true`, `is_email_password_enabled: true`, `enable_signup: true`; `/api/instances/` reports `is_email_enabled: true`.
- Sign-in, `/api/users/me`, workspaces, notification preferences, active-cycles and my-issues verified over HTTPS on both hostnames. Forgot-password and magic-code generate requests accepted and processed with no SMTP errors in container logs.
- ShopNex and Trypost containers untouched and healthy.

## Earlier verification (2026-12-17, initial release)

- Fresh pull and boot of `neurorune/plane-go:latest` (digest `sha256:b9d540773d8fc9fa4671922a7aa9d6e0503842b37230dfa027189407bed876d2`).
- `GET /healthz` on both hostnames returns `{"driver":"sqlite","status":"ok"}`.
- Both hostnames return the SPA `index.html` (`/`, `/sign-in`) and serve hashed JS assets.
- Full `tests/api-smoke.py` suite over HTTPS on `itsplan.mirainikki.xyz` with browser-like `Origin` headers: **114 checks, 0 failures**. Covered sign-in, workspace, project, issues, comments, reactions, cycles, modules, pages, views, intake, exports, search, asset upload/confirm/duplicate/delete, and route sweeps.
- Both hostnames verified for password sign-in, `/api/users/me`, workspace visibility and CSRF rejection of a cross-origin write (`403`).
- Persistence after container restart verified (workspace, project, edited issue, page present), and a test workspace was deleted through the API afterwards.
- Backup archive extracted in a temp directory: SQLite `PRAGMA integrity_check` returned `ok` with 62 tables and the admin user present.
- Resources at idle: container about 14 MiB RAM; synteq remained well within its 956 MiB RAM / ~9.8 GB free disk budget; existing ShopNex and Trypost containers untouched.

## Known limitations

Documented in `plane-go/STATUS.md`: social OAuth, SMTP/magic-link login, LLM assistant, public space API, instance-admin endpoints, analytics, invitations, notifications and webhook delivery workers are now implemented; remaining limits are the Yjs collaboration websocket relay (pages fall back to HTTP autosave), local disk storage instead of S3, external importer/integration sync workers, email notification digests, process-local admin configuration persistence, and live PostgreSQL runtime testing. See `plane-go/STATUS.md` for the full matrix.

## Source

- Repo: private `https://github.com/neurorune/plane-go`, branch `main`, commit `7f74171`
- Image: `neurorune/plane-go:latest` (deployed digest `sha256:06426c06c957f3f2da18206114b7fdd06de3449779a354529a0a6b6d449b2498`)
- Deployment compose/env lives only on synteq under `/home/star/plane` (not in the repo).
