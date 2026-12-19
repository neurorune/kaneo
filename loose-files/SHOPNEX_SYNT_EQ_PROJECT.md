# ShopNex Go on synteq — project handoff / plan

Updated: 2026-12-15 (UTC)

This file is the single source of truth for continuing this task in a fresh session.
Do not confuse it with the older Plane / Trypost / ShopNex legacy-migration work.

## Goal

Run the **Go ShopNex port** (repo: `/home/ubuntu/go-ports/shopnex-go`, GitHub `neurorune/shopnex-go`, branch `main`, HEAD `04ce056` + any new commits) on the VPS **synteq** at:

- Public site: `https://shopify.mirainikki.xyz`
- Admin: `https://shopify.mirainikki.xyz/admin`
- Host paths: `/home/star/shopnex/` (deploy), `/home/star/shopnex-credentials.md` (owner login, mode 600)

The user wants a **fresh new shop** (explicitly: do NOT migrate the old Node/ShopNex data). The legacy shop data is only a local backup in `/tmp/opencode/shopnex-legacy/` and is not being imported.

The user also wants:

1. **SQLite only** on synteq. Never pull, run, install, or deploy Postgres on synteq again. No `postgres:*` images, containers, or volumes.
2. The Go ShopNex stack actually tested end-to-end (what works, what doesn't), not just started.
3. A front‑end/website development setup on synteq:
   - an editable source folder (open-folder / SSH workflow), and
   - a Docker development workflow with **bind mounts** (including `node_modules`), because the user wants to develop the website there.
4. A repeatable guide covering deployment, SQLite backups/restore, development workflow, rebuilds, rollback, and the no‑Postgres rule.
5. Clean synteq of old images/files while preserving needed data/backups.

## Hard constraints / safety

- **Never** pull/run/install Postgres on synteq. Do not run temporary Postgres inspection containers.
- Local box has 2 cores / 3.7 GiB; synteq has ~956 MiB RAM, 4 GiB swap, ~11 GB free disk. Run heavy builds/tests serially (`GOFLAGS=-p=1`), and wrap commands in `timeout`.
- Never use recursive `grep -R` / `grep -r` over repo roots, `upstream/`, `node_modules/`, `.git/`, or vendor dirs (pnpm symlink loops). Use `rg` or explicit paths.
- `upstream` in the ShopNex repo is gitignored and not tracked. Do not hand-edit `internal/web/admin` (built SPA); changes go through upstream + `scripts/rebuild.sh` + patches.
- Caddy host root `/etc/caddy/Caddyfile` serves other production sites. **Only** edit `/etc/caddy/conf.d/shopify.caddy`. Validate with `sudo caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile`, reload with `sudo /usr/bin/caddy reload --config /etc/caddy/Caddyfile --adapter caddyfile --force` (systemd reload has a namespace issue; direct reload worked).
- SSH: `ssh synteq` (user `star`, passwordless sudo, in `docker` group). Local Home: `/home/ubuntu/go-ports`.

## Current state on synteq (already done)

### Running stack

`/home/star/shopnex/docker-compose.yml` runs **7 containers**, all healthy, all images from Docker Hub (`neurorune/...`):

- `app` → `neurorune/shopnex-go:latest`, published `127.0.0.1:3001`
- `storefront` → `neurorune/shopnex-storefront:latest`, internal 4321
- `stripe` → `neurorune/shopnex-app-stripe:latest`, `127.0.0.1:4600`
- `cj-dropshipping` → `neurorune/shopnex-app-cj:latest`, `127.0.0.1:4700`
- `shippo` → `neurorune/shopnex-app-shippo:latest`, `127.0.0.1:4900`
- `google-analytics` → `neurorune/shopnex-app-googleanalytics:latest`, `127.0.0.1:5000`
- `meta-pixel` → `neurorune/shopnex-app-metapixel:latest`, `127.0.0.1:5010`

Data is bind-mounted at `/home/star/shopnex/data` (not a Docker volume):

- SQLite DB: `/home/star/shopnex/data/shopnex.db` (WAL mode)
- uploads: `/home/star/shopnex/data/uploads`
- CJ app data: `/home/star/shopnex/data/apps/cj`

Config/secrets: `/home/star/shopnex/.env` (mode 600, generated). Compose uses `APP_URL=https://shopify.mirainikki.xyz`, `STOREFRONT_URL=https://shopify.mirainikki.xyz`, `DATABASE_URL=/data/shopnex.db`, `SHOPNEX_BUNDLED_APPS=docker`, app public URLs `https://shopify.mirainikki.xyz/apps/<name>`.

Backup script: `/home/star/shopnex/backup.sh` (stops `app` briefly, tars `data/` to `backups/`, starts app again).

### Caddy

`/etc/caddy/conf.d/shopify.caddy` now routes:

- `/apps/stripe/*` → `127.0.0.1:4600`
- `/apps/cj-dropshipping/*` → `127.0.0.1:4700`
- `/apps/shippo/*` → `127.0.0.1:4900`
- `/apps/google-analytics/*` → `127.0.0.1:5000`
- `/apps/meta-pixel/*` → `127.0.0.1:5010`
- everything else → `127.0.0.1:3001` (Go app, which proxies storefront paths)

`https://shopify.mirainikki.xyz/admin` returns 200, root returns storefront 200, `/api/v1/health` 200, app health paths 200. Original Caddy config backed up at `/home/star/shopnex/backups/shopify.caddy.orig`.

### Fresh shop state

Setup was run via the admin server function (first user) with credentials stored at:

- remote: `/home/star/shopnex-credentials.md` (mode 600)
- local temp copy: `/tmp/opencode/synteq-owner.txt` (email `zaearth@proton.me`, generated password; do not print secrets in chat)

Shop name was updated to **Blytonberry** (USD, en). There was no legacy migration.

End-to-end smoke test already passed using a Python script (kept at `/tmp/opencode/e2e_shop.py`):

- sign-in works (`POST /api/auth/sign-in/email`, session cookie)
- `admin/shop/update` works
- bundled apps are registered: catalog lists CJ Dropshipping, Google Analytics, Meta Pixel, Shippo, Stripe (all `installed=false`)
- created product **Heavyweight Tee** with 3 variants (S/M/L, $25) via `admin/products/create`; auto-published to `online-store`
- storefront API lists it; `GET /products/heavyweight-tee` returns 200 with product content
- cart create/add, checkout options, and `placeOrder` server fn created order **#1001** (total 7500 cents, pending)
- `admin/orders/markAsPaid` set it to `paid`
- tracking config returns `serverSidePurchase: true`; `view_item` event accepted; `purchase` event accepted with canonical id `order:<orderId>`

Note: `products/create` rejects payloads that include **both** `priceCents` and `variants` (validation message: “Provide either priceCents or variants”). Use one or the other.

Important: the app log currently printed the setup password in plaintext because `handleServerFn` logs the decoded input (`log.Printf("serverfn %s input=%T %v", ...)` in `internal/api/server.go`). Fix by redacting/removing that log, then recreate/restart the app container so old logs are gone; consider rotating the owner password via admin if desired.

### Cleanup state

- No Postgres image/container/volume remains on synteq.
- Old Node shop containers/images (ghcr.io ShopNex, Trypost, postgres:17, etc.) and old volumes were removed earlier. Only the Go ShopNex stack + its pulled images remain.
- Local Docker footprint guardrail: `/home/ubuntu/go-ports` local host has only `trypost-api-1` etc.; do not disturb local Docker.

## What is NOT done yet (ordered next steps)

1. **Fix the server-fn password logging leak** in `internal/api/server.go` (avoid logging raw serverfn inputs, or redact fields named password/token), commit/push, rebuild/publish `neurorune/shopnex-go:latest` if needed, recreate app container, ensure logs are clean. Also rotate the current owner password if it was exposed in remote logs (`docker compose logs app`). Verify sign-in still works.

2. **Test app installation and conversion-tracking pipeline for real** on synteq:
   - Install Google Analytics and Meta Pixel (and optionally Stripe/CJ/Shippo) via admin UI or the consent server functions (`loadConsent` / `approveConsent`; server fn IDs in `internal/api/serverfn_ids.go`; encode request with Seroval `{t:10,p:{k/v,...}}`, e.g. `{"data":{"clientId":"app_google_analytics"}}`, `approveConsent` with no redirect URI installs bundled app and returns `/admin/apps/<id>`).
   - In GA app settings, save a test Measurement ID `G-XXXXXXXXXX`-style; verify storefront `shop.scripts` / `tracking/config.scripts` includes `/apps/google-analytics/ga.js?mid=...`; verify `/apps/google-analytics/ga.js` loads via Caddy; place/mark an order paid and inspect webhook deliveries/logs (use GA_MP_URL / META_GRAPH_BASE_URL env to a local mock if you want to verify outbound conversion payloads without real credentials). Same for Meta Pixel.
   - Confirm admin UI inline app settings page loads with session token and can save settings; test uninstall removes scripts/webhooks.
   - Note: earlier `sfShop` now returns active `app_storefront_scripts`; docs still say `shop.scripts = []`, update docs.

3. **Exercise admin/UI flows more broadly** (via HTTP/API or a browser if available) to find gaps:
   - login/setup/session, catalog/product edit, collections, pages, menus, themes list/edit/preview/publish (theme `ks-bootshop` live), shipping rates (currently none → checkout showed 0 shipping rates/payment methods; create a manual payment method + shipping rate so checkout is realistic), discounts, customer order view, staff/shop settings, apps.
   - Test storefront: home, products list/search, product page, cart drawer/checkout page, order confirmation, customer account (probably optional).
   - Record any bugs or unimplemented features honestly; fix what is in scope, document what isn't.

4. **Set up website/front-end development workflow on synteq** (user explicitly wants this):
   - Provide editable source folder on host, e.g. `/home/star/shopnex-dev/` or `/home/star/shopnex-go/` containing the source needed for storefront/admin/theme work. Be mindful of 11 GB disk: full `upstream` + pnpm `node_modules` is ~1.5 GB; support open-folder editing.
   - Storefront dev: upstream `pnpm --dir upstream --filter shopnex-storefront dev` (Astro dev + theme watcher, port 4321) talks to Go at `http://127.0.0.1:3001`; configure `SHOPNEX_URL`/`SHOPNEX_PUBLIC_URL`; document bind mounts for source and `node_modules` in a Docker dev container (Node 22 + pnpm image) so host needs no Node install. Production theme changes need rebuild of storefront artifact/image (`scripts/rebuild.sh` or local build + copy into container) — explain exact reproducible steps.
   - Admin dev: `pnpm --filter @shopnex/admin-ui dev` is upstream TanStack dev server that expects its own backend; for the Go port, normal workflow is edit upstream source + rebuild SPA into `internal/web/admin` via `scripts/rebuild.sh` (Node 22 + pnpm), so document both open-folder editing and Dockerized build container with bind mounts (source dir + named `node_modules` volume to avoid host pollution). Do not hand-edit embedded `internal/web/admin`.
   - Consider a lightweight dev compose file using `node:22-bookworm` (or similar) with bind mounts only, no Postgres; note 956 MiB RAM limits (use swap/limits, avoid parallel builds).
   - Test that at least one source edit → reload/preview works (e.g., theme setting/Liquid change or admin patch), and that dev data does not corrupt production DB (use a separate dev DB copy/path).

5. **Write the repeatable guide** on synteq (suggest `/home/star/shopnex/README.md` or `/home/star/shopnex-guide.md`) and optionally commit docs updates in `/home/ubuntu/go-ports/shopnex-go/docs/`:
   - exact deploy from Docker Hub images on a fresh box, SQLite-only, app keys generation, `.env`, compose, Caddy config, setup/first login, verification commands
   - backup/restore (`backup.sh`, SQLite WAL handling, uploads), upgrade image workflow
   - frontend/theme/admin development workflow (open folder + Docker bind-mount container), build/rebuild to production, rollback
   - explicit no-Postgres policy and what not to touch (other Caddy sites, local Docker)
   - known gaps/port status (check `docs/11-port-status.md`), tracking API usage.
   - Update outdated docs (`docs/05-storefront-and-themes.md` section saying scripts not injected).

6. **Final verification & reporting**:
   - verify all containers healthy, HTTPS admin/storefront/tracking/app routes, SQLite persistence across `docker compose restart`, backup archive created, disk/RAM sane.
   - `docker images` on synteq should show only the pulled ShopNex Go images (no Postgres/old images); `docker volume ls` should show no old volumes; `docker ps -a` only the 7 services.
   - ensure no secrets committed to git; credentials file mode 600.
   - report done/remaining gaps to user with URLs and guide path.

## Useful references

- Local repo: `/home/ubuntu/go-ports/shopnex-go` (docs in `docs/`, especially `03-data-and-database.md`, `04-admin-ui.md`, `05-storefront-and-themes.md`, `06-build-your-own-frontend.md`, `08-run-test-deploy.md`, `11-port-status.md`; `deploy/docker-compose.yml`, `deploy/Dockerfile`, `deploy/storefront.Dockerfile`, `scripts/rebuild.sh`).
- Tracking endpoints: `GET /api/v1/storefront/tracking/config`, `POST /api/v1/storefront/tracking/events` (single or batch <=25). Server-side purchase emitted on `emitOrderPaid` with canonical id `order:<orderId>`.
- Server fn IDs: `internal/api/serverfn_ids.go` (e.g. `placeOrder` = `0982320acb93f595f6f8f39db1d897d189f35dfce74b443e9a2da20b2a724157`, `approveConsent` = `dec99fdc...` check file for exact full id).
- Legacy backup only (not to import): `/tmp/opencode/shopnex-legacy/shopnex.sql`, `/tmp/opencode/shopnex-legacy/data.json`.
