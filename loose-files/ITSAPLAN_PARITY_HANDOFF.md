# Handoff — It's a Plan parity work (new session)

Last updated: 2026-12-17 by previous session. Read this first, then continue autonomously.

## User's immediate demand

**Use subagents aggressively to finish faster.** Before using/deploying It's a Plan further,
**verify it is properly ported — not a dumbed-down port with stubs or missing features.**
Audit against upstream `croffasia/itsaplan`, fix every missing/stubbed feature and UI gap,
test, rebuild/push Docker image, and redeploy the SQLite edition on synteq.

Do not trust the README's "Implemented" table at face value. It already admits:
- Documents use a "simplified step log, not full CRDT"
- Web UI is a custom "server-rendered SPA shell with vanilla JavaScript", **not** the full upstream web UI
- "Full CRDT editing, S3/RustFS storage, passkeys — Not in this port"
- Local SQLite port is ~24k lines total; upstream API alone is ~166k lines of TS with ~640 API files and ~3,385 web files.
- Known explicit stubs in `internal/api/misc.go:1350` ("platform integration stubs": Slack/Discord/etc.), plus several handlers returning `[]any{}` in `documents.go`, `issue_extra.go`, `misc.go`, `agents.go`, `workspace_extra.go`. Audit all of them.

Also compare upstream version/commit: upstream repo is at `b4c9897` (version 1.15.0, 2026-12-17); the Go port may lag behind recent upstream features.

## Repositories / upstream reference

- SQLite Go port (deployed edition): `/home/ubuntu/go-ports/itsaplan-sqlite`
  - git branch `main`, clean, HEAD `32b00fa`
  - remote: `https://github.com/neurorune/itsaplan.git`
- Postgres Go port (not for synteq): `/home/ubuntu/go-ports/itsaplan-go`
  - git clean, HEAD `48e4e65`, remote `https://github.com/neurorune/itsaplan.git`
  - Use for cross-reference/backports only; synteq must stay SQLite-only.
- Upstream checkout (already cloned for audit):
  `/tmp/opencode/itsaplan-upstream` (commit `b4c9897327eaea3512263219349ab187999888fb`)
  - `apps/api`, `apps/web`, `apps/bot`, `apps/worker`
  - `packages/db`, `packages/auth`, `packages/editor`, `packages/agent-tools`, `packages/storage`, `packages/runner`, `packages/crypto`, `packages/mailer`, `packages/net`
  - If missing after cleanup: `git clone --depth 1 https://github.com/croffasia/itsaplan.git /tmp/opencode/itsaplan-upstream`

## Current synteq deployment state

The two domains are now **correctly split** (fixed this session):

- **`https://plane.mirainikki.xyz`** → Plane Go (`plane-plane-1`, port `8001`)
  - image `neurorune/plane-go:latest` digest `sha256:06426c06c957f3f2da18206114b7fdd06de3449779a354529a0a6b6d449b2498`
  - folder `/home/star/plane`, SQLite DB `data/plane.db`, `.env` mode 600
  - Caddy `/etc/caddy/conf.d/plane.caddy`
  - Plane repo `/home/ubuntu/go-ports/plane-go`, commit `7f74171` pushed to GitHub.
- **`https://itsplan.mirainikki.xyz`** → **It's a Plan SQLite edition** (`itsaplan-app-1`, port `8002`)
  - image `neurorune/itsaplan:latest` digest `sha256:085705386900c0fa5280ef0939020915d7251e7dd92ab5644d7f1cecc4c8ed34`
  - folder `/home/star/itsaplan`
    - `docker-compose.yml`
    - `.env` mode 600 (has generated `APP_ENCRYPTION_KEY`; never print secrets)
    - `data/itsaplan.db` + `data/uploads`, owned `10001:10001`
  - fresh instance, `setupRequired: true` — no admin account/workspace created yet.
  - Caddy `/etc/caddy/conf.d/itsaplan.caddy`; log `/var/log/caddy/itsaplan-access.log` owned `caddy:caddy`.
- Do NOT disturb ShopNex (`shopnex-app-1`, `shopnex-storefront-1`), Trypost (`trypost-api-1`), or other Caddy sites.
- Synteq is SQLite-only for Plane/ItsPlan. Never install/pull/run PostgreSQL there.
- Old dangling Plane image `b9d540773d8f` remains on synteq; do not delete Docker images/volumes without explicit direction.
- Local workstation Docker should stay minimal: after build+push remove local `neurorune/itsaplan:latest` and prune builder cache; only `trypost-go:2.0.13` should remain locally.
- Deployment/ops notes: `/home/ubuntu/go-ports/PLANE_SYNT_EQ_DEPLOY.md` (now documents domain split).

### Useful synteq commands

```bash
ssh synteq 'cd /home/star/itsaplan && docker compose pull app && docker compose up -d app && docker compose logs app --tail=50'
ssh synteq 'docker ps --format "{{.Names}} {{.Image}} {{.Status}} {{.Ports}}"'
# Caddy validate/reload (new log files must be pre-created owned caddy:caddy)
ssh synteq 'sudo /usr/bin/caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile && sudo /usr/bin/caddy reload --config /etc/caddy/Caddyfile --adapter caddyfile --force'
```

## Safety rules (strict)

- Never recursive `grep -R`/`grep -r` over repo roots, `upstream/`, `node_modules/`, `.git/`, vendor dirs. Use `rg` with explicit paths and `timeout`.
- Wrap searches/builds/tests likely to run long in `timeout`; after timeout/background check `ps` and kill leftovers.
- Run heavy Go builds/tests serially with `GOFLAGS=-p=1`; don't run multiple heavy builds/tests in parallel. Agents should avoid concurrent full test runs; coordinator runs final serial suite.
- Never print/log secrets, SMTP passwords, encryption keys, `.env` values, or credentials.
- Do not delete Docker images/volumes without explicit direction.
- User wants subagents used to finish faster. Coordinate file ownership to avoid merge conflicts:
  - assigned multiple agents; give each owned files/directories and tell them not to edit shared files (`internal/api/api.go` routes, shared store/helpers) without coordinator. If route registration is shared, either pre-create separate route files/hook or let coordinator merge their route snippets.
  - keep agents focused on distinct areas (backend modules vs web UI vs worker/bot/tests) and run full suite serially after merge.

## Suggested subagent split (launch in parallel)

1. **Parity audit (read-only): API routes + DB schema + env/config**
   - Produce `ITSAPLAN_PARITY_AUDIT.md` comparing upstream `apps/api`, `packages/db` migrations/models, `apps/worker`, `apps/bot`, env vars vs local Go.
   - Enumerate missing routes, missing tables/columns, wrong payload/status shapes, stubbed handlers, missing background jobs.
2. **Backend A — core workspace/project/issues**
   - Auth/setup/invites/OIDC/API keys, workspaces/teams/members/roles, projects/states/issue types/labels, issues/subtasks/checklists/comments/reactions/watchers/favorites/links/attachments/history/timeline, cycles/initiatives/custom fields/templates/actions/views.
3. **Backend B — docs/notes/dashboards/search/notifications**
   - Documents (full CRDT/editor compatibility or upstream document API/revisions/comments/assets/sharing), notes boards, dashboards, search, notifications, user preferences, push/VAPID.
4. **Backend C — agents/integrations/enterprise**
   - AI agents/runs/schedules/chat/threads/skills/tools/runner tokens/runtime, MCP JSON-RPC, SCIM v2, imports (Jira/Trello/Linear/GitHub/Asana), Git integrations/connections/repos/mappings/PR links, webhooks delivery/signing/retries/SSRF, god-mode/admin, Slack/Discord/platform integration handlers (replace stubs), storage local/S3 compatibility if feasible, passkeys if upstream has them.
5. **Web UI parity**
   - Biggest likely gap: local `internal/web/assets/*.js` custom vanilla SPA vs upstream `apps/web` full UI. Audit missing UI features/pages/flows and either port them or (preferred if viable) build/serve the unchanged upstream `apps/web` with the Go backend API if its API contracts can be matched; otherwise bring the embedded UI up to feature parity. Coordinate API contract needs with backend agents.
6. **Worker / bot / storage / security / tests**
   - Compare worker jobs/schedules/agent runner/webhooks/email notifications/cleanup, Telegram bot commands, crypto/storage, OIDC/SMTP, security boundaries, migrations; add integration/e2e tests. Verify SQLite portability (no Postgres casts/features left); upstream uses Postgres but synteq is SQLite-only.

## Verification before redeploying It's a Plan

- `gofmt`, `go vet ./...`, `go test ./... -count=1` (serial with `GOFLAGS=-p=1`).
- Route/schema parity report has zero unaccounted stubs/missing features, or remaining gaps documented honestly with reasons.
- Smoke test fresh instance: `/healthz`, setup `/auth/setup`, setup page UI, create workspace/project/issue, comments/docs/views/etc, agents/MCP endpoints, API keys, webhooks, worker actions.
- Build/push `neurorune/itsaplan:latest`, pull/recreate only `itsaplan-app-1` on synteq; verify `https://itsplan.mirainikki.xyz` and `https://plane.mirainikki.xyz` remain separate/healthy.
- If user supplies an old It's a Plan SQLite DB, restore to `/home/star/itsaplan/data/itsaplan.db` owned `10001:10001` after backup.

## Current session environment note

OpenCode config was changed in `~/.config/opencode/opencode.jsonc` to set model context limit 1,000,000 for `opencode-go/deepseek-v4.1-flash` and `-fast`, with compaction buffer 100000. User plans to delete this session and start a new one; this handoff file is the persistent summary.
