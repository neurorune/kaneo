# Master handoff for next OpenCode session (2026-12-17)

Read this first. Previous session stopped all subagents; user will delete that session and restart fresh.
User's overriding demand: **use subagents to parallelize**, **do not trust previous agents' claims — verify upstream parity**, and **end-to-end test the frontend as a real user** before saying anything is done.

> **2026-12-18 pointer:** the merged parity round is summarized at the top of
> `/home/ubuntu/go-ports/itsaplan-sqlite/ITSAPLAN_PARITY_HANDOFF.md` (SQLite
> edition), and the PostgreSQL edition now has its own handoff at
> `/home/ubuntu/go-ports/itsaplan-go/ITSAPLAN_PARITY_HANDOFF.md`. Read both
> before redoing the ItsPlan work described in this file. Synteq stays
> SQLite-only.

---

## 1. Current deployed systems on synteq (`ssh synteq`)

| Domain | Container | Image | Port | App |
|---|---|---|---|---|
| `https://plane.mirainikki.xyz` | `plane-plane-1` | `neurorune/plane-go:latest` digest `sha256:06426c06c957f3f2da18206114b7fdd06de3449779a354529a0a6b6d449b2498` | `127.0.0.1:8001` | Plane Go (main React web client bundled unchanged in `web/dist`) |
| `https://itsplan.mirainikki.xyz` | `itsaplan-app-1` | `neurorune/itsaplan:latest` digest `sha256:085705386900c0fa5280ef0939020915d7251e7dd92ab5644d7f1cecc4c8ed34` | `127.0.0.1:8002` | **It's a Plan** SQLite Go port (custom embedded vanilla JS SPA) |

Do NOT disturb: `shopnex-app-1`, `shopnex-storefront-1`, `trypost-api-1` (and other Caddy sites `kiwi`, `kiwiposts`, `kajerlist`, `shopify`). Synteq is **SQLite-only** for Plane/It'sPlan — never install/run Postgres there.

### Synteq paths / ops
- Plane: `/home/star/plane` (`docker-compose.yml`, `.env` mode 600, `data/plane.db`, `data/uploads`, `backups/`); Caddy `/etc/caddy/conf.d/plane.caddy`; logs `/var/log/caddy/plane-access.log`.
- It'sPlan: `/home/star/itsaplan` (`docker-compose.yml`, `.env` mode 600 with generated `APP_ENCRYPTION_KEY`, `data/itsaplan.db`, `data/uploads` owned `10001:10001`); Caddy `/etc/caddy/conf.d/itsaplan.caddy`; logs `/var/log/caddy/itsaplan-access.log` (must exist owned `caddy:caddy`). Fresh instance was set up during session: DB currently has one user name `Ada Loveless` / username `zaearth`, workspace `Nest`, role admin; `setupRequired:false`. Never print `.env` secrets or credentials.
- Caddy reload:
  ```bash
  ssh synteq 'sudo /usr/bin/caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile && sudo /usr/bin/caddy reload --config /etc/caddy/Caddyfile --adapter caddyfile --force'
  ```
- Restart only one service:
  ```bash
  ssh synteq 'cd /home/star/itsaplan && docker compose up -d app'
  ssh synteq 'cd /home/star/plane && docker compose up -d plane'
  ```
- Local Docker cleanup after build/push: remove local `neurorune/plane-go:latest` or `neurorune/itsaplan:latest` and prune builder cache; keep local minimal (only `trypost-go:2.0.13`). Old dangling Plane image `b9d540773d8f` on synteq was not removed (requires explicit direction).

---

## 2. Repositories / references

- Plane Go port: `/home/ubuntu/go-ports/plane-go` — git clean, commit `7f74171` pushed to `origin/main` (`https://github.com/neurorune/plane-go.git`). `web/dist` bundled unchanged Plane React UI (built from upstream; UI patches requested below still TODO).
- It's a Plan SQLite Go port (deployed edition): `/home/ubuntu/go-ports/itsaplan-sqlite` — **DIRTY working tree** (see §4) on top of HEAD `32b00fa`; remote `https://github.com/neurorune/itsaplan.git`. Interrupted agents left uncommitted changes/untracked files; review carefully, do not blindly discard.
- It's a Plan Postgres Go port: `/home/ubuntu/go-ports/itsaplan-go` — clean HEAD `48e4e65`; cross-reference only, not for synteq (SQLite only).
- It'sPlan upstream clone: `/tmp/opencode/itsaplan-upstream` — commit `b4c9897327eaea3512263219349ab187999888fb` (`croffasia/itsaplan` v1.15.0). Huge: apps/api ~166k TS lines / ~640 files, apps/web ~3,385 files, apps/worker, apps/bot, packages/{db,editor,agent-tools,auth,storage,...}.
- Plane upstream clone: `/tmp/opencode/plane-upstream` — freshly cloned `https://github.com/makeplane/plane.git` depth 1, sparse checkout `apps/api apps/web`, commit `b161884` (v1.5.2). Earlier commit reference was `9ce8ad23...`; bundled `web/dist` may correspond to an older/different commit. Re-clone sparse if `/tmp` cleaned:
  `git clone --depth 1 --filter=blob:none --sparse https://github.com/makeplane/plane.git /tmp/opencode/plane-upstream && cd /tmp/opencode/plane-upstream && git sparse-checkout set apps/api apps/web`
- Existing audit docs:
  - `/home/ubuntu/go-ports/ITSAPLAN_PARITY_HANDOFF.md` (earlier handoff)
  - `/home/ubuntu/go-ports/ITSAPLAN_PARITY_AUDIT.md` (79 KB audit from interrupted agent, snapshot 13:10 UTC; schema gaps, ~693 upstream method+path vs ~682 local routes, missing global `/documents/*`, etc. Tree changed concurrently; re-verify)
  - `/home/ubuntu/go-ports/PLANE_SYNT_EQ_DEPLOY.md` (deployment record; notes domain split).

---

## 3. LATEST USER REQUESTS (must implement + end-to-end UI test)

### A. It's a Plan bugs / parity (user is angry)
User reported after signup/use on `https://itsplan.mirainikki.xyz`:
- "I uploaded picture when I signed up. The picture is gone."
- "When I'm in the account I see names like admin and this and that. I clearly inserted my name again, and then I uploaded photo, and it's not there."
- Earlier: "make sure it's properly ported, not a dumbed-down version with features stubbed out."
- "I literally cannot do anything. It needs to be end-to-end tested. The front end. Test as if you are going to be using them. Use agents to do all of that."

Confirmed root causes found in previous session (some may already be partially edited in dirty tree — inspect diffs):
1. **Avatar/storage bug**: `internal/storage/local.go` `validKey()` only allowed hex chars + `. - _`; keys `hex.ext` with letters outside a-f (e.g. `.png`, `.jpg`, `.webp`) fail `Open()`, so `/avatars/{id}/raw` always 302-redirects to `/static/avatar.svg`. `SaveLimited` still writes file. Fix validation safely while preserving traversal safety; add storage tests for common extensions.
2. **Avatar URL mismatch**: DB/user.image stores raw storage key; UI `avatar()` in `internal/web/assets/core.js` only renders `img` if starts with `/`, `http`, `data:`. `/api/me` returns raw key, so on reload shows initials not image. Normalize API user payloads to `/avatars/{id}/raw` (team/workspace/project member lists, agents, comments, better-auth responses, etc.) or make helper robust; verify persistence reload.
3. **Setup photo upload**: custom setup form (`internal/web/assets/core.js renderAuth('setup')`) has fields name/email/password/workspace only, no photo upload. User says they uploaded during signup; verify upstream contract, and add optional working photo upload to setup/register if needed (or show it's available).
4. **Member/name UI bugs**:
   - `internal/api/workspaces.go listTeamMembers` returns `webPage(items)` -> `{items,total,page,pageSize}`, but `internal/web/assets/pages.js renderTeamSettings` expects array `.length`/`.map` → broken team settings/member names.
   - `listWorkspaceMembers` returns `[{user:{...},role:...}]`; UI maps `Object.assign({role:m.role}, m.user)` so global `user.role="admin"` overwrites workspace role; display actual name + correct role. Check `/api/me`, `PATCH /me` name persistence, workspace managers, team member lists, setup names. Fix consistent API/UI contracts matching upstream where possible.
5. **Not dumbed-down**: local `internal/web/assets` is a custom vanilla JS SPA shell (~ not upstream apps/web); README admits "simplified step log, not full CRDT", local storage instead of S3/RustFS, no passkeys. Need full audit + either serve upstream full web UI unchanged against Go API if feasible or bring custom UI to parity; user expects end-to-end frontend testing (Playwright/browser or curl+browser flow as real user).
6. **Stub scan**: `internal/api/misc.go:1350` platform integration stubs (slack/discord etc.), handlers returning `[]any{}` in documents.go/issue_extra.go/misc.go/agents.go/workspace_extra.go; missing upstream routes e.g. global `/documents/:documentId/...`; 57 missing tables in initial schema diff; migrations/features incomplete. Full report in `ITSAPLAN_PARITY_AUDIT.md`.
7. **Dirty working tree**: `itsaplan-sqlite` has many modified/untracked files from interrupted agents at ~13:20–13:30 UTC (including `storage/local.go`, `api/misc.go`, `api/workspaces.go`, `api/auth_handlers.go`, `api/backend_a_betterauth.go`, `api/webcompat*.go`, `web/assets/{core,pages,issue}.js`, new migrations `0010/0030/0040`, new store files, `security/signing.go`, `security/ssrf.go`, `storage/s3*.go`, `mailer/templates.go`, etc.). `go test ./...` passed at time of handoff (07:31 UTC? just checked after interrupt? actually checked after writes; verify again). Local test processes started by agents were killed (`itsaplan all`, caddy on /tmp/opencode/itsaplan-local). Old `./itsaplan` pid 1076570 from earlier smoke remains on port 19092 (cwd deleted `/tmp/opencode/smoke/sqlite`); can ignore/kill carefully.

### B. Plane new feature + UI requests (latest message)
User wrote:
> Unlimited users
> Custom work items + Properties
> Work item templates
> Full Time Tracking
> Also implement these. These will be your own implementation.
> https://plane.mirainikki.xyz/accelerate/settings/billing/
> And remove this page. We are on a goal implementation, so it doesn't even matter.
> Also remove the Star Us on GitHub button from the workspace like or what dashboard or whatever.

These four lines are literally the **Pro plan** feature list found in built `web/dist/assets/page-BuqLEKKv.js` billing comparison (`pro:[`Unlimited users`,`Custom work items + Properties`,`Work item templates`,`Full Time Tracking`]`). User wants our own implementation of these features in the Plane Go port (unlock/implement, not billing-gated).

Findings so far:
- **Unlimited users**: Plane OSS Go backend already has no obvious user cap; verify no UI/plan gating blocks adding members; ensure workspace member/invite flows unlimited.
- **Custom work items + Properties**: upstream OSS Plane API has `db/models/issue_type.py` (`IssueType`, `ProjectIssueType`) and our migration 0013 created `issue_types`/`project_issue_types` tables + Go models in `internal/model/schema_parity.go`, but **no handlers/routes yet**. Need implement CRUD APIs for work item types + custom properties/options (discover expected frontend API contracts from built `web/dist` chunks / newer Plane upstream or implement our own UI+API). UI has translation strings for work item types/custom properties and some issue type chip components, but built manifest route list has no work-item-types route; may need add our own UI/API pages consistent with UI or implement backend endpoints the UI expects (find paths in JS chunks). Search `web/dist/assets/*.js` for endpoint strings / `issueTypeId` / `work-item-type`; source upstream sparse `apps/web` at b161884 may not include Pro feature UI, but built bundle contains translations and components; inspect.
- **Work item templates**: built web has template chunks/translations (`template-*.js`, issue modal `workItemTemplateId`, template routes maybe hidden/absence in manifest). Upstream API sparse checkout has no template endpoints? Search upstream `apps/api/plane` for "template" only unrelated Django/email templates & billing descriptions. So likely own implementation needed: DB tables + CRUD APIs + UI integration (work item templates / project/page templates if UI expects). Inspect built JS for template API contracts.
- **Full Time Tracking**: project has `is_time_tracking_enabled` field already; upstream API serializer has field; no worklog/time-log endpoints in current upstream OSS checkout (search only `exporter` choice `issue_worklogs` and activity helper). Built UI has translations for `worklogs`, `no_worklogs`, time tracking settings, but manifest no time-logs route. Need implement our own full time tracking: DB tables (time logs/worklogs with duration/start/end/description/user/issue/project/workspace), APIs CRUD + issue detail worklog list, project setting toggle, workspace Worklogs export/timesheets, UI components/pages (project settings toggle already maybe present; see `/p/{key}/settings` feature toggle `is_time_tracking_enabled`; build own UI if missing), tests.
- **Remove billing page**: built UI route `:workspaceSlug/settings/billing` in `web/dist/assets/manifest-1924bb6b.js`; workspace settings nav entry `"billing-and-plans"` in `web/dist/assets/dist-D4tBPujM.js` (`Sr={[q.ADMINISTRATION]:[J.general,J.members,J[\`billing-and-plans\`],J.export]...}`); page chunk `web/dist/assets/page-BuqLEKKv.js`. User wants page removed; best approach: patch built dist/serve behavior (e.g. remove nav entry + manifest route or redirect `/accelerate/settings/billing`/`/settings/billing` to settings general in server + inline CSS/JS if needed) OR rebuild upstream UI source with page removed (upstream web source has billing page component but routing manifests generated; modifying built dist carefully with syntax validation is possible). Also `internal/api/workspace_validation.go` restricted slugs includes `"billing": true` irrelevant.
- **Remove Star Us on GitHub button**: built files:
  - `web/dist/assets/page-BQyujk3Y.js`: button object `{variant:"secondary",size:"md",href:"https://github.com/makeplane",external:!0,label:"Star us on GitHub"}` (probably help/support page).
  - `web/dist/assets/layout-CsusfQ9t.js`: `https://github.com/makeplane/plane`; `function We(){... t=e('home.star_us_on_github'); ... <span className="hidden shrink-0 md:flex"> <Button ...` (sidebar/top banner).
  - `web/dist/assets/home-DnMZDETs.js` translation key only.
  - `web/dist/assets/projects-app-provider-DsjQdu_5.js` help menu report_bug link keep? User only says Star Us button; remove/hide the Star us GitHub button(s), not report bug necessarily.
  - Consider CSS hide `a[href^="https://github.com/makeplane"]` injection or edit compiled JS string to empty/remove component; end-to-end test in browser DOM that button absent on relevant pages.
  - User earlier also said "Also remove this page" maybe `https://plane.mirainikki.xyz/accelerate/settings/billing/` (workspace prefix likely actual slug e.g. `/accelerate/settings/billing/`; route path `:workspaceSlug/settings/billing`). Ensure redirect/removal and nav gone.

---

## 4. Active work / interrupted agents state

Previous session launched 4 ItsPlan agents; user ordered all stopped; we called `session.interrupt` on:
`ses_d7d19b075ffeBB6arW2gn1dh7y` (parity audit), `ses_d7d19abfbffeYJRkLGaBfI0jKC` (bugfix), `ses_d7d19abfaffeQpLetqXUcn7FJP` (schema parity), `ses_d7d19abf8ffesQiEwN2NZVHzF2` (web parity). All cancelled. Their partial edits remain in `/home/ubuntu/go-ports/itsaplan-sqlite` (git dirty as listed), plus `ITSAPLAN_PARITY_AUDIT.md` report. Do not assume they are complete—review `git diff`, untracked files, and test.
- `itsaplan-sqlite` `go test ./...` passed after interrupt (but tests sparse; only security/store have tests).
- Need launch fresh subagents in new session for:
  1. ItsPlan immediate bugfix (avatar/name/members/setup) + browser/e2e UI tests.
  2. ItsPlan parity: API routes/schema/features/UI vs upstream (use `ITSAPLAN_PARITY_AUDIT.md`), close gaps, run full end-to-end tests as user.
  3. Plane custom work item types/properties/templates.
  4. Plane full time tracking (backend+UI).
  5. Plane UI removals (billing page, Star Us GitHub button) + feature gating/unlimited users; test rendered DOM with Playwright/browser.
  6. Final integration/coordinator: merge, run serial test suites, build/push images (`neurorune/plane-go:latest`, `neurorune/itsaplan:latest`), deploy only corresponding container on synteq, verify both domains plus shopnex/trypost unaffected, run end-to-end frontend flows (Playwright/browser as real user: signup/setup, profile name/avatar upload + reload, workspace/team members, issue create/comment, work item type/property/template/time-log UI, billing page gone/redirected, Star Us absent; ItsPlan full flows).

### Local test tools
- Node/Playwright/chromium already present in `/tmp/opencode/pw` and `/tmp/opencode/pw-browsers` (see prior handoff / tests/ui in Plane repo). Plane API smoke suites: `/home/ubuntu/go-ports/plane-go/tests/{api-smoke.py,api-extra.py,export-test.py,ui/*.js}`. Use Python urllib scripts/PW.
- For browser tests, can start local Go server on temp DB/port and run Playwright against it; also test deployed synteq HTTPS flows.

---

## 5. Strict safety rules (from AGENTS.md)
- NEVER recursive `grep -R`/`grep -r` over repo roots, `upstream/`, `node_modules/`, `.git/`, vendor dirs. Use `rg` explicit paths + `timeout`; if using grep explicit paths/excludes.
- Wrap searches/builds/tests likely long in `timeout`; after timeout/background check `ps` and kill leftovers.
- Serial heavy builds/tests with `GOFLAGS=-p=1`; avoid concurrent agent full test runs; coordinator runs final serial.
- Never print/log SMTP passwords, encryption keys, credentials, `.env` secrets.
- Do not delete Docker images/volumes or disturb production containers without explicit direction.
- Local Docker footprint minimal: after build/push remove local Plane/ItsPlan images + prune builder cache; keep only `trypost-go:2.0.13` locally.
- Synteq: SQLite only, no Postgres.
- User expects **subagents** used aggressively to finish faster; but also expects direct verification, not trusting README/agent claims.

---

## 6. Quick verification commands
```bash
# Plane
cd /home/ubuntu/go-ports/plane-go && GOFLAGS=-p=1 go test ./... -count=1 && go vet ./...
# ItsPlan (dirty tree — inspect/clean first)
cd /home/ubuntu/go-ports/itsaplan-sqlite && git status --short && GOFLAGS=-p=1 go test ./... -count=1
# Synteq health/domain check
ssh synteq 'docker ps --format "{{.Names}} {{.Image}} {{.Status}} {{.Ports}}" | sort'
curl -fsS https://plane.mirainikki.xyz/healthz; echo
curl -fsS https://itsplan.mirainikki.xyz/healthz; echo
# Docker Hub tags
curl -s https://hub.docker.com/v2/repositories/neurorune/plane-go/tags?page_size=5
curl -s https://hub.docker.com/v2/repositories/neurorune/itsaplan/tags?page_size=5
```

## 7. OpenCode environment note
Model context limit was set to 1,000,000 in `~/.config/opencode/opencode.jsonc` for `opencode-go/deepseek-v4.1-flash` and `-fast`, compaction buffer 100000. User will delete previous session and start new session; read this file first.
