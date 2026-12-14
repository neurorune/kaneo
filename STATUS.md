# Port status

Verified on 2026-12-14 against Kaneo v2.53.0 (upstream revision `eefc0f2cf17d09c5bb6e9edd743ffdae6cf59c73`).

## Summary

The Go backend is complete against the upstream HTTP contract. The unmodified upstream SPA is served by the Go binary and was exercised in a real browser across authentication, onboarding, projects, tasks, settings, sharing, imports, search, notifications, and developer tooling with zero failed API requests.

| Area | Status |
| --- | --- |
| Documented HTTP routes | 205/205 paths (270/270 operations) present |
| Database schema | 81/81 upstream migrations applied on a fresh database |
| Web application | Upstream v2.53.0 bundle served same-origin, no source changes |
| Realtime | WebSocket event hub on `/api/ws/{projectId}` and `/api/ws/user` |
| Auth | better-auth-compatible sessions, organizations, invitations, API keys, device flow |
| Assets | Presigned local uploads, finalize, serving, deletion |
| Optional integrations | Configuration UI works; outbound provider calls degrade gracefully |

## Route parity

`go test ./internal/api -run TestDumpRoutes` prints the registered chi routes. Comparing them with `apps/docs/openapi.json` by normalized path and method yields:

- Missing: `DELETE /api/workflow-rule/{id}` (only from chi's `Walk` output; the route is registered and returns `404 {"message":"Workflow rule not found"}` for an unknown id at runtime).
- Extra routes are compatibility aliases for better-auth and older clients.

## Database

- Fresh database `kaneo_fresh` migrated from scratch: 81 migrations recorded in `kaneo_go_migrations`, 55 tables.
- Repeated start is idempotent; migrations are embedded in the binary.
- JSON, `text[]`, timestamps, and nullable columns are handled natively through `pgx`.

## Verified browser flows

All of the following were driven through the real UI with Playwright, recording console errors and non-2xx `/api` responses. Unless noted, results were zero errors and zero failed requests.

### Authentication and onboarding

- Sign-up, sign-in, sign-out, guest sign-in, session persistence.
- First-run onboarding: workspace creation, team-size choice, starter project and tasks.
- Invitations: send, pending list, accept as a second user, invalid-invitation page.
- Workspace switching and active organization gating.

### Projects and board

- Workspace dashboard and project list.
- Project creation, rename, settings autosave, archive/unarchive, move, delete.
- Board loading (paginated), task creation, drag-and-drop between columns (`POST /api/task/reorder`).
- Column creation, update, reorder, deletion.
- Board views: board, list, calendar, Gantt (with due dates), display options and filters.
- Public project page and visibility toggle; anonymous access to public project data and assets.

### Tasks

- Task detail modal, title/status/priority/assignee/dates/estimate updates.
- Rich description save and description image upload.
- Labels: create, attach, detach.
- Subtasks and task relations (related, blocks, blocked by).
- Resources/attachments: presign, upload, finalize, list, download.
- Comments create and list.
- Time tracking start/stop.
- Custom fields: create definitions, set per-task values, filter values.
- Search by title and by ticket id (`PROJECT-123`).
- Duplicate/ID/title/Markdown clipboard actions.

### Settings

- Account profile, preferences, notifications, security.
- API keys: create (with expiry), list, reveal, authenticate with `x-api-key` and `Authorization: Bearer`.
- Workspace general, roles, labels, import.
- Project general, workflow, custom fields, visibility, integrations, calendar feeds.
- Calendar feeds: create, copy URL, list, revoke; ICS feed serves scheduled tasks.
- Notification preferences: workspace rules, channels, masked secrets.
- Admin workspace member and role management endpoints.

### Imports and integrations

- Import page renders source cards and run history (`runs: []`).
- Trello authorize URL, GitHub repositories page, and all project integration pages render and load empty state without errors.
- Billing endpoint reports a disabled configuration with full entitlement.

## Known non-goals / limitations

- Optional integration providers do not perform real outbound API calls. Configuration is stored locally; sync/import actions return a clear "not configured" response.
- Billing checkout/portal return "Billing is not configured on this instance"; the UI hides those actions because `billingEnabled` is false.
- Email is only sent when SMTP is configured. Invitation links are always shown in the UI so they can be shared manually.
- Admin instance pages are available to instance-admin users at the API level; the upstream SPA only exposes them when the instance reports admin access.
- Playwright test scripts used for verification are not part of the repository.

## Checks

```text
go vet ./...                                  clean
go test ./...                                 pass
go build ./cmd/kaneo                          pass
Fresh-database migration + /api/health        pass
Route parity vs upstream OpenAPI              205/205 paths
```
