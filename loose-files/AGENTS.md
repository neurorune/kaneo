# Server and search safety rules (this VPS)

This machine is a small 2-core / 3.7 GiB RAM VPS. A runaway command costs real money and starves production services.

- Never run recursive `grep -R` (or `grep -r`) over a repo root, `upstream/`, `node_modules/`, `.git/`, or vendor directories. `grep -R` follows symlinks and pnpm's `node_modules/.pnpm` contains symlink loops that make it spin forever.
- Search only named source paths (e.g. `internal/`, `appkit/`, `apps/`, `docs/`). Prefer `rg` (ripgrep), which respects `.gitignore` and does not follow symlinks by default. If using `grep`, always pass explicit paths and `--exclude-dir={.git,node_modules,upstream}`.
- Wrap any search, build, or test that could run long in an explicit `timeout` (e.g. `timeout 60 rg ...`). Do not rely on the harness timeout alone.
- If a command times out or is moved to the background, immediately check `ps` and kill anything left behind before doing anything else.
- Run heavy jobs (Go builds/tests, Docker builds) serially with `GOFLAGS=-p=1`; never run multiple heavy builds/tests in parallel.
- Keep the local Docker footprint minimal: only the `trypost-api-1` container, `trypost-go:2.0.13`, and `trypost_trypost-data-v2` volume should remain locally unless the user says otherwise. Do not delete images/volumes without explicit direction.
