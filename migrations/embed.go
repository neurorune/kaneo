// Package migrations embeds the upstream Drizzle SQL migrations verbatim.
//
// Reusing the exact files keeps the Go API schema-compatible with an existing
// Kaneo database (including its __drizzle_migrations history): the runner skips
// migrations already recorded by Drizzle and applies the rest.
package migrations

import "embed"

//go:embed files/*.sql
var FS embed.FS
