// Package migrations embeds the upstream Drizzle SQL migrations and the
// generated SQLite schema.
package migrations

import "embed"

//go:embed files/*.sql
var FS embed.FS

//go:embed sqlite/*.sql
var SQLiteFS embed.FS
