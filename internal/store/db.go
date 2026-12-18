// Package store owns the SQLite connection pool and schema migrations.
package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/neurorune/kaneo/internal/dbx"
	"github.com/neurorune/kaneo/migrations"
)

type DB struct {
	Pool *dbx.Pool
}

// Open connects to the SQLite database at path. Parent directories for a plain
// file path are created so the default ./data/kaneo.db works from a fresh
// checkout. :memory: and file: DSNs are passed through untouched.
func Open(ctx context.Context, path string, maxConns int) (*DB, error) {
	if path == "" {
		path = "./data/kaneo.db"
	}
	if path != ":memory:" && !strings.HasPrefix(path, "file:") {
		if dir := filepath.Dir(path); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return nil, fmt.Errorf("create database directory %s: %w", dir, err)
			}
		}
	}
	pool, err := dbx.Open(ctx, path, maxConns)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		_ = pool.Close()
		return nil, fmt.Errorf("connect database: %w", err)
	}
	return &DB{Pool: pool}, nil
}

func (d *DB) Close() {
	if d == nil || d.Pool == nil {
		return
	}
	_ = d.Pool.Close()
}

type migrationFile struct {
	name string
	sql  string
	hash string
}

func loadFiles() ([]migrationFile, error) {
	entries, err := migrations.SQLiteFS.ReadDir("sqlite")
	if err != nil {
		return nil, err
	}
	var files []migrationFile
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		raw, err := migrations.SQLiteFS.ReadFile("sqlite/" + e.Name())
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(raw)
		files = append(files, migrationFile{
			name: strings.TrimSuffix(e.Name(), ".sql"),
			sql:  string(raw),
			hash: hex.EncodeToString(sum[:]),
		})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].name < files[j].name })
	return files, nil
}

// Migrate applies any pending SQLite schema migrations and records them in
// kaneo_go_migrations. It is idempotent: already applied versions (or matching
// content hashes) are skipped on restart.
func (d *DB) Migrate(ctx context.Context) error {
	db := d.Pool.SQL()
	if _, err := db.ExecContext(ctx, `create table if not exists kaneo_go_migrations (
		version text primary key,
		hash text not null,
		applied_at text not null default (strftime('%Y-%m-%d %H:%M:%f','now'))
	)`); err != nil {
		return fmt.Errorf("create migrations table: %w", err)
	}

	applied := map[string]bool{}
	rows, err := db.QueryContext(ctx, `select version, hash from kaneo_go_migrations`)
	if err != nil {
		return fmt.Errorf("read migrations: %w", err)
	}
	for rows.Next() {
		var v, h string
		if err := rows.Scan(&v, &h); err != nil {
			rows.Close()
			return err
		}
		applied[v] = true
		applied["h:"+h] = true
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	files, err := loadFiles()
	if err != nil {
		return err
	}
	pending := 0
	for _, f := range files {
		if applied[f.name] || applied["h:"+f.hash] {
			continue
		}
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		for _, stmt := range splitStatements(f.sql) {
			stmt = strings.TrimSpace(stmt)
			if stmt == "" || isCommentOnly(stmt) {
				continue
			}
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				_ = tx.Rollback()
				return fmt.Errorf("migration %s: %w", f.name, err)
			}
		}
		if _, err := tx.ExecContext(ctx,
			`insert into kaneo_go_migrations(version, hash) values(?, ?) on conflict (version) do nothing`,
			f.name, f.hash); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("migration %s: record: %w", f.name, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("migration %s: commit: %w", f.name, err)
		}
		pending++
	}
	if pending > 0 {
		log.Printf("applied %d migration(s)", pending)
	}
	return nil
}

func splitStatements(sql string) []string {
	return strings.Split(sql, "--> statement-breakpoint")
}

// isCommentOnly reports whether a statement fragment has no executable SQL,
// only blank lines and -- comments.
func isCommentOnly(stmt string) bool {
	for _, line := range strings.Split(stmt, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, "--") {
			return false
		}
	}
	return true
}

// AppliedMigrations reports how many tracked migrations exist (admin status).
func (d *DB) AppliedMigrations(ctx context.Context) (int, error) {
	var n int
	err := d.Pool.QueryRow(ctx, `select count(*) from kaneo_go_migrations`).Scan(&n)
	return n, err
}

// Health pings the database for the admin/system status endpoint.
func (d *DB) Health(ctx context.Context) (time.Duration, error) {
	start := time.Now()
	err := d.Pool.Ping(ctx)
	return time.Since(start), err
}
