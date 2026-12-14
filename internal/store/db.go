// Package store owns the PostgreSQL connection pool and schema migrations.
package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/neurorune/kaneo/migrations"
)

type DB struct {
	Pool *pgxpool.Pool
}

func Open(ctx context.Context, url string, maxConns int) (*DB, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("parse database url: %w", err)
	}
	if maxConns > 0 {
		cfg.MaxConns = int32(maxConns)
	} else {
		cfg.MaxConns = 10
	}
	cfg.ConnConfig.RuntimeParams["application_name"] = "kaneo-go"
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("connect database: %w", err)
	}
	return &DB{Pool: pool}, nil
}

func (d *DB) Close() { d.Pool.Close() }

type migrationFile struct {
	name string
	sql  string
	hash string
}

func loadFiles() ([]migrationFile, error) {
	entries, err := migrations.FS.ReadDir("files")
	if err != nil {
		return nil, err
	}
	var files []migrationFile
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		raw, err := migrations.FS.ReadFile("files/" + e.Name())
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

// Migrate applies any pending upstream migrations. It is safe to run against a
// database previously managed by Drizzle: hashes already recorded there are
// treated as applied.
func (d *DB) Migrate(ctx context.Context) error {
	conn, err := d.Pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()

	if _, err := conn.Exec(ctx, `create table if not exists kaneo_go_migrations (
		version text primary key,
		hash text not null,
		applied_at timestamptz not null default now()
	)`); err != nil {
		return err
	}

	applied := map[string]bool{}
	rows, err := conn.Query(ctx, `select version, hash from kaneo_go_migrations`)
	if err != nil {
		return err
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
	rows.Close()

	var drizzleExist bool
	if err := conn.QueryRow(ctx, `select exists(select 1 from information_schema.schemata where schema_name='drizzle')`).Scan(&drizzleExist); err == nil && drizzleExist {
		rows, err := conn.Query(ctx, `select hash from drizzle.__drizzle_migrations`)
		if err == nil {
			for rows.Next() {
				var h string
				if err := rows.Scan(&h); err == nil {
					applied["h:"+h] = true
				}
			}
			rows.Close()
		}
	}

	files, err := loadFiles()
	if err != nil {
		return err
	}
	pending := 0
	for _, f := range files {
		if applied[f.name] || applied["h:"+f.hash] {
			continue
		}
		statements := splitStatements(f.sql)
		tx, err := conn.Begin(ctx)
		if err != nil {
			return err
		}
		for _, stmt := range statements {
			if strings.TrimSpace(stmt) == "" {
				continue
			}
			if _, err := tx.Exec(ctx, stmt); err != nil {
				_ = tx.Rollback(ctx)
				return fmt.Errorf("migration %s: %w", f.name, err)
			}
		}
		if _, err := tx.Exec(ctx, `insert into kaneo_go_migrations(version, hash) values($1,$2) on conflict (version) do nothing`, f.name, f.hash); err != nil {
			_ = tx.Rollback(ctx)
			return err
		}
		if err := tx.Commit(ctx); err != nil {
			return err
		}
		pending++
	}
	if pending > 0 {
		log.Printf("applied %d migration(s)", pending)
	}
	return nil
}

func splitStatements(sql string) []string {
	parts := strings.Split(sql, "--> statement-breakpoint")
	return parts
}

// AppliedMigrations reports how many tracked migrations exist (admin status).
func (d *DB) AppliedMigrations(ctx context.Context) (int, error) {
	var n int
	err := d.Pool.QueryRow(ctx, `select count(*) from kaneo_go_migrations`).Scan(&n)
	return n, err
}

// WithTx runs fn inside a transaction.
func (d *DB) WithTx(ctx context.Context, fn func(tx pgx.Tx) error) error {
	tx, err := d.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback(ctx)
		return err
	}
	return tx.Commit(ctx)
}

// Health pings the database for the admin/system status endpoint.
func (d *DB) Health(ctx context.Context) (time.Duration, error) {
	start := time.Now()
	err := d.Pool.Ping(ctx)
	return time.Since(start), err
}
