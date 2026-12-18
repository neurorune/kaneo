// Package dbx is a small database/sql wrapper that keeps the PostgreSQL-shaped
// API the rest of the code base was written against while talking to SQLite
// through modernc.org/sqlite.
//
// It translates PostgreSQL positional placeholders ($1, $2, ...) to SQLite's
// "?", rewrites the handful of PostgreSQL SQL constructs the application uses,
// converts Go argument types to SQLite-friendly values and normalizes scanned
// values back to the shapes callers expect (bool, time.Time, json.RawMessage,
// []string, ...).
package dbx

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"strings"

	sqlite "modernc.org/sqlite"
)

// ErrNoRows is returned when a query that expects a row produced none. It is
// the same sentinel database/sql uses so errors.Is keeps working.
var ErrNoRows = sql.ErrNoRows

// Pool wraps a *sql.DB connected to a SQLite database.
type Pool struct {
	db *sql.DB
}

// Open opens a SQLite database.
//
// dsn may be a plain file path, a "file:" URI or ":memory:". Pragmas are
// applied to every connection through the driver's DSN parameters:
// busy_timeout(10000), foreign_keys(ON) and, for file backed databases,
// journal_mode(WAL). maxConns <= 0 defaults to 4; in-memory databases always
// use a single connection because every connection would otherwise see a
// different database.
func Open(ctx context.Context, dsn string, maxConns int) (*Pool, error) {
	if strings.TrimSpace(dsn) == "" {
		return nil, errors.New("dbx: empty database DSN")
	}
	memory := isMemoryDSN(dsn)
	db, err := sql.Open("sqlite", pragmaDSN(dsn, !memory))
	if err != nil {
		return nil, fmt.Errorf("dbx: open database: %w", err)
	}
	if maxConns <= 0 {
		maxConns = 4
	}
	if memory {
		maxConns = 1
	}
	db.SetMaxOpenConns(maxConns)
	db.SetMaxIdleConns(maxConns)
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("dbx: connect database: %w", err)
	}
	return &Pool{db: db}, nil
}

// isMemoryDSN reports whether dsn refers to an in-memory database.
func isMemoryDSN(dsn string) bool {
	base, query := dsn, ""
	if i := strings.IndexByte(dsn, '?'); i >= 1 {
		base, query = dsn[:i], dsn[i+1:]
	}
	if base == ":memory:" || base == "file::memory:" {
		return true
	}
	if query != "" {
		if q, err := url.ParseQuery(query); err == nil && strings.EqualFold(q.Get("mode"), "memory") {
			return true
		}
	}
	return false
}

// pragmaDSN adds the connection pragmas to dsn. Plain file paths are turned
// into file: URIs so spaces and other special characters are escaped safely.
func pragmaDSN(dsn string, wal bool) string {
	base, query := dsn, ""
	if i := strings.IndexByte(dsn, '?'); i >= 1 {
		base, query = dsn[:i], dsn[i+1:]
	}
	if base != ":memory:" && !strings.HasPrefix(base, "file:") {
		base = pathToURI(base)
	}
	params := make([]string, 0, 4)
	if query != "" {
		params = append(params, query)
	}
	params = append(params,
		"_pragma=busy_timeout(10000)",
		"_pragma=foreign_keys(ON)",
	)
	if wal {
		params = append(params, "_pragma=journal_mode(WAL)")
	}
	return base + "?" + strings.Join(params, "&")
}

// pathToURI converts a filesystem path to a SQLite file: URI. Relative paths
// must not grow an authority component ("file://x" is invalid), so only the
// absolute form uses the triple slash.
func pathToURI(path string) string {
	u := (&url.URL{Scheme: "file", Path: path}).String()
	if strings.HasPrefix(u, "file://") && !strings.HasPrefix(u, "file:///") {
		u = "file:" + strings.TrimPrefix(u, "file://")
	}
	return u
}

// Close closes the underlying database handle.
func (p *Pool) Close() error {
	if p == nil || p.db == nil {
		return nil
	}
	return p.db.Close()
}

// Ping verifies the database is reachable.
func (p *Pool) Ping(ctx context.Context) error {
	if p == nil || p.db == nil {
		return errors.New("dbx: pool is closed")
	}
	return p.db.PingContext(ctx)
}

// SQL exposes the raw database handle, for example for a migration runner.
func (p *Pool) SQL() *sql.DB {
	if p == nil {
		return nil
	}
	return p.db
}

// Query runs a query and returns its rows.
func (p *Pool) Query(ctx context.Context, query string, args ...any) (*Rows, error) {
	q, a, err := translate(query, args)
	if err != nil {
		return nil, err
	}
	rows, err := p.db.QueryContext(ctx, q, a...)
	if err != nil {
		return nil, err
	}
	types, err := rows.ColumnTypes()
	if err != nil {
		_ = rows.Close()
		return nil, err
	}
	fields := make([]FieldDescription, len(types))
	for i, t := range types {
		fields[i] = FieldDescription{Name: t.Name()}
	}
	return &Rows{rows: rows, fields: fields, types: types}, nil
}

// QueryRow runs a query expected to return at most one row.
func (p *Pool) QueryRow(ctx context.Context, query string, args ...any) *Row {
	q, a, err := translate(query, args)
	if err != nil {
		return &Row{err: err}
	}
	return &Row{row: p.db.QueryRowContext(ctx, q, a...)}
}

// Exec runs a statement that does not return rows.
func (p *Pool) Exec(ctx context.Context, query string, args ...any) (CommandTag, error) {
	q, a, err := translate(query, args)
	if err != nil {
		return CommandTag{}, err
	}
	res, err := p.db.ExecContext(ctx, q, a...)
	if err != nil {
		return CommandTag{}, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return CommandTag{}, nil
	}
	return CommandTag{rowsAffected: n}, nil
}

// CommandTag reports the effect of an Exec.
type CommandTag struct {
	rowsAffected int64
}

// RowsAffected returns the number of rows changed by the statement.
func (c CommandTag) RowsAffected() int64 { return c.rowsAffected }

// FieldDescription describes one result column.
type FieldDescription struct {
	Name string
}

// Rows is the result of a Query.
type Rows struct {
	rows   *sql.Rows
	fields []FieldDescription
	types  []*sql.ColumnType
	closed bool
}

// FieldDescriptions returns the result columns in order.
func (r *Rows) FieldDescriptions() []FieldDescription {
	if r == nil {
		return nil
	}
	return r.fields
}

// Next advances to the next row.
func (r *Rows) Next() bool {
	if r == nil || r.rows == nil || r.closed {
		return false
	}
	return r.rows.Next()
}

// Err returns the error, if any, encountered while iterating.
func (r *Rows) Err() error {
	if r == nil || r.rows == nil {
		return nil
	}
	return r.rows.Err()
}

// Close releases the rows.
func (r *Rows) Close() error {
	if r == nil || r.rows == nil || r.closed {
		return nil
	}
	r.closed = true
	return r.rows.Close()
}

func (r *Rows) columnName(i int) string {
	if r == nil || i < 0 || i >= len(r.types) || r.types[i] == nil {
		return ""
	}
	return r.types[i].Name()
}

func (r *Rows) columnDBType(i int) string {
	if r == nil || i < 0 || i >= len(r.types) || r.types[i] == nil {
		return ""
	}
	return r.types[i].DatabaseTypeName()
}

// Values returns the current row. Column values are normalized according to
// their column name and declared database type.
func (r *Rows) Values() ([]any, error) {
	if r == nil || r.rows == nil {
		return nil, errors.New("dbx: rows are closed")
	}
	n := len(r.fields)
	raw := make([]any, n)
	dest := make([]any, n)
	for i := range raw {
		dest[i] = &raw[i]
	}
	if err := r.rows.Scan(dest...); err != nil {
		return nil, err
	}
	for i := range raw {
		raw[i] = normalizeColumn(raw[i], r.columnName(i), r.columnDBType(i))
	}
	return raw, nil
}

// Scan copies the current row into dest. It is a convenience for code that
// treats a *Rows like a single row.
func (r *Rows) Scan(dest ...any) error {
	if r == nil || r.rows == nil {
		return ErrNoRows
	}
	raw := make([]any, len(dest))
	tmp := make([]any, len(dest))
	for i := range raw {
		tmp[i] = &raw[i]
	}
	if err := r.rows.Scan(tmp...); err != nil {
		return err
	}
	for i := range dest {
		if err := assignValue(dest[i], raw[i], r.columnName(i)); err != nil {
			return err
		}
	}
	return nil
}

// Row is the result of a QueryRow.
type Row struct {
	row *sql.Row
	err error
}

// Scan copies the row into dest, returning ErrNoRows when the query matched no
// row.
func (r *Row) Scan(dest ...any) error {
	if r == nil {
		return ErrNoRows
	}
	if r.err != nil {
		return r.err
	}
	if r.row == nil {
		return ErrNoRows
	}
	raw := make([]any, len(dest))
	tmp := make([]any, len(dest))
	for i := range raw {
		tmp[i] = &raw[i]
	}
	if err := r.row.Scan(tmp...); err != nil {
		return err
	}
	for i := range dest {
		if err := assignValue(dest[i], raw[i], ""); err != nil {
			return err
		}
	}
	return nil
}

// IsUniqueViolation reports whether err is a SQLite unique or primary-key
// constraint violation.
func IsUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	var se *sqlite.Error
	if errors.As(err, &se) {
		switch se.Code() {
		case 19, 1555, 2067: // SQLITE_CONSTRAINT, _PRIMARYKEY, _UNIQUE
			return true
		}
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "unique constraint failed") || strings.Contains(msg, "primary key constraint failed") {
		return true
	}
	if strings.Contains(msg, "constraint failed") {
		// Foreign key, NOT NULL and CHECK failures are not uniqueness errors.
		if strings.Contains(msg, "foreign key") || strings.Contains(msg, "not null") || strings.Contains(msg, "check constraint") {
			return false
		}
		return true
	}
	return false
}
