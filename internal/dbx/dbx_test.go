package dbx

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func testPool(t *testing.T) *Pool {
	t.Helper()
	p, err := Open(context.Background(), filepath.Join(t.TempDir(), "test.db"), 2)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

func exec(t *testing.T, p *Pool, query string, args ...any) CommandTag {
	t.Helper()
	tag, err := p.Exec(context.Background(), query, args...)
	if err != nil {
		t.Fatalf("Exec(%q): %v", query, err)
	}
	return tag
}

func TestOpenPragmas(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "with space", "db file.db")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	p, err := Open(ctx, path, 0)
	if err != nil {
		t.Fatalf("Open plain path: %v", err)
	}
	defer p.Close()
	if got := p.SQL().Stats().MaxOpenConnections; got != 4 {
		t.Errorf("default MaxOpenConnections = %d, want 4", got)
	}
	var journal string
	if err := p.QueryRow(ctx, "pragma journal_mode").Scan(&journal); err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(journal, "wal") {
		t.Errorf("journal_mode = %q, want wal", journal)
	}
	var fk int
	if err := p.QueryRow(ctx, "pragma foreign_keys").Scan(&fk); err != nil {
		t.Fatal(err)
	}
	if fk != 1 {
		t.Errorf("foreign_keys = %d, want 1", fk)
	}
	var busy int
	if err := p.QueryRow(ctx, "pragma busy_timeout").Scan(&busy); err != nil {
		t.Fatal(err)
	}
	if busy != 10000 {
		t.Errorf("busy_timeout = %d, want 10000", busy)
	}
	if err := p.Ping(ctx); err != nil {
		t.Errorf("Ping: %v", err)
	}

	// file: URI form, with a percent-encoded space.
	uriPath := filepath.Join(t.TempDir(), "uri db.db")
	uri := "file:" + (&url.URL{Path: uriPath}).EscapedPath()
	p2, err := Open(ctx, uri, 1)
	if err != nil {
		t.Fatalf("Open file URI %q: %v", uri, err)
	}
	defer p2.Close()
	exec(t, p2, "create table x (id integer)")
	exec(t, p2, "insert into x values ($1)", 1)
	var n int
	if err := p2.QueryRow(ctx, "select count(*) from x").Scan(&n); err != nil || n != 1 {
		t.Fatalf("query on URI database: n=%d err=%v", n, err)
	}
}

func TestOpenRelativePath(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	p, err := Open(context.Background(), "relative.db", 1)
	if err != nil {
		t.Fatalf("Open relative path: %v", err)
	}
	defer p.Close()
	exec(t, p, "create table r (id integer)")
	if _, err := os.Stat(filepath.Join(dir, "relative.db")); err != nil {
		t.Errorf("database file not created where expected: %v", err)
	}
}

func TestOpenMemory(t *testing.T) {
	ctx := context.Background()
	p, err := Open(ctx, ":memory:", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if got := p.SQL().Stats().MaxOpenConnections; got != 1 {
		t.Errorf("in-memory MaxOpenConnections = %d, want 1", got)
	}
	var journal string
	if err := p.QueryRow(ctx, "pragma journal_mode").Scan(&journal); err != nil {
		t.Fatal(err)
	}
	if strings.EqualFold(journal, "wal") {
		t.Errorf("in-memory journal_mode = %q, want non-WAL", journal)
	}
	exec(t, p, "create table m (id integer primary key, v text)")
	exec(t, p, "insert into m (v) values ($1)", "hello")
	var v string
	if err := p.QueryRow(ctx, "select v from m where id=$1", 1).Scan(&v); err != nil || v != "hello" {
		t.Fatalf("v=%q err=%v", v, err)
	}
}

func TestTranslatePlaceholders(t *testing.T) {
	tests := []struct {
		name string
		in   string
		args []any
		want string
		out  []any
	}{
		{
			name: "in order",
			in:   `select * from t where a=$1 and b=$2`,
			args: []any{"x", 2},
			want: `select * from t where a=? and b=?`,
			out:  []any{"x", int64(2)},
		},
		{
			name: "reordered",
			in:   `update t set a=$2 where b=$1`,
			args: []any{"b", "a"},
			want: `update t set a=? where b=?`,
			out:  []any{"a", "b"},
		},
		{
			name: "repeated and out of order",
			in:   `select $2, $1, $2, $1`,
			args: []any{"one", "two"},
			want: `select ?, ?, ?, ?`,
			out:  []any{"two", "one", "two", "one"},
		},
		{
			name: "multi digit",
			in:   `select $10, $1`,
			args: []any{0, 1, 2, 3, 4, 5, 6, 7, 8, 9},
			want: `select ?, ?`,
			out:  []any{int64(9), int64(0)},
		},
		{
			name: "quoted placeholders untouched",
			in:   `select '$1', "col$2", ` + "`$3`" + `, $1`,
			args: []any{"v"},
			want: `select '$1', "col$2", ` + "`$3`" + `, ?`,
			out:  []any{"v"},
		},
		{
			name: "dollar quoted untouched",
			in:   `select $$ $1 $$, $1`,
			args: []any{"v"},
			want: `select $$ $1 $$, ?`,
			out:  []any{"v"},
		},
		{
			name: "comments untouched",
			in:   "select 1 -- $1\n, $1 /* $2 */",
			args: []any{"v"},
			want: "select 1 -- $1\n, ? /* $2 */",
			out:  []any{"v"},
		},
		{
			name: "native question mark",
			in:   `select ?`,
			args: []any{7},
			want: `select ?`,
			out:  []any{int64(7)},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, args, err := translate(tt.in, tt.args)
			if err != nil {
				t.Fatalf("translate: %v", err)
			}
			if got != tt.want {
				t.Errorf("SQL = %q, want %q", got, tt.want)
			}
			if !reflect.DeepEqual(args, tt.out) {
				t.Errorf("args = %#v, want %#v", args, tt.out)
			}
		})
	}

	if _, _, err := translate(`select $1, $3`, []any{1, 2}); err == nil {
		t.Error("expected missing-argument error")
	} else if !strings.Contains(err.Error(), "$3") {
		t.Errorf("error = %v, want mention of $3", err)
	}
}

func TestRewriteDialect(t *testing.T) {
	tests := []struct{ in, want string }{
		{`select * from t where name ilike $1`, `select * from t where name like ?`},
		{`select * from t where name ILIKE $1`, `select * from t where name like ?`},
		{`select $1::text, $2::jsonb, $3::text[]`, `select ?, ?, ?`},
		{`select x::int + 1 from t`, `select x + 1 from t`},
		{`select $1::numeric(10,2)`, `select ?`},
		{`select $1::timestamp with time zone`, `select ?`},
		{`select $1::character varying(255)`, `select ?`},
		{`select now(), statement_timestamp()`, `select strftime('%Y-%m-%d %H:%M:%f','now'), strftime('%Y-%m-%d %H:%M:%f','now')`},
		{`select NOW ()`, `select strftime('%Y-%m-%d %H:%M:%f','now')`},
		{`select gen_random_uuid()`, `select lower(hex(randomblob(16)))`},
		{`select 'now()', 'ilike', "now" from t`, `select 'now()', 'ilike', "now" from t`},
		{`select 'a' || '::text'`, `select 'a' || '::text'`},
		{`select column_name from t where column_name = $1`, `select column_name from t where column_name = ?`},
	}
	for _, tt := range tests {
		got, _, err := translate(tt.in, []any{"a", "b", "c"})
		if err != nil {
			t.Fatalf("translate(%q): %v", tt.in, err)
		}
		if got != tt.want {
			t.Errorf("translate(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestConvertArgs(t *testing.T) {
	ts := time.Date(2024, 1, 2, 3, 4, 5, 123456789, time.UTC)
	other := time.Date(2024, 6, 7, 8, 9, 10, 0, time.FixedZone("x", 3600))
	str := "s"
	bo := true
	i32 := int32(9)
	f := 1.5

	tests := []struct {
		name string
		in   any
		want any
	}{
		{"time", ts, "2024-01-02 03:04:05.123"},
		{"time pointer", &ts, "2024-01-02 03:04:05.123"},
		{"time pointer zone", &other, "2024-06-07 07:09:10.000"},
		{"nil time pointer", (*time.Time)(nil), nil},
		{"bool", true, int64(1)},
		{"false", false, int64(0)},
		{"bool pointer", &bo, int64(1)},
		{"nil bool pointer", (*bool)(nil), nil},
		{"string array", []string{"a", "b"}, `["a","b"]`},
		{"empty string array", []string{}, `[]`},
		{"nil string array", []string(nil), nil},
		{"raw json", json.RawMessage(`{"a":1}`), `{"a":1}`},
		{"nil raw json", json.RawMessage(nil), nil},
		{"string", "x", "x"},
		{"string pointer", &str, "s"},
		{"nil string pointer", (*string)(nil), nil},
		{"int", 3, int64(3)},
		{"int32", i32, int64(9)},
		{"float", f, 1.5},
		{"bytes", []byte("ab"), []byte("ab")},
		{"nil", nil, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := convertArg(tt.in)
			if err != nil {
				t.Fatalf("convertArg: %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("convertArg(%#v) = %#v, want %#v", tt.in, got, tt.want)
			}
		})
	}

	// Named string / int types go through the reflection fallback.
	type myString string
	type myInt int32
	if got, _ := convertArg(myString("z")); got != "z" {
		t.Errorf("named string = %#v", got)
	}
	if got, _ := convertArg(myInt(4)); got != int64(4) {
		t.Errorf("named int = %#v", got)
	}
}

func TestCRUDAndRows(t *testing.T) {
	ctx := context.Background()
	p := testPool(t)
	exec(t, p, `create table items (
		id text primary key,
		name text,
		enabled boolean,
		some_flag boolean,
		created_at timestamp,
		metadata json,
		extra json,
		tags text,
		position integer
	)`)

	t0 := time.Date(2024, 3, 4, 5, 6, 7, 123456789, time.UTC)
	tag := exec(t, p, `insert into items (id,name,enabled,some_flag,created_at,metadata,extra,tags,position)
		values ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		"id1", "first", true, false, t0, `{"a":1}`, `[1,2]`, `["x","y"]`, 5)
	if got := tag.RowsAffected(); got != 1 {
		t.Fatalf("insert RowsAffected = %d, want 1", got)
	}
	exec(t, p, `insert into items (id,name,position) values ($1,$2,$3)`, "id2", nil, 7)

	rows, err := p.Query(ctx, `select id, name, enabled, some_flag, created_at, metadata, extra, tags, position from items where id=$1`, "id1")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	fields := rows.FieldDescriptions()
	wantNames := []string{"id", "name", "enabled", "some_flag", "created_at", "metadata", "extra", "tags", "position"}
	if len(fields) != len(wantNames) {
		t.Fatalf("fields = %#v", fields)
	}
	for i, f := range fields {
		if f.Name != wantNames[i] {
			t.Errorf("field %d = %q, want %q", i, f.Name, wantNames[i])
		}
	}
	if !rows.Next() {
		t.Fatal("Next = false")
	}
	values, err := rows.Values()
	if err != nil {
		t.Fatal(err)
	}
	if values[0] != "id1" || values[1] != "first" {
		t.Errorf("text values = %#v", values[:2])
	}
	if values[2] != true || values[3] != false {
		t.Errorf("bool values = %#v, %#v", values[2], values[3])
	}
	if got, ok := values[4].(time.Time); !ok || !got.Equal(t0.Truncate(time.Millisecond)) {
		t.Errorf("created_at = %#v", values[4])
	}
	if got, ok := values[5].(json.RawMessage); !ok || string(got) != `{"a":1}` {
		t.Errorf("metadata = %#v", values[5])
	}
	if got, ok := values[6].(json.RawMessage); !ok || string(got) != `[1,2]` {
		t.Errorf("extra = %#v", values[6])
	}
	if values[7] != `["x","y"]` {
		t.Errorf("tags = %#v", values[7])
	}
	if values[8] != int64(5) {
		t.Errorf("position = %#v (%T)", values[8], values[8])
	}
	if rows.Next() {
		t.Error("unexpected second row")
	}
	if err := rows.Err(); err != nil {
		t.Error(err)
	}

	// Row.Scan with the destination types used across the app.
	var (
		id       string
		name     string
		enabled  bool
		flag     bool
		created  time.Time
		metadata json.RawMessage
		extra    json.RawMessage
		tags     []string
		position int64
	)
	err = p.QueryRow(ctx, `select id, name, enabled, some_flag, created_at, metadata, extra, tags, position from items where id=$1`, "id1").
		Scan(&id, &name, &enabled, &flag, &created, &metadata, &extra, &tags, &position)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if id != "id1" || name != "first" || !enabled || flag || !created.Equal(t0.Truncate(time.Millisecond)) ||
		string(metadata) != `{"a":1}` || string(extra) != `[1,2]` || !reflect.DeepEqual(tags, []string{"x", "y"}) || position != 5 {
		t.Errorf("scanned values: %q %q %v %v %v %s %s %v %d", id, name, enabled, flag, created, metadata, extra, tags, position)
	}

	// NULLs into pointer-to-pointer destinations.
	var namePtr *string
	var createdPtr *time.Time
	if err := p.QueryRow(ctx, `select name, created_at from items where id=$1`, "id2").Scan(&namePtr, &createdPtr); err != nil {
		t.Fatalf("Scan nulls: %v", err)
	}
	if namePtr != nil || createdPtr != nil {
		t.Errorf("null pointers = %#v, %#v", namePtr, createdPtr)
	}
	// NULL into a plain pointer is an error, as with database/sql / pgx.
	var plain string
	if err := p.QueryRow(ctx, `select name from items where id=$1`, "id2").Scan(&plain); err == nil {
		t.Error("expected error scanning NULL into *string")
	}

	// Column-type fallback for names not present in the schema maps.
	exec(t, p, `create table fallback (happened timestamp, maybe boolean)`)
	exec(t, p, `insert into fallback values ($1, $2)`, t0, true)
	rows2, err := p.Query(ctx, `select happened, maybe from fallback`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows2.Close()
	if !rows2.Next() {
		t.Fatal("fallback Next = false")
	}
	vals2, err := rows2.Values()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := vals2[0].(time.Time); !ok {
		t.Errorf("fallback timestamp = %#v", vals2[0])
	}
	if vals2[1] != true {
		t.Errorf("fallback boolean = %#v", vals2[1])
	}

	// Update / delete tags.
	if got := exec(t, p, `update items set name=$2 where position=$1`, 5, "renamed").RowsAffected(); got != 1 {
		t.Errorf("update RowsAffected = %d, want 1", got)
	}
	if got := exec(t, p, `update items set name=$2 where position=$1`, 999, "nope").RowsAffected(); got != 0 {
		t.Errorf("no-op update RowsAffected = %d, want 0", got)
	}
	if got := exec(t, p, `delete from items where id=$1`, "id2").RowsAffected(); got != 1 {
		t.Errorf("delete RowsAffected = %d, want 1", got)
	}

	// QueryRow on no rows.
	var missing string
	err = p.QueryRow(ctx, `select name from items where id=$1`, "nope").Scan(&missing)
	if !errors.Is(err, ErrNoRows) {
		t.Errorf("QueryRow missing error = %v, want ErrNoRows", err)
	}
}

func TestTimestampFormatMatchesNow(t *testing.T) {
	ctx := context.Background()
	p := testPool(t)
	exec(t, p, `create table ts (id integer primary key, created_at timestamp)`)
	now := time.Now().UTC()
	exec(t, p, `insert into ts (created_at) values ($1)`, now)

	var stored string
	if err := p.QueryRow(ctx, `select created_at from ts where id=1`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if len(stored) != len("2006-01-02 15:04:05.000") || stored[19] != '.' {
		t.Errorf("stored timestamp = %q, want fixed-width millisecond text", stored)
	}
	var notAfter int
	if err := p.QueryRow(ctx, `select case when created_at <= strftime('%Y-%m-%d %H:%M:%f','now') then 1 else 0 end from ts`).Scan(&notAfter); err != nil {
		t.Fatal(err)
	}
	if notAfter != 1 {
		t.Errorf("stored timestamp %q does not compare <= now()", stored)
	}
}

func TestValueNormalization(t *testing.T) {
	ctx := context.Background()
	p := testPool(t)

	rows, err := p.Query(ctx, `select cast('hello' as blob), cast('{"a":1}' as blob), cast('[1,2]' as blob), cast(x'ff' as blob), 42, 1.25, null`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	if !rows.Next() {
		t.Fatal("no row")
	}
	v, err := rows.Values()
	if err != nil {
		t.Fatal(err)
	}
	if v[0] != "hello" {
		t.Errorf("text blob = %#v", v[0])
	}
	if raw, ok := v[1].(json.RawMessage); !ok || string(raw) != `{"a":1}` {
		t.Errorf("json blob = %#v", v[1])
	}
	if raw, ok := v[2].(json.RawMessage); !ok || string(raw) != `[1,2]` {
		t.Errorf("json array blob = %#v", v[2])
	}
	if b, ok := v[3].([]byte); !ok || len(b) != 1 || b[0] != 0xff {
		t.Errorf("binary blob = %#v", v[3])
	}
	if v[4] != int64(42) || v[5] != 1.25 || v[6] != nil {
		t.Errorf("scalars = %#v", v[4:])
	}

	// JSON columns only become RawMessage for objects / arrays.
	exec(t, p, `create table j (metadata text)`)
	exec(t, p, `insert into j values ($1), ($2), ($3)`, `plain`, `123`, ` {"b":2} `)
	rows2, err := p.Query(ctx, `select metadata from j order by rowid`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows2.Close()
	var got []any
	for rows2.Next() {
		vals, err := rows2.Values()
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, vals[0])
	}
	if len(got) != 3 || got[0] != "plain" || got[1] != "123" {
		t.Errorf("json column values = %#v", got)
	}
	if raw, ok := got[2].(json.RawMessage); !ok || string(raw) != ` {"b":2} ` {
		t.Errorf("json object = %#v", got[2])
	}
}

func TestUniqueViolation(t *testing.T) {
	ctx := context.Background()
	p := testPool(t)
	exec(t, p, `create table parent (id integer primary key)`)
	exec(t, p, `create table child (id integer primary key, parent_id integer references parent(id), email text unique, required text not null)`)
	exec(t, p, `insert into parent values (1)`)
	exec(t, p, `insert into child (id, parent_id, email, required) values (1, 1, 'a@b.c', 'x')`)

	_, err := p.Exec(ctx, `insert into child (id, parent_id, email, required) values (2, 1, 'a@b.c', 'x')`)
	if err == nil {
		t.Fatal("expected unique violation")
	}
	if !IsUniqueViolation(err) {
		t.Errorf("IsUniqueViolation(%v) = false, want true", err)
	}

	_, err = p.Exec(ctx, `insert into child (id, parent_id, email, required) values (1, 1, 'other@b.c', 'x')`)
	if err == nil || !IsUniqueViolation(err) {
		t.Errorf("primary key violation: err=%v", err)
	}

	_, err = p.Exec(ctx, `insert into child (id, parent_id, email, required) values (3, 999, 'c@b.c', 'x')`)
	if err == nil {
		t.Fatal("expected foreign key violation")
	}
	if IsUniqueViolation(err) {
		t.Errorf("foreign key violation reported as unique: %v", err)
	}

	_, err = p.Exec(ctx, `insert into child (id, parent_id, email, required) values (4, 1, 'd@b.c', null)`)
	if err == nil {
		t.Fatal("expected not-null violation")
	}
	if IsUniqueViolation(err) {
		t.Errorf("not-null violation reported as unique: %v", err)
	}

	if IsUniqueViolation(nil) || IsUniqueViolation(errors.New("boom")) {
		t.Error("non-constraint errors reported as unique")
	}
}

func TestRowsScanAndClose(t *testing.T) {
	ctx := context.Background()
	p := testPool(t)
	exec(t, p, `create table s (id integer, enabled boolean, created_at timestamp, meta json)`)

	ts := time.Date(2024, 2, 3, 4, 5, 6, 700000000, time.UTC)
	exec(t, p, `insert into s values ($1,$2,$3,$4)`, 1, true, ts, `{"k":"v"}`)

	rows, err := p.Query(ctx, `select id, enabled, created_at, meta from s`)
	if err != nil {
		t.Fatal(err)
	}
	if !rows.Next() {
		t.Fatal("no row")
	}
	var (
		id      int
		enabled bool
		created time.Time
		meta    json.RawMessage
	)
	if err := rows.Scan(&id, &enabled, &created, &meta); err != nil {
		t.Fatalf("Rows.Scan: %v", err)
	}
	if id != 1 || !enabled || !created.Equal(ts) || string(meta) != `{"k":"v"}` {
		t.Errorf("Rows.Scan values: %d %v %v %s", id, enabled, created, meta)
	}
	if err := rows.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	if err := rows.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
	if rows.Next() {
		t.Error("Next after Close = true")
	}
}

func TestPingAndClose(t *testing.T) {
	p, err := Open(context.Background(), ":memory:", 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Ping(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if err := p.Ping(context.Background()); err == nil {
		t.Error("Ping after Close succeeded")
	}
}

// TestTranslateTable exercises a larger statement shape to make sure quoting
// and casts survive together.
func TestTranslateTable(t *testing.T) {
	in := `insert into "task" (id, title, created_at, metadata) values ($1, $2, now(), $3::jsonb) on conflict (id) do update set title=excluded.title, metadata=excluded.metadata returning id`
	want := `insert into "task" (id, title, created_at, metadata) values (?, ?, strftime('%Y-%m-%d %H:%M:%f','now'), ?) on conflict (id) do update set title=excluded.title, metadata=excluded.metadata returning id`
	got, args, err := translate(in, []any{"id", "title", json.RawMessage(`{"a":1}`)})
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Errorf("SQL = %q\nwant %q", got, want)
	}
	if len(args) != 3 || args[2] != `{"a":1}` {
		t.Errorf("args = %#v", args)
	}
}

func TestParseSQLTimeLayouts(t *testing.T) {
	cases := []string{
		"2024-01-02 03:04:05.000",
		"2024-01-02 03:04:05.000000",
		"2024-01-02 03:04:05.000000000",
		"2024-01-02 03:04:05",
		"2024-01-02T03:04:05Z",
		"2024-01-02T03:04:05.123+02:00",
		"2024-01-02",
	}
	for _, c := range cases {
		got, ok := parseSQLTime(c)
		if !ok {
			t.Errorf("parseSQLTime(%q) failed", c)
			continue
		}
		if got.Location() != time.UTC {
			t.Errorf("parseSQLTime(%q) location = %v", c, got.Location())
		}
	}
	if _, ok := parseSQLTime("not a time"); ok {
		t.Error("parseSQLTime accepted junk")
	}
}

func TestMemoryDSNDetection(t *testing.T) {
	for _, dsn := range []string{":memory:", "file::memory:?cache=shared", "file:x.db?mode=memory&cache=shared"} {
		if !isMemoryDSN(dsn) {
			t.Errorf("isMemoryDSN(%q) = false", dsn)
		}
	}
	for _, dsn := range []string{"x.db", "file:x.db", "file:x.db?cache=shared", "/tmp/:memory:.db"} {
		if isMemoryDSN(dsn) {
			t.Errorf("isMemoryDSN(%q) = true", dsn)
		}
	}
}
