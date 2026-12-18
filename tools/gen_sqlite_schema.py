#!/usr/bin/env python3
"""Generate migrations/sqlite/0000_init.sql from the final upstream snapshot.

The SQLite schema mirrors the last PostgreSQL Drizzle snapshot
(migrations/files/meta/0080_snapshot.json) table for table and column for
column.  The output is deterministic, uses only the standard library, and
separates statements with ``--> statement-breakpoint`` because that is what
the migration runner splits on.

Usage: python3 tools/gen_sqlite_schema.py
"""

from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SNAPSHOT_PATH = ROOT / "migrations" / "files" / "meta" / "0080_snapshot.json"
OUTPUT_PATH = ROOT / "migrations" / "sqlite" / "0000_init.sql"
BREAKPOINT = "--> statement-breakpoint"

# PostgreSQL type -> SQLite declared type.  SQLite is dynamically typed, but
# keeping the affinity close to the original type keeps queries behaving the
# same way as they did on PostgreSQL.
TYPE_MAP = {
    "text": "TEXT",
    "timestamp": "TEXT",
    "timestamp with time zone": "TEXT",
    "boolean": "INTEGER",
    "integer": "INTEGER",
    "jsonb": "TEXT",
    "text[]": "TEXT",
    "bytea": "BLOB",
}

NOW_DEFAULT = "(strftime('%Y-%m-%d %H:%M:%f','now'))"
TIMESTAMP_DEFAULTS = {
    "(now() AT TIME ZONE 'utc')",
    "now()",
    "(statement_timestamp() AT TIME ZONE 'utc')",
}
TIMESTAMP_DEFAULTS_LOWER = {value.lower() for value in TIMESTAMP_DEFAULTS}

FK_ACTIONS = {
    "no action": "NO ACTION",
    "cascade": "CASCADE",
    "set null": "SET NULL",
    "set default": "SET DEFAULT",
    "restrict": "RESTRICT",
}


def quote(identifier: str) -> str:
    """Quote an identifier for SQLite (and PostgreSQL)."""
    return '"' + identifier.replace('"', '""') + '"'


def bare_name(name: str) -> str:
    """Drop a leading ``public.`` schema qualifier."""
    return name.split(".", 1)[1] if name.startswith("public.") else name


def table_name(key: str) -> str:
    return bare_name(key)


def sqlite_type(pg_type: str) -> str:
    try:
        return TYPE_MAP[pg_type]
    except KeyError:
        raise SystemExit(f"unmapped PostgreSQL column type: {pg_type!r}")


def sqlite_default(value) -> str:
    """Translate a snapshot default into a SQLite literal/expression."""
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, (int, float)):
        return str(value)

    text = str(value).strip()
    if text in TIMESTAMP_DEFAULTS or text.lower() in TIMESTAMP_DEFAULTS_LOWER:
        return NOW_DEFAULT
    if text == "'{}'::text[]":
        return "'[]'"
    if text == "'[]'::jsonb":
        return "'[]'"
    # Quoted strings, numbers and any other literal are already valid SQLite.
    return text


def column_sql(column: dict, single_primary_key: bool) -> str:
    parts = [quote(column["name"]), sqlite_type(column["type"])]
    if single_primary_key:
        parts.append("PRIMARY KEY")
    if column.get("notNull") or single_primary_key:
        parts.append("NOT NULL")
    if column.get("default") is not None:
        parts.append("DEFAULT " + sqlite_default(column["default"]))
    return " ".join(parts)


def primary_key_columns(table: dict) -> list[str]:
    """The table's primary key columns, in key order."""
    if table["compositePrimaryKeys"]:
        columns: list[str] = []
        for pk in table["compositePrimaryKeys"].values():
            columns.extend(pk["columns"])
        return columns
    return [c["name"] for c in table["columns"].values() if c["primaryKey"]]


def create_table_sql(name: str, table: dict) -> str:
    pk_columns = primary_key_columns(table)
    single_pk = len(pk_columns) == 1 and not table["compositePrimaryKeys"]

    definitions = [
        column_sql(column, single_pk and column["name"] == pk_columns[0])
        for column in table["columns"].values()
    ]

    for pk in table["compositePrimaryKeys"].values():
        columns = ", ".join(quote(c) for c in pk["columns"])
        definitions.append(f"CONSTRAINT {quote(pk['name'])} PRIMARY KEY ({columns})")

    for fk in table["foreignKeys"].values():
        columns_from = ", ".join(quote(c) for c in fk["columnsFrom"])
        columns_to = ", ".join(quote(c) for c in fk["columnsTo"])
        on_delete = FK_ACTIONS[fk.get("onDelete", "no action").lower()]
        on_update = FK_ACTIONS[fk.get("onUpdate", "no action").lower()]
        definitions.append(
            f"CONSTRAINT {quote(fk['name'])} "
            f"FOREIGN KEY ({columns_from}) "
            f"REFERENCES {quote(bare_name(fk['tableTo']))} ({columns_to}) "
            f"ON DELETE {on_delete} ON UPDATE {on_update}"
        )

    body = ",\n".join("  " + definition for definition in definitions)
    return f"CREATE TABLE IF NOT EXISTS {quote(name)} (\n{body}\n)"


def index_column_sql(column: dict) -> str:
    if column.get("isExpression"):
        expression = column["expression"]
    else:
        # Plain index columns carry their name in "expression".
        expression = quote(column.get("name") or column["expression"])
    return expression + (" ASC" if column.get("asc", True) else " DESC")


def where_clause_sql(where: str, name: str) -> str:
    # PostgreSQL qualifies columns with the table name.  A SQLite partial
    # index may only reference columns of the indexed table, so the redundant
    # qualifier is dropped (e.g. "task"."start_date" -> "start_date").
    return where.replace(f"{quote(name)}.", "")


def index_sql(name: str, index: dict) -> str:
    unique = "UNIQUE " if index.get("isUnique") else ""
    columns = ", ".join(index_column_sql(c) for c in index["columns"])
    sql = (
        f"CREATE {unique}INDEX IF NOT EXISTS {quote(index['name'])} "
        f"ON {quote(name)} ({columns})"
    )
    if index.get("where"):
        sql += " WHERE " + where_clause_sql(index["where"], name)
    return sql


def unique_constraint_sql(name: str, constraint: dict) -> str:
    columns = ", ".join(quote(c) for c in constraint["columns"])
    return (
        f"CREATE UNIQUE INDEX IF NOT EXISTS {quote(constraint['name'])} "
        f"ON {quote(name)} ({columns})"
    )


def build_statements(snapshot: dict) -> list[str]:
    tables = snapshot["tables"]
    statements: list[str] = []

    for key, table in tables.items():
        statements.append(create_table_sql(table_name(key), table))

    for key, table in tables.items():
        name = table_name(key)
        for constraint in table["uniqueConstraints"].values():
            statements.append(unique_constraint_sql(name, constraint))

    for key, table in tables.items():
        name = table_name(key)
        for index in table["indexes"].values():
            statements.append(index_sql(name, index))

    # Index names are database-wide in SQLite.
    index_names = [
        index["name"]
        for table in tables.values()
        for index in table["indexes"].values()
    ] + [
        constraint["name"]
        for table in tables.values()
        for constraint in table["uniqueConstraints"].values()
    ]
    duplicates = sorted({n for n in index_names if index_names.count(n) > 1})
    if duplicates:
        raise SystemExit(f"duplicate index names: {duplicates}")

    return statements


def render(statements: list[str]) -> str:
    header = (
        "-- Generated by tools/gen_sqlite_schema.py from "
        "migrations/files/meta/0080_snapshot.json.\n"
        "-- SQLite schema for the Kaneo API; do not edit by hand."
    )
    return header + "\n\n" + ("\n" + BREAKPOINT + "\n").join(statements) + "\n"


def split_statements(sql: str) -> list[str]:
    return [part.strip() for part in sql.split(BREAKPOINT) if part.strip()]


def normalize_default(value):
    """SQLite's PRAGMA drops the outer parentheses around default expressions."""
    if value is None:
        return None
    value = str(value).strip()
    while value.startswith("(") and value.endswith(")"):
        value = value[1:-1].strip()
    return value


def validate(sql: str, snapshot: dict) -> None:
    errors: list[str] = []
    statements = split_statements(sql)

    connection = sqlite3.connect(":memory:")
    connection.execute("PRAGMA foreign_keys = ON")
    for statement in statements:
        connection.execute(statement)
    # The runner applies the file once, but every statement is guarded with
    # IF NOT EXISTS, so a second application must be a no-op as well.
    for statement in statements:
        connection.execute(statement)

    tables = snapshot["tables"]
    expected_tables = {table_name(key) for key in tables}
    actual_tables = {
        row[0]
        for row in connection.execute(
            "SELECT name FROM sqlite_master "
            "WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
        )
    }
    if actual_tables != expected_tables:
        errors.append(
            "table mismatch: "
            f"missing={sorted(expected_tables - actual_tables)} "
            f"extra={sorted(actual_tables - expected_tables)}"
        )
    if len(actual_tables) != 54:
        errors.append(f"expected 54 user tables, found {len(actual_tables)}")

    column_count = 0
    for key, table in tables.items():
        name = table_name(key)
        info = connection.execute(f"PRAGMA table_info({quote(name)})").fetchall()
        columns = table["columns"].values()

        expected_columns = [c["name"] for c in columns]
        actual_columns = [row[1] for row in info]
        if actual_columns != expected_columns:
            errors.append(f"{name}: column mismatch {actual_columns} != {expected_columns}")
            continue

        column_count += len(info)
        for row, column in zip(info, columns):
            expected_type = sqlite_type(column["type"])
            if row[2].upper() != expected_type:
                errors.append(
                    f"{name}.{column['name']}: type {row[2]!r} != {expected_type!r}"
                )
            if (column.get("notNull") or column["primaryKey"]) and not row[3]:
                errors.append(f"{name}.{column['name']}: expected NOT NULL")
            has_default = column.get("default") is not None
            if has_default != (row[4] is not None):
                errors.append(f"{name}.{column['name']}: default presence mismatch")
            elif has_default and normalize_default(row[4]) != normalize_default(
                sqlite_default(column["default"])
            ):
                errors.append(
                    f"{name}.{column['name']}: default {row[4]!r} != "
                    f"{sqlite_default(column['default'])!r}"
                )

        expected_pk = primary_key_columns(table)
        actual_pk = [row[1] for row in sorted(info, key=lambda r: r[5]) if row[5] > 0]
        if actual_pk != expected_pk:
            errors.append(f"{name}: primary key {actual_pk} != {expected_pk}")

    expected_indexes = {
        index["name"]
        for table in tables.values()
        for index in table["indexes"].values()
    } | {
        constraint["name"]
        for table in tables.values()
        for constraint in table["uniqueConstraints"].values()
    }
    actual_indexes = {
        row[0]
        for row in connection.execute(
            "SELECT name FROM sqlite_master "
            "WHERE type = 'index' AND name NOT LIKE 'sqlite_%'"
        )
    }
    if actual_indexes != expected_indexes:
        errors.append(
            "index mismatch: "
            f"missing={sorted(expected_indexes - actual_indexes)} "
            f"extra={sorted(actual_indexes - expected_indexes)}"
        )

    expected_unique = {
        constraint["name"]
        for table in tables.values()
        for constraint in table["uniqueConstraints"].values()
    } | {
        index["name"]
        for table in tables.values()
        for index in table["indexes"].values()
        if index.get("isUnique")
    }
    unique_indexes: set[str] = set()
    for name in expected_tables:
        for row in connection.execute(f"PRAGMA index_list({quote(name)})"):
            if row[1] in expected_indexes and row[2]:
                unique_indexes.add(row[1])
    if unique_indexes != expected_unique:
        errors.append(
            "unique index mismatch: "
            f"missing={sorted(expected_unique - unique_indexes)} "
            f"extra={sorted(unique_indexes - expected_unique)}"
        )

    expected_fks = sum(len(t["foreignKeys"]) for t in tables.values())
    actual_fks = 0
    for name in expected_tables:
        # Composite foreign keys span several rows sharing one id.
        rows = connection.execute(f"PRAGMA foreign_key_list({quote(name)})").fetchall()
        actual_fks += len({row[0] for row in rows})
    if actual_fks != expected_fks:
        errors.append(f"foreign key count {actual_fks} != {expected_fks}")

    integrity = connection.execute("PRAGMA integrity_check").fetchone()[0]
    if integrity != "ok":
        errors.append(f"integrity_check: {integrity}")

    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        raise SystemExit(1)

    print(f"tables:         {len(actual_tables)}")
    print(f"columns:        {column_count}")
    print(f"indexes:        {len(actual_indexes)} (unique: {len(unique_indexes)})")
    print(f"foreign keys:   {actual_fks}")
    print("validation:     OK (foreign_keys=ON, applied twice)")


def main() -> None:
    snapshot = json.loads(SNAPSHOT_PATH.read_text())
    statements = build_statements(snapshot)
    sql = render(statements)
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_PATH.write_text(sql)
    validate(sql, snapshot)


if __name__ == "__main__":
    main()
