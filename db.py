"""
db.py - Simple SQLite database helper for Trust Box.

Uses only Python's built-in sqlite3 module so there are no extra installs needed.
Every query uses ? placeholders (parameterized queries) to prevent SQL injection.
"""

import os
import sqlite3

# Project folder paths
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DB_PATH = os.path.join(BASE_DIR, "instance", "trust_box.db")
SCHEMA_PATH = os.path.join(BASE_DIR, "schema.sql")


def get_db_path():
    """Return the database file path (can be overridden by TRUST_BOX_DB env var)."""
    return os.environ.get("TRUST_BOX_DB", DEFAULT_DB_PATH)


def get_connection(db_path=None):
    """Open a connection to SQLite with Row access (dict-like) and foreign keys ON."""
    path = db_path or get_db_path()

    # Make sure the parent folder (like instance/) exists before creating the file
    parent_dir = os.path.dirname(os.path.abspath(path))
    if parent_dir:
        os.makedirs(parent_dir, exist_ok=True)

    conn = sqlite3.connect(path)
    # sqlite3.Row lets us read columns by name: row["email"] instead of row[2]
    conn.row_factory = sqlite3.Row
    # SQLite disables foreign key checks by default, so turn them on every connection
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db(db_path=None):
    """Create all tables from schema.sql if they do not exist yet."""
    with open(SCHEMA_PATH, "r", encoding="utf-8") as schema_file:
        schema_sql = schema_file.read()

    conn = get_connection(db_path)
    try:
        conn.executescript(schema_sql)
        conn.commit()
    finally:
        conn.close()


def query_all(sql, params=(), db_path=None):
    """Run a SELECT query and return a list of rows."""
    conn = get_connection(db_path)
    try:
        cursor = conn.execute(sql, params)
        return cursor.fetchall()
    finally:
        conn.close()


def query_one(sql, params=(), db_path=None):
    """Run a SELECT query and return the first row (or None)."""
    conn = get_connection(db_path)
    try:
        cursor = conn.execute(sql, params)
        return cursor.fetchone()
    finally:
        conn.close()


def execute_sql(sql, params=(), db_path=None):
    """Run an INSERT, UPDATE, or DELETE query and return the new row ID."""
    conn = get_connection(db_path)
    try:
        cursor = conn.execute(sql, params)
        conn.commit()
        return cursor.lastrowid
    finally:
        conn.close()


def list_tables(db_path=None):
    """Return all user table names in the database (useful for checks/tests)."""
    rows = query_all(
        """
        SELECT name
        FROM sqlite_master
        WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
        ORDER BY name
        """,
        db_path=db_path,
    )
    return [row["name"] for row in rows]


if __name__ == "__main__":
    init_db()
    target = get_db_path()
    print(f"Database initialized at: {target}")
    print("Tables created:", ", ".join(list_tables(target)))
