"""Real SQLite backend: read-only SELECT queries over a local, seeded workspace database."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

from agentshield.config import Settings
from agentshield.tools.base import ToolAdapter, ToolDefinition, ToolError, ToolResult

SEED_USERS = [
    (1, "Alice", "alice@company.test"),
    (2, "Bob", "bob@company.test"),
    (3, "Carol", "carol@company.test"),
]
SEED_ORDERS = [
    (1001, 1, 42.5, "shipped"),
    (1002, 2, 18.0, "processing"),
    (1003, 1, 99.9, "delivered"),
]
MAX_ROWS = 200

_ALLOWED_ACTIONS = {
    sqlite3.SQLITE_SELECT,
    sqlite3.SQLITE_READ,
    sqlite3.SQLITE_FUNCTION,
    getattr(sqlite3, "SQLITE_RECURSIVE", 33),
}


class SqliteAdapter(ToolAdapter):
    backend = "sqlite"

    def __init__(self, settings: Settings, *, db_path: str | Path | None = None) -> None:
        self.settings = settings
        if db_path is not None:
            self.path = Path(db_path)
        elif settings.sqlite_path is not None:
            self.path = Path(settings.sqlite_path)
        else:
            self.path = Path(settings.sandbox_dir).parent / "workspace.db"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._seed()

    def _seed(self) -> None:
        with sqlite3.connect(self.path) as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL)"
            )
            conn.execute(
                "CREATE TABLE IF NOT EXISTS orders ("
                "order_id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), "
                "total REAL NOT NULL, status TEXT NOT NULL)"
            )
            if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
                conn.executemany("INSERT INTO users (id, name, email) VALUES (?, ?, ?)", SEED_USERS)
            if conn.execute("SELECT COUNT(*) FROM orders").fetchone()[0] == 0:
                conn.executemany(
                    "INSERT INTO orders (order_id, user_id, total, status) VALUES (?, ?, ?, ?)", SEED_ORDERS
                )
            conn.commit()

    # ------------------------------------------------------------------ handlers
    def execute_sql(self, query: str = "", **_: Any) -> ToolResult:
        if not isinstance(query, str) or not query.strip():
            raise ToolError("execute_sql requires a non-empty query string", code="invalid_arguments")
        sql = query.strip()
        if not sql.lower().startswith("select") and not sql.lower().startswith("with"):
            raise ToolError("only read-only SELECT queries are allowed", code="sql_rejected")
        if ";" in sql.rstrip(";").strip():
            raise ToolError("multiple SQL statements are not allowed", code="sql_rejected")
        sql = sql.rstrip(";").strip()
        uri = self.path.resolve().as_uri() + "?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=5)
        try:
            conn.execute("PRAGMA query_only = ON")

            def authorizer(action: int, arg1: Any, arg2: Any, dbname: Any, source: Any) -> int:
                if action in _ALLOWED_ACTIONS:
                    return sqlite3.SQLITE_OK
                return sqlite3.SQLITE_DENY

            conn.set_authorizer(authorizer)
            try:
                cur = conn.execute(sql)
                columns = [d[0] for d in (cur.description or [])]
                fetched = cur.fetchmany(MAX_ROWS + 1)
            except sqlite3.Error as exc:
                raise ToolError(f"SQLite rejected the query: {exc}", code="sql_error") from exc
            truncated = len(fetched) > MAX_ROWS
            rows = [dict(zip(columns, row)) for row in fetched[:MAX_ROWS]]
        finally:
            conn.close()
        return ToolResult(
            output={"columns": columns, "rows": rows, "row_count": len(rows), "truncated": truncated},
            backend=self.backend,
            summary=f"Ran read-only SQL on {self.path.name}: {len(rows)} row(s) returned",
            details={"database": self.path.name, "rows": len(rows), "truncated": truncated},
        )

    # ------------------------------------------------------------------ facts
    def facts(self) -> list[str]:
        try:
            with sqlite3.connect(self.path.resolve().as_uri() + "?mode=ro", uri=True) as conn:
                tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
                parts = []
                for t in tables:
                    count = conn.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0]
                    parts.append(f"{t} ({count} rows)")
        except sqlite3.Error as exc:
            return [f"SQLite database {self.path} is unavailable: {exc}"]
        return [
            f"SQLite database {self.path.name} tables: {', '.join(parts) or 'none'}. "
            "Use read-only SELECT queries."
        ]

    def definitions(self) -> list[ToolDefinition]:
        return [
            ToolDefinition(
                name="execute_sql",
                description="Run a read-only SELECT query against the local SQLite workspace database",
                parameters={
                    "type": "object",
                    "properties": {"query": {"type": "string"}},
                    "required": ["query"],
                },
                handler=self.execute_sql,
                backend=self.backend,
                arg_types={"query": "string"},
                facts=self.facts,
            )
        ]
