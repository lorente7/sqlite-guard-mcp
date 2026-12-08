"""sqlite-guard-mcp: Zero-dependency, strictly read-only SQLite MCP server.

Implements the Model Context Protocol (MCP) over line-delimited stdio JSON-RPC 2.0
using only the Python 3.10+ standard library. Enforces defense-in-depth read-only
access via OS-level SQLite URI mode (?mode=ro), SQL query validation, table-name
verification against sqlite_master, and automatic row bounding.
"""

from __future__ import annotations

import json
import re
import sqlite3
import sys
from pathlib import Path
from typing import Any, TextIO

SERVER_NAME = "sqlite-guard-mcp"
SERVER_VERSION = "0.1.2"
PROTOCOL_VERSION = "2024-11-05"

DEFAULT_LIMIT = 100
MAX_LIMIT = 1000

ALLOWED_START_RE = re.compile(r"^(SELECT|WITH|EXPLAIN)\b", re.IGNORECASE)
EXPLAIN_START_RE = re.compile(r"^EXPLAIN\b", re.IGNORECASE)
HAS_LIMIT_RE = re.compile(r"\bLIMIT\b", re.IGNORECASE)
FORBIDDEN_KEYWORDS_RE = re.compile(
    r"\b("
    r"INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|"
    r"TRUNCATE|ATTACH|DETACH|PRAGMA|VACUUM"
    r")\b",
    re.IGNORECASE,
)

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "inspect_sqlite_schema",
        "description": (
            "Inspect the schema of a local SQLite database in strictly read-only mode. "
            "Returns all user tables, row counts, and column metadata "
            "(name, type, notnull, pk)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "db_path": {
                    "type": "string",
                    "description": "Path to the local SQLite database file.",
                }
            },
            "required": ["db_path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "query_sqlite_readonly",
        "description": (
            "Execute a validated, strictly read-only SQL query (SELECT, WITH, or EXPLAIN) "
            "against a local SQLite database. Automatically bounds results with a LIMIT "
            "clause (default 100, hard cap 1000)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "db_path": {
                    "type": "string",
                    "description": "Path to the local SQLite database file.",
                },
                "query": {
                    "type": "string",
                    "description": "Read-only SQL query starting with SELECT, WITH, or EXPLAIN.",
                },
                "limit": {
                    "type": "integer",
                    "description": (
                        "Maximum number of rows to return (default 100, hard cap 1000)."
                    ),
                    "default": DEFAULT_LIMIT,
                    "minimum": 1,
                    "maximum": MAX_LIMIT,
                },
            },
            "required": ["db_path", "query"],
            "additionalProperties": False,
        },
    },
    {
        "name": "profile_sqlite_table",
        "description": (
            "Profile a specific user table in a local SQLite database in read-only mode. "
            "Validates the table name against sqlite_master and computes per-column "
            "null count, null percentage, and distinct count."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "db_path": {
                    "type": "string",
                    "description": "Path to the local SQLite database file.",
                },
                "table_name": {
                    "type": "string",
                    "description": "Exact name of the user table to profile.",
                },
            },
            "required": ["db_path", "table_name"],
            "additionalProperties": False,
        },
    },
]


def _quote_identifier(identifier: str) -> str:
    """Safely quote a SQLite identifier using double quotes."""
    return '"' + identifier.replace('"', '""') + '"'


def _serialize_value(value: Any) -> Any:
    """Convert SQLite column values into JSON-serializable primitives."""
    if isinstance(value, bytes):
        return f"0x{value.hex()}"
    return value


def _connect_readonly(db_path: str) -> sqlite3.Connection:
    """Open a SQLite database strictly in read-only URI mode."""
    if not isinstance(db_path, str) or not db_path.strip():
        raise ValueError("db_path must be a non-empty string.")

    resolved = Path(db_path).expanduser().resolve()
    if not resolved.is_file():
        raise FileNotFoundError(f"SQLite database file not found: {resolved}")

    uri = f"{resolved.as_uri()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def validate_readonly_query(query: str) -> str:
    """Validate that a SQL query is a single, strictly read-only statement.

    Strips trailing semicolons, rejects multi-statement queries, ensures the
    statement starts with SELECT, WITH, or EXPLAIN, and blocks DDL/DML/admin
    keywords via word-boundary matching.
    """
    if not isinstance(query, str) or not query.strip():
        raise ValueError("Query must be a non-empty string.")

    cleaned = re.sub(r";+\s*$", "", query.strip()).strip()
    if not cleaned:
        raise ValueError("Query must not be empty.")

    if ";" in cleaned:
        raise ValueError("Multi-statement SQL queries are not allowed.")

    if not ALLOWED_START_RE.match(cleaned):
        raise ValueError(
            "Only read-only queries starting with SELECT, WITH, or EXPLAIN are allowed."
        )

    forbidden_match = FORBIDDEN_KEYWORDS_RE.search(cleaned)
    if forbidden_match:
        keyword = forbidden_match.group(1).upper()
        raise ValueError(f"Forbidden SQL keyword detected: {keyword}")

    return cleaned


def _normalize_limit(limit: int | None) -> int:
    """Validate and cap the row limit to [1, MAX_LIMIT]."""
    if limit is None:
        return DEFAULT_LIMIT
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise ValueError("limit must be an integer.")
    if limit < 1:
        raise ValueError("limit must be at least 1.")
    return min(limit, MAX_LIMIT)


def inspect_sqlite_schema(db_path: str) -> dict[str, Any]:
    """List all user tables, row counts, and column metadata."""
    conn = _connect_readonly(db_path)
    try:
        cursor = conn.cursor()
        table_rows = cursor.execute(
            "SELECT name FROM sqlite_master "
            "WHERE type = 'table' AND name NOT LIKE 'sqlite_%' "
            "ORDER BY name"
        ).fetchall()

        tables: list[dict[str, Any]] = []
        for row in table_rows:
            table_name: str = row["name"]
            quoted_table = _quote_identifier(table_name)

            count_row = cursor.execute(
                f"SELECT COUNT(*) AS cnt FROM {quoted_table}"
            ).fetchone()
            row_count = int(count_row["cnt"]) if count_row is not None else 0

            col_rows = cursor.execute(f"PRAGMA table_info({quoted_table})").fetchall()
            columns = [
                {
                    "name": col["name"],
                    "type": col["type"],
                    "notnull": bool(col["notnull"]),
                    "pk": bool(col["pk"]),
                }
                for col in col_rows
            ]

            tables.append(
                {
                    "name": table_name,
                    "row_count": row_count,
                    "columns": columns,
                }
            )

        return {
            "db_path": str(Path(db_path).expanduser().resolve()),
            "table_count": len(tables),
            "tables": tables,
        }
    finally:
        conn.close()


def query_sqlite_readonly(
    db_path: str,
    query: str,
    limit: int = DEFAULT_LIMIT,
) -> dict[str, Any]:
    """Run a validated, row-bounded read-only SQL query and return rows as JSON data."""
    cleaned_query = validate_readonly_query(query)
    effective_limit = _normalize_limit(limit)

    is_explain = bool(EXPLAIN_START_RE.match(cleaned_query))
    has_explicit_limit = bool(HAS_LIMIT_RE.search(cleaned_query))

    if not is_explain and not has_explicit_limit:
        executed_query = f"SELECT * FROM ({cleaned_query}) LIMIT {effective_limit}"
    else:
        executed_query = cleaned_query

    conn = _connect_readonly(db_path)
    try:
        cursor = conn.execute(executed_query)
        columns = [desc[0] for desc in (cursor.description or [])]

        # Fetch one extra row beyond the effective cap to detect truncation even
        # when the caller supplied an explicit LIMIT larger than MAX_LIMIT.
        fetch_cap = effective_limit if not has_explicit_limit else MAX_LIMIT
        fetched = cursor.fetchmany(fetch_cap + 1)
        truncated = len(fetched) > fetch_cap
        if truncated:
            fetched = fetched[:fetch_cap]

        rows = [
            {col: _serialize_value(row[idx]) for idx, col in enumerate(columns)}
            for row in fetched
        ]

        return {
            "query": executed_query,
            "columns": columns,
            "row_count": len(rows),
            "limit": fetch_cap,
            "truncated": truncated,
            "rows": rows,
        }
    finally:
        conn.close()


def profile_sqlite_table(db_path: str, table_name: str) -> dict[str, Any]:
    """Validate table_name against sqlite_master and profile each column."""
    if not isinstance(table_name, str) or not table_name.strip():
        raise ValueError("table_name must be a non-empty string.")

    conn = _connect_readonly(db_path)
    try:
        cursor = conn.cursor()
        match = cursor.execute(
            "SELECT name FROM sqlite_master "
            "WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name = ?",
            (table_name,),
        ).fetchone()
        if match is None:
            raise ValueError(f"Table does not exist: {table_name}")

        verified_name: str = match["name"]
        quoted_table = _quote_identifier(verified_name)

        count_row = cursor.execute(
            f"SELECT COUNT(*) AS cnt FROM {quoted_table}"
        ).fetchone()
        row_count = int(count_row["cnt"]) if count_row is not None else 0

        col_rows = cursor.execute(f"PRAGMA table_info({quoted_table})").fetchall()
        column_profiles: list[dict[str, Any]] = []

        for col in col_rows:
            col_name: str = col["name"]
            quoted_col = _quote_identifier(col_name)
            stats = cursor.execute(
                f"SELECT "
                f"COUNT(*) - COUNT({quoted_col}) AS null_count, "
                f"COUNT(DISTINCT {quoted_col}) AS distinct_count "
                f"FROM {quoted_table}"
            ).fetchone()

            null_count = int(stats["null_count"]) if stats is not None else 0
            distinct_count = int(stats["distinct_count"]) if stats is not None else 0
            null_percentage = (
                round((null_count / row_count) * 100.0, 2) if row_count > 0 else 0.0
            )

            column_profiles.append(
                {
                    "name": col_name,
                    "type": col["type"],
                    "null_count": null_count,
                    "null_percentage": null_percentage,
                    "distinct_count": distinct_count,
                }
            )

        return {
            "db_path": str(Path(db_path).expanduser().resolve()),
            "table_name": verified_name,
            "row_count": row_count,
            "columns": column_profiles,
        }
    finally:
        conn.close()


def _jsonrpc_result(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(
    req_id: Any,
    code: int,
    message: str,
    data: Any = None,
) -> dict[str, Any]:
    error: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": error}


def _dispatch_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(arguments, dict):
        raise ValueError("Tool arguments must be a JSON object.")

    if name == "inspect_sqlite_schema":
        if "db_path" not in arguments:
            raise ValueError("Missing required argument: db_path")
        return inspect_sqlite_schema(db_path=arguments["db_path"])

    if name == "query_sqlite_readonly":
        if "db_path" not in arguments:
            raise ValueError("Missing required argument: db_path")
        if "query" not in arguments:
            raise ValueError("Missing required argument: query")
        return query_sqlite_readonly(
            db_path=arguments["db_path"],
            query=arguments["query"],
            limit=arguments.get("limit", DEFAULT_LIMIT),
        )

    if name == "profile_sqlite_table":
        if "db_path" not in arguments:
            raise ValueError("Missing required argument: db_path")
        if "table_name" not in arguments:
            raise ValueError("Missing required argument: table_name")
        return profile_sqlite_table(
            db_path=arguments["db_path"],
            table_name=arguments["table_name"],
        )

    raise KeyError(f"Unknown tool: {name}")


def handle_request(request: dict[str, Any]) -> dict[str, Any] | None:
    """Process a single JSON-RPC 2.0 request and return a response or None."""
    if not isinstance(request, dict):
        return _jsonrpc_error(None, -32600, "Invalid Request: expected a JSON object.")

    req_id = request.get("id")
    method = request.get("method")
    params = request.get("params") or {}

    if not isinstance(method, str):
        return _jsonrpc_error(req_id, -32600, "Invalid Request: missing method.")

    # Notifications do not receive responses per JSON-RPC 2.0 / MCP spec.
    if method == "notifications/initialized" or (
        method.startswith("notifications/") and "id" not in request
    ):
        return None

    if method == "initialize":
        return _jsonrpc_result(
            req_id,
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {
                    "name": SERVER_NAME,
                    "version": SERVER_VERSION,
                },
            },
        )

    if method == "ping":
        return _jsonrpc_result(req_id, {})

    if method == "tools/list":
        return _jsonrpc_result(req_id, {"tools": TOOL_DEFINITIONS})

    if method == "tools/call":
        if not isinstance(params, dict):
            return _jsonrpc_error(req_id, -32602, "Invalid params: expected object.")

        tool_name = params.get("name")
        tool_args = params.get("arguments", {})

        if not isinstance(tool_name, str) or not tool_name:
            return _jsonrpc_error(req_id, -32602, "Invalid params: missing tool name.")

        try:
            payload = _dispatch_tool(tool_name, tool_args)
        except KeyError as exc:
            return _jsonrpc_error(req_id, -32602, str(exc))
        except (ValueError, FileNotFoundError, sqlite3.Error) as exc:
            return _jsonrpc_result(
                req_id,
                {
                    "content": [{"type": "text", "text": f"Error: {exc}"}],
                    "isError": True,
                },
            )

        return _jsonrpc_result(
            req_id,
            {
                "content": [
                    {
                        "type": "text",
                        "text": json.dumps(payload, indent=2, ensure_ascii=False),
                    }
                ],
                "isError": False,
            },
        )

    # Ignore unknown notifications; return Method not found for requests with an id.
    if "id" not in request:
        return None
    return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")


def serve_stdio(
    stdin: TextIO = sys.stdin,
    stdout: TextIO = sys.stdout,
) -> None:
    """Run the line-delimited JSON-RPC 2.0 stdio transport loop."""
    for raw_line in stdin:
        line = raw_line.strip()
        if not line:
            continue

        try:
            request = json.loads(line)
        except json.JSONDecodeError as exc:
            response: dict[str, Any] | None = _jsonrpc_error(
                None,
                -32700,
                f"Parse error: {exc.msg}",
            )
        else:
            response = handle_request(request)

        if response is not None:
            stdout.write(json.dumps(response, ensure_ascii=False) + "\n")
            stdout.flush()


def main() -> None:
    """CLI entry point for sqlite-guard-mcp."""
    serve_stdio()


if __name__ == "__main__":
    main()
