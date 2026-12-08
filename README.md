# sqlite-guard-mcp

A lightweight, **zero-dependency**, strictly read-only SQLite [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) server built entirely with the Python 3.10+ standard library.

`sqlite-guard-mcp` lets AI agents (such as **Claude Code** and **Claude Desktop**) inspect schemas, profile tables, and run bounded `SELECT` queries against local SQLite databases over standard `stdio` JSON-RPC 2.0 transport—without any risk of accidental data mutation or context-window overflow.

---

## Security Architecture

`sqlite-guard-mcp` enforces **defense-in-depth** across three independent layers:

1. **OS-Level Read-Only SQLite URI (`?mode=ro`)**
   - Every connection resolves the database path, verifies the file exists, and opens SQLite strictly with `file:<resolved_path>?mode=ro` (`uri=True`).
   - Even if a write statement were ever attempted against SQLite directly, the engine rejects it at the OS/VFS layer.
2. **Pre-Execution SQL Query Guard**
   - Trailing semicolons are stripped; any internal `;` (stacked / multi-statement queries) is rejected.
   - Only statements beginning with `SELECT`, `WITH`, or `EXPLAIN` are permitted.
   - All DDL, DML, and administrative keywords (`INSERT`, `UPDATE`, `DELETE`, `DROP`, `ALTER`, `CREATE`, `REPLACE`, `TRUNCATE`, `ATTACH`, `DETACH`, `PRAGMA`, `VACUUM`) are blocked via word-boundary regex matching.
   - Table profiling validates `table_name` directly against `sqlite_master` before quoting identifiers, eliminating SQL injection vectors.
3. **Automatic Row Bounding**
   - Queries without an explicit `LIMIT` clause are automatically wrapped as `SELECT * FROM (<query>) LIMIT <limit>` with a default limit of **`100`** and a hard cap of **`1000`**.
   - Result fetching is also hard-capped at `1000` rows even when a caller supplies a larger explicit `LIMIT`, protecting agent context windows.

---

## Tool Reference

| Tool | Parameters | Description |
| :--- | :--- | :--- |
| `inspect_sqlite_schema` | `db_path: str` | Lists all user tables (excluding `sqlite_*` internals), row counts, and column metadata (`name`, `type`, `notnull`, `pk`). |
| `query_sqlite_readonly` | `db_path: str`, `query: str`, `limit: int = 100` | Validates and runs a read-only `SELECT`, `WITH`, or `EXPLAIN` query with automatic row bounding (default `100`, hard cap `1000`). Returns structured JSON rows. |
| `profile_sqlite_table` | `db_path: str`, `table_name: str` | Verifies `table_name` against `sqlite_master` and computes per-column `null_count`, `null_percentage`, and `distinct_count`. |

---

## Configuration

No `pip install` is required—you can point your MCP client directly at `server.py` using Python 3.10+, or install it as a console script (`pip install -e .`) and invoke `sqlite-guard-mcp`.

### Claude Code (`.mcp.json`)

Place `.mcp.json` in your project root:

```json
{
  "mcpServers": {
    "sqlite-guard": {
      "command": "python3",
      "args": ["/absolute/path/to/sqlite-guard-mcp/server.py"]
    }
  }
}
```

### Claude Desktop (`claude_desktop_config.json`)

Add the following entry to your `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "sqlite-guard": {
      "command": "python3",
      "args": ["/absolute/path/to/sqlite-guard-mcp/server.py"]
    }
  }
}
```

> **Windows note:** Replace `"python3"` with `"python"` (or the full path to `python.exe`) and use escaped backslashes or forward slashes in the path to `server.py`.

---

## Running Tests

Run the built-in `unittest` suite (zero external test runners required):

```bash
python3 -m unittest discover -v
```

On Windows:

```powershell
python -m unittest discover -v
```

---

## Roadmap

- Optional allowlist of permitted database directories via environment variable (`SQLITE_GUARD_ALLOWED_DIRS`).
- Query execution timeout guard using SQLite progress handlers (`set_progress_handler`).
- Index and foreign-key metadata in `inspect_sqlite_schema`.
- Optional read-only view inspection alongside user tables.

---

## License

MIT License © 2026 Diego Lorente. See [LICENSE](LICENSE).
