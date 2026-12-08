"""Comprehensive unittest suite for sqlite-guard-mcp."""

from __future__ import annotations

import io
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

import server


class SQLiteGuardTestCase(unittest.TestCase):
    """Test suite covering read-only enforcement, tools, and MCP JSON-RPC handling."""

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "sample.db"
        self._seed_database(self.db_path)

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    @staticmethod
    def _seed_database(db_path: Path) -> None:
        conn = sqlite3.connect(db_path)
        try:
            conn.executescript(
                """
                CREATE TABLE users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    email TEXT,
                    role TEXT NOT NULL DEFAULT 'member'
                );

                CREATE TABLE events (
                    id INTEGER PRIMARY KEY,
                    user_id INTEGER NOT NULL,
                    payload BLOB
                );

                CREATE TABLE empty_table (
                    id INTEGER PRIMARY KEY,
                    label TEXT
                );

                INSERT INTO users (name, email, role) VALUES
                    ('Alice', 'alice@example.com', 'admin'),
                    ('Bob', NULL, 'member'),
                    ('Charlie', 'charlie@example.com', 'member'),
                    ('Dana', NULL, 'member');
                """
            )
            # Insert 1200 rows into events to test default limit (100) and hard cap (1000).
            conn.executemany(
                "INSERT INTO events (id, user_id, payload) VALUES (?, ?, ?)",
                [(i, (i % 4) + 1, b"\xde\xad" if i == 1 else None) for i in range(1, 1201)],
            )
            conn.commit()
        finally:
            conn.close()

    # ------------------------------------------------------------------
    # 1. OS-level read-only URI enforcement & SQL query validation
    # ------------------------------------------------------------------

    def test_readonly_uri_blocks_writes_at_sqlite_level(self) -> None:
        conn = server._connect_readonly(str(self.db_path))
        try:
            with self.assertRaises(sqlite3.OperationalError):
                conn.execute("INSERT INTO users (name) VALUES ('Eve')")
        finally:
            conn.close()

    def test_missing_database_raises_file_not_found(self) -> None:
        missing = Path(self._tmpdir.name) / "does_not_exist.db"
        with self.assertRaises(FileNotFoundError):
            server.inspect_sqlite_schema(str(missing))

    def test_blocks_forbidden_sql_statements_and_keywords(self) -> None:
        blocked_queries = [
            "DROP TABLE users",
            "DELETE FROM users WHERE id = 1",
            "INSERT INTO users (name) VALUES ('Mallory')",
            "UPDATE users SET role = 'admin'",
            "ALTER TABLE users ADD COLUMN age INTEGER",
            "CREATE TABLE evil (id INTEGER)",
            "REPLACE INTO users (id, name) VALUES (1, 'X')",
            "TRUNCATE TABLE users",
            "ATTACH DATABASE ':memory:' AS aux",
            "DETACH DATABASE main",
            "PRAGMA table_info(users)",
            "VACUUM",
            "SELECT * FROM users WHERE name = 'DROP' OR 1=1; DROP TABLE users",
            "WITH x AS (SELECT 1) DELETE FROM users",
            "SELECT * FROM users; SELECT * FROM events",
            "SELECT 1; DROP TABLE users;",
        ]
        for query in blocked_queries:
            with self.subTest(query=query):
                with self.assertRaises(ValueError):
                    server.query_sqlite_readonly(str(self.db_path), query)

    def test_rejects_empty_query(self) -> None:
        for query in ("", "   ", ";;;"):
            with self.subTest(query=query):
                with self.assertRaises(ValueError):
                    server.validate_readonly_query(query)

    # ------------------------------------------------------------------
    # 2. Schema inspection
    # ------------------------------------------------------------------

    def test_inspect_sqlite_schema_accuracy(self) -> None:
        result = server.inspect_sqlite_schema(str(self.db_path))
        self.assertEqual(result["table_count"], 3)

        tables_by_name = {t["name"]: t for t in result["tables"]}
        self.assertEqual(set(tables_by_name.keys()), {"empty_table", "events", "users"})

        users = tables_by_name["users"]
        self.assertEqual(users["row_count"], 4)
        self.assertEqual(
            users["columns"],
            [
                {"name": "id", "type": "INTEGER", "notnull": False, "pk": True},
                {"name": "name", "type": "TEXT", "notnull": True, "pk": False},
                {"name": "email", "type": "TEXT", "notnull": False, "pk": False},
                {"name": "role", "type": "TEXT", "notnull": True, "pk": False},
            ],
        )

        self.assertEqual(tables_by_name["events"]["row_count"], 1200)
        self.assertEqual(tables_by_name["empty_table"]["row_count"], 0)

    # ------------------------------------------------------------------
    # 3. Safe SELECT execution & automatic LIMIT capping
    # ------------------------------------------------------------------

    def test_query_sqlite_readonly_trailing_semicolon_and_blob(self) -> None:
        result = server.query_sqlite_readonly(
            str(self.db_path),
            "SELECT id, payload FROM events WHERE id = 1;",
        )
        self.assertEqual(result["row_count"], 1)
        self.assertEqual(result["rows"][0]["id"], 1)
        self.assertEqual(result["rows"][0]["payload"], "0xdead")
        self.assertIn("LIMIT 100", result["query"])

    def test_query_sqlite_readonly_default_limit_and_hard_cap(self) -> None:
        default_res = server.query_sqlite_readonly(
            str(self.db_path),
            "SELECT id FROM events",
        )
        self.assertEqual(default_res["row_count"], 100)
        self.assertEqual(default_res["limit"], 100)
        self.assertIn("SELECT * FROM (SELECT id FROM events) LIMIT 100", default_res["query"])

        custom_res = server.query_sqlite_readonly(
            str(self.db_path),
            "SELECT id FROM events",
            limit=15,
        )
        self.assertEqual(custom_res["row_count"], 15)
        self.assertEqual(custom_res["limit"], 15)

        capped_res = server.query_sqlite_readonly(
            str(self.db_path),
            "SELECT id FROM events",
            limit=5000,
        )
        self.assertEqual(capped_res["row_count"], 1000)
        self.assertEqual(capped_res["limit"], 1000)
        self.assertIn("LIMIT 1000", capped_res["query"])

    def test_query_sqlite_readonly_explicit_limit_and_cte_and_explain(self) -> None:
        explicit_res = server.query_sqlite_readonly(
            str(self.db_path),
            "SELECT id FROM events ORDER BY id LIMIT 7",
        )
        self.assertEqual(explicit_res["row_count"], 7)
        self.assertFalse(explicit_res["query"].startswith("SELECT * FROM ("))

        excessive_explicit = server.query_sqlite_readonly(
            str(self.db_path),
            "SELECT id FROM events LIMIT 1500",
        )
        self.assertEqual(excessive_explicit["row_count"], 1000)
        self.assertTrue(excessive_explicit["truncated"])

        cte_res = server.query_sqlite_readonly(
            str(self.db_path),
            "WITH admins AS (SELECT name FROM users WHERE role = 'admin') SELECT name FROM admins",
        )
        self.assertEqual(cte_res["rows"], [{"name": "Alice"}])

        explain_res = server.query_sqlite_readonly(
            str(self.db_path),
            "EXPLAIN QUERY PLAN SELECT * FROM users WHERE id = 1",
        )
        self.assertGreaterEqual(explain_res["row_count"], 1)

    # ------------------------------------------------------------------
    # 4. Table profiling & SQL injection protection
    # ------------------------------------------------------------------

    def test_profile_sqlite_table_metrics(self) -> None:
        profile = server.profile_sqlite_table(str(self.db_path), "users")
        self.assertEqual(profile["table_name"], "users")
        self.assertEqual(profile["row_count"], 4)

        cols = {c["name"]: c for c in profile["columns"]}
        self.assertEqual(cols["email"]["null_count"], 2)
        self.assertEqual(cols["email"]["null_percentage"], 50.0)
        self.assertEqual(cols["email"]["distinct_count"], 2)

        self.assertEqual(cols["role"]["null_count"], 0)
        self.assertEqual(cols["role"]["null_percentage"], 0.0)
        self.assertEqual(cols["role"]["distinct_count"], 2)

    def test_profile_sqlite_empty_table(self) -> None:
        profile = server.profile_sqlite_table(str(self.db_path), "empty_table")
        self.assertEqual(profile["row_count"], 0)
        for col in profile["columns"]:
            self.assertEqual(col["null_count"], 0)
            self.assertEqual(col["null_percentage"], 0.0)
            self.assertEqual(col["distinct_count"], 0)

    def test_profile_sqlite_table_rejects_invalid_and_injected_names(self) -> None:
        bad_names = [
            "nonexistent_table",
            "sqlite_master",
            "users; DROP TABLE users; --",
            "users\" UNION SELECT 1 --",
            "",
        ]
        for bad_name in bad_names:
            with self.subTest(table_name=bad_name):
                with self.assertRaises(ValueError):
                    server.profile_sqlite_table(str(self.db_path), bad_name)

    # ------------------------------------------------------------------
    # 5. End-to-end JSON-RPC 2.0 MCP protocol handling
    # ------------------------------------------------------------------

    def test_jsonrpc_stdio_end_to_end_session(self) -> None:
        messages = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "inspect_sqlite_schema",
                    "arguments": {"db_path": str(self.db_path)},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "query_sqlite_readonly",
                    "arguments": {
                        "db_path": str(self.db_path),
                        "query": "SELECT name FROM users ORDER BY id",
                        "limit": 2,
                    },
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "query_sqlite_readonly",
                    "arguments": {
                        "db_path": str(self.db_path),
                        "query": "DROP TABLE users",
                    },
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "profile_sqlite_table",
                    "arguments": {
                        "db_path": str(self.db_path),
                        "table_name": "users",
                    },
                },
            },
            {"jsonrpc": "2.0", "id": 7, "method": "unknown/method"},
        ]

        stdin_buf = io.StringIO("\n".join(json.dumps(m) for m in messages) + "\n")
        stdout_buf = io.StringIO()

        server.serve_stdio(stdin=stdin_buf, stdout=stdout_buf)

        responses = [
            json.loads(line)
            for line in stdout_buf.getvalue().splitlines()
            if line.strip()
        ]
        # 8 input messages minus 1 notification = 7 responses
        self.assertEqual(len(responses), 7)

        # 1. initialize
        init_res = responses[0]
        self.assertEqual(init_res["id"], 1)
        self.assertEqual(init_res["result"]["protocolVersion"], "2024-11-05")
        self.assertEqual(init_res["result"]["serverInfo"]["name"], "sqlite-guard-mcp")

        # 2. tools/list
        list_res = responses[1]
        self.assertEqual(list_res["id"], 2)
        tool_names = [t["name"] for t in list_res["result"]["tools"]]
        self.assertEqual(
            tool_names,
            [
                "inspect_sqlite_schema",
                "query_sqlite_readonly",
                "profile_sqlite_table",
            ],
        )

        # 3. tools/call -> inspect_sqlite_schema
        inspect_res = responses[2]
        self.assertEqual(inspect_res["id"], 3)
        self.assertFalse(inspect_res["result"]["isError"])
        inspect_payload = json.loads(inspect_res["result"]["content"][0]["text"])
        self.assertEqual(inspect_payload["table_count"], 3)

        # 4. tools/call -> query_sqlite_readonly (valid)
        query_res = responses[3]
        self.assertEqual(query_res["id"], 4)
        self.assertFalse(query_res["result"]["isError"])
        query_payload = json.loads(query_res["result"]["content"][0]["text"])
        self.assertEqual(query_payload["rows"], [{"name": "Alice"}, {"name": "Bob"}])

        # 5. tools/call -> query_sqlite_readonly (blocked)
        blocked_res = responses[4]
        self.assertEqual(blocked_res["id"], 5)
        self.assertTrue(blocked_res["result"]["isError"])
        self.assertIn("Error:", blocked_res["result"]["content"][0]["text"])

        # 6. tools/call -> profile_sqlite_table
        profile_res = responses[5]
        self.assertEqual(profile_res["id"], 6)
        self.assertFalse(profile_res["result"]["isError"])
        profile_payload = json.loads(profile_res["result"]["content"][0]["text"])
        self.assertEqual(profile_payload["table_name"], "users")

        # 7. unknown method -> -32601
        unknown_res = responses[6]
        self.assertEqual(unknown_res["id"], 7)
        self.assertEqual(unknown_res["error"]["code"], -32601)

    def test_jsonrpc_parse_error(self) -> None:
        stdin_buf = io.StringIO("{not valid json}\n")
        stdout_buf = io.StringIO()
        server.serve_stdio(stdin=stdin_buf, stdout=stdout_buf)
        resp = json.loads(stdout_buf.getvalue().strip())
        self.assertEqual(resp["error"]["code"], -32700)


if __name__ == "__main__":
    unittest.main()
