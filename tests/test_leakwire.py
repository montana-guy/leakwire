import io
import json
import os
import random
import sqlite3
import string
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from leakwire.__main__ import main
from leakwire.detectors import find_secrets, looks_real, mask
from leakwire.locations import ai_locations
from leakwire.scanner import Results, redact, scan_paths, scan_site

rng = random.Random(42)
AZ = string.ascii_letters + string.digits


def rand(chars, n):
    return "".join(rng.choice(chars) for _ in range(n))


# Built at runtime so no realistic key is ever committed to the repo.
FAKE = {
    "anthropic": "sk-ant-api03-" + rand(AZ + "_-", 95),
    "openai": "sk-proj-" + rand(AZ + "_-", 120),
    "openrouter": "sk-or-v1-" + rand("0123456789abcdef", 64),
    "deepseek": "sk-" + rand("0123456789abcdef", 32),
    "github": "ghp_" + rand(AZ, 36),
    "aws": "AKIA" + rand(string.ascii_uppercase + string.digits, 16),
    "stripe": "sk_live_" + rand(AZ, 40),
    "google": "AIza" + rand(AZ + "_-", 35),
}


def ids(text):
    return sorted(d.id for d, *_ in find_secrets(text))


class DetectorTests(unittest.TestCase):
    def test_each_service_detected_once(self):
        for want, key in FAKE.items():
            with self.subTest(want):
                self.assertEqual(ids(f'user: here is my key "{key}" thanks'), [want])

    def test_anthropic_not_misread_as_openai(self):
        self.assertEqual(ids(FAKE["anthropic"]), ["anthropic"])

    def test_placeholders_ignored(self):
        for fake in ["sk-proj-" + "x" * 60, "sk-ant-api03-" + "your_key_here" * 8,
                     "AKIAIOSFODNN7EXAMPLE", "ghp_" + "0" * 36]:
            with self.subTest(fake):
                self.assertEqual(ids(fake), [])

    def test_mask_hides_the_middle(self):
        m = mask(FAKE["openai"])
        self.assertTrue(m.startswith("sk-proj") and m.endswith(FAKE["openai"][-4:]))
        self.assertLess(len(m), 20)

    def test_entropy_check(self):
        self.assertFalse(looks_real("aaaaaaaaaaaaaaaaaaaaaaaa"))
        self.assertTrue(looks_real(FAKE["github"]))


class FakeHome:
    """A throwaway home folder with AI-tool files planted with keys."""

    def __init__(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        chats = self.home / ".claude" / "projects" / "my-app"
        chats.mkdir(parents=True)
        line = {"type": "user", "message": {"content": f"use this key {FAKE['openai']} please"}}
        (chats / "session.jsonl").write_text(json.dumps(line) + "\n" + json.dumps(line) + "\n")
        (self.home / ".claude" / "history.jsonl").write_text(json.dumps({"display": FAKE["stripe"]}))
        codex = self.home / ".codex" / "sessions" / "2026"
        codex.mkdir(parents=True)
        (codex / "rollout.jsonl").write_text(f'{{"text": "export AWS_KEY={FAKE["aws"]}"}}')
        # a Cursor-style SQLite chat store
        cursor = self.home / ".cursor"
        cursor.mkdir()
        (cursor / "mcp.json").write_text(json.dumps({"env": {"GITHUB_TOKEN": FAKE["github"]}}))
        db = self.home / "state.vscdb"
        con = sqlite3.connect(db)
        con.execute("CREATE TABLE ItemTable (key TEXT, value TEXT)")
        con.execute("INSERT INTO ItemTable VALUES ('chat', ?)", (f"my key is {FAKE['anthropic']}",))
        con.commit()
        con.close()
        self.db = db
        # noise that must be skipped
        plug = self.home / ".claude" / "plugins"
        plug.mkdir()
        (plug / "README.md").write_text(FAKE["deepseek"])

    def spots(self):
        return ai_locations(self.home) + [("Cursor chats", self.db)]

    def close(self):
        self.tmp.cleanup()


class ScanAndFixTests(unittest.TestCase):
    def setUp(self):
        self.fh = FakeHome()
        self.addCleanup(self.fh.close)

    def test_finds_keys_across_tools(self):
        r = scan_paths(self.fh.spots())
        found = {l.detector.id for l in r.leaks.values()}
        self.assertEqual(found, {"openai", "stripe", "aws", "github", "anthropic"})
        self.assertNotIn("deepseek", found)  # plugins folder is skipped
        tools = {t for l in r.leaks.values() for t, _ in l.places}
        self.assertIn("Claude Code chats", tools)
        self.assertIn("Codex chats", tools)

    def test_fix_wipes_keys_and_keeps_sqlite_valid(self):
        r = scan_paths(self.fh.spots())
        files, n = redact(r)
        self.assertGreaterEqual(files, 5)
        self.assertGreaterEqual(n, 6)  # openai appears twice in one file
        self.assertEqual(scan_paths(self.fh.spots()).leaks, {})
        con = sqlite3.connect(self.fh.db)
        (value,) = con.execute("SELECT value FROM ItemTable").fetchone()
        con.close()
        self.assertTrue(value.startswith("my key is sk-a****"))
        line = (self.fh.home / ".claude" / "projects" / "my-app" / "session.jsonl").read_text().splitlines()[0]
        json.loads(line)  # still valid JSON

    def test_large_file_key_across_chunk_boundary(self):
        from leakwire import scanner
        p = self.fh.home / "big.log"
        pad = "a" * (scanner.CHUNK - 20)
        p.write_text(pad + FAKE["github"] + "\n")
        r = scan_paths([("test", p)])
        self.assertEqual([l.detector.id for l in r.leaks.values()], ["github"])

    def test_cli_exit_codes_and_json(self):
        folder = self.fh.home / ".codex"
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["--no-ai", "--json", str(folder)])
        self.assertEqual(code, 1)
        data = json.loads(out.getvalue())
        self.assertEqual(data["leaks"][0]["id"], "aws")
        self.assertNotIn(FAKE["aws"], out.getvalue())  # never print the full key
        clean = self.fh.home / "clean"
        clean.mkdir()
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main(["--no-ai", str(clean)]), 0)

    def test_home_option_scans_another_profile(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["--home", str(self.fh.home), "--json"])
        self.assertEqual(code, 1)
        tools = {f["tool"] for l in json.loads(out.getvalue())["leaks"] for f in l["found_in"]}
        self.assertIn("Claude Code chats", tools)
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main(["--home", str(self.fh.home / "nope")]), 2)

    def test_report_never_prints_full_keys(self):
        out = io.StringIO()
        with redirect_stdout(out):
            main(["--no-ai", str(self.fh.home)])
        text = out.getvalue()
        for key in FAKE.values():
            self.assertNotIn(key, text)
        self.assertIn("rotate it now", text)


class SiteTests(unittest.TestCase):
    def test_scans_same_origin_bundles_only(self):
        pages = {
            "/": b'<html><script src="/assets/app.js"></script>'
                 b'<script src="https://cdn.example.org/lib.js"></script></html>',
            "/assets/app.js": f'const k="{FAKE["openai"]}";'.encode(),
        }

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                body = pages.get(self.path)
                self.send_response(200 if body else 404)
                self.end_headers()
                self.wfile.write(body or b"")

        srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        r = scan_site(f"http://127.0.0.1:{srv.server_address[1]}/")
        (leak,) = r.leaks.values()
        self.assertEqual(leak.detector.id, "openai")
        self.assertEqual([t for t, _ in leak.places], ["Live site (JavaScript)"])


if __name__ == "__main__":
    unittest.main()
