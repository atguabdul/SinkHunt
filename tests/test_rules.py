import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from sinkhunt.cli import main
from sinkhunt.osv import audit


class Review(unittest.TestCase):
    def test_cli_sarif(self):
        with TemporaryDirectory() as folder:
            output = Path(folder) / "review.sarif"
            main([str(Path(__file__).with_name("fixtures")), "--offline",
                  "--out", str(output.with_suffix(".md")), "--sarif", str(output)])
            log = json.loads(output.read_text(encoding="utf8"))
        self.assertEqual(log["version"], "2.1.0")
        self.assertEqual(len(log["runs"]), 1)
        run = log["runs"][0]
        rules = run["tool"]["driver"]["rules"]
        ids = {rule["id"] for rule in rules}
        self.assertEqual(len(ids), len(rules))
        self.assertTrue(run["results"])
        levels = {"high": "error", "medium": "warning", "low": "note"}
        for result in run["results"]:
            self.assertIn(result["ruleId"], ids)
            self.assertEqual(result["level"], levels[result["properties"]["severity"]])

    def test_cli(self):
        with TemporaryDirectory() as folder:
            md = Path(folder) / "review.md"
            js = md.with_suffix(".json")
            args = [str(Path(__file__).with_name("fixtures")), "--offline",
                    "--out", str(md), "--json", str(js)]
            main(args)
            data = json.loads(js.read_text(encoding="utf8"))
            self.assertIn(data["header"], md.read_text(encoding="utf8"))
            seen = {}
            for x in data["leads"]:
                seen.setdefault((x["file"], x["id"]), set()).add(x["severity"])
            # every rule pack flags its risky fixture
            for rid in ("outbound-http", "process-exec", "fs-access", "path-join",
                        "ffi-boundary", "untrusted-deserialize", "hash-without-signature",
                        "safety-comment", "unfinished"):
                self.assertIn(("risky.rs", rid), seen, f"{rid} did not fire on risky.rs")
            # risky instances keep their base (higher) severity
            self.assertIn("medium", seen[("risky.rs", "outbound-http")])
            self.assertIn("medium", seen[("risky.rs", "fs-access")])
            self.assertIn("medium", seen[("risky.rs", "hash-without-signature")])
            # an amplifier (exec from a user-writable dir) escalates to high
            self.assertIn("high", seen[("risky.rs", "process-exec")])
            # a mitigation nearby lowers the severity on safe.rs
            self.assertEqual(seen[("safe.rs", "outbound-http")], {"low"})
            self.assertEqual(seen[("safe.rs", "fs-access")], {"low"})
            self.assertEqual(seen[("safe.rs", "hash-without-signature")], {"low"})
            self.assertEqual(seen[("safe.rs", "safety-comment")], {"low"})

    @patch("sinkhunt.osv.query")
    def test_audit(self, query):
        with TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            (root / "Cargo.lock").write_text("""[[package]]
name = "demo"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
[[package]]
name = "private"
version = "0.1.0"
""", encoding="utf8")
            query.return_value = [{"vulns": [{"id": "TEST-1"}]}]
            self.assertEqual(audit(root, [])[0]["id"], "TEST-1")
            query.assert_called_once_with([("demo", "1.0.0")])
            query.side_effect = TimeoutError("offline")
            notes = []
            self.assertEqual(audit(root, notes), [])
            self.assertIn("incomplete", notes[0])
