import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from sinkhunt.cli import main
from sinkhunt.osv import audit, details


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

    @patch("sinkhunt.osv.build_opener")
    def test_details(self, build_opener):
        fetch = build_opener.return_value.open
        response = fetch.return_value
        response.__enter__.return_value.read.return_value = b'{"id":"TEST-2"}'
        fetch.side_effect = [TimeoutError(), response]
        self.assertEqual(details(["TEST-1", "TEST-1", "TEST-2"]), {"TEST-2": {"id": "TEST-2"}})
        self.assertEqual(fetch.call_count, 2)
        fetch.assert_called_with("https://api.osv.dev/v1/vulns/TEST-2", timeout=8)

    @patch("sinkhunt.osv.details")
    @patch("sinkhunt.osv.query")
    def test_audit(self, query, fetch):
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
            query.return_value = [{"vulns": [{"id": "TEST-1"}, {"id": "TEST-2"}, {"id": "TEST-3"}]}]
            fetch.return_value = {
                "TEST-1": {"database_specific": {"informational": "unmaintained"},
                           "summary": "No longer maintained"},
                "TEST-2": {"severity": [{"type": "CVSS_V3",
                                         "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]},
            }
            notes = []
            leads = audit(root, notes)
            self.assertEqual([(lead["id"], lead["severity"]) for lead in leads],
                             [("TEST-1", "low"), ("TEST-2", "high"), ("TEST-3", "medium")])
            self.assertEqual(leads[0]["title"], "No longer maintained")
            self.assertEqual(leads[0]["why"], "TEST-1: No longer maintained")
            self.assertEqual(leads[0]["snippet"], "demo 1.0.0")
            self.assertFalse(leads[0]["amplified"])
            self.assertEqual(leads[1]["title"], "TEST-2")
            self.assertIn("TEST-3", notes[0])
            query.assert_called_once_with([("demo", "1.0.0")])
            query.side_effect = TimeoutError("offline")
            notes = []
            self.assertEqual(audit(root, notes), [])
            self.assertIn("incomplete", notes[0])
