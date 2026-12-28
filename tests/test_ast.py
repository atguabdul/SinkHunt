from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from sinkhunt import ast_engine, engine

FIXTURES = Path(__file__).resolve().with_name("fixtures")


class Fallback(unittest.TestCase):
    @patch("sinkhunt.ast_engine._parser", side_effect=ImportError("missing grammar"))
    def test_fallback(self, parser):
        notes = []
        self.assertEqual(ast_engine.scan(FIXTURES, notes), engine.scan(FIXTURES, []))
        self.assertIn("Falling back to regex", notes[0])


class AstReview(unittest.TestCase):
    def setUp(self):
        try:
            ast_engine._parser()
        except ImportError as error:
            self.skipTest(str(error))

    def test_risky(self):
        def ids(scanner):
            return {x["id"] for x in scanner(FIXTURES, []) if x["file"] == "risky.rs"}

        self.assertEqual(ids(ast_engine.scan), ids(engine.scan))
        leads = ast_engine.scan(FIXTURES, [])
        self.assertTrue(any(x["snippet"] == 'unsafe extern "C" {' for x in leads))
        self.assertTrue(any(x["file"] == "safe.rs" and x["id"] == "safety-comment"
                            and x["nearby_ok"] for x in leads))

    def test_text_only(self):
        def lines(scanner):
            return {x["line"] for x in scanner(FIXTURES, []) if x["file"] == "text.rs"}

        self.assertEqual(lines(engine.scan), {2, 3, 4, 6})
        self.assertEqual(lines(ast_engine.scan), set())

    def test_scope(self):
        with TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            (root / "lib.rs").write_text("""
impl App {
    #[verify]
    fn first() {
        cache_dir();





        let s = "\u2603 Command::new(x)"; Command::new(x);
    }
    fn second() { Command::new(y); }
    fn third(signature: bool) { Command::new(z); temp_dir(); }
}
""", encoding="utf8")
            leads = ast_engine.scan(root, [])
        self.assertEqual([(x["nearby_ok"], x["amplified"]) for x in leads],
                         [(True, True), (False, False), (True, True)])
