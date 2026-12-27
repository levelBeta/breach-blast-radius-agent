import unittest
from blast import summary
from blast.engine import analyse
from blast.model import build
from blast.report import render
from .test_core import docs

class Report(unittest.TestCase):
    def test_figures_escaping_and_no_scripts(self):
        d = docs()
        d["fixes"]["items"][0]["description"] = "<script>alert(1)</script>"
        m = build(d)
        r = analyse(m, "ACC-A")
        page = render(m, r, summary.summarise(summary.facts(m, r)), "TEMPLATE")
        self.assertIn("210 personal records reachable", page)
        self.assertIn("no longer reachable", page)
        self.assertIn("&lt;script&gt;", page)
        for bad in ("<script", "http://", "https://"):
            self.assertNotIn(bad, page)

    def test_field_names_rejected(self):
        d = docs()
        m = build(d)
        data = summary.facts(m, analyse(m, "ACC-A"))
        out = {"summary": "The weaknesses_found list needs attention.",
               "actions": [{"fix_id": a["fix_id"], "text": "Do it."} for a in data["actions"]]}
        self.assertEqual(summary.problems(out, data), ["internal field names in the text"])
