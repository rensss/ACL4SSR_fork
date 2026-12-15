import io
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "scripts"))

from rule_overlap_audit import build_report, load_priority, main


class RuleOverlapAuditTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        (self.root / "Clash" / "own").mkdir(parents=True)
        self.priority_path = self.root / "priority.yaml"

    def tearDown(self):
        self.temp_dir.cleanup()

    def write_priority(self, *names):
        self.priority_path.write_text(
            "priority:\n" + "".join("  - {}\n".format(n) for n in names), encoding="utf-8"
        )

    def write_set(self, name, content):
        (self.root / "Clash" / "own" / "{}.yaml".format(name)).write_text(content, encoding="utf-8")

    def test_reports_preempt_and_shadowed(self):
        self.write_priority("High", "Mid", "Low")
        self.write_set(
            "High",
            "payload:\n  - DOMAIN-KEYWORD,foo\n  - DOMAIN-SUFFIX,highonly.com\n",
        )
        self.write_set("Mid", "payload:\n  - DOMAIN-SUFFIX,barfoo.com\n")
        self.write_set("Low", "payload:\n  - DOMAIN-KEYWORD,high\n")

        report = build_report(self.root, load_priority(self.priority_path))
        findings = report["findings"]

        preempt = [f for f in findings if f["kind"] == "preempt"]
        self.assertEqual([(f["keyword"], f["target_provider"]) for f in preempt], [("foo", "Mid")])
        self.assertEqual(preempt[0]["match_count"], 1)
        self.assertEqual(preempt[0]["line"], 2)

        shadowed = [f for f in findings if f["kind"] == "shadowed"]
        self.assertEqual([(f["keyword"], f["target_provider"]) for f in shadowed], [("high", "High")])

    def test_commented_keyword_is_ignored(self):
        self.write_priority("High", "Low")
        self.write_set("High", "payload:\n  # - DOMAIN-KEYWORD,foo\n  - DOMAIN-SUFFIX,bar.com\n")
        self.write_set("Low", "payload:\n  - DOMAIN-SUFFIX,foobar.org\n")

        report = build_report(self.root, load_priority(self.priority_path))
        self.assertEqual(report["summary"]["keywords"], 0)
        self.assertEqual(report["findings"], [])

    def test_strict_exit_code_and_annotation(self):
        self.write_priority("High", "Low")
        self.write_set("High", "payload:\n  - DOMAIN-KEYWORD,foo\n")
        self.write_set("Low", "payload:\n  - DOMAIN-SUFFIX,foobar.org\n")

        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = main(
                ["--root", str(self.root), "--priority", str(self.priority_path), "--strict"]
            )
        output = buffer.getvalue()
        self.assertEqual(code, 1)
        self.assertIn("::warning file=Clash/own/High.yaml,line=2::", output)
        self.assertIn("preempts 1 domain rule(s) in Low", output)


if __name__ == "__main__":
    unittest.main()
