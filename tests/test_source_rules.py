"""Scans the files in tests/samples with the real Semgrep and Bandit, and compares the result with the marks in them."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from aishield.common import finding
from aishield.report import FAMILY, load_findings, normalize_findings

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "tests" / "samples"
PACKS = ROOT / "rules" / "packs"
SERIOUS = {"critical", "high", "medium"}
# Flaws that our own rules must find without the general packs.
OWN = {"aishield.python.path-traversal": "CWE-22", "aishield.python.ssrf": "CWE-918", "aishield.python.open-redirect": "CWE-601",
       "aishield.js.sql-injection": "CWE-89", "aishield.js.react-unsafe-html": "CWE-79"}


def family(cwe):
    return FAMILY.get(cwe, cwe)


def expected():
    """(file, line, weakness) of every planted flaw."""
    return {(file.name, number, family(mark[1])) for file in SAMPLES.iterdir() if file.is_file()
            for number, line in enumerate(file.read_text(encoding="utf-8").splitlines(), 1) if (mark := re.search(r"expect: (CWE-\d+)", line))}


@unittest.skipUnless(shutil.which("semgrep") and shutil.which("bandit"), "needs the scanner's requirements")
class SampleTests(unittest.TestCase):
    def scan(self, rules):
        with tempfile.TemporaryDirectory() as temp:
            source, reports = Path(temp, "source"), Path(temp, "reports")
            shutil.copytree(SAMPLES, source, ignore=shutil.ignore_patterns("__pycache__"))  # Semgrep skips folders named tests
            reports.mkdir()
            env = {"AISECURITY_REPO": str(source), "AISECURITY_REPORT_DIR": str(reports), "AISECURITY_RULES_FILE": str(rules), "PYTHONUTF8": "1"}
            for stage in ("inventory", "static_analysis"):
                subprocess.run([sys.executable, "-m", f"aishield.{stage}"], cwd=ROOT, env={**os.environ, **env}, check=True, capture_output=True, timeout=300)
            tools = json.loads((reports / "static-analysis.json").read_text(encoding="utf-8"))["metadata"]["tools"]
            self.assertEqual(tools["semgrep"]["exit_code"], 0)
            with patch.dict(os.environ, env):
                return load_findings()[0]

    def test_our_own_rules_cover_the_gaps_of_the_packs(self):
        with tempfile.TemporaryDirectory() as temp:
            rules = Path(shutil.copy(ROOT / "rules" / "ai-security.yml", temp))
            found = self.scan(rules)
        self.assertTrue(any(f["title"] == "General code rules are missing" for f in found))
        found = {(f["path"], f["line"], f["rule_id"]) for f in found if f["rule_id"] in OWN}
        wanted = {(path, line, rule) for path, line, cwe in expected() for rule, own in OWN.items() if family(own) == cwe
                  and (".js." in rule) == path.endswith((".js", ".ts", ".tsx"))}
        # Plain innerHTML and res.send() belong to the packs.
        wanted -= {x for x in wanted if x[2] == "aishield.js.react-unsafe-html" and x[0] != "View.tsx" or x[:2] == ("View.tsx", 15)}
        self.assertEqual(found, wanted)

    @unittest.skipUnless(PACKS.is_dir(), "run: python rules/build_packs.py rules/packs")
    def test_every_planted_flaw_is_found_once_and_safe_code_stays_clean(self):
        found = [(f["path"], f["line"], family(f["cwe"])) for f in self.scan(ROOT / "rules" / "ai-security.yml") if f["severity"] in SERIOUS]
        self.assertEqual(sorted(found), sorted(expected()))


class MergeTests(unittest.TestCase):
    def item(self, line, cwe="CWE-89", end=None, scanner="semgrep", rule="r", severity="medium", path="a.py"):
        return finding(scanner=scanner, category="sast", title=f"{scanner} {rule} {line}", description="d", severity=severity, cwe=cwe, path=path, line=line, end_line=end, rule_id=rule)

    def test_related_numbers_on_one_line_are_one_finding(self):
        merged = normalize_findings([self.item(5, "CWE-73"), self.item(5, "CWE-22", rule="aishield.python.path-traversal"), self.item(5, "CWE-23", scanner="bandit", severity="high")])
        self.assertEqual([(f["line"], f["severity"], f["source_scanners"]) for f in merged], [(5, "high", ["bandit", "semgrep"])])

    def test_our_own_rule_describes_a_tie(self):
        for items in ([self.item(5, "CWE-73"), self.item(5, "CWE-22", rule="aishield.x")], [self.item(5, "CWE-22", rule="aishield.x"), self.item(5, "CWE-73")]):
            self.assertEqual([(f["rule_id"], f["cwe"]) for f in normalize_findings(items)], [("aishield.x", "CWE-22")])

    def test_a_wide_finding_joins_a_line_inside_it_but_two_flaws_stay_two(self):
        merged = normalize_findings([self.item(10, end=40), self.item(20), self.item(35)])
        self.assertEqual(sorted(f["line"] for f in merged), [20, 35])

    def test_different_problems_stay_separate(self):
        items = [self.item(5), self.item(5, "CWE-918"), self.item(6), self.item(5, path="b.py"), self.item(5, "")]
        self.assertEqual(len(normalize_findings(items)), 5)


if __name__ == "__main__":
    unittest.main()
