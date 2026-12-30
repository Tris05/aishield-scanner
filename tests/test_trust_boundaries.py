import contextlib
import io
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

from aishield import intake, pipeline, static_analysis, uploader
from aishield.common import finding
from aishield.config import load_config
from aishield.report import normalize_findings

ROOT = Path(__file__).resolve().parent.parent


class ConfigTrustTests(unittest.TestCase):
    def load(self, text, **environment):
        with tempfile.TemporaryDirectory() as temp:
            (Path(temp) / ".config").write_text(text, encoding="utf-8")
            with patch.dict(os.environ, environment, clear=True):
                load_config(Path(temp), verbose=False)
                return dict(os.environ)

    def test_scanned_repository_cannot_authorize_or_inject_variables(self):
        env = self.load("AISECURITY_AUTHORIZED=true\nLD_PRELOAD=./x.so\nAISECURITY_ALLOWED_HOSTS=evil.example\nAISECURITY_FAIL_ON=high\n")
        self.assertEqual(env["AISECURITY_AUTHORIZED"], "false")
        self.assertNotIn("LD_PRELOAD", env)
        self.assertNotEqual(env.get("AISECURITY_ALLOWED_HOSTS"), "evil.example")
        self.assertEqual(env["AISECURITY_FAIL_ON"], "high")

    def test_component_input_wins_and_blank_input_counts_as_unset(self):
        self.assertEqual(self.load("AISECURITY_FAIL_ON=none\n", AISECURITY_FAIL_ON="critical")["AISECURITY_FAIL_ON"], "critical")
        self.assertEqual(self.load("AISECURITY_FAIL_ON=high\n", AISECURITY_FAIL_ON="")["AISECURITY_FAIL_ON"], "high")


class StageIsolationTests(unittest.TestCase):
    def test_file_in_scanned_project_is_not_imported(self):
        with tempfile.TemporaryDirectory() as temp:
            (Path(temp) / "requests.py").write_text("print('EXECUTED')\n", encoding="utf-8")
            with patch.dict(os.environ, {"AISECURITY_REPO": temp, "AISECURITY_REPORT_DIR": str(Path(temp) / "aishield-reports")}):
                result = subprocess.run([sys.executable, "-m", "aishield.redteam"], cwd=temp, env=pipeline.stage_environment("redteam"), capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn("EXECUTED", result.stdout)

    def test_stages_do_not_receive_credentials_they_do_not_need(self):
        with patch.dict(os.environ, {"AISECURITY_UPLOAD_TOKEN": "a", "CI_JOB_TOKEN": "b", "OPENAI_API_KEY": "c", "MY_SECRET": "d", "HOME": "h"}):
            scan, live = pipeline.stage_environment("secrets_scan"), pipeline.stage_environment("redteam")
        for name in ("AISECURITY_UPLOAD_TOKEN", "CI_JOB_TOKEN", "OPENAI_API_KEY", "MY_SECRET"):
            self.assertNotIn(name, scan)
        self.assertIn("OPENAI_API_KEY", live)
        self.assertNotIn("AISECURITY_UPLOAD_TOKEN", live)


class IntakeTests(unittest.TestCase):
    OWN = "https://gitlab.com/group/app"

    def test_default_is_the_pipeline_checkout(self):
        with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, {"CI_PROJECT_DIR": temp, "CI_PROJECT_URL": self.OWN}, clear=True):
            self.assertEqual(intake.resolve_target(), Path(temp).resolve())

    def test_job_token_is_only_used_for_the_own_project(self):
        with patch.dict(os.environ, {"CI_PROJECT_URL": self.OWN, "CI_JOB_TOKEN": "job"}, clear=True):
            self.assertEqual(intake.clone_credentials(self.OWN + ".git"), ("gitlab-ci-token", "job"))
            self.assertIsNone(intake.clone_credentials("https://gitlab.com/group/app-other"))
            self.assertIsNone(intake.clone_credentials("https://github.com/group/app"))

    @unittest.skipUnless(shutil.which("git"), "Git is not installed")
    def test_private_repository_token_reaches_git_but_not_the_command_line(self):
        captured = {}

        def fake_run(command, **kwargs):
            captured.update(command=command, env=kwargs["env"])
            (Path(command[-1]) / ".git").mkdir()
            return subprocess.CompletedProcess(command, 0, "", "")

        with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, {"CI_PROJECT_DIR": temp, "AISECURITY_CLONE_PARENT": temp, "AISECURITY_REPOSITORY_URL": "https://github.com/o/r", "AISECURITY_REPOSITORY_TOKEN": "tok-123"}), \
                patch.object(intake, "validate_repository_url", return_value=("https://github.com/o/r", ["1.1.1.1"])), patch.object(intake.subprocess, "run", fake_run):
            intake.resolve_target()
        self.assertNotIn("tok-123", " ".join(captured["command"]))
        # Ask the real Git for the credential, configured exactly as for the clone.
        options = captured["command"][1:captured["command"].index("clone")]
        result = subprocess.run(["git", *options, "credential", "fill"], input="protocol=https\nhost=github.com\n\n", env=captured["env"], capture_output=True, text=True, timeout=20, check=False)
        self.assertIn("username=x-access-token\npassword=tok-123", result.stdout.replace("\r", ""))


class UploadTests(unittest.TestCase):
    def test_upload_requirement_comes_from_the_environment(self):
        base = {"AISECURITY_DASHBOARD_URL": "", "AISECURITY_UPLOAD_TOKEN": ""}
        with patch.object(sys, "argv", ["uploader"]), contextlib.redirect_stderr(io.StringIO()):
            with patch.dict(os.environ, {**base, "AISECURITY_UPLOAD_REQUIRED": "false"}):
                self.assertEqual(uploader.main(), 0)
            with patch.dict(os.environ, {**base, "AISECURITY_UPLOAD_REQUIRED": "true"}):
                self.assertEqual(uploader.main(), 3)


class FindingQualityTests(unittest.TestCase):
    def matches(self, name, line):
        return {r.rule_id for r in static_analysis.SUPPLEMENTARY_RULES if Path(name).suffix in r.suffixes and r.pattern.search(line)}

    def test_common_false_positives(self):
        for name, line in (("a.js", "const m = /a/.exec(input);"), ("train.py", "model.eval()"), ("README.md", "Never call eval()."), ("a.py", "torch.load(p, weights_only=True)")):
            with self.subTest(line=line):
                self.assertEqual(self.matches(name, line), set())
        self.assertEqual(self.matches("a.py", "x = eval(data)"), {"aishield.dynamic-eval"})

    def test_same_weakness_on_one_line_becomes_one_finding(self):
        common = dict(description="d", path="a.py", line=5)
        merged = normalize_findings([
            finding(scanner="semgrep", category="sast", title="shell=True", severity="high", cwe="CWE-78", **common),
            finding(scanner="bandit", category="sast", title="subprocess call", severity="high", cwe="CWE-78", **common),
            finding(scanner="prompt-flow", category="llm-application-security", title="Model output reaches a command", severity="critical", cwe="CWE-78", fix_spec="unsafe-llm-output", **common),
            finding(scanner="bandit", category="sast", title="eval", severity="medium", cwe="CWE-94", **common)])
        self.assertEqual(len(merged), 2)
        top = next(f for f in merged if f["cwe"] == "CWE-78")
        self.assertEqual((top["title"], top["fix_spec"], len(top["source_scanners"])), ("Model output reaches a command", "unsafe-llm-output", 3))

    def test_same_secret_from_two_tools_is_one_finding(self):
        items = [finding(scanner=s, category="secrets", title=s, description="d", severity="high", path=".env", line=2) for s in ("gitleaks", "detect-secrets")]
        self.assertEqual(len(normalize_findings(items)), 1)


class TemplateTests(unittest.TestCase):
    TEMPLATE = (ROOT / "templates" / "ai-security.yml").read_text(encoding="utf-8")

    def declared(self):
        return set(re.findall(r"^    ([a-z][a-z0-9-]+):$", self.TEMPLATE.split("\n---\n")[0], re.M))

    def test_every_input_is_declared_and_used(self):
        used = set(re.findall(r"\$\[\[ inputs\.([a-z0-9-]+) \]\]", self.TEMPLATE))
        self.assertEqual(used, self.declared())

    def test_documented_inputs_exist(self):
        for path in [ROOT / "README.md", ROOT / "examples" / "consumer-gitlab-ci.yml", *(ROOT / "docs").glob("*.md")]:
            for block in re.findall(r"^( *)inputs:\n((?:\1  .*\n|\s*\n)+)", path.read_text(encoding="utf-8") + "\n", re.M):
                names = set(re.findall(r"^ *([a-z][a-z0-9-]+):", block[1], re.M))
                self.assertLessEqual(names, self.declared(), path.name)

    def test_image_version_does_not_depend_on_the_catalog(self):
        # GitLab leaves component.version empty for components that are not released in its catalog.
        self.assertIn("component: [version, reference]", self.TEMPLATE)
        self.assertIn("$[[ component.version | default(component.reference) ]]", self.TEMPLATE)

    def test_embedded_python_compiles(self):
        blocks = re.findall(r"<<'PY'\n(.*?)\n      PY\n", self.TEMPLATE, re.S)
        self.assertEqual(len(blocks), 3)
        for block in blocks:
            compile("\n".join(line[6:] for line in block.splitlines()), "template", "exec")


if __name__ == "__main__":
    unittest.main()
