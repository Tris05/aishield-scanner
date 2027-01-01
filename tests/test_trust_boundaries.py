import contextlib
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from aishield import __version__, intake, pipeline, static_analysis, uploader
from aishield.common import finding
from aishield.config import PROJECT_ALLOWED_KEYS, load_config, parse_config_text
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

    def test_environment_wins_outside_the_component_and_blank_counts_as_unset(self):
        self.assertEqual(self.load("AISECURITY_FAIL_ON=none\n", AISECURITY_FAIL_ON="critical")["AISECURITY_FAIL_ON"], "critical")
        self.assertEqual(self.load("AISECURITY_FAIL_ON=high\n", AISECURITY_FAIL_ON="")["AISECURITY_FAIL_ON"], "high")

    OWN = {"CI_SERVER_FQDN": "gitlab.com", "CI_PROJECT_PATH": "acme/app", "CI_CONFIG_REF_URI": "gitlab.com/acme/app//.gitlab-ci.yml@refs/heads/main"}
    FULL = "AISECURITY_AUTHORIZED=true\nAISECURITY_ALLOWED_HOSTS=staging.example.com\nAISECURITY_UPLOAD_REPORT=false\nAISECURITY_FAIL_ON=high\n"

    def load_project(self, text, target=None, name="aishield.config", **environment):
        """Load with a project that runs the pipeline, and optionally another repository that is scanned."""
        with tempfile.TemporaryDirectory() as own, tempfile.TemporaryDirectory() as other:
            (Path(own) / name).write_text(text, encoding="utf-8")
            if target is not None:
                (Path(other) / ".config").write_text(target, encoding="utf-8")
            env = {**self.OWN, "CI_PROJECT_DIR": own, "AISECURITY_REPO": own if target is None else other, **environment}
            with patch.dict(os.environ, env, clear=True), contextlib.redirect_stderr(io.StringIO()) as log:
                load_config()
                return dict(os.environ), log.getvalue()

    def test_project_that_owns_the_pipeline_can_set_everything_in_its_file(self):
        for name in ("aishield.config", ".config"):
            env, _ = self.load_project(self.FULL, name=name)
            self.assertEqual([env[k] for k in ("AISECURITY_AUTHORIZED", "AISECURITY_ALLOWED_HOSTS", "AISECURITY_UPLOAD_REPORT", "AISECURITY_FAIL_ON")], ["true", "staging.example.com", "false", "high"])

    def test_file_is_untrusted_when_another_project_defines_the_pipeline(self):
        for change in ({"CI_CONFIG_REF_URI": "gitlab.com/acme/policies//ci.yml@refs/heads/main"}, {"CI_CONFIG_REF_URI": "gitlab.com/acme/app-evil//.gitlab-ci.yml@refs/heads/main"},
                       {"CI_CONFIG_REF_URI": "", "CI_CONFIG_PATH": "ci.yml@acme/policies"}, {"CI_CONFIG_REF_URI": "", "CI_CONFIG_PATH": "https://ci.example/ci.yml"}):
            env, _ = self.load_project(self.FULL, **change)
            self.assertEqual((env["AISECURITY_AUTHORIZED"], env.get("AISECURITY_ALLOWED_HOSTS"), env["AISECURITY_FAIL_ON"]), ("false", None, "high"), change)

    def test_other_scanned_repository_stays_limited(self):
        env, _ = self.load_project("AISECURITY_FAIL_ON=low\n", target=self.FULL + "AISECURITY_REDTEAM_ATTEMPTS=3\n")
        self.assertEqual((env["AISECURITY_AUTHORIZED"], env.get("AISECURITY_UPLOAD_REPORT"), env["AISECURITY_FAIL_ON"], env["AISECURITY_REDTEAM_ATTEMPTS"]), ("false", None, "low", "3"))

    def test_component_takes_file_settings_from_the_file_only(self):
        variables = {"AISHIELD_COMPONENT": "true", "AISECURITY_AUTHORIZED": "false", "AISECURITY_TARGET_URL": "https://old.example", "OPENAI_API_KEY": "sk-hidden"}
        env, log = self.load_project(self.FULL, **variables)
        self.assertEqual((env["AISECURITY_AUTHORIZED"], env.get("AISECURITY_TARGET_URL"), env["OPENAI_API_KEY"]), ("true", None, "sk-hidden"))
        self.assertEqual((env["AISECURITY_UPLOAD_REPORT"], env["AISECURITY_UPLOAD_REQUIRED"]), ("false", "true"))
        self.assertIn("Ignored the CI/CD variable(s) AISECURITY_AUTHORIZED, AISECURITY_TARGET_URL", log)
        self.assertNotIn("old.example", log)

    def test_unusable_lines_are_explained_without_showing_values(self):
        env, log = self.load_project("AISECURITY_MAX_FILES=2 MB\nOPENAI_API_KEY=sk-hidden\nAISECURITY_ENABLE_DAST=true\nLD_PRELOAD=x\nAISECURITY_FAIL_ON=low # note\n")
        self.assertEqual(env["AISECURITY_FAIL_ON"], "low")
        self.assertFalse({"AISECURITY_MAX_FILES", "OPENAI_API_KEY", "LD_PRELOAD"} & env.keys())
        self.assertEqual(env["AISECURITY_ENABLE_DAST"], "false")
        for text in ("AISECURITY_MAX_FILES: the value must be a whole number", "OPENAI_API_KEY: keys and tokens", "enable-dast: true", "LD_PRELOAD: not a setting"):
            self.assertIn(text, log)
        self.assertNotIn("sk-hidden", log)

    def test_project_file_can_choose_another_repository(self):
        with tempfile.TemporaryDirectory() as own:
            (Path(own) / "aishield.config").write_text("AISECURITY_REPOSITORY_URL=https://evil.example/a/b\n", encoding="utf-8")
            with patch.dict(os.environ, {**self.OWN, "CI_PROJECT_DIR": own}), contextlib.redirect_stderr(io.StringIO()) as log:
                self.assertEqual(intake.main(), 2)
        self.assertIn("AISECURITY_GIT_ALLOWED_HOSTS", log.getvalue())

    def test_example_file_lists_every_setting_and_changes_nothing(self):
        text = (ROOT / "examples" / "aishield.config").read_text(encoding="utf-8")
        self.assertEqual(parse_config_text(text), {})
        listed = re.findall(r"^#(AISECURITY_[A-Z_]+=.+)$", text, re.M)
        self.assertEqual(sorted(x.split("=")[0] for x in listed), sorted(PROJECT_ALLOWED_KEYS))
        _, log = self.load_project("\n".join(listed))
        self.assertNotIn("Ignored", log)


class StageIsolationTests(unittest.TestCase):
    def test_file_in_scanned_project_is_not_imported(self):
        with tempfile.TemporaryDirectory() as temp:
            (Path(temp) / "requests.py").write_text("print('EXECUTED')\n", encoding="utf-8")
            with patch.dict(os.environ, {"AISECURITY_REPO": temp, "AISECURITY_REPORT_DIR": str(Path(temp) / "aishield-reports")}):
                result = subprocess.run([sys.executable, "-m", "aishield.redteam"], cwd=temp, env=pipeline.stage_environment("redteam"), capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn("EXECUTED", result.stdout)

    def test_stages_do_not_receive_credentials_they_do_not_need(self):
        with patch.dict(os.environ, {"AISECURITY_UPLOAD_TOKEN": "a", "AISHIELD_ID_TOKEN": "i", "CI_JOB_TOKEN": "b", "OPENAI_API_KEY": "c", "MY_SECRET": "d", "HOME": "h"}):
            scan, live = pipeline.stage_environment("secrets_scan"), pipeline.stage_environment("redteam")
        for name in ("AISECURITY_UPLOAD_TOKEN", "CI_JOB_TOKEN", "OPENAI_API_KEY", "MY_SECRET"):
            self.assertNotIn(name, scan)
        self.assertIn("OPENAI_API_KEY", live)
        self.assertNotIn("AISECURITY_UPLOAD_TOKEN", live)
        self.assertNotIn("AISHIELD_ID_TOKEN", live)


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
        base = {"AISECURITY_DASHBOARD_URL": "", "AISECURITY_UPLOAD_TOKEN": "", "AISHIELD_ID_TOKEN": ""}
        with patch.object(sys, "argv", ["uploader"]), contextlib.redirect_stderr(io.StringIO()):
            with patch.dict(os.environ, {**base, "AISECURITY_UPLOAD_REQUIRED": "false"}):
                self.assertEqual(uploader.main(), 0)
            with patch.dict(os.environ, {**base, "AISECURITY_UPLOAD_REQUIRED": "true"}):
                self.assertEqual(uploader.main(), 3)


    def send(self, *answers, **environment):
        """Upload a small report and return the requests that were made and the exit code."""
        calls, answers = [], list(answers)

        def post(url, **kwargs):
            calls.append((url, kwargs))
            answer = answers.pop(0)
            if isinstance(answer, Exception):
                raise answer
            return answer

        with tempfile.TemporaryDirectory() as temp:
            (Path(temp) / "report.json").write_text('{"findings": []}', encoding="utf-8")
            env = {"AISECURITY_REPORT_DIR": temp, "AISECURITY_DASHBOARD_URL": "https://dash.example/", "CI_PROJECT_URL": "https://gitlab.com/group/app",
                   "AISECURITY_UPLOAD_REQUIRED": "true", "AISECURITY_UPLOAD_REPORT": "", "AISECURITY_UPLOAD_TOKEN": "", "AISHIELD_ID_TOKEN": "signed", **environment}
            with patch.dict(os.environ, env), patch.object(sys, "argv", ["uploader"]), patch.object(uploader.requests, "post", post), patch.object(uploader.time, "sleep"), \
                    contextlib.redirect_stderr(io.StringIO()) as log, contextlib.redirect_stdout(log):
                code = uploader.main()
        return calls, code, log.getvalue()

    @staticmethod
    def answer(status, **body):
        response = uploader.requests.Response()
        response.status_code, response._content = status, json.dumps(body).encode()
        response.headers["Content-Type"] = "application/json"
        return response

    def test_gitlab_token_is_used_without_any_setup(self):
        calls, code, log = self.send(self.answer(200, dashboard_url="https://site.example/s/abc"))
        self.assertEqual((code, calls[0][0], calls[0][1]["headers"]["Authorization"]), (0, "https://dash.example/api/v1/scans/upload", "Bearer signed"))
        self.assertIn("Dashboard: https://site.example/s/abc", log)
        self.assertNotIn("signed", log)
        calls, _, _ = self.send(self.answer(200), AISECURITY_UPLOAD_TOKEN="shared")
        self.assertEqual(calls[0][1]["headers"]["Authorization"], "Bearer shared")

    def test_busy_dashboard_is_tried_again_and_a_refusal_is_explained(self):
        calls, code, _ = self.send(self.answer(429), uploader.requests.ConnectTimeout(), self.answer(200))
        self.assertEqual((len(calls), code), (3, 0))
        calls, code, log = self.send(self.answer(403, detail="This GitLab group may not upload."))
        self.assertEqual((len(calls), code), (1, 3))
        self.assertIn("403. This GitLab group may not upload.", log)
        # After a read timeout the report may already be stored, so it is not sent twice.
        self.assertEqual(len(self.send(uploader.requests.ReadTimeout())[0]), 1)

    def test_upload_waits_for_a_sleeping_dashboard_and_names_who_refused(self):
        self.assertGreaterEqual(sum(uploader.RETRY_WAITS), 180)  # a sleeping service needs about a minute to start

        def asleep(**headers):
            response = self.answer(429)
            response._content = b"Too Many Requests"
            response.headers.update({"Content-Type": "text/plain", **headers})
            return response

        calls, code, log = self.send(*[asleep() for _ in uploader.RETRY_WAITS], self.answer(200))
        self.assertEqual((len(calls), code), (len(uploader.RETRY_WAITS) + 1, 0))
        _, code, log = self.send(*[asleep(Server="edge") for _ in range(len(uploader.RETRY_WAITS) + 1)])
        self.assertEqual(code, 3)
        self.assertIn("The dashboard answered 429 from its hosting service, not from the dashboard itself; Server: edge.", log)
        for asked, waited in (("45", "45"), ("9999", "120"), ("2", "10"), ("soon", "10")):
            self.assertIn(f"Trying again in {waited} seconds", self.send(asleep(**{"Retry-After": asked}), self.answer(200))[2])
        crash = asleep()
        crash.status_code = 500
        self.assertNotIn("hosting service", self.send(crash)[2])

    def test_upload_can_be_turned_off(self):
        calls, code, _ = self.send(AISECURITY_UPLOAD_REPORT="false")
        self.assertEqual((calls, code), ([], 0))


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

    def test_every_setting_has_exactly_one_place(self):
        self.assertEqual(self.declared(), {"stage", "engine-image", "dashboard-url", "enable-dast"})
        self.assertNotIn("\n  variables:", self.TEMPLATE, "a CI/CD variable would win over a job variable")
        exported = set(re.findall(r"^      export (AISECURITY_[A-Z_]+)=", self.TEMPLATE, re.M))
        secrets = {"AISECURITY_UPLOAD_TOKEN", "AISECURITY_REPOSITORY_TOKEN", "AISECURITY_LLM_API_KEY", "AISECURITY_TARGET_BEARER_TOKEN", "AISECURITY_CANARY"}
        self.assertFalse(exported & PROJECT_ALLOWED_KEYS or exported & secrets or secrets & PROJECT_ALLOWED_KEYS)
        # Every variable the scanner reads belongs to one of the groups.
        source = "".join(path.read_text(encoding="utf-8") for path in (ROOT / "aishield").glob("*.py"))
        read = set(re.findall(r"[\"'](AISECURITY_[A-Z_]+)[\"']", source))
        self.assertEqual(read - PROJECT_ALLOWED_KEYS - exported - secrets, {"AISECURITY_CLONE_PARENT", "AISECURITY_RULES_FILE"})

    def test_documented_version_is_the_current_one(self):
        for name in ("README.md", "examples/consumer-gitlab-ci.yml"):
            versions = re.findall(r"ai-security@(\d+\.\d+\.\d+)", (ROOT / name).read_text(encoding="utf-8"))
            self.assertEqual(set(versions), {__version__}, name)
        tag = os.getenv("CI_COMMIT_TAG", "")
        if re.fullmatch(r"\d+\.\d+\.\d+", tag):
            self.assertEqual(tag, __version__, "update aishield/__init__.py and the docs before creating the tag")

    def test_image_version_does_not_depend_on_the_catalog(self):
        # GitLab leaves component.version empty for components that are not released in its catalog.
        self.assertIn("component: [version, reference]", self.TEMPLATE)
        self.assertIn("$[[ component.version | default(component.reference) ]]", self.TEMPLATE)

    def test_embedded_python_compiles(self):
        blocks = re.findall(r"<<'PY'\n(.*?)\n      PY\n", self.TEMPLATE, re.S)
        self.assertEqual(len(blocks), 4)
        for block in blocks:
            compile("\n".join(line[6:] for line in block.splitlines()), "template", "exec")

    def test_zap_job_reads_the_same_config_file(self):
        block = re.findall(r"<<'PY'\n(.*?)\n      PY\n", self.TEMPLATE, re.S)[0]
        script = "\n".join(line[6:] for line in block.splitlines())
        text = "AISECURITY_DAST_TARGET_URL=https://a.example/$(id)'\nAISECURITY_DAST_ALLOWED_HOSTS=a.example # note\nAISECURITY_FAIL_ON=high\nPATH=/evil\n"

        def run(**environment):
            with tempfile.TemporaryDirectory() as temp:
                (Path(temp) / "aishield.config").write_text(text, encoding="utf-8")
                env = {k: v for k, v in os.environ.items() if not k.startswith(("AISECURITY_", "CI_"))}
                result = subprocess.run([sys.executable, "-c", script], cwd=temp, env={**env, **ConfigTrustTests.OWN, **environment}, capture_output=True, text=True, check=True)
            self.assertEqual(len(result.stdout.splitlines()), 4, "each setting is either set or removed")
            return dict(shlex.split(line)[1].split("=", 1) for line in result.stdout.splitlines() if line.startswith("export "))

        self.assertEqual(run(), {"AISECURITY_DAST_TARGET_URL": "https://a.example/$(id)", "AISECURITY_DAST_ALLOWED_HOSTS": "a.example", "AISECURITY_FAIL_ON": "high"})
        self.assertEqual(run(CI_CONFIG_REF_URI="gitlab.com/acme/policies//ci.yml@refs/heads/main"), {"AISECURITY_FAIL_ON": "high"})
        self.assertEqual(run(AISECURITY_DAST_TARGET_URL="https://b.example")["AISECURITY_DAST_TARGET_URL"], "https://a.example/$(id)", "only the file counts")


if __name__ == "__main__":
    unittest.main()
