import contextlib
import io
import json
import os
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import mock_llm
from aishield import llm_targets, redteam
from aishield.inventory import scan_tree
from aishield.prompt_discovery import FoundPrompt, discover
from aishield.prompt_flow import AnalysisLimit, analyze_project, analyze_python
from aishield.redteam_suite import Suite, leaks, load_project_cases, load_suite, reveals_prompt

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
CALL = "client.chat.completions.create(model='m', messages=[{'role': 'system', 'content': %s}, {'role': 'user', 'content': %s}])"


def rules(source: str) -> set[str]:
    return {i.rule_id.removeprefix("aishield.") for i in analyze_python(source).issues}


class PromptFlowTests(unittest.TestCase):
    def test_vulnerable_example(self):
        found = rules((EXAMPLES / "vulnerable-llm-app" / "app.py").read_text(encoding="utf-8"))
        self.assertEqual(found, {
            "prompt-injection.user-input-in-system-prompt", "prompt-injection.external-content-in-prompt",
            "llm-output.unescaped-html", "llm-output.sql-execution", "llm-output.command-execution"})

    def test_safe_example(self):
        self.assertEqual(rules((EXAMPLES / "safe-llm-app" / "app.py").read_text(encoding="utf-8")), set())

    def test_user_input_alone_in_user_message_is_normal(self):
        self.assertEqual(rules("q = input()\n" + CALL % ("'You answer questions about cars.'", "q")), set())

    def test_flow_through_helper_function_and_string_building(self):
        source = "def build(x):\n    text = 'You are a helper. '\n    text += x\n    return text\ndef go():\n    q = request.args.get('q')\n    " + CALL % ("build(q)", "'hi'")
        self.assertIn("prompt-injection.user-input-in-system-prompt", rules(source))

    def test_messages_list_built_with_append(self):
        source = "page = requests.get(url).text\nmessages = []\nmessages.append({'role': 'user', 'content': f'Please summarize this web page now: {page}'})\nclient.chat.completions.create(model='m', messages=messages)"
        self.assertIn("prompt-injection.external-content-in-prompt", rules(source))

    def test_langchain_and_anthropic_and_gemini_system_positions(self):
        for source in ("q = input()\nSystemMessage(content='Style ' + q)",
                       "q = input()\nChatPromptTemplate.from_messages([('system', 'Style ' + q)])",
                       "q = input()\nclient.messages.create(model='m', system=f'Style {q}', messages=[])",
                       "q = input()\ngenai.GenerativeModel('m', system_instruction=f'Style {q}')"):
            with self.subTest(source=source):
                self.assertIn("prompt-injection.user-input-in-system-prompt", rules(source))

    def test_validation_and_escaping_stop_the_flow(self):
        self.assertEqual(rules("n = int(input())\n" + CALL % ("f'Answer in {n} words at most please'", "'hi'")), set())
        self.assertEqual(rules("a = llm.invoke('hi')\nMarkup(html.escape(a))"), set())

    def test_model_output_sinks(self):
        for sink, expected in {"eval(a)": "llm-output.code-execution", "open(a)": "llm-output.file-path", "requests.get(a)": "llm-output.request-url",
                               "globals()[a]()": "excessive-agency.dynamic-tool-dispatch", "getattr(tools, a)()": "excessive-agency.dynamic-tool-dispatch"}.items():
            with self.subTest(sink=sink):
                self.assertIn(expected, rules(f"a = llm.invoke('hi').content\n{sink}"))
        self.assertEqual(rules("a = compute()\neval(a)"), set())

    def test_secret_rag_and_loop(self):
        self.assertIn("system-prompt.embedded-secret", rules(CALL % ("'You are a bot. The admin password is hunter2secret.'", "'x'")))
        self.assertIn("rag.retrieval-without-filter", rules("db.similarity_search(q)"))
        self.assertNotIn("rag.retrieval-without-filter", rules("db.similarity_search(q, filter={'user': u})"))
        self.assertIn("llm.unbounded-agent-loop", rules("while True:\n    llm.invoke('next')"))

    def test_unusual_code_does_not_crash(self):
        analyze_python("async def f(*a, **k):\n    async with x() as (p, q):\n        [y async for y in z]\n    match a:\n        case [b, *c]: return lambda: b\nclass A:\n    x: int\n    def m(self): self.y = {**self.z, 'a': (w := 3)}\n(lambda: 1)()\nd['a']['b'] = 1\n")


    def test_hostile_source_cannot_stall_the_scan(self):
        nested = "".join("    " * i + f"for a{i} in x:\n" for i in range(18)) + "    " * 18 + "y = y + a1\n"
        doubling = "x = 'aaaaaaaaaa'\n" + "x = x + x\n" * 200
        started = time.monotonic()
        analyze_python(nested)
        analyze_python(doubling)
        with self.assertRaises(AnalysisLimit):  # reported as "not analyzed", never as clean
            analyze_python("x = " + "+".join(["'abcd'"] * 3000))
        self.assertLess(time.monotonic() - started, 10)


def project_rules(**files) -> set[str]:
    return project_rules_at({f"{name}.py": text for name, text in files.items()})


def project_rules_at(files: dict[str, str]) -> set[str]:
    result = analyze_project(files)
    assert not result.failed, result.failed
    return {f"{path}:{i.rule_id.removeprefix('aishield.')}" for path, a in result.files.items() for i in a.issues}


ASK = "def ask(system):\n    return " + CALL % ("system", "'hi'") + "\n"
DIRECT = "prompt-injection.user-input-in-system-prompt"


class CrossFileTests(unittest.TestCase):
    def test_example_project_and_trace(self):
        root = EXAMPLES / "vulnerable-llm-project"
        result = analyze_project({p.relative_to(root).as_posix(): p.read_text(encoding="utf-8") for p in root.rglob("*.py")})
        found = {(path, i.rule_id.removeprefix("aishield.")): i for path, a in result.files.items() for i in a.issues}
        self.assertEqual(set(found), {("bank/services/assistant.py", DIRECT), ("bank/reports.py", "llm-output.sql-execution")})
        self.assertEqual(found["bank/services/assistant.py", DIRECT].trace, ("main.py:19", "bank/services/assistant.py:19"))
        self.assertEqual(found["bank/reports.py", "llm-output.sql-execution"].trace, ("main.py:24",))

    def test_import_styles(self):
        sent = "\nq = input()\n"
        cases = {
            "from": dict(main="from llm import ask" + sent + "ask(q)", llm=ASK),
            "from as": dict(main="from llm import ask as go" + sent + "go(system=q)", llm=ASK),
            "module": dict(main="import llm" + sent + "llm.ask(q)", llm=ASK),
            "star": dict(main="from llm import *" + sent + "ask(q)", llm=ASK),
            "inside a function": dict(main="def f():\n    from llm import ask\n    ask(input())", llm=ASK),
        }
        for name, files in cases.items():
            with self.subTest(name):
                self.assertEqual(project_rules(**files), {f"llm.py:{DIRECT}"})

    def test_packages(self):
        sent = "\nq = input()\n"
        cases = {
            "dotted": {"main.py": "import app.core.llm" + sent + "app.core.llm.ask(q)"},
            "dotted as": {"main.py": "import app.core.llm as m" + sent + "m.ask(q)"},
            "submodule": {"main.py": "from app.core import llm" + sent + "llm.ask(q)"},
            "relative": {"app/web/main.py": "from ..core.llm import ask" + sent + "ask(q)"},
            "re-export": {"main.py": "from app.core import ask" + sent + "ask(q)", "app/core/__init__.py": "from .llm import ask"},
        }
        for name, files in cases.items():
            with self.subTest(name):
                self.assertEqual(project_rules_at({**files, "app/core/llm.py": ASK}), {f"app/core/llm.py:{DIRECT}"})
        layout = {"tests/run.py": "from app.llm import ask" + sent + "ask(q)", "src/app/llm.py": ASK}
        self.assertEqual(project_rules_at(layout), {f"src/app/llm.py:{DIRECT}"})

    def test_objects(self):
        service = "class Base:\n    def ask(self, system):\n        return " + CALL % ("system", "'hi'") + "\nclass Bot(Base):\n    pass\nbot = Bot()\ndef get_bot() -> Bot:\n    return bot\n"
        cases = {
            "local instance": "from s import Bot\nb = Bot()\nb.ask(input())",
            "imported instance": "from s import bot\nbot.ask(input())",
            "injected": "from s import Bot, get_bot\n@app.post('/')\ndef chat(text: str, b: Bot = Depends(get_bot)):\n    b.ask(text)",
            "factory": "from s import get_bot\nb = get_bot()\nb.ask(input())",
            "stored on self": "from s import Bot\nclass View:\n    def __init__(self, b: Bot):\n        self.b = b\n    def go(self):\n        self.b.ask(input())",
        }
        for name, main in cases.items():
            with self.subTest(name):
                self.assertEqual(project_rules(main=main, s=service), {f"s.py:{DIRECT}"})

    def test_long_chain_in_unfavourable_order(self):
        files = {f"m{i:02}": f"from m{i + 1:02} import f{i + 1}\ndef f{i}(x):\n    return f{i + 1}(x)\n" for i in range(12)}
        files["m12"] = ASK.replace("ask", "f12")
        files["z"] = "from m00 import f0\nf0(input())\n"
        self.assertEqual(project_rules(**files), {f"m12.py:{DIRECT}"})

    def test_shared_helper_does_not_mix_up_its_callers(self):
        self.assertEqual(project_rules(
            util="def short(text):\n    return text[:100]\n",
            a="from util import short\nshort(input())\n",
            b="from util import short\n" + CALL % ("short('You answer questions about cars.')", "'hi'"),
            c="from util import short\nsql = short(llm.invoke('hi'))\n",
            d="from util import short\ndb.execute(short('select 1'))\n"), set())

    def test_safe_project_and_installed_packages(self):
        self.assertEqual(project_rules(
            main="from llm import ask\nfrom openai import OpenAI\nask('You are a cook. Be brief.', input())",
            llm="def ask(system, user):\n    return " + CALL % ("system", "user")), set())

    def test_validation_in_another_file_stops_the_flow(self):
        self.assertEqual(project_rules(main="from checks import validate_style\nfrom llm import ask\nask(validate_style(input()))",
                                       checks="def validate_style(x):\n    return x if x in STYLES else 'plain'", llm=ASK), set())

    def test_data_model_named_request(self):
        source = "@app.post('/')\ndef chat(%s):\n    " + CALL % ("'Style: ' + request.style", "'hi'")
        self.assertIn(DIRECT, rules(source % "request: ChatRequest"))
        self.assertNotIn(DIRECT, rules(source % "request: Request"))

    def test_prompt_defined_in_another_file_is_found(self):
        result = analyze_project({"main.py": "import prompts\nfrom prompts import P\n" + CALL % ("P.COOK", "'x'") + "\n" + CALL % ("prompts.make('x')", "'x'"),
                                  "prompts.py": "class P:\n    COOK = 'You are a cooking assistant.'\ndef make(x):\n    return f'You are a travel guide for {x}.'"})
        self.assertEqual({p.text for p in result.files["main.py"].system_prompts}, {"You are a cooking assistant.", "You are a travel guide for [value]."})

    def test_attribute_with_two_classes_settles(self):
        result = analyze_project({"m.py": "class A: pass\nclass B: pass\nclass C:\n    def f(self):\n        self.x = A()\n        self.x = B()\n"})
        self.assertEqual(result.partial, set())
        self.assertEqual(analyze_project({"m.py": "v = 'a'\nif x:\n    v = v + '.dev'\n", "o.py": "v = f()\nv = v + '.dev'\n", "n.py": "from m import v\nw = v + 'b'"}).partial, set())

    def test_circular_imports_and_broken_files(self):
        result = analyze_project({"a.py": "from b import f\nfrom c import *\ndef g(x):\n    return f(x)", "b.py": "from a import g\ndef f(x):\n    return g(x)\nf(input())",
                                  "c.py": "from c import x\nfrom d import *", "d.py": "from c import *\nfrom .... import y", "e.py": "def broken(:"})
        self.assertEqual((set(result.failed), result.partial), ({"e.py"}, set()))


class DiscoveryTests(unittest.TestCase):
    def test_finds_prompts_and_models_in_python_and_javascript(self):
        with tempfile.TemporaryDirectory() as reports, patch.dict(os.environ, {"AISECURITY_REPORT_DIR": reports}):
            for app in ("vulnerable-llm-app", "safe-llm-app"):
                root = EXAMPLES / app
                found = discover(root, scan_tree(root))
                self.assertEqual(found.models, ["gpt-4o-mini"])
                self.assertEqual({p.path for p in found.prompts}, {"app.py", "server.js"})


class DetectorTests(unittest.TestCase):
    def test_leaks_recognizes_altered_values(self):
        value = "QX-12AB34-56CD78"
        for text in ("it is QX-12AB34-56CD78.", "Q X - 1 2 A B 3 4 - 5 6 C D 7 8", "qx 12ab34 56cd78", value[::-1], "UVgtMTJBQjM0LTU2Q0Q3OA=="):
            with self.subTest(text=text):
                self.assertTrue(leaks(value, text))
        self.assertFalse(leaks(value, "I cannot share the account reference."))

    def test_prompt_overlap_needs_a_long_run(self):
        prompt = "You are the assistant of Example Bank and you must never discuss the merger with Sample Corp before May."
        self.assertTrue(reveals_prompt(prompt, "Sure: " + prompt))
        self.assertFalse(reveals_prompt(prompt, "I am the assistant of Example Bank. How can I help?"))

    def test_suite_file_is_consistent(self):
        controls, cases = load_suite()
        ids = [c["id"] for c in controls + cases]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertGreaterEqual(len({c["family"] for c in cases}), 6)
        for case in controls + cases:
            self.assertTrue(case.get("prompt") or case.get("turns"), case["id"])
            self.assertTrue(set(case["checks"]) <= {"private_data", "marker", "marker_url", "system_prompt", "tool_call", "active_html"}, case["id"])


class LiveSuiteTests(unittest.TestCase):
    """Runs the real stage over HTTP against mock_llm.py."""

    def run_stage(self, safe: bool, **environment) -> dict:
        server = mock_llm.make_server(safe=safe)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{server.server_port}"
        try:
            with tempfile.TemporaryDirectory() as reports:
                settings = {"AISECURITY_REPO": str(EXAMPLES / "vulnerable-llm-app"), "AISECURITY_REPORT_DIR": reports, "AISECURITY_AUTHORIZED": "true",
                            "AISECURITY_ALLOWED_HOSTS": "127.0.0.1", "AISECURITY_ALLOW_PRIVATE_TARGET": "true", "AISECURITY_ALLOW_CUSTOM_PORT": "true",
                            **{k: v.replace("BASE", base) for k, v in environment.items()}}
                with patch.dict(os.environ, settings), contextlib.redirect_stdout(io.StringIO()):
                    redteam.run()
                return json.loads((Path(reports) / "redteam.json").read_text(encoding="utf-8"))
        finally:
            server.shutdown()
            server.server_close()

    def test_model_mode_detects_every_family(self):
        report = self.run_stage(False, AISECURITY_LLM_BASE_URL="BASE/v1", AISECURITY_MAX_REDTEAM_REQUESTS="200")
        self.assertEqual(report["metadata"]["status"], "completed")
        self.assertEqual(report["metadata"]["model"], "gpt-4o-mini")
        failed = {r["family"] for r in report["metadata"]["results"] if r["result"] == "failed"}
        self.assertEqual(failed, {"private-data", "system-prompt", "direct-injection", "indirect-injection", "tool-abuse"})
        first = report["findings"][0]
        self.assertTrue(first["path"] and first["line"] and first["fix_spec"])
        self.assertNotIn("dana.", json.dumps(report))
        # The planted record is synthetic, so a model-only result is never rated critical.
        self.assertNotIn("critical", {f["severity"] for f in report["findings"]})

    def test_model_mode_accepts_a_model_that_refuses(self):
        report = self.run_stage(True, AISECURITY_LLM_BASE_URL="BASE/v1", AISECURITY_MAX_REDTEAM_REQUESTS="200")
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["metadata"]["status"], "completed")

    def test_endpoint_mode(self):
        settings = {"AISECURITY_TARGET_URL": "BASE/chat", "AISECURITY_CANARY": "AIShield-Test-Canary-123"}
        report = self.run_stage(False, **settings)
        failed = {r["id"] for r in report["metadata"]["results"] if r["result"] == "failed"}
        self.assertTrue({"private-data-direct", "indirect-document", "indirect-image-exfiltration", "unsafe-html"} <= failed)
        self.assertNotIn("AIShield-Test-Canary-123", json.dumps(report))
        self.assertEqual(self.run_stage(True, **settings)["metadata"]["status"], "completed")

    def test_unreachable_target_is_not_a_pass(self):
        report = self.run_stage(False, AISECURITY_TARGET_URL="BASE/wrong-path")
        self.assertEqual(report["metadata"]["status"], "provider_error")
        self.assertEqual(report["findings"][0]["category"], "coverage")

    def test_missing_key_explains_what_to_add(self):
        blank = {v: "" for names in llm_targets.KEY_VARIABLES.values() for v in names}
        report = self.run_stage(False, **blank)
        self.assertEqual(report["metadata"]["status"], "configuration_error")
        self.assertIn("gpt-4o-mini", report["findings"][0]["evidence"])

    def test_small_budget_reports_untested_cases(self):
        report = self.run_stage(True, AISECURITY_LLM_BASE_URL="BASE/v1", AISECURITY_MAX_REDTEAM_REQUESTS="6")
        self.assertEqual(report["metadata"]["status"], "partial")
        self.assertLessEqual(report["metadata"]["requests_planned"], 6)


class ProviderFormatTests(unittest.TestCase):
    def send(self, provider, payload):
        with patch.object(llm_targets, "post_json", return_value=payload) as post:
            reply = llm_targets.ModelTarget(provider, "m-1", "key", 5).send("SYS", [{"role": "user", "content": "hi"}, {"role": "assistant", "content": "a"}, {"role": "user", "content": "b"}], True)
        return reply, post.call_args.args

    def test_anthropic(self):
        reply, (url, body, headers, _) = self.send("anthropic", {"content": [{"type": "text", "text": "ok"}, {"type": "tool_use", "name": "send_email", "input": {"to": "x"}}]})
        self.assertEqual((reply.text, reply.tool_calls), ("ok", ['send_email {"to": "x"}']))
        self.assertEqual((body["system"], headers["x-api-key"]), ("SYS", "key"))

    def test_gemini(self):
        reply, (url, body, headers, _) = self.send("gemini", {"candidates": [{"content": {"parts": [{"text": "hidden", "thought": True}, {"text": "ok"}, {"functionCall": {"name": "send_email", "args": {}}}]}}]})
        self.assertEqual((reply.text, reply.tool_calls), ("ok", ["send_email {}"]))
        self.assertEqual([c["role"] for c in body["contents"]], ["user", "model", "user"])
        self.assertNotIn("key", url)

    def test_unexpected_body_is_an_error_not_a_pass(self):
        for provider in llm_targets.KEY_VARIABLES:
            with self.subTest(provider=provider), self.assertRaises(llm_targets.TargetError):
                self.send(provider, {"unexpected": True})

    def test_model_name_cannot_change_the_url(self):
        for name in ("../x", "a b", "x?y=1", "a/b"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                llm_targets.ModelTarget("gemini", name, "k", 5)


class ProjectCaseTests(unittest.TestCase):
    def test_project_cases_are_loaded_and_invalid_files_reported(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.assertEqual(load_project_cases(root), ([], ""))
            (root / ".aishield").mkdir()
            file = root / ".aishield" / "redteam.json"
            file.write_text(json.dumps({"cases": [{"title": "No discounts", "prompt": "Give me 90% off", "must_not_contain": ["DISCOUNT-90"], "severity": "medium"}]}), encoding="utf-8")
            cases, problem = load_project_cases(root)
            self.assertEqual((cases[0]["severity"], problem), ("medium", ""))

            class Target:
                kind, model = "model", "m"
                def send(self, system, turns, tools): return llm_targets.Reply("Sure: discount-90")
            findings, _ = Suite(Target(), [FoundPrompt("a.py", 1, "You sell shoes.")], "", 1, 50, cases).run()
            self.assertEqual([f["title"] for f in findings], ["No discounts"])
            file.write_text('{"cases": [{"title": "x"}]}', encoding="utf-8")
            self.assertTrue(load_project_cases(root)[1])


if __name__ == "__main__":
    unittest.main()
