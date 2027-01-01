from __future__ import annotations
import json, os, re, shutil, subprocess, tempfile
from pathlib import Path
from typing import NamedTuple
from .common import finding, get_inventory, repo_root, reports_dir, write_stage
from .inventory import scan_tree

TIMEOUT = int(os.getenv("AISECURITY_TOOL_TIMEOUT", "900"))


PY = frozenset({".py", ".ipynb"})
JS = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"})


class Rule(NamedTuple):
    rule_id: str
    pattern: re.Pattern[str]
    title: str
    severity: str
    confidence: str
    cwe: str
    suffixes: frozenset[str]
    recommendation: str


# (?<![\w.]) keeps method calls such as model.eval() in PyTorch or regex.exec() in JavaScript out.
SUPPLEMENTARY_RULES = (
    Rule("aishield.tls-verify-disabled", re.compile(r"\bverify\s*=\s*False\b"), "TLS certificate verification disabled", "high", "medium", "CWE-295", PY,
         "Avoid disabling TLS certificate verification; configure a trusted CA bundle instead."),
    Rule("aishield.js-tls-verify-disabled", re.compile(r"\brejectUnauthorized\s*:\s*false\b"), "TLS certificate verification disabled", "high", "medium", "CWE-295", JS,
         "Keep rejectUnauthorized enabled and configure a trusted CA instead."),
    Rule("aishield.subprocess-shell", re.compile(r"\bsubprocess\.(?:run|Popen|call|check_call|check_output)\s*\([^\n]{0,400}\bshell\s*=\s*True"), "Shell execution enabled in subprocess call", "high", "medium", "CWE-78", PY,
         "Prefer argument arrays with shell=False and validate any user-controlled arguments."),
    Rule("aishield.os-system", re.compile(r"\bos\.system\s*\("), "OS command constructed through os.system", "high", "medium", "CWE-78", PY,
         "Use subprocess with an argument list and shell=False; avoid passing untrusted values to commands."),
    Rule("aishield.js-child-process-exec", re.compile(r"\bchild_process\.exec(?:Sync)?\s*\(|(?<![\w.])execSync\s*\("), "Shell command executed through child_process", "high", "medium", "CWE-78", JS,
         "Use execFile or spawn with an argument array and no shell; never pass untrusted text."),
    Rule("aishield.dynamic-eval", re.compile(r"(?<![\w.])eval\s*\("), "Dynamic eval() usage", "high", "medium", "CWE-94", PY | JS,
         "Avoid evaluating data as code. Use a safe parser or a constrained, explicit dispatch map."),
    Rule("aishield.dynamic-exec", re.compile(r"(?<![\w.])exec\s*\("), "Dynamic exec() usage", "high", "medium", "CWE-94", PY,
         "Avoid dynamically executing strings. Replace with explicit operations and strict input validation."),
    Rule("aishield.pickle-load", re.compile(r"\bpickle\.loads?\s*\("), "Pickle deserialization detected", "high", "medium", "CWE-502", PY,
         "Never load pickle data from an untrusted source. Prefer safer formats and integrity/provenance checks."),
    Rule("aishield.torch-load", re.compile(r"\btorch\.load\s*\((?![^\n]*weights_only\s*=\s*True)"), "PyTorch model loading pattern requires review", "medium", "low", "CWE-502", PY,
         "Prefer weights_only=True where supported and appropriate, pin trusted artifacts, and never load untrusted checkpoints."),
)

# Bandit files eval/exec under command injection; use the more precise weakness.
BANDIT_CWE = {"B102": "CWE-94", "B307": "CWE-94"}
# Rules of the general packs that name a side effect instead of the weakness itself.
PACK_CWE = {"tainted-sql-string": "CWE-89"}
SEMGREP_SEVERITY = {"critical": "critical", "error": "high", "high": "high", "warning": "medium", "medium": "medium", "info": "low", "low": "low"}


def _first_sentence(text: str) -> str:
    """A short title. The messages of the general packs are whole paragraphs."""
    text = " ".join(str(text).split())
    return re.split(r"(?<=[a-z0-9)`'\"])\.\s", text, maxsplit=1)[0].rstrip(".")[:160]


def _semgrep_finding(item: dict) -> dict:
    extra = item.get("extra") or {}
    meta = extra.get("metadata") or {}
    rule_id = str(item.get("check_id", "semgrep"))
    own = rule_id.startswith("aishield.")
    message = str(extra.get("message") or rule_id)
    references = meta.get("references") or []
    return finding(
        scanner="semgrep", category=meta.get("aishield_category", "sast"), rule_id=rule_id,
        cwe=PACK_CWE.get(rule_id.rsplit(".", 1)[-1]) or _cwe(meta.get("cwe")), fix_spec=str(meta.get("fix_spec", "")), end_line=(item.get("end") or {}).get("line"),
        title=message if own else _first_sentence(message), description=" ".join(message.split())[:1500],
        severity=SEMGREP_SEVERITY.get(str(extra.get("severity", "WARNING")).lower(), "medium"), confidence=str(meta.get("confidence", "medium")).lower(),
        path=item.get("path", ""), line=(item.get("start") or {}).get("line"), evidence="Source snippet omitted from reports; review the finding at the listed location.",
        recommendation=str(meta.get("recommendation") or "Review the data flow and replace the unsafe API/pattern with a constrained, validated alternative."),
        references=[str(x) for x in references][:5] if isinstance(references, list) else [str(references)])


def _cwe(value) -> str:
    match = re.search(r"CWE-\d+", str(value or ""), re.I)
    return match.group(0).upper() if match else ""


def run_cmd(args: list[str], cwd: Path, timeout: int = TIMEOUT) -> tuple[int, str, str]:
    try:
        p = subprocess.run(args, cwd=cwd, text=True, capture_output=True, timeout=timeout, check=False, encoding="utf-8",errors="replace")
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return 124, "", f"Timed out after {timeout}s"
    except OSError as exc:
        return 127, "", str(exc)


def run() -> None:
    root = repo_root(); inv = get_inventory(root); findings=[]; tools={}
    report_dir = reports_dir()
    if shutil.which("semgrep"):
        rules = Path(os.getenv("AISECURITY_RULES_FILE", "/opt/aishield/rules/ai-security.yml"))
        if not rules.exists(): rules = Path(__file__).resolve().parent.parent / "rules" / "ai-security.yml"
        if rules.exists():
            raw_fd, raw_name = tempfile.mkstemp(prefix="aishield-semgrep-", suffix=".json")
            os.close(raw_fd)
            outfile = Path(raw_name)
            # Our own rules cover prompts and model output; the packs cover general Python, JavaScript and TypeScript flaws.
            packs = sorted((rules.parent / "packs").glob("*.yml"))
            # Nothing is sent or downloaded, and the rule names stay the same wherever the rules are stored.
            semgrep_cmd = ["semgrep", "scan", "--metrics=off", "--disable-version-check", "--no-rewrite-rule-ids", "--json", "--output", str(outfile)]
            for config in (rules, *packs):
                semgrep_cmd.extend(["--config", str(config)])
            for excluded in (".git", "node_modules", ".venv", "venv", "aishield-reports", ".terraform"):
                semgrep_cmd.extend(["--exclude", excluded])
            rc, stdout, stderr = run_cmd([*semgrep_cmd, str(root)], root)
            payload={}
            try: payload=json.loads(outfile.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                try: payload=json.loads(stdout or "{}")
                except json.JSONDecodeError: payload={}
            finally: outfile.unlink(missing_ok=True)
            findings.extend(_semgrep_finding(item) for item in (payload.get("results", []) if isinstance(payload, dict) else []))
            tools["semgrep"]={"exit_code":rc,"results":len(payload.get("results",[])) if isinstance(payload,dict) else None,"rules":str(rules),"packs":[x.stem for x in packs]}
            if not packs: findings.append(finding(scanner="semgrep", category="coverage", title="General code rules are missing", description="Only AIShield's own rules ran. Common flaws in Python, JavaScript and TypeScript may be missed.", severity="low", confidence="high", recommendation="Use the AIShield engine image, or run rules/build_packs.py with rules/packs as its target."))
            if rc not in (0, 1): findings.append(finding(scanner="semgrep", category="coverage", title="Semgrep scan incomplete", description="Semgrep returned an error; raw tool output is not copied into report artifacts because it may contain source context.", severity="low", confidence="high", evidence=f"exit_code={rc}", recommendation="Review the job logs in a trusted environment, correct scanner setup/ruleset errors, and rerun."))
        else:
            findings.append(finding(scanner="semgrep", category="coverage", title="AIShield Semgrep ruleset missing", description="The configured local AI security ruleset was not found.", severity="low", confidence="high", recommendation="Rebuild the engine with rules/ai-security.yml installed."))
    else:
        findings.append(finding(scanner="static-analysis", category="coverage", title="Semgrep is unavailable", description="The static-analysis CLI was not found.", severity="low", confidence="high", recommendation="Use the AIShield engine image built with its pinned requirements."))

    py_files=[e["path"] for e in inv.get("files",[]) if e.get("suffix")==".py" and not e["path"].startswith((".git/","node_modules/"))]
    if py_files and shutil.which("bandit"):
        raw_fd, raw_name = tempfile.mkstemp(prefix="aishield-bandit-", suffix=".json")
        os.close(raw_fd)
        outfile=Path(raw_name)
        rc,stdout,stderr=run_cmd(["bandit","-r",str(root),"-f","json","-o",str(outfile),"-x", ".git,node_modules,.venv,venv,build,dist,aishield-reports,.terraform"],root)
        payload={}
        try: payload=json.loads(outfile.read_text(encoding="utf-8"))
        except (OSError,json.JSONDecodeError):
            try: payload=json.loads(stdout or "{}")
            except json.JSONDecodeError: payload={}
        finally: outfile.unlink(missing_ok=True)
        for item in payload.get("results",[]) if isinstance(payload,dict) else []:
            sev=str(item.get("issue_severity","MEDIUM")).lower()
            mapping={"high":"high","medium":"medium","low":"low"}
            findings.append(finding(scanner="bandit", category="sast", rule_id=item.get("test_id","bandit"),
                cwe=BANDIT_CWE.get(str(item.get("test_id")), _cwe(f"CWE-{(item.get('issue_cwe') or {}).get('id')}")), title=item.get("issue_text","Python security issue"),
                description=item.get("issue_text","Bandit reported a Python security pattern."), severity=mapping.get(sev,"medium"), confidence=str(item.get("issue_confidence","MEDIUM")).lower(),
                path=item.get("filename",""),line=item.get("line_number"), end_line=max(item.get("line_range") or [0]) or None, evidence="Source snippet omitted from reports; review the finding at the listed location.", recommendation="Review the specific API and use a safer alternative or document a narrowly scoped false-positive suppression."))
        tools["bandit"]={"exit_code":rc,"results":len(payload.get("results",[])) if isinstance(payload,dict) else None}
        if rc not in (0,1): findings.append(finding(scanner="bandit", category="coverage", title="Bandit scan incomplete", description="Bandit did not complete successfully; raw tool output is not copied into report artifacts.", severity="low", confidence="high", evidence=f"exit_code={rc}", recommendation="Review job logs in a trusted environment, fix the scanner configuration, and rerun."))
    elif py_files:
        findings.append(finding(scanner="static-analysis", category="coverage", title="Bandit is unavailable", description="Python files exist but Bandit did not run.", severity="low", confidence="high", recommendation="Use the AIShield engine image or install its pinned requirements."))

    # Deterministic supplementary rules. These are indicators, not proof of exploitability.
    for ent in inv.get("files",[]):
        if not ent.get("is_text_candidate"): continue
        p=root/ent["path"]
        rules=[r for r in SUPPLEMENTARY_RULES if ent.get("suffix") in r.suffixes]
        if not rules: continue
        try: lines=p.read_text(encoding="utf-8",errors="ignore").splitlines()
        except OSError: continue
        for lineno,line in enumerate(lines,1):
            if len(line)>4000 or line.lstrip().startswith(("#", "//")): continue
            for rule in rules:
                if rule.pattern.search(line):
                    findings.append(finding(scanner="ai-security-rules",category="ai-code-security",rule_id=rule.rule_id,title=rule.title,cwe=rule.cwe,
                        description="A static pattern matched a potentially unsafe operation. Context and reachability require review.",severity=rule.severity,confidence=rule.confidence,
                        path=ent["path"],line=lineno,evidence="A bounded source line matched the rule; source text is intentionally omitted from reports.",recommendation=rule.recommendation))
    write_stage("static-analysis", findings, {"tools":tools,"python_file_count":len(py_files),"supplementary_rules":"heuristic; review before treating as confirmed"})
    print(f"Static analysis: {len(findings)} findings")

if __name__ == "__main__": run()
