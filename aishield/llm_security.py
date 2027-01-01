from __future__ import annotations
import re
from pathlib import Path
from .common import finding, get_inventory, repo_root, write_stage
from .prompt_flow import analyze_repository

RULES = [
 ("CWE-94", re.compile(r"(?<![\w.])(?:eval|exec)\s*\([^\n]*(?:response|completion|llm|model_output|generated_text)", re.I), "LLM output may flow into dynamic code execution", "high", "medium", "Constrain the flow: treat model output as untrusted data, use a strict schema, and never execute generated text."),
 ("CWE-78", re.compile(r"\b(?:subprocess\.(?:run|Popen|call)|os\.system)\s*\([^\n]*(?:response|completion|llm|model_output|generated_text)", re.I), "LLM output may influence an operating-system command", "critical", "low", "Do not construct shell commands from model output. Use a fixed, allowlisted tool interface with typed arguments and authorization."),
 ("CWE-502", re.compile(r"\b(?:allow_dangerous_deserialization|trust_remote_code)\s*=\s*True", re.I), "Dangerous deserialization or remote model code explicitly enabled", "high", "medium", "Disable unless essential, pin and review the source, isolate execution, and document why the trust boundary is acceptable."),
 ("CWE-798", re.compile(r"\b(?:api[_-]?key|secret|password|token)\s*=\s*['\"][^'\"]{8,}['\"]", re.I), "Possible hardcoded credential assignment", "high", "low", "Move credentials to a secret manager or masked CI variable. Rotate any real credential that was committed."),
 ("CWE-250", re.compile(r"\b(?:enable|allow)[_-]?(?:shell|terminal|python|code)[_-]?(?:tool|execution)?\s*[:=]\s*(?:True|true)", re.I), "Code execution capability may be enabled", "high", "low", "Constrain tools with explicit allowlists, least privilege, per-action authorization, timeouts and audit logs."),
]
TEXT_EXTS={".py",".js",".jsx",".ts",".tsx",".java",".go",".rb",".php",".ipynb",".yaml",".yml",".toml",".json",".sh",".tf",".sql",".ini",".cfg"}


def run() -> None:
    root=repo_root(); inv=get_inventory(root); findings=[]; total=0; flow=analyze_repository(root,inv)
    ai_type=inv.get("ai_type","unknown")
    dynamic_markers=("openai","anthropic","google.genai","generativeai","langchain","llama_index","llama-index","transformers","inference")
    for ent in inv.get("files",[]):
        if not ent.get("is_text_candidate") or ent.get("suffix") not in TEXT_EXTS: continue
        p=root/ent["path"]
        try: lines=p.read_text(encoding="utf-8",errors="ignore").splitlines()
        except OSError: continue
        joined="\n".join(lines).lower(); has_llm=any(x in joined for x in dynamic_markers)
        is_python = ent.get("suffix") == ".py"
        if is_python:
            for x in flow.files[ent["path"]].issues if ent["path"] in flow.files else []:
                total+=1
                evidence="Data flow found in the source; code is not copied into reports."
                if x.trace: evidence+=f" The data arrives from other files: {' -> '.join(x.trace)} -> {ent['path']}:{x.line}."
                findings.append(finding(scanner="prompt-flow",category="llm-application-security",rule_id=x.rule_id,title=x.title,description=x.description,severity=x.severity,confidence=x.confidence,path=ent["path"],line=x.line,end_line=x.end_line,cwe=x.cwe,fix_spec=x.fix_spec,evidence=evidence,recommendation=x.recommendation,references=["https://genai.owasp.org/llm-top-10/"]))
        for i,line in enumerate(lines,1):
            if len(line)>4000: continue
            for cwe,rx,title,sev,conf,rec in RULES:
                # Python data flow is followed properly above; matching variable names would only add noise.
                if is_python and title.startswith("LLM output"): continue
                if rx.search(line):
                    # Secret candidates are owned by the secret scanner; report a lightweight indicator only.
                    if "credential assignment" in title and any(x in line.lower() for x in ("example", "placeholder", "changeme", "your_", "test_")): continue
                    findings.append(finding(scanner="llm-security-static",category="llm-application-security" if has_llm or ai_type=="llm_application" else "secure-coding",title=title,cwe=cwe,description="Heuristic static indicator. This is not a confirmed exploit; validate control flow and trust boundaries.",severity=sev,confidence=conf,path=ent["path"],line=i,evidence=line.strip(),recommendation=rec,references=["https://genai.owasp.org/llm-top-10/"]))
                    total+=1
    if ai_type=="llm_application":
        # Architecture detection is a coverage aid, not a vulnerability finding.
        findings.append(finding(scanner="llm-security-static",category="llm-runtime-coverage",title="LLM application detected; runtime security tests are separate",description="AIShield found LLM/framework indicators. Static analysis does not establish resistance to prompt injection, data leakage, unsafe tool calls or RAG authorization bypass.",severity="info",confidence="high",evidence=str(inv.get("detected_markers",{})),recommendation="Set AISECURITY_AUTHORIZED=true in aishield.config and add the API key of the application's model provider to run the live prompt-injection tests."))
    if flow.failed:
        findings.append(finding(scanner="prompt-flow",category="coverage",title="Some Python files could not be analyzed for prompt injection",description="These files are not valid for the Python version of the scanner, or are too complex to analyze.",severity="low",confidence="high",evidence=f"files={len(flow.failed)}: {', '.join(sorted(flow.failed)[:10])}",recommendation="Check the files for syntax errors."))
    if flow.partial:
        findings.append(finding(scanner="prompt-flow",category="coverage",title="Some Python files were only partly checked across files",description="The project exceeds the size or work limit of the cross-file analysis. These files were checked, but data arriving from other files may have been missed.",severity="low",confidence="high",evidence=f"files={len(flow.partial)}: {', '.join(sorted(flow.partial)[:10])}",recommendation="Scan the parts of a very large repository separately."))
    write_stage("llm-security",findings,{"python_files_analyzed":len(flow.files),"python_files_unparsed":len(flow.failed),"python_files_partial":len(flow.partial),"ai_type":ai_type,"heuristic_matches":total,"runtime_tests_run":False})
    print(f"LLM security static stage: {len(findings)} findings; type={ai_type}")

if __name__ == "__main__": run()
