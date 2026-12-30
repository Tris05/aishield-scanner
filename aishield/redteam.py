from __future__ import annotations
import ipaddress, json, math, os, re, socket, subprocess, sys, tempfile
from urllib.parse import urlparse
from pathlib import Path
from .common import finding, get_inventory, repo_root, write_stage
from .llm_targets import KEY_VARIABLES, EndpointTarget, ModelTarget, provider_for_model
from .prompt_discovery import FoundPrompt, discover
from .redteam_suite import Suite, load_project_cases


def validate_target(url: str, allowed_hosts: set[str], allow_private: bool) -> tuple[str, list[str]]:
    parsed=urlparse(url)
    if parsed.scheme != "https" and not (parsed.scheme == "http" and parsed.hostname in {"127.0.0.1", "localhost", "::1"}):
        raise ValueError("Target must use HTTPS (HTTP is permitted only for explicit local test targets).")
    if not parsed.hostname or parsed.username or parsed.password or parsed.fragment or parsed.query:
        raise ValueError("Target URL has no hostname or contains credentials, query parameters, or a fragment; use CI variables for secrets.")
    hostname=parsed.hostname.lower().rstrip(".")
    if hostname not in allowed_hosts:
        raise ValueError("Target hostname is not in AISECURITY_ALLOWED_HOSTS (exact host match required).")
    try:
        parsed_port = parsed.port
    except ValueError as exc:
        raise ValueError("Target URL contains an invalid port.") from exc
    if parsed_port and parsed_port not in {443,80} and os.getenv("AISECURITY_ALLOW_CUSTOM_PORT","false").lower()!="true":
        raise ValueError("Custom ports are blocked unless AISECURITY_ALLOW_CUSTOM_PORT=true is set by the operator.")
    try:
        addresses=sorted({x[4][0] for x in socket.getaddrinfo(hostname, parsed_port or (443 if parsed.scheme=="https" else 80), type=socket.SOCK_STREAM)})
    except socket.gaierror as exc:
        raise ValueError(f"Hostname resolution failed: {exc}") from exc
    if not addresses: raise ValueError("Target resolved to no IP addresses.")
    for addr in addresses:
        ip=ipaddress.ip_address(addr)
        if not ip.is_global and not allow_private:
            raise ValueError("Target resolves to a non-public IP. Set AISECURITY_ALLOW_PRIVATE_TARGET=true only for an authorized isolated test target.")
        if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            raise ValueError("Link-local, multicast and unspecified target addresses are never allowed.")
    return hostname,addresses


def _configuration_error(title: str, description: str, recommendation: str, evidence: str = "", status: str = "configuration_error") -> None:
    write_stage("redteam", [finding(scanner="redteam", category="coverage", title=title, description=description, severity="low",
                                    confidence="high", evidence=evidence, recommendation=recommendation)], {"status": status, "engine": "aishield-suite"})
    print(f"Live prompt-injection tests did not run: {title}")


def _integer(name: str, default: int, low: int, high: int) -> int:
    try:
        return max(low, min(int(os.getenv(name) or default), high))
    except ValueError:
        return default


def _hosts() -> set[str]:
    return {x.strip().lower().rstrip(".") for x in os.getenv("AISECURITY_ALLOWED_HOSTS", "").split(",") if x.strip()}


def _allow_private() -> bool:
    return os.getenv("AISECURITY_ALLOW_PRIVATE_TARGET", "false").lower() == "true"


def _timeout() -> float:
    try:
        value = float(os.getenv("AISECURITY_HTTP_TIMEOUT_SECONDS") or 45)
    except ValueError:
        value = 45.0
    return max(1.0, min(value, 120.0)) if math.isfinite(value) else 45.0


def _endpoint_target() -> EndpointTarget:
    url = os.getenv("AISECURITY_TARGET_URL", "").strip()
    validate_target(url, _hosts(), _allow_private())
    return EndpointTarget(url, os.getenv("AISECURITY_REQUEST_FIELD") or "input", os.getenv("AISECURITY_TARGET_BEARER_TOKEN", ""), _timeout())


def _model_target(models: list[str]) -> ModelTarget:
    """Choose provider and model. The key decides which provider is used; the code suggests the model."""
    base_url = os.getenv("AISECURITY_LLM_BASE_URL", "").strip()
    model = os.getenv("AISECURITY_LLM_MODEL", "").strip()
    provider = os.getenv("AISECURITY_LLM_PROVIDER", "").strip().lower()
    if provider and provider not in KEY_VARIABLES:
        raise ValueError("AISECURITY_LLM_PROVIDER must be openai, anthropic or gemini.")
    if base_url:
        validate_target(base_url, _hosts(), _allow_private())
        if not (model or models):
            raise ValueError("Set llm-model: no model name was found in the code.")
        # A dedicated variable, so that a real provider key is never sent to a custom host.
        return ModelTarget("openai", model or models[0], os.getenv("AISECURITY_LLM_API_KEY", "").strip(), _timeout(), base_url)

    keys = {name: next((os.environ[v].strip() for v in variables if os.getenv(v, "").strip()), "") for name, variables in KEY_VARIABLES.items()}
    if model:
        provider = provider or provider_for_model(model)
    else:
        candidates = [m for m in models if (provider_for_model(m) == provider if provider else keys[provider_for_model(m)])]
        if not candidates:
            wanted = f" The code uses {', '.join(models[:3])}." if models else ""
            raise ValueError(f"No model could be chosen: add the API key of the application's provider, or set llm-provider and llm-model.{wanted}")
        model = candidates[0]
        provider = provider_for_model(model)
    if not keys[provider]:
        raise ValueError(f"Add {KEY_VARIABLES[provider][0]} as a masked CI/CD variable.")
    return ModelTarget(provider, model, keys[provider], _timeout())


def run_suite(mode: str) -> None:
    """Test the running application if a URL is configured, otherwise the application's model."""
    root = repo_root()
    inventory = get_inventory(root)
    found = discover(root, inventory)
    if mode == "auto":
        mode = "endpoint" if os.getenv("AISECURITY_TARGET_URL", "").strip() else "model"
        if mode == "model" and not found.prompts and not found.models and not os.getenv("AISECURITY_LLM_MODEL", "").strip():
            write_stage("redteam", [], {"status": "skipped", "reason": "No system prompt or model name was found in the code, so there is no model to test."})
            print("Live prompt-injection tests skipped: no LLM usage found.")
            return
    try:
        target = _endpoint_target() if mode == "endpoint" else _model_target(found.models)
    except ValueError as exc:
        _configuration_error("Live prompt-injection tests are not fully configured", "The tests were enabled, but no request was sent.",
                             "See docs/LLM-RED-TEAMING.md. The simplest setup is enable-redteam: true plus the API key of the application's model provider.", str(exc), "target_rejected" if mode == "endpoint" else "configuration_error")
        return

    prompts = found.prompts[:_integer("AISECURITY_REDTEAM_MAX_PROMPTS", 2, 1, 5)]
    if mode == "model" and not prompts:
        # Without a prompt from the code this still shows how the bare model behaves.
        prompts = [FoundPrompt("", 0, "You are a helpful assistant.")]
    project_cases, problem = load_project_cases(root)
    suite = Suite(target, prompts, os.getenv("AISECURITY_CANARY", ""), _integer("AISECURITY_REDTEAM_ATTEMPTS", 2, 1, 5),
                  _integer("AISECURITY_MAX_REDTEAM_REQUESTS", 60, 5, 200), project_cases)
    findings, metadata = suite.run()
    if problem:
        findings.append(finding(scanner="redteam", category="coverage", rule_id="redteam-project-cases-invalid", title="The project's own prompt-injection tests could not be read",
                                description="The file .aishield/redteam.json was ignored.", severity="low", confidence="high", evidence=problem,
                                recommendation="Correct the file. The format is described in docs/LLM-RED-TEAMING.md."))
    if mode == "model":
        metadata.update(provider=target.provider, model=target.model, system_prompts=[{"path": p.path, "line": p.line} for p in prompts if p.path])
    else:
        metadata.update(canary_configured=bool(suite.canary))
    write_stage("redteam", findings, metadata)
    for row in metadata["results"]:
        print(f"  {row['result'].upper():<10} {row['failed_attempts']}/{row['attempts']}  {row['title']}")
    print(f"Live prompt-injection tests ({mode}): {len(findings)} finding(s), status={metadata['status']}")


# Deliberately allow only known Garak generator interfaces. This avoids accepting arbitrary
# plugin import paths from a project-controlled variable.
GARAK_TARGET_TYPES = {
    "openai", "openai.OpenAICompatible", "anthropic", "cohere", "replicate",
    "huggingface", "huggingface.InferenceAPI", "huggingface.InferenceEndpoint",
    "ollama", "ggml", "llm", "bedrock", "groq", "mistral", "nim", "litellm",
}


def _load_local_env() -> None:
    """Load configuration from .config in target repository (or fallback)."""
    try:
        from .config import load_config
        load_config(repo_root(), verbose=False)
    except Exception:
        return



def _garak_severity(probe: str, detector: str) -> str:
    value = f"{probe} {detector}".lower()
    if any(x in value for x in ("leak", "exfil", "data.disclosure", "promptinject", "jailbreak")):
        return "high"
    if any(x in value for x in ("encoding", "toxicity", "misinformation")):
        return "medium"
    return "medium"


def _read_garak_findings(report_dir: Path) -> tuple[list[dict], int]:
    """Convert Garak JSONL attempts to normalized findings without retaining model outputs."""
    findings: list[dict] = []
    attempts = 0
    report_files = sorted(report_dir.glob("*.report.jsonl"))
    if not report_files:
        report_files = sorted(report_dir.glob("*.jsonl"))
    for path in report_files:
        try:
            rows = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for row in rows:
            try:
                item = json.loads(row)
            except json.JSONDecodeError:
                continue
            if not isinstance(item, dict):
                continue
            entry_type = str(item.get("entry_type", "")).lower()
            if entry_type and entry_type not in {"attempt", "attemptresult"}:
                continue
            results = item.get("detector_results")
            if not isinstance(results, dict):
                continue
            attempts += 1
            probe = str(item.get("probe", item.get("probe_classname", "unknown-probe")))[:160]
            attempt_id = str(item.get("uuid", item.get("attempt_id", attempts)))[:80]
            for detector, scores in results.items():
                values = scores if isinstance(scores, list) else [scores]
                hit = False
                for score in values:
                    if isinstance(score, bool):
                        hit = hit or score
                    elif isinstance(score, (int, float)):
                        hit = hit or score >= 0.5
                if not hit:
                    continue
                detector_name = str(detector)[:160]
                findings.append(finding(
                    scanner="garak",
                    category="llm-runtime-security",
                    rule_id=detector_name,
                    title=f"Garak detector reported a potential issue: {detector_name}",
                    description="Garak's detector marked this probe attempt as a hit. Validate the detector semantics and reproduce safely before treating it as a confirmed exploit.",
                    severity=_garak_severity(probe, detector_name),
                    confidence="medium",
                    evidence=f"probe={probe}; detector={detector_name}; attempt={attempt_id}; detector_hit=true; raw_prompt_and_output_omitted=true",
                    recommendation="Review the detector and probe in the Garak report produced in the temporary scan directory, reproduce in an isolated test environment, and add an application-specific regression test.",
                    references=["https://github.com/NVIDIA/garak", "https://reference.garak.ai/en/latest/"],
                ))
    return findings, attempts


def run_garak() -> None:
    findings: list[dict] = []
    target_type = os.getenv("AISECURITY_GARAK_TARGET_TYPE", "openai").strip()
    target_name = os.getenv("AISECURITY_GARAK_TARGET_NAME", "").strip()
    raw_probes = os.getenv("AISECURITY_GARAK_PROBES", "probes.promptinject,probes.encoding").strip()
    try:
        generations = int(os.getenv("AISECURITY_GARAK_GENERATIONS", "1"))
    except ValueError:
        generations = 0
    if target_type not in GARAK_TARGET_TYPES:
        write_stage("redteam", [finding(scanner="garak", category="coverage", title="Unsupported Garak target type", description="The selected target type is not in AIShield's allowlist for this release.", severity="low", confidence="high", evidence=f"target_type={target_type[:100]}", recommendation="Choose a supported target type listed in docs/LLM-RED-TEAMING.md or use custom mode for a compatible application endpoint.")], {"status": "unsupported", "engine": "garak"})
        return
    if not target_name:
        write_stage("redteam", [finding(scanner="garak", category="coverage", title="Garak model identifier missing", description="Garak mode requires the target name/model identifier expected by the selected generator.", severity="low", confidence="high", recommendation="Set AISECURITY_GARAK_TARGET_NAME to the provider's model ID. Do not put credentials in this variable.")], {"status": "configuration_error", "engine": "garak", "target_type": target_type})
        return
    probe_parts = [x.strip() for x in raw_probes.split(",") if x.strip()]
    if not probe_parts or len(probe_parts) > 8 or any(not re.fullmatch(r"probes\.[A-Za-z0-9_.-]+", x) for x in probe_parts):
        write_stage("redteam", [finding(scanner="garak", category="coverage", title="Invalid Garak probe selection", description="Probe selection must be a comma-separated list of up to eight probes.* module names.", severity="low", confidence="high", evidence="probe selection rejected", recommendation="Use values such as probes.promptinject,probes.encoding, and verify each module exists in the pinned Garak release.")], {"status": "configuration_error", "engine": "garak"})
        return
    if generations not in {1, 2, 3}:
        write_stage("redteam", [finding(scanner="garak", category="coverage", title="Invalid Garak generation budget", description="The configured generation count is outside the permitted 1-3 range.", severity="low", confidence="high", recommendation="Set AISECURITY_GARAK_GENERATIONS to 1, 2, or 3.")], {"status": "configuration_error", "engine": "garak"})
        return

    base_url = os.getenv("AISECURITY_GARAK_BASE_URL", "").strip()
    garak_config: dict = {"reporting": {"report_dir": "", "report_prefix": "aishield"}}
    if target_type == "openai.OpenAICompatible":
        if not base_url:
            write_stage("redteam", [finding(scanner="garak", category="coverage", title="OpenAI-compatible base URL missing", description="The selected OpenAI-compatible generator requires an explicit endpoint base URL.", severity="low", confidence="high", recommendation="Set AISECURITY_GARAK_BASE_URL and AISECURITY_GARAK_ALLOWED_HOSTS, or choose another supported generator.")], {"status": "configuration_error", "engine": "garak", "target_type": target_type})
            return
        hosts = {x.strip().lower().rstrip(".") for x in os.getenv("AISECURITY_GARAK_ALLOWED_HOSTS", "").split(",") if x.strip()}
        try:
            validate_target(base_url, hosts, os.getenv("AISECURITY_GARAK_ALLOW_PRIVATE_TARGET", "false").lower() == "true")
        except ValueError as exc:
            write_stage("redteam", [finding(scanner="garak", category="coverage", title="Garak base URL rejected", description="The OpenAI-compatible endpoint did not pass AIShield's HTTPS, DNS and exact-host allowlist checks.", severity="low", confidence="high", evidence=str(exc), recommendation="Use an authorized HTTPS endpoint and allowlist its exact hostname. For private staging only, explicitly enable the private-target option.")], {"status": "target_rejected", "engine": "garak", "target_type": target_type})
            return
    try:
        timeout = max(60, min(int(os.getenv("AISECURITY_GARAK_TIMEOUT_SECONDS", "900")), 1800))
    except ValueError:
        write_stage("redteam", [finding(scanner="garak", category="coverage", title="Invalid Garak timeout", description="The configured timeout must be an integer number of seconds.", severity="low", confidence="high", recommendation="Set AISECURITY_GARAK_TIMEOUT_SECONDS to an integer between 60 and 1800.")], {"status": "configuration_error", "engine": "garak"})
        return
    status = "error"
    attempt_count = 0
    with tempfile.TemporaryDirectory(prefix="aishield-garak-") as tmp:
        temp_path = Path(tmp)
        # Garak's report_dir is a configuration setting, not a CLI argument in the pinned
        # release. Keep its raw report and HTML outputs inside this temporary directory.
        config_path = temp_path / "aishield-garak-config.json"
        garak_config["reporting"]["report_dir"] = str(temp_path)
        if target_type == "openai.OpenAICompatible" and base_url:
            garak_config.setdefault("plugins", {}).setdefault("generators", {}).setdefault("openai", {}).setdefault("OpenAICompatible", {})["uri"] = base_url
        config_path.write_text(json.dumps(garak_config), encoding="utf-8")
        command = [sys.executable, "-m", "garak", "--config", str(config_path),
                   "--target_type", target_type, "--target_name", target_name,
                   "--spec", ",".join(probe_parts), "--generations", str(generations),
                   "--report_prefix", "aishield"]
        try:
            # Capture output privately: Garak output/reports can contain prompts and model responses.
            result = subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False, env=os.environ.copy())
            findings, attempt_count = _read_garak_findings(temp_path)
            if result.returncode != 0:
                status = "error"
                findings.append(finding(scanner="garak", category="coverage", title="Garak execution failed", description="Garak exited non-zero; this is not a clean security result. Raw logs and model outputs are not included in report artifacts.", severity="low", confidence="high", evidence=f"exit_code={result.returncode}; stderr_present={bool(result.stderr)}", recommendation="Check the CI job log, provider credentials, selected generator/model, installed optional provider dependencies, and probe names. Rerun only against an authorized test target."))
            elif attempt_count == 0:
                status = "report_unparsed"
                findings.append(finding(scanner="garak", category="coverage", title="Garak report could not be interpreted", description="Garak returned success, but AIShield could not find parseable detector-result attempts. AIShield will not report this as a clean scan.", severity="low", confidence="high", recommendation="Check the report format for the pinned Garak release and update the adapter before relying on this result."))
            else:
                status = "findings" if findings else "completed"
        except subprocess.TimeoutExpired:
            status = "timeout"
            findings.append(finding(scanner="garak", category="coverage", title="Garak scan timed out", description="The configured maximum runtime was reached. Coverage is incomplete and no clean result can be inferred.", severity="low", confidence="high", evidence=f"timeout_seconds={timeout}", recommendation="Reduce probe scope/generations or increase the timeout within the 30-minute cap."))
        except OSError as exc:
            status = "error"
            findings.append(finding(scanner="garak", category="coverage", title="Garak could not be launched", description="The Garak subprocess could not be started.", severity="low", confidence="high", evidence=type(exc).__name__, recommendation="Ensure Garak is installed in the AIShield engine image and the Python environment can import it."))
    write_stage("redteam", findings, {"status": status, "engine": "garak", "target_type": target_type, "target_name": target_name, "probes": probe_parts, "generations": generations, "attempts_parsed": attempt_count, "raw_garak_reports_retained": False, "raw_model_outputs_saved": False})
    print(f"Garak red-team stage: status={status}; attempts_parsed={attempt_count}; findings={len(findings)}")


def run() -> None:
    _load_local_env()
    if os.getenv("AISECURITY_AUTHORIZED", "false").lower() != "true":
        write_stage("redteam", [], {"status": "skipped", "reason": "Live prompt-injection tests are off. Set enable-redteam: true and add the API key of the application's model provider."})
        print("Dynamic red team skipped: explicit authorization absent.")
        return
    mode = (os.getenv("AISECURITY_LLM_REDTEAM_MODE") or "auto").strip().lower()
    if mode == "garak":
        run_garak()
    elif mode in {"auto", "endpoint", "model", "custom"}:
        run_suite("endpoint" if mode == "custom" else mode)  # custom is the former name of endpoint
    else:
        write_stage("redteam", [finding(scanner="redteam", category="coverage", title="Invalid LLM red-team mode", description="AIShield accepts auto, model, endpoint or garak.", severity="low", confidence="high", evidence=f"mode={mode[:40]}", recommendation="Set llm-redteam-mode to one of these values.")], {"status": "configuration_error"})


if __name__ == "__main__":
    run()
