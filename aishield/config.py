"""Configuration manager for AIShield.

In the GitLab component every setting has exactly one place, so nothing can be set twice:
- component inputs: what GitLab needs before a job starts (stage, engine-image, dashboard-url, enable-dast);
- masked CI/CD variables: keys and tokens;
- the config file: everything in PROJECT_ALLOWED_KEYS. A CI/CD variable with such a name is ignored.
Outside the component (local runs, the dashboard's re-scan) the environment wins over the files.

Files, highest first. An empty value counts as unset.
1. The config file of the project that runs the pipeline: every setting in PROJECT_ALLOWED_KEYS.
2. The config file of another repository that is scanned: only TARGET_ALLOWED_KEYS.
3. defaults.config, shipped with AIShield.

The project that runs the pipeline also owns its .gitlab-ci.yml, so its config file gets the same trust.
This does not hold when the pipeline is defined in another project: then the file counts as untrusted.
An untrusted repository may tune how it is scanned, but it must never be able to authorize runtime tests,
choose where requests or reports are sent, or set arbitrary variables.
"""
from __future__ import annotations

import os
import re
import sys
from pathlib import Path

DEFAULTS_FILE = Path(__file__).resolve().parent / "defaults.config"
# The first name is easier to download and does not clash with the .config folder that .NET projects use.
CONFIG_NAMES = ("aishield.config", ".config")
MAX_CONFIG_BYTES = 256 * 1024

# The only settings an untrusted repository may choose for itself.
TARGET_ALLOWED_KEYS = frozenset({
    "AISECURITY_FAIL_ON",
    "AISECURITY_FAIL_ON_COVERAGE",
    "AISECURITY_MAX_PARALLEL_SCANNERS",
    "AISECURITY_STAGE_TIMEOUT_SECONDS",
    "AISECURITY_CHECK_VERSION_FRESHNESS",
    "AISECURITY_ENABLE_NPM_AUDIT",
    "AISECURITY_REQUEST_FIELD",
    "AISECURITY_MAX_REDTEAM_REQUESTS",
    "AISECURITY_REDTEAM_ATTEMPTS",
})

# Everything else the project's own file may set. Left out on purpose: credentials and component inputs.
PROJECT_ALLOWED_KEYS = TARGET_ALLOWED_KEYS | {
    "AISECURITY_REPOSITORY_URL", "AISECURITY_BRANCH", "AISECURITY_UPLOAD_REPORT", "AISECURITY_UPLOAD_REQUIRED",
    "AISECURITY_UPLOAD_TIMEOUT_SECONDS", "AISECURITY_FRONTEND_URL",
    "AISECURITY_AUTHORIZED", "AISECURITY_LLM_REDTEAM_MODE", "AISECURITY_LLM_PROVIDER", "AISECURITY_LLM_MODEL",
    "AISECURITY_LLM_BASE_URL", "AISECURITY_TARGET_URL", "AISECURITY_ALLOWED_HOSTS", "AISECURITY_ALLOW_PRIVATE_TARGET",
    "AISECURITY_ALLOW_CUSTOM_PORT", "AISECURITY_REDTEAM_MAX_PROMPTS", "AISECURITY_HTTP_TIMEOUT_SECONDS",
    "AISECURITY_GARAK_TARGET_TYPE", "AISECURITY_GARAK_TARGET_NAME", "AISECURITY_GARAK_PROBES", "AISECURITY_GARAK_GENERATIONS",
    "AISECURITY_GARAK_BASE_URL", "AISECURITY_GARAK_ALLOWED_HOSTS", "AISECURITY_GARAK_ALLOW_PRIVATE_TARGET", "AISECURITY_GARAK_TIMEOUT_SECONDS",
    "AISECURITY_DAST_TARGET_URL", "AISECURITY_DAST_ALLOWED_HOSTS", "AISECURITY_DAST_ALLOW_PRIVATE_TARGET",
    "AISECURITY_FORBIDDEN_LICENSES", "AISECURITY_ENABLE_PIP_AUDIT_RESOLUTION", "AISECURITY_MAX_MANIFESTS",
    "AISECURITY_MAX_FRESHNESS_PACKAGES", "AISECURITY_MAX_RELEASE_CANDIDATES", "AISECURITY_FRESHNESS_TIMEOUT",
    "AISECURITY_GIT_ALLOWED_HOSTS", "AISECURITY_ALLOW_PRIVATE_GIT_HOST", "AISECURITY_CLONE_TIMEOUT_SECONDS", "AISECURITY_TOOL_TIMEOUT",
    "AISECURITY_MAX_FILES", "AISECURITY_MAX_TEXT_FILE_BYTES", "AISECURITY_MAX_TOTAL_TEXT_BYTES",
    "AISECURITY_MAX_MODEL_ARTIFACTS", "AISECURITY_MAX_SINGLE_ARTIFACT_BYTES", "AISECURITY_MAX_TOTAL_MODEL_HASH_BYTES",
    "AISECURITY_MAX_DATASET_FILE_BYTES", "AISECURITY_MAX_DATASET_TOTAL_BYTES", "AISECURITY_MAX_DATASET_ROWS", "AISECURITY_MAX_DATASET_CELLS",
    "AISECURITY_MAX_MCP_FILES", "AISECURITY_MAX_MCP_FILE_BYTES", "AISECURITY_MAX_MCP_TOTAL_TEXT_BYTES",
}

NUMERIC = re.compile(r"_MAX_|_TIMEOUT|_ATTEMPTS$|_GENERATIONS$")
SECRET = re.compile(r"(?:TOKEN|SECRET|PASSWORD|KEY|CANARY)$", re.I)


def parse_config_text(content: str) -> dict[str, str]:
    """Parse key=value lines, ignoring comments and whitespace."""
    values: dict[str, str] = {}
    for line in content.lstrip("\ufeff").splitlines():
        line = line.split(" #", 1)[0].strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        if key.strip():
            values[key.strip()] = value.strip().strip("'\"")
    return values


def find_config_file(folder: Path) -> Path | None:
    for name in CONFIG_NAMES:
        path = folder / name
        if path.is_file() and not path.is_symlink():
            return path
    return None


def project_folder() -> Path | None:
    """The checkout of the project that runs the pipeline, if that project also defines the pipeline."""
    folder = os.getenv("CI_PROJECT_DIR", "").strip()
    if not folder:
        return None
    source = os.getenv("CI_CONFIG_REF_URI", "")
    if source:
        own = source.startswith(f"{os.getenv('CI_SERVER_FQDN', '')}/{os.getenv('CI_PROJECT_PATH', '')}//")
    else:  # Before GitLab 19.0. A file in another project is written as path@group/project, a remote one as a URL.
        path = os.getenv("CI_CONFIG_PATH", "")
        own = "@" not in path and "://" not in path
    return Path(folder).resolve() if own else None


def load_config(target_repo: Path | None = None, verbose: bool = True) -> None:
    """Fill os.environ from the config files."""
    if os.getenv("AISHIELD_COMPONENT") == "true":
        variables = {key for key in PROJECT_ALLOWED_KEYS if os.environ.pop(key, "")}
        if variables and verbose:
            print(f"[AIShield] Ignored the CI/CD variable(s) {_names(variables)}: this is set in {CONFIG_NAMES[0]} only.", file=sys.stderr)

    project = project_folder()
    target = Path(target_repo or os.getenv("AISECURITY_REPO") or project or ".").resolve()
    if project:
        _load_file(project, PROJECT_ALLOWED_KEYS, "this project", verbose)
    if target != project:
        _load_file(target, TARGET_ALLOWED_KEYS, "the scanned repository", verbose)
    _apply(parse_config_text(DEFAULTS_FILE.read_text(encoding="utf-8")))


def _load_file(folder: Path, allowed: frozenset[str], owner: str, verbose: bool) -> None:
    def log(text: str) -> None:
        if verbose:
            print(f"[AIShield] {text}", file=sys.stderr)

    path = find_config_file(folder)
    if not path:
        log(f"No config file in {owner}.")
        return
    try:
        with path.open(encoding="utf-8", errors="replace") as handle:
            values = parse_config_text(handle.read(MAX_CONFIG_BYTES))
    except OSError as exc:
        log(f"Could not read {path.name} of {owner}: {type(exc).__name__}")
        return

    accepted = {k: v for k, v in values.items() if k in allowed}
    wrong = {k for k, v in accepted.items() if v and NUMERIC.search(k) and not (v.isascii() and v.isdigit())}
    applied = _apply({k: v for k, v in accepted.items() if k not in wrong})
    log(f"Read {path.name} of {owner}: {applied} setting(s) used.")
    if wrong:
        log(f"Ignored {_names(wrong)}: the value must be a whole number, without a unit.")
    secrets = {k for k, v in values.items() if k not in allowed and v and SECRET.search(k)}
    if secrets:
        log(f"Ignored {_names(secrets)}: keys and tokens do not belong in a file. Replace each one and add it as a masked CI/CD variable.")
    ignored = values.keys() - allowed - secrets
    if "AISECURITY_ENABLE_DAST" in ignored:
        ignored = ignored - {"AISECURITY_ENABLE_DAST"}
        if values["AISECURITY_ENABLE_DAST"].lower() == "true" and os.getenv("AISECURITY_ENABLE_DAST", "").lower() != "true":
            log("The ZAP scan is not on. GitLab decides which jobs to start before it can read this file: set enable-dast: true under inputs in .gitlab-ci.yml.")
    if ignored:
        log(f"Ignored {_names(ignored)}: not a setting that the config file of {owner} can change.")


def _names(keys) -> str:
    """Names come from an untrusted file, so bound and sanitize them before logging."""
    return ", ".join("".join(c for c in k if c.isascii() and (c.isalnum() or c == "_"))[:60] for k in sorted(keys)[:20])


def _apply(values: dict[str, str]) -> int:
    applied = 0
    for key, value in values.items():
        if value and "\x00" not in value and not os.environ.get(key):
            os.environ[key] = value
            applied += 1
    return applied
