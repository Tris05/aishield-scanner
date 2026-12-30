"""Configuration manager for AIShield.

Precedence, highest first:
1. CI/CD variables and component inputs (the environment). An empty value counts as unset.
2. `.config` in the scanned repository, limited to TARGET_ALLOWED_KEYS.
3. The `.config` shipped with AIShield.

The scanned repository is untrusted. It may tune how it is scanned, but it must never be able to
authorize runtime tests, choose where requests or reports are sent, or set arbitrary variables.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any

# Component repository root
COMPONENT_ROOT = Path(__file__).resolve().parent.parent

# The only settings a scanned repository may choose for itself.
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


def parse_config_text(content: str) -> dict[str, str]:
    """Parse key=value lines, ignoring comments and whitespace."""
    values: dict[str, str] = {}
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            k = k.strip()
            v = v.strip().strip("'\"")
            if k:
                values[k] = v
    return values


def find_config_file(target_repo: Path | None = None) -> tuple[Path | None, bool]:
    """
    Locates .config file.
    Returns (path, is_fallback).
    """
    # 1. Target repository .config
    if target_repo and (target_repo / ".config").is_file():
        return (target_repo / ".config"), False

    # Check env var AISECURITY_REPO
    env_repo = os.getenv("AISECURITY_REPO")
    if env_repo:
        cand = Path(env_repo).resolve() / ".config"
        if cand.is_file():
            return cand, False

    # 2. Fallback: Component root .config
    fallback = COMPONENT_ROOT / ".config"
    if fallback.is_file():
        return fallback, True

    # 3. Fallback: Current working directory .config
    cwd_config = Path.cwd() / ".config"
    if cwd_config.is_file():
        return cwd_config, True

    return None, False


def load_config(target_repo: Path | None = None, verbose: bool = True) -> tuple[Path | None, dict[str, str]]:
    """
    Load .config and populate os.environ without overwriting explicitly provided values.
    Returns the primary config file and the settings accepted from it.
    """
    config_path, is_fallback = find_config_file(target_repo)
    if not config_path or not config_path.is_file():
        if verbose:
            print("[AIShield] No .config file found; using default built-in parameters.", file=sys.stderr)
        return None, {}

    try:
        content = config_path.read_text(encoding="utf-8", errors="replace")
        values = parse_config_text(content)
    except OSError as exc:
        if verbose:
            print(f"[AIShield] Warning: Could not read {config_path}: {exc}", file=sys.stderr)
        return None, {}

    ignored: list[str] = []
    if not is_fallback:
        ignored = sorted(k for k in values if k not in TARGET_ALLOWED_KEYS)
        values = {k: v for k, v in values.items() if k in TARGET_ALLOWED_KEYS}

    applied_count = _apply(values)
    if not is_fallback:
        # Fill anything the repository left out from AIShield's own trusted defaults.
        shipped = COMPONENT_ROOT / ".config"
        if shipped.is_file():
            try:
                _apply(parse_config_text(shipped.read_text(encoding="utf-8", errors="replace")))
            except OSError:
                pass

    if verbose:
        origin = "AIShield defaults (no .config in target repository)" if is_fallback else "target repository"
        print(f"[AIShield] Loaded configuration from {origin}: {config_path} ({applied_count} variables loaded)", file=sys.stderr)
        if ignored:
            # Names come from an untrusted file: bound and sanitize before logging.
            shown = ", ".join("".join(c for c in k if c.isalnum() or c == "_")[:60] for k in ignored[:20])
            print(f"[AIShield] Ignored {len(ignored)} setting(s) a scanned repository may not control: {shown}. Set them as CI/CD variables or component inputs.", file=sys.stderr)

    return config_path, values


def _apply(values: dict[str, str]) -> int:
    applied = 0
    for key, value in values.items():
        if value and not os.environ.get(key):
            os.environ[key] = value
            applied += 1
    return applied
