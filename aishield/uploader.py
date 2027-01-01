"""Upload normalized scan reports to the hosted AIShield Dashboard."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

import requests

from . import __version__
from .common import reports_dir, repo_root
from .config import load_config


def git_value(root: Path, *args: str) -> str:
    try:
        # The checkout is owned by GitLab's helper user, not by this container's user.
        result = subprocess.run(["git", "-c", f"safe.directory={root.as_posix()}", *args], cwd=root, capture_output=True, text=True, timeout=5, check=False)
        return result.stdout.strip() if result.returncode == 0 else ""
    except (OSError, subprocess.TimeoutExpired):
        return ""


def normalize_repo_url(raw: str) -> str:
    parsed = urlparse(raw.strip())
    if (parsed.scheme != "https" or parsed.hostname not in {"github.com", "gitlab.com"}
            or parsed.username or parsed.password or parsed.port not in (None, 443)
            or parsed.query or parsed.fragment):
        raise ValueError("Repository URL must be an HTTPS github.com or gitlab.com URL without credentials.")
    path = parsed.path.rstrip("/")
    if not path or path == "/":
        raise ValueError("Repository URL must include its owner/group and repository name.")
    if path.endswith(".git"):
        path = path[:-4]
    return f"https://{parsed.hostname}{path}"


# A sleeping free Render service needs about a minute to start, sometimes more: keep trying for four minutes.
RETRY_WAITS = (10, 20, 30, 60, 60, 60)
MAX_RETRY_WAIT = 120


def send(url: str, payload: dict, token: str) -> requests.Response:
    """POST the report. Hosted backends may be asleep or busy, so wait and try again when nothing was stored."""
    timeout = float(os.getenv("AISECURITY_UPLOAD_TIMEOUT_SECONDS", "90"))
    for wait in (*RETRY_WAITS, None):
        problem = "it could not be reached"
        try:
            response = requests.post(url, json=payload, headers={"Authorization": f"Bearer {token}"}, timeout=(10, timeout), allow_redirects=False)
        except (requests.ConnectTimeout, requests.exceptions.SSLError):
            if wait is None:
                raise
        else:
            if response.status_code not in {429, 503} or wait is None:
                return response
            problem = f"it answered {response.status_code}{_origin(response)}"
            asked = str(response.headers.get("Retry-After") or "")
            if asked.isascii() and asked.isdigit():
                wait = min(max(wait, int(asked)), MAX_RETRY_WAIT)
        print(f"[AIShield] The dashboard is not ready ({problem}). Trying again in {wait} seconds.", file=sys.stderr, flush=True)
        time.sleep(wait)
    raise AssertionError("unreachable")


def _origin(response: requests.Response) -> str:
    """Name the hosting service when it answered in place of the dashboard, which always answers in JSON."""
    if response.status_code not in {429, 502, 503, 504} or "json" in str(response.headers.get("Content-Type") or "").lower():
        return ""
    clues = [f"{name}: {response.headers[name]}" for name in ("x-render-routing", "Server", "Retry-After") if response.headers.get(name)]
    text = "".join(c for c in ", ".join(clues) if c.isprintable())[:200]
    return " from its hosting service, not from the dashboard itself" + (f"; {text}" if text else "")


def _reason(response: requests.Response) -> str:
    """The backend's own explanation, kept short and printable for the job log."""
    try:
        detail = response.json().get("detail", "")
    except (ValueError, AttributeError):
        detail = ""
    return "".join(c for c in str(detail) if c.isprintable())[:300] if isinstance(detail, str) else ""


def upload(required: bool = False) -> dict:
    if os.getenv("AISECURITY_UPLOAD_REPORT", "true").strip().lower() == "false":
        message = "Report upload is turned off. The report is in the job's artifacts."
        print(f"[AIShield] {message}", file=sys.stderr)
        return {"status": "skipped", "message": message}
    base_url = os.getenv("AISECURITY_DASHBOARD_URL", "").strip().rstrip("/")
    # GitLab signs the ID token for this job only. A shared token is needed for dashboards that do not accept it.
    token = os.getenv("AISECURITY_UPLOAD_TOKEN", "").strip() or os.getenv("AISHIELD_ID_TOKEN", "").strip()
    if not base_url or not token:
        message = "AIShield Dashboard upload is not configured (no dashboard address, or no GitLab ID token or AISECURITY_UPLOAD_TOKEN)."
        if required:
            raise RuntimeError(message)
        print(f"[AIShield] {message}", file=sys.stderr)
        return {"status": "skipped", "message": message}

    report_path = reports_dir() / "report.json"
    if not report_path.is_file():
        raise RuntimeError("report.json was not generated; cannot upload this scan.")
    report = json.loads(report_path.read_text(encoding="utf-8"))
    root = repo_root()
    raw_url = os.getenv("AISECURITY_REPOSITORY_URL", "").strip() or os.getenv("CI_PROJECT_URL", "").strip()
    if not raw_url:
        remote = git_value(root, "remote", "get-url", "origin")
        raw_url = remote
    repository_url = normalize_repo_url(raw_url)
    branch = os.getenv("AISECURITY_BRANCH", "").strip() or git_value(root, "branch", "--show-current") or os.getenv("CI_COMMIT_REF_NAME", "")
    commit_sha = git_value(root, "rev-parse", "HEAD") or os.getenv("CI_COMMIT_SHA", "")
    payload = {
        "repository_url": repository_url,
        "branch": branch or "default",
        "commit_sha": commit_sha or None,
        "scan_status": str(report.get("status", report.get("execution_summary", {}).get("status", "completed"))),
        "scanner_version": __version__,
        "ci": {"provider": "gitlab", "pipeline_url": os.getenv("CI_PIPELINE_URL"), "job_url": os.getenv("CI_JOB_URL"), "pipeline_id": os.getenv("CI_PIPELINE_ID")},
        "report": report,
    }
    response = send(f"{base_url}/api/v1/scans/upload", payload, token)
    if 300 <= response.status_code < 400:
        raise RuntimeError("Dashboard upload endpoint redirected the request; the uploader does not follow redirects with its bearer token.")
    if response.status_code >= 400:
        raise RuntimeError(f"The dashboard answered {response.status_code}{_origin(response)}. {_reason(response)}".strip())
    result = response.json()
    dashboard_url = result.get("dashboard_url")

    frontend_url = os.getenv("AISECURITY_FRONTEND_URL", "").strip().rstrip("/")

    if dashboard_url and frontend_url:
        parsed_url = urlparse(dashboard_url)
        dashboard_url = f"{frontend_url}{parsed_url.path}"

    print("\n[AIShield] Scan report uploaded successfully.")
    if dashboard_url:
        print(f"[AIShield] Dashboard: {dashboard_url}")

    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="Upload an AIShield report to the hosted dashboard.")
    parser.add_argument("--required", action="store_true", help="Fail if upload cannot be completed.")
    args = parser.parse_args()
    load_config(verbose=False)
    required = args.required or os.getenv("AISECURITY_UPLOAD_REQUIRED", "false").lower() == "true"
    try:
        upload(required=required)
        return 0
    except Exception as exc:
        print(f"[AIShield] Dashboard upload failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 3

if __name__ == "__main__":
    raise SystemExit(main())
