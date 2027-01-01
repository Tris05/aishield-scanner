"""Build the general Semgrep rule packs from fixed versions, so that every scan uses the same rules and needs no network.

The image build and the test pipeline run this. The result is not committed: these rules belong to other projects
(Semgrep Rules License v1.0 and LGPL-3.0) and are only downloaded from them.

    python rules/build_packs.py rules/packs
"""
from __future__ import annotations

import hashlib
import io
import json
import sys
import tarfile
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath

import yaml

# To update: change a version, run this, check the findings of a real project, and then enter the new checksum it prints.
SEMGREP_RULES = "https://codeload.github.com/semgrep/semgrep-rules/tar.gz/58d30412abfcfc47500ad2c6ffd5915741b18916"
NJSSCAN = "https://files.pythonhosted.org/packages/py3/n/njsscan/njsscan-1.0.2-py3-none-any.whl"
CHECKSUMS = {
    "semgrep": "e3a70c9afa069dce579e992b761c864dd8e9bf831ccf0e76ef0454adb01c8566",
    "njsscan": "6f7486600fcaf22ace3271354f641905a62b538b459e97f819ff9a531b6f28fc",
}

SEMGREP_FOLDERS = {"python", "javascript", "typescript", "problem-based-packs"}
LANGUAGES = {"python", "javascript", "typescript", "js", "ts"}
# Our own rules in ai-security.yml cover these, and also know int(), secure_filename() and addresses with a fixed host.
REPLACED = {
    "semgrep.python.flask.security.injection.path-traversal-open",
    "semgrep.python.flask.security.injection.ssrf-requests",
    "semgrep.python.django.security.injection.path-traversal.path-traversal-open",
    "semgrep.python.django.security.injection.ssrf.ssrf-injection-requests",
    "semgrep.python.django.security.injection.ssrf.ssrf-injection-urllib",
}
# These njsscan files look for protections that are present, which is not a finding.
NJSSCAN_SKIPPED = "/good/"


def download(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=120) as response:  # noqa: S310 - only the fixed https addresses above
        return response.read()


def semgrep_rules() -> list[dict]:
    """The same selection as Semgrep's p/python and p/javascript packs, which include Flask, Django, Express and React."""
    files = {}
    with tarfile.open(fileobj=io.BytesIO(download(SEMGREP_RULES)), mode="r:gz") as archive:
        for member in archive:
            path = PurePosixPath(*PurePosixPath(member.name).parts[1:])
            if member.isfile() and path.suffix in {".yml", ".yaml"} and path.parts[0] in SEMGREP_FOLDERS and not {"test", "fixed"} & set(path.name.split(".")[1:-1]):
                files[path] = archive.extractfile(member).read()
    rules = []
    for path, content in sorted(files.items()):
        for rule in yaml.safe_load(content).get("rules", []):
            meta = rule.get("metadata") or {}
            if meta.get("category") == "security" and meta.get("confidence") in {"HIGH", "MEDIUM"} and set(rule["languages"]) <= LANGUAGES:
                name = ".".join(path.with_suffix("").parts)
                rules.append({**rule, "id": f"semgrep.{name}" if name.endswith("." + rule["id"]) else f"semgrep.{name}.{rule['id']}"})
    missing = REPLACED - {rule["id"] for rule in rules}
    if missing:
        raise SystemExit(f"These rules have a new name, so they would run twice: {', '.join(sorted(missing))}")
    return [rule for rule in rules if rule["id"] not in REPLACED]


def njsscan_rules() -> list[dict]:
    rules = []
    with zipfile.ZipFile(io.BytesIO(download(NJSSCAN))) as archive:
        for name in sorted(archive.namelist()):
            if "/semantic_grep/" in name and name.endswith((".yaml", ".yml")) and NJSSCAN_SKIPPED not in name:
                for rule in yaml.safe_load(archive.read(name)).get("rules", []):
                    # njsscan lists only JavaScript, but Semgrep reads the same patterns in TypeScript.
                    rules.append({**rule, "id": f"njsscan.{rule['id']}", "languages": ["javascript", "typescript"]})
    return rules


def main() -> int:
    target = Path(sys.argv[1])
    target.mkdir(parents=True, exist_ok=True)
    wrong = []
    for name, rules in (("semgrep", semgrep_rules()), ("njsscan", njsscan_rules())):
        # JSON is valid YAML, and keeps every value exactly as it was read.
        content = json.dumps({"rules": rules}, ensure_ascii=False, sort_keys=True).encode("utf-8")
        checksum = hashlib.sha256(content).hexdigest()
        print(f"{name}: {len(rules)} rules, sha256 {checksum}")
        if checksum != CHECKSUMS[name]:
            wrong.append(name)
        else:
            (target / f"{name}.yml").write_bytes(content)
    if wrong:
        print(f"Not written, because the checksum is not the expected one: {', '.join(wrong)}", file=sys.stderr)
    return 1 if wrong else 0


if __name__ == "__main__":
    raise SystemExit(main())
