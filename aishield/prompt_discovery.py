"""Find the system prompts and model names an application uses, without running its code."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .prompt_flow import analyze_python

JS_SUFFIXES = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
MAX_PROMPT_CHARS = 8000
STRING = r"(?:\"((?:[^\"\\\n]|\\.)*)\"|'((?:[^'\\\n]|\\.)*)'|`((?:[^`\\]|\\.)*)`)"
JS_SYSTEM = re.compile(r"(?:role\s*:\s*[\"'](?:system|developer)[\"']\s*,\s*content|\b(?:system|instructions|systemInstruction))\s*:\s*(?:" + STRING + r"|([A-Za-z_$][\w$]*))")
JS_CONSTANT = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::\s*string\s*)?=\s*" + STRING)
PROMPT_FILE = re.compile(r"(?:^|[/_.-])system[_-]?(?:prompt|message|instruction)s?[^/]*\.(?:txt|md)$", re.I)
MODEL_ID = re.compile(r"[\"'`]((?:models/)?(?:gpt-|chatgpt-|o[1-9](?:-|(?=[\"'`]))|claude-|gemini-)[A-Za-z0-9._:-]{0,80})[\"'`]")
NOT_CHAT = re.compile(r"embed|whisper|tts|image|audio|realtime|moderation|transcribe", re.I)
TEST_PATH = re.compile(r"(?:^|/)(?:tests?|__tests__|spec|fixtures|docs?)/|(?:^|/)test_|[._]test\.", re.I)


@dataclass(frozen=True)
class FoundPrompt:
    path: str
    line: int
    text: str


@dataclass
class Discovery:
    prompts: list[FoundPrompt] = field(default_factory=list)
    models: list[str] = field(default_factory=list)


def _javascript_prompts(text: str) -> list[tuple[int, str]]:
    constants = {m.group(1): next(g for g in m.groups()[1:] if g is not None) for m in JS_CONSTANT.finditer(text)}
    found = []
    for match in JS_SYSTEM.finditer(text):
        value = next((g for g in match.groups()[:3] if g is not None), None)
        if value is None:
            value = constants.get(match.group(4), "")
        value = re.sub(r"\$\{[^}]*\}", "[value]", value).replace("\\n", "\n")
        if len(value.strip()) >= 15:
            found.append((text.count("\n", 0, match.start()) + 1, value))
    return found


def discover(root: Path, inventory: dict[str, Any]) -> Discovery:
    result = Discovery()
    seen: set[str] = set()
    model_counts: dict[str, int] = {}
    # Application code first, so tests and docs only matter when nothing else exists.
    entries = sorted((e for e in inventory.get("files", []) if e.get("is_text_candidate")),
                     key=lambda e: (bool(TEST_PATH.search(e["path"])), e["path"]))
    for entry in entries:
        path, suffix = entry["path"], entry.get("suffix")
        is_prompt_file = bool(PROMPT_FILE.search(path))
        if suffix != ".py" and suffix not in JS_SUFFIXES and not is_prompt_file and suffix not in {".yaml", ".yml", ".toml", ".json", ".env"}:
            continue
        try:
            text = (root / path).read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for match in MODEL_ID.finditer(text):
            name = match.group(1).removeprefix("models/")
            if not NOT_CHAT.search(name):
                model_counts[name] = model_counts.get(name, 0) + (1 if TEST_PATH.search(path) else 100)
        found: list[tuple[int, str]] = []
        if is_prompt_file:
            found = [(1, text)]
        elif suffix == ".py":
            try:
                found = [(p.line, p.text) for p in analyze_python(text).system_prompts]
            except (SyntaxError, ValueError, RecursionError):
                found = []
        elif suffix in JS_SUFFIXES:
            found = _javascript_prompts(text)
        for line, prompt in found:
            prompt = prompt.strip()[:MAX_PROMPT_CHARS]
            if len(prompt) >= 15 and prompt not in seen:
                seen.add(prompt)
                result.prompts.append(FoundPrompt(path, line, prompt))
    # Longer prompts carry more rules, so they are the most informative ones to test.
    result.prompts.sort(key=lambda p: (bool(TEST_PATH.search(p.path)), -len(p.text)))
    result.models = sorted(model_counts, key=lambda m: (-model_counts[m], m))
    return result
