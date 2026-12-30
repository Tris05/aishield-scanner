"""Static prompt-injection analysis for Python source.

Follows untrusted data through assignments, string building and function calls, also into other
files of the project through imports. Reports where it reaches a model instruction, or where model
output reaches a dangerous operation. Source is parsed, never executed.

How it works: every file is walked repeatedly until nothing new is learned. Each walk records which
labels (user input, external content, model output) arrive in function parameters and which labels
functions return. Return values are kept relative to the parameters ("@name"), so that a helper
used for both safe and unsafe text does not mix up its callers.
"""
from __future__ import annotations

import ast
import re
from collections import deque
from dataclasses import dataclass, field, replace
from pathlib import Path, PurePosixPath
from typing import Any, NamedTuple

USER, EXTERNAL, MODEL = "user input", "external content", "model output"
MIXED = "mixed"  # placed inside a longer literal text, i.e. next to instructions
Labels = frozenset
NONE: Labels = frozenset()
UNTRUSTED = {USER, EXTERNAL}

REQUEST_ATTRS = {"args", "form", "json", "data", "values", "query_params", "GET", "POST", "body", "files", "cookies", "headers"}
REQUEST_METHODS = {"get_json", "json", "form", "body", "get_data"}
USER_CALLS = {"input", "text_input", "text_area", "chat_input", "receive_text", "receive_json"}
ROUTE_DECORATORS = {"route", "get", "post", "put", "patch", "delete", "websocket", "api_view", "on_message"}
EXTERNAL_CALLS = {
    "urlopen", "read_text", "similarity_search", "similarity_search_with_score", "max_marginal_relevance_search",
    "get_relevant_documents", "fetchall", "fetchone", "fetchmany", "extract_text", "load_and_split", "page_content",
}
HTTP_MODULES = {"requests", "httpx"}
RETRIEVER_NAME = re.compile(r"retriev|vector|index|collection|chroma|pinecone|qdrant|weaviate|faiss", re.I)
MODEL_NAME = re.compile(r"(?:^|_|\.)(?:llm|chat_model|model|chain|agent|openai|anthropic|gemini|chatgpt)\w*$", re.I)
LLM_CALL = re.compile(
    r"(?:chat\.completions\.(?:create|parse)|completions\.create|responses\.(?:create|parse)|messages\.(?:create|stream)|"
    r"ChatCompletion\.a?create|generate_content(?:_async)?|(?:litellm|ollama)\.(?:a?completion|chat|generate)|send_message)$"
)
SANITIZER = re.compile(r"sanitiz|escape|allowlist|whitelist|validate|moderat|redact|quote|bleach|clean_html|guard", re.I)
SAFE_BUILTINS = {"int", "float", "bool", "len", "hash", "isinstance", "id", "type", "range", "UUID", "Decimal"}
SECRET_IN_PROMPT = re.compile(r"(?i)\b(?:password|passcode|api[_ -]?key|secret(?: key)?|access token)\b\s*(?:is|=|:)\s*['\"]?[^\s'\"{}]{4,}")
SYSTEM_KEYWORDS = {"system", "instructions", "system_instruction", "system_prompt", "system_message"}
USER_KEYWORDS = {"prompt", "input", "contents", "content", "message"}
SYSTEM_ROLES = {"system", "developer"}
RETRIEVAL_FILTERS = {"filter", "where", "namespace", "filters", "query_filter", "partition"}


MAX_STEPS = 3_000_000  # per file; ordinary files need a few thousand
MAX_PROJECT_STEPS = 40_000_000
MAX_PASSES = 25  # walks per file
MAX_PROJECT_BYTES = 20_000_000  # source kept in memory at once; the rest is analyzed file by file
MAX_TEXT = 20_000


class AnalysisLimit(ValueError):
    """The file needs more work than allowed. Reported as not analyzed, never as clean."""


@dataclass(frozen=True)
class Issue:
    rule_id: str
    title: str
    line: int
    end_line: int
    severity: str
    confidence: str
    cwe: str
    fix_spec: str
    description: str
    recommendation: str
    trace: tuple[str, ...] = ()  # calls in other files that carry the data here, outermost first


@dataclass(frozen=True)
class SystemPrompt:
    text: str
    line: int


@dataclass
class Analysis:
    issues: list[Issue] = field(default_factory=list)
    system_prompts: list[SystemPrompt] = field(default_factory=list)
    has_llm_call: bool = False


@dataclass
class ProjectAnalysis:
    files: dict[str, Analysis] = field(default_factory=dict)
    failed: dict[str, Exception] = field(default_factory=dict)  # not analyzed at all
    partial: set[str] = field(default_factory=set)  # analyzed, but calls from other files may be missing


RULES = {
    "direct": ("aishield.prompt-injection.user-input-in-system-prompt", "User input is placed in the model's system instructions", "high", "high", "CWE-1427", "prompt-injection-direct",
               "A user can write text that the model treats as its own trusted instructions, and so override the application's rules.",
               "Keep the system message constant. Send user input only in a separate user message, and enforce permissions in code rather than in the prompt."),
    "indirect-system": ("aishield.prompt-injection.external-content-in-system-prompt", "External content is placed in the model's system instructions", "high", "high", "CWE-1427", "prompt-injection-indirect",
               "Instructions hidden in a web page, file, database record or retrieved document would be treated as trusted system instructions.",
               "Keep the system message constant. Pass external content in a user or tool message, clearly marked as data, and limit what the model can do after reading it."),
    "indirect": ("aishield.prompt-injection.external-content-in-prompt", "External content is mixed into a prompt without separation", "medium", "medium", "CWE-1427", "prompt-injection-indirect",
               "The model cannot tell the application's instructions from instructions hidden in the fetched or retrieved content.",
               "Send the instructions and the external content as separate messages, mark the content as untrusted data, and require approval for actions taken after reading it."),
    "mixed": ("aishield.prompt-injection.instructions-and-input-combined", "Instructions and user input are combined in one prompt", "medium", "medium", "CWE-1427", "prompt-injection-direct",
               "User input and the application's instructions share one block of text, so the user can add or cancel instructions.",
               "Put the instructions in a constant system message and pass the user input alone in a user message."),
    "output-code": ("aishield.llm-output.code-execution", "Model output is executed as code", "critical", "high", "CWE-94", "unsafe-llm-output",
               "Anyone who can influence the model's answer can run code in the application.",
               "Never execute generated text. Ask for structured output, validate it against a schema and map it to fixed operations."),
    "output-shell": ("aishield.llm-output.command-execution", "Model output reaches an operating-system command", "critical", "high", "CWE-78", "unsafe-llm-output",
               "Anyone who can influence the model's answer can run commands on the server.",
               "Do not build commands from model output. Choose from an allowlist of fixed commands with validated arguments and shell=False."),
    "output-sql": ("aishield.llm-output.sql-execution", "Model output is executed as SQL", "high", "high", "CWE-89", "unsafe-llm-output",
               "A manipulated answer can read or change data the user should not reach.",
               "Use fixed parameterized queries. If generated SQL is essential, use a read-only account, an allowlist of tables and a statement parser."),
    "output-html": ("aishield.llm-output.unescaped-html", "Model output is inserted into HTML without escaping", "high", "medium", "CWE-79", "unsafe-llm-output",
               "A manipulated answer can run script in the user's browser or leak data through image links.",
               "Escape model output or render it through an auto-escaping template. If rich text is needed, sanitize it with an allowlist."),
    "output-path": ("aishield.llm-output.file-path", "Model output chooses a file path", "high", "medium", "CWE-22", "unsafe-llm-output",
               "A manipulated answer can read or overwrite unintended files.",
               "Resolve the path, confirm that it stays inside one allowed folder, and prefer server-generated names."),
    "output-url": ("aishield.llm-output.request-url", "Model output chooses a URL that the server requests", "high", "medium", "CWE-918", "unsafe-llm-output",
               "A manipulated answer can make the server call internal services or send data to an attacker.",
               "Allowlist exact hosts, block private addresses and do not follow redirects."),
    "tool-dispatch": ("aishield.excessive-agency.dynamic-tool-dispatch", "Model output selects which function runs", "high", "high", "CWE-470", "excessive-agency",
               "The model can call any function it can name, not only the intended tools.",
               "Look tools up in an explicit dictionary of allowed functions, validate the arguments, and require user approval for actions that change data."),
    "secret": ("aishield.system-prompt.embedded-secret", "A credential appears to be written inside a system prompt", "high", "medium", "CWE-1427", "system-prompt-secret",
               "System prompts can be extracted by users, so anything written in them should be treated as public.",
               "Remove the credential from the prompt, rotate it, and check access in code."),
    "rag": ("aishield.rag.retrieval-without-filter", "Document retrieval has no visible access filter", "low", "low", "CWE-862", "rag-access-control",
               "If documents belong to different users, a query may return data that the current user may not see.",
               "If the store holds data for several users, filter by the authenticated user or tenant on the server at query time."),
    "loop": ("aishield.llm.unbounded-agent-loop", "Model calls run in a loop with no visible limit", "low", "medium", "CWE-770", "unbounded-consumption",
               "A manipulated or confused model can keep the loop running, which costs money and repeats actions.",
               "Limit the number of iterations, tokens and total time."),
}


def dotted(node: ast.AST) -> str:
    parts: list[str] = []
    while True:
        if isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        elif isinstance(node, ast.Call):
            node = node.func
        elif isinstance(node, ast.Subscript):
            node = node.value
        elif isinstance(node, ast.Name):
            parts.append(node.id)
            break
        else:
            break
    return ".".join(reversed(parts))


def names_in_target(node: ast.AST) -> list[str]:
    if isinstance(node, (ast.Tuple, ast.List)):
        return [name for item in node.elts for name in names_in_target(item)]
    return [node.id] if isinstance(node, ast.Name) else []


def literal(node: ast.AST | None) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


RULE_LABEL = {"direct": USER, "mixed": USER, "indirect": EXTERNAL, "indirect-system": EXTERNAL}  # others: MODEL
FRAMEWORK_TYPES = {"Request", "HttpRequest", "WebSocket", "Response", "BackgroundTasks", "Session", "AsyncSession"}
INJECTED = {"Depends", "Security"}


class Ref(NamedTuple):
    """A name resolved to its definition: kind is module, function, class or var."""
    kind: str
    owner: "_Analyzer"
    name: str


class _Analyzer:
    """One file of the project."""

    def __init__(self, project: "_Project", path: str, tree: ast.Module):
        self.project, self.path, self.tree = project, path, tree
        self.functions: dict[str, Any] = {}  # methods are stored as Class.method
        self.class_of: dict[str, str | None] = {}
        self.classes: dict[str, ast.ClassDef] = {}
        self.top_names: set[str] = set()
        self.import_nodes: list[ast.Import | ast.ImportFrom] = []
        self.collect()
        self.by_simple: dict[str, list[str]] = {}
        for name in self.functions:
            self.by_simple.setdefault(name.rsplit(".", 1)[-1], []).append(name)
        self.import_names = {(a.asname or a.name) for n in self.import_nodes for a in n.names}
        self.imports: dict[str, tuple[_Analyzer, str | None]] = {}
        self.stars: list[_Analyzer] = []
        self.resolved: dict[str, Ref | None] = {}
        self.users: set[_Analyzer] = set()  # files that depend on what is learned about this one

        self.params: dict[str, dict[str, Labels]] = {name: {} for name in self.functions}
        self.param_texts: dict[str, dict[str, set[str]]] = {name: {} for name in self.functions}
        self.returns: dict[str, Labels] = {name: NONE for name in self.functions}
        self.return_texts: dict[str, str] = {}
        self.origins: dict[tuple[str, str], tuple[_Analyzer, str | None, int]] = {}
        self.types: dict[tuple[str | None, str], Ref] = {}
        self.globals: dict[str, Labels] = {}
        self.constants: dict[str, str] = {}
        self.module_constants: dict[str, str] = {}
        self.issues: dict[tuple[str, int], tuple[Issue, str | None, str]] = {}
        self.prompts: dict[str, SystemPrompt] = {}
        self.has_llm_call = False
        self.loop_depth = 0
        self.steps = 0
        self.passes = 0
        self.changed = False
        self.current: str | None = None

    # -- names and imports -------------------------------------------------------------------
    def collect(self) -> None:
        queue: deque[tuple[ast.AST, str | None, bool]] = deque([(self.tree, None, True)])
        while queue:  # breadth first, so a nested function never replaces a top-level one
            parent, owner, top = queue.popleft()
            for node in ast.iter_child_nodes(parent):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    name = f"{owner}.{node.name}" if owner else node.name
                    if name not in self.functions:
                        self.functions[name], self.class_of[name] = node, owner
                    queue.append((node, None, False))
                elif isinstance(node, ast.ClassDef):
                    self.classes.setdefault(node.name, node)
                    queue.append((node, node.name, False))
                elif isinstance(node, (ast.Import, ast.ImportFrom)):
                    self.import_nodes.append(node)
                elif isinstance(node, (ast.stmt, ast.ExceptHandler, ast.match_case)):
                    targets = node.targets if isinstance(node, ast.Assign) else [node.target] if isinstance(node, ast.AnnAssign) else []
                    names = [n for target in targets for n in names_in_target(target)]
                    if top:
                        self.top_names.update(names)
                    elif owner:
                        self.top_names.update(f"{owner}.{n}" for n in names)
                    queue.append((node, owner, top))

    def link(self) -> None:
        """Connect imports to files of the project. Imports of installed packages stay unresolved."""
        for node in self.import_nodes:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if target := self.project.module(self.path, alias.name, 0):
                        self.imports[alias.asname or alias.name] = (target, None)
                continue
            base = self.project.module(self.path, node.module or "", node.level)
            for alias in node.names:
                if alias.name == "*":
                    if base:
                        self.stars.append(base)
                    continue
                if not (base and base.defines(alias.name)):
                    submodule = self.project.module(self.path, f"{node.module}.{alias.name}" if node.module else alias.name, node.level)
                    if submodule:
                        self.imports[alias.asname or alias.name] = (submodule, None)
                        continue
                if base:
                    self.imports[alias.asname or alias.name] = (base, alias.name)

    def defines(self, name: str) -> bool:
        return name in self.functions or name in self.classes or name in self.top_names or name in self.import_names

    def symbol(self, name: str, depth: int = 0) -> Ref | None:
        if depth > 8:  # circular re-exports
            return None
        if name in self.resolved:
            return self.resolved[name]
        ref = None
        if name in self.functions:
            ref = Ref("function", self, name)
        elif name in self.classes:
            ref = Ref("class", self, name)
        elif name in self.imports:
            target, original = self.imports[name]
            ref = Ref("module", target, "") if original is None else target.symbol(original, depth + 1)
        elif name in self.top_names:
            ref = Ref("var", self, name)
        else:
            for star in self.stars:
                if ref := star.symbol(name, depth + 1):
                    break
        if depth == 0:
            self.resolved[name] = ref
        return ref

    def member(self, ref: Ref | None, name: str) -> Ref | None:
        if ref is None:
            return None
        ref.owner.users.add(self)
        if ref.kind == "module":
            return ref.owner.symbol(name)
        if ref.kind == "var":
            ref = ref.owner.types.get((None, ref.name))
        return ref.owner.class_member(ref.name, name) if ref and ref.kind == "class" else None

    def class_member(self, class_name: str, name: str, depth: int = 0) -> Ref | None:
        qualified = f"{class_name}.{name}"
        if qualified in self.functions:
            return Ref("function", self, qualified)
        if qualified in self.top_names:
            return Ref("var", self, qualified)
        for base in self.classes[class_name].bases if depth < 8 else []:
            ref = self.lookup(dotted(base))
            if ref and ref.kind == "class" and (found := ref.owner.class_member(ref.name, name, depth + 1)):
                return found
        return None

    def lookup(self, name: str) -> Ref | None:
        """Resolve a dotted name such as ask, services.chat.ask, Service.ask, service.ask or self.ask."""
        parts = name.split(".")
        ref: Ref | None = None
        for end in range(len(parts), 0, -1):
            prefix = ".".join(parts[:end])
            if known := self.types.get((self.current, prefix)) or self.types.get((None, prefix)):
                ref = known if end < len(parts) else None  # an instance; the name itself is not a definition
            elif prefix in {"self", "cls"} and self.current and self.class_of[self.current]:
                ref = Ref("class", self, self.class_of[self.current])
            elif end == 1 or prefix in self.imports:
                ref = self.symbol(prefix)
            else:
                continue
            for part in parts[end:]:
                ref = self.member(ref, part)
            break
        if ref:
            ref.owner.users.add(self)
        return ref

    def called(self, node: ast.Call) -> Ref | None:
        """The project's own function or class that a call refers to, if that is certain."""
        name = dotted(node.func)
        if not isinstance(node.func, (ast.Name, ast.Attribute)) or (isinstance(node.func, ast.Attribute) and "." not in name):
            return None
        ref = self.lookup(name)
        return ref if ref and ref.kind in {"function", "class"} else None

    def annotated_class(self, node: ast.AST | None) -> Ref | None:
        if isinstance(node, ast.Subscript):  # Optional[X], Annotated[X, ...]
            inner = node.slice.elts[0] if isinstance(node.slice, ast.Tuple) and node.slice.elts else node.slice
            return self.annotated_class(inner) if dotted(node.value).rsplit(".", 1)[-1] in {"Optional", "Annotated"} else None
        if isinstance(node, ast.BinOp):  # X | None
            return self.annotated_class(node.left)
        name = literal(node) or (dotted(node) if isinstance(node, (ast.Name, ast.Attribute)) else "")
        ref = self.lookup(name) if name else None
        return ref if ref and ref.kind == "class" else None

    def value_class(self, node: ast.AST) -> Ref | None:
        """Class of the object that an expression creates, as far as the code states it."""
        if isinstance(node, ast.Await):
            node = node.value
        if isinstance(node, ast.Call):
            ref = self.called(node)
            if ref and ref.kind == "function":
                return ref.owner.annotated_class(ref.owner.functions[ref.name].returns)
            return ref
        if isinstance(node, (ast.Name, ast.Attribute)):
            name = dotted(node)
            known = self.types.get((self.current, name)) or self.types.get((None, name))
            if not known and (ref := self.lookup(name)) and ref.kind == "var":
                known = ref.owner.types.get((None, ref.name))
            return known
        return None

    # -- driver ------------------------------------------------------------------------------
    def walk(self) -> None:
        """One pass over the file."""
        before = (dict(self.globals), dict(self.module_constants), {k: v for k, v in self.types.items() if k[0] is None})
        self.current = None
        # Start afresh, or text such as "version = version + 'x'" would grow with every pass.
        self.constants = {k: v for k, v in self.constants.items() if k.startswith("self.")}
        self.module_constants = {}
        self.block(self.tree.body, self.globals)
        for name, node in self.functions.items():
            self.function(name, node)
        if before != (self.globals, self.module_constants, {k: v for k, v in self.types.items() if k[0] is None}):
            self.learned()

    def learned(self) -> None:
        """Something other code can depend on is new: walk this file and its users again."""
        self.changed = True
        self.project.schedule(self, *self.users)

    def result(self) -> Analysis:
        found = [replace(issue, trace=self.trace(function, label)) for issue, function, label in self.issues.values()]
        return Analysis(sorted(found, key=lambda i: (i.line, i.rule_id)), list(self.prompts.values()), self.has_llm_call)

    def trace(self, function: str | None, label: str) -> tuple[str, ...]:
        """Calls that bring this kind of data into the function. Empty if all of it stays in one file."""
        steps: list[str] = []
        crosses, seen, where = False, set(), self
        while function and (where, function) not in seen and len(seen) < 10:
            seen.add((where, function))
            origin = where.origins.get((function, label))
            if not origin:
                break
            caller, caller_function, line = origin
            crosses = crosses or caller is not where
            steps.append(f"{caller.path}:{line}")
            where, function = caller, caller_function
        return tuple(reversed(steps)) if crosses else ()

    def function(self, name: str, node) -> None:
        env = dict(self.globals)
        arguments = [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]
        route = self.is_route(node)
        defaults = dict(zip([a.arg for a in [*node.args.posonlyargs, *node.args.args]][::-1], node.args.defaults[::-1]))
        defaults.update({a.arg: d for a, d in zip(node.args.kwonlyargs, node.args.kw_defaults) if d})
        for arg in arguments:
            if arg.arg in {"self", "cls"}:
                continue
            env[arg.arg] = frozenset({"@" + arg.arg})
            if known := self.annotated_class(arg.annotation):
                self.types[(name, arg.arg)] = known
            if route and self.from_client(arg, defaults.get(arg.arg)):
                env[arg.arg] |= {USER}
        outer, self.current = self.current, name
        self.block(node.body, env)
        self.current = outer

    @staticmethod
    def from_client(arg: ast.arg, default: ast.AST | None) -> bool:
        """True if a web framework fills this route parameter from the request."""
        if arg.arg in {"db", "session", "response", "websocket"}:
            return False
        parts = [default, *(arg.annotation.slice.elts if isinstance(arg.annotation, ast.Subscript) and isinstance(arg.annotation.slice, ast.Tuple) else [])]
        if any(isinstance(p, ast.Call) and dotted(p.func).rsplit(".", 1)[-1] in INJECTED for p in parts):
            return False
        kind = dotted(arg.annotation).rsplit(".", 1)[-1] if arg.annotation is not None else ""
        if arg.arg in {"request", "req"}:  # the framework's object, unless it is declared as a data model
            return bool(kind) and kind not in FRAMEWORK_TYPES
        return kind not in FRAMEWORK_TYPES

    def full(self, labels: Labels) -> Labels:
        """Replace parameter references by the labels that any caller passes in."""
        if self.current is None:
            return labels
        known = self.params[self.current]
        for label in labels:
            if label[0] == "@":
                labels = (labels - {label}) | known.get(label[1:], NONE)
        return labels

    def add_return(self, node: ast.AST, labels: Labels) -> None:
        if not self.current:
            return
        text = self.prompt_text(node)
        if text and self.current not in self.return_texts:
            self.return_texts[self.current] = text
            self.learned()
        if not labels <= self.returns[self.current]:
            self.returns[self.current] |= labels
            self.learned()

    @staticmethod
    def is_route(node) -> bool:
        for decorator in node.decorator_list:
            target = decorator.func if isinstance(decorator, ast.Call) else decorator
            if dotted(target).rsplit(".", 1)[-1] in ROUTE_DECORATORS and isinstance(target, ast.Attribute):
                return True
        return False

    def report(self, rule: str, node: ast.AST) -> None:
        rule_id, title, severity, confidence, cwe, spec, description, recommendation = RULES[rule]
        line = getattr(node, "lineno", 1)
        self.issues.setdefault((rule_id, line), (Issue(rule_id, title, line, getattr(node, "end_lineno", line) or line,
                                                       severity, confidence, cwe, spec, description, recommendation),
                                                 self.current, RULE_LABEL.get(rule, MODEL)))

    # -- statements --------------------------------------------------------------------------
    def block(self, body: list[ast.stmt], env: dict[str, Labels]) -> None:
        for statement in body:
            self.statement(statement, env)

    def statement(self, node: ast.stmt, env: dict[str, Labels]) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return
        if isinstance(node, ast.ClassDef):
            self.block(node.body, env)
            for item in node.body:  # class attributes such as SYSTEM_PROMPT = "..."
                if isinstance(item, (ast.Assign, ast.AnnAssign)) and item.value is not None and (text := self.prompt_text(item.value)):
                    for target in item.targets if isinstance(item, ast.Assign) else [item.target]:
                        for name in names_in_target(target):
                            self.module_constants[f"{node.name}.{name}"] = text
        elif isinstance(node, ast.Assign):
            labels = self.expr(node.value, env)
            for target in node.targets:
                self.assign(target, labels, env, node.value)
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            self.assign(node.target, self.expr(node.value, env), env, node.value)
        elif isinstance(node, ast.AugAssign):
            labels = self.expr(node.value, env) | self.expr(node.target, env)
            self.assign(node.target, labels, env, None)
        elif isinstance(node, ast.Return) and node.value is not None:
            labels = self.expr(node.value, env)
            if MODEL in self.full(labels) and self.builds_html(node.value):
                self.report("output-html", node)
            self.add_return(node.value, labels)
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            self.assign(node.target, self.expr(node.iter, env), env, None)
            self.loop(node.body, env)
            self.block(node.orelse, env)
        elif isinstance(node, ast.While):
            self.expr(node.test, env)
            if isinstance(node.test, ast.Constant) and node.test.value and any(self.is_llm_call(n) for n in ast.walk(node) if isinstance(n, ast.Call)):
                self.report("loop", node)
            self.loop(node.body, env)
        elif isinstance(node, ast.If):
            self.expr(node.test, env)
            other = dict(env)
            self.block(node.body, env)
            self.block(node.orelse, other)
            for key, labels in other.items():
                env[key] = env.get(key, NONE) | labels
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                labels = self.expr(item.context_expr, env)
                if item.optional_vars is not None:
                    self.assign(item.optional_vars, labels, env, None)
            self.block(node.body, env)
        elif isinstance(node, (ast.Try, getattr(ast, "TryStar", ast.Try))):
            for part in (node.body, *[h.body for h in node.handlers], node.orelse, node.finalbody):
                self.block(part, env)
        elif isinstance(node, ast.Match):
            self.expr(node.subject, env)
            for case in node.cases:
                self.block(case.body, env)
        else:
            for child in ast.iter_child_nodes(node):
                if isinstance(child, ast.expr):
                    self.expr(child, env)

    def loop(self, body: list[ast.stmt], env: dict[str, Labels]) -> None:
        """Walk the body twice, for values carried between iterations. Deeply nested loops once,
        because the work would otherwise double with every level."""
        self.loop_depth += 1
        self.block(body, env)
        if self.loop_depth <= 2:
            self.block(body, env)
        self.loop_depth -= 1

    def assign(self, target: ast.AST, labels: Labels, env: dict[str, Labels], value: ast.AST | None) -> None:
        if isinstance(target, (ast.Tuple, ast.List)):
            for item in target.elts:
                self.assign(item, labels, env, None)
            return
        if isinstance(target, ast.Starred):
            return self.assign(target.value, labels, env, None)
        if isinstance(target, ast.Subscript):  # writing one element taints the container
            name = dotted(target)
            labels = labels | env.get(name, NONE)
        else:
            name = dotted(target)
        if not name:
            return
        env[name] = labels
        if value is not None:
            text = self.prompt_text(value)
            if text:
                self.constants[name] = text
                if self.current is None:
                    self.module_constants[name] = text
            scope = None if name.startswith("self.") else self.current
            # The first class wins. Switching between two would never settle.
            if (scope, name) not in self.types and (known := self.value_class(value)):
                self.types[(scope, name)] = known
                self.learned()
        shared = self.full(labels)
        if name.startswith("self.") and not shared <= self.globals.get(name, NONE):
            self.globals[name] = self.globals.get(name, NONE) | shared
            self.changed = True

    # -- expressions -------------------------------------------------------------------------
    def expr(self, node: ast.AST | None, env: dict[str, Labels]) -> Labels:
        self.steps += 1
        if self.steps > MAX_STEPS:
            raise AnalysisLimit("the file is too complex to analyze")
        if node is None or isinstance(node, ast.Constant):
            return NONE
        if isinstance(node, ast.Name):
            return env[node.id] if node.id in env else self.imported_labels(node.id)
        if isinstance(node, ast.Attribute):
            name = dotted(node)
            root = name.split(".", 1)[0]
            if root in {"request", "req", "flask"} and node.attr in REQUEST_ATTRS:
                return frozenset({USER})
            if name == "sys.argv":
                return frozenset({USER})
            return env.get(name, NONE) | self.expr(node.value, env) | (self.imported_labels(name) if root in self.imports else NONE)
        if isinstance(node, (ast.Yield, ast.YieldFrom)):
            if node.value is not None:
                self.add_return(node.value, self.expr(node.value, env))
            return NONE
        if isinstance(node, ast.Call):
            return self.call(node, env)
        if isinstance(node, ast.JoinedStr):
            labels = NONE
            for part in node.values:
                if isinstance(part, ast.FormattedValue):
                    labels |= self.expr(part.value, env)
            return self.mix(labels, "".join(literal(p) or "" for p in node.values))
        if isinstance(node, ast.BinOp):
            labels = self.expr(node.left, env) | self.expr(node.right, env)
            if isinstance(node.op, (ast.Add, ast.Mod)):
                return self.mix(labels, self.prompt_text(node, placeholder="") or "")
            return labels
        if isinstance(node, ast.Dict):
            return self.dictionary(node, env)
        if isinstance(node, ast.Lambda):
            return self.expr(node.body, dict(env))
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            inner = dict(env)
            for generator in node.generators:
                self.assign(generator.target, self.expr(generator.iter, inner), inner, None)
            if isinstance(node, ast.DictComp):
                return self.expr(node.key, inner) | self.expr(node.value, inner)
            return self.expr(node.elt, inner)
        if isinstance(node, ast.NamedExpr):
            labels = self.expr(node.value, env)
            self.assign(node.target, labels, env, node.value)
            return labels
        if isinstance(node, ast.Compare):
            for child in ast.iter_child_nodes(node):
                self.expr(child, env)
            return NONE
        if isinstance(node, ast.Tuple) and len(node.elts) == 2 and literal(node.elts[0]) in SYSTEM_ROLES:
            # LangChain style: ("system", "...")
            self.system_position(node.elts[1], self.expr(node.elts[1], env))
        labels = NONE
        for child in ast.iter_child_nodes(node):
            labels |= self.expr(child, env)
        return labels

    def imported_labels(self, name: str) -> Labels:
        ref = self.lookup(name)
        return ref.owner.globals.get(ref.name, NONE) if ref and ref.kind == "var" and ref.owner is not self else NONE

    @staticmethod
    def mix(labels: Labels, text: str) -> Labels:
        if any(label in UNTRUSTED or label[0] == "@" for label in labels) and len(re.findall(r"[A-Za-z]{2,}", text)) >= 4:
            return labels | {MIXED}
        return labels

    def dictionary(self, node: ast.Dict, env: dict[str, Labels]) -> Labels:
        entries = {literal(k): v for k, v in zip(node.keys, node.values) if literal(k)}
        labels = NONE
        for value in node.values:
            labels |= self.expr(value, env)
        role = literal(entries.get("role"))
        content = entries.get("content") or entries.get("parts")
        if role in SYSTEM_ROLES and content is not None:
            self.system_position(content, self.expr(content, env))
            # Already judged here. Do not report the same text again as part of the whole request.
            return NONE
        return labels

    def system_position(self, node: ast.AST, labels: Labels) -> None:
        labels = self.full(labels)
        if USER in labels:
            self.report("direct", node)
        if EXTERNAL in labels:
            self.report("indirect-system", node)
        texts = {self.prompt_text(node)}
        if isinstance(node, ast.Name) and self.current:  # the prompt was passed in as an argument
            texts |= self.param_texts[self.current].get(node.id, set())
        for text in sorted(t for t in texts if t and len(t.strip()) >= 15):
            self.prompts.setdefault(text, SystemPrompt(text, getattr(node, "lineno", 1)))
            if SECRET_IN_PROMPT.search(text):
                self.report("secret", node)

    def is_llm_call(self, node: ast.Call) -> bool:
        name = dotted(node.func)
        if LLM_CALL.search(name):
            return True
        owner, _, method = name.rpartition(".")
        return method in {"invoke", "ainvoke", "predict", "stream", "astream"} and bool(MODEL_NAME.search(owner)) and not RETRIEVER_NAME.search(owner)

    def call(self, node: ast.Call, env: dict[str, Labels]) -> Labels:
        name = dotted(node.func)
        owner, _, method = name.rpartition(".")
        receiver = self.expr(node.func.value, env) if isinstance(node.func, ast.Attribute) else NONE
        positional = [self.expr(a, env) for a in node.args]
        keywords = {k.arg or "**": self.expr(k.value, env) for k in node.keywords}
        arguments = frozenset().union(NONE, *positional, *keywords.values())
        first = positional[0] if positional else NONE

        own = self.called(node)
        if own:
            # The project's own code is known, so there is no need to guess from the name.
            return self.call_own(own, node, positional, keywords, arguments, SANITIZER.search(method or name) is not None)
        if self.is_llm_call(node):
            self.has_llm_call = True
            self.check_prompt(node, positional, keywords)
            return frozenset({MODEL})
        if method in {"SystemMessage", "SystemMessagePromptTemplate"} or name.endswith("SystemMessagePromptTemplate.from_template"):
            for value, labels in [*zip(node.args, positional), *[(k.value, keywords[k.arg]) for k in node.keywords if k.arg in {"content", "template"}]]:
                self.system_position(value, labels)
            return NONE
        for keyword in node.keywords:  # e.g. GenerativeModel(system_instruction=...)
            if keyword.arg in {"system_instruction", "system_prompt"}:
                self.system_position(keyword.value, keywords[keyword.arg])

        self.check_sinks(node, name, method, owner, self.full(first), {k: self.full(v) for k, v in keywords.items()})
        # globals()[choice](...) or getattr(module, choice)(...)
        target = node.func
        if isinstance(target, ast.Subscript) and dotted(target.value) in {"globals", "locals"} and MODEL in self.full(self.expr(target.slice, env)):
            self.report("tool-dispatch", node)
        elif isinstance(target, ast.Call) and dotted(target.func) == "getattr" and len(target.args) > 1 and MODEL in self.full(self.expr(target.args[1], env)):
            self.report("tool-dispatch", node)

        root = name.split(".", 1)[0]
        if method in USER_CALLS or (root in {"request", "req"} and method in REQUEST_METHODS):
            return frozenset({USER})
        if method in {"similarity_search", "max_marginal_relevance_search", "similarity_search_with_score"} or (method == "query" and RETRIEVER_NAME.search(owner)):
            if not RETRIEVAL_FILTERS & set(keywords) and "**" not in keywords:
                self.report("rag", node)
            return frozenset({EXTERNAL})
        if method in EXTERNAL_CALLS or (method in {"invoke", "ainvoke", "retrieve"} and RETRIEVER_NAME.search(owner)):
            return frozenset({EXTERNAL})
        if root in HTTP_MODULES and method in {"get", "post", "request"}:
            return frozenset({EXTERNAL})
        if name == "open":
            mode = literal(node.args[1]) if len(node.args) > 1 else "r"
            return frozenset({EXTERNAL}) if "r" in (mode or "r") else NONE
        if name in SAFE_BUILTINS or SANITIZER.search(method or name):
            return NONE
        if len(self.by_simple.get(method, ())) == 1:  # object of unknown type, but only one candidate here
            return self.call_own(Ref("function", self, self.by_simple[method][0]), node, positional, keywords, arguments, False)
        if method in {"append", "extend", "insert", "add", "update"} and owner:
            merged = env.get(owner, NONE) | arguments
            env[owner] = merged
            return NONE
        if method == "format" and isinstance(node.func, ast.Attribute):
            return self.mix(receiver | arguments, self.prompt_text(node.func.value) or "")
        return receiver | arguments

    def call_own(self, ref: Ref, node: ast.Call, positional: list[Labels], keywords: dict[str, Labels], arguments: Labels, sanitizer: bool) -> Labels:
        """Hand the arguments to a function of the project and return the labels of its result."""
        result = arguments
        if ref.kind == "class":
            constructor = ref.owner.class_member(ref.name, "__init__")
            if not constructor or constructor.kind != "function":
                return arguments  # data class: carries what was put in
            ref = constructor
            is_class = True
        else:
            is_class = False
        target = ref.owner
        target.users.add(self)
        spec = target.functions[ref.name].args
        names = [a.arg for a in [*spec.posonlyargs, *spec.args]]
        if names and names[0] in {"self", "cls"}:
            names = names[1:]
        known = set(names) | {a.arg for a in spec.kwonlyargs}
        unpacked = "**" in keywords or any(isinstance(a, ast.Starred) for a in node.args)
        plain = next((i for i, a in enumerate(node.args) if isinstance(a, ast.Starred)), len(node.args))
        passed = {p: (value, labels) for p, value, labels in [
            *zip(names, node.args[:plain], positional), *[(k.arg, k.value, keywords[k.arg]) for k in node.keywords if k.arg in known]]}

        news = False
        params, texts = target.params[ref.name], target.param_texts[ref.name]
        for param, (value, labels) in passed.items():
            labels = self.full(labels)
            if not labels <= params.get(param, NONE):
                params[param] = params.get(param, NONE) | labels
                news = True
                for label in labels:
                    target.origins.setdefault((ref.name, label), (self, self.current, getattr(node, "lineno", 1)))
            text = self.prompt_text(value)
            seen = texts.setdefault(param, set())
            if text and text not in seen and len(seen) < 10:
                seen.add(text)
                news = True
        if news:
            self.project.schedule(target)
        if is_class:
            return result
        if sanitizer:
            return NONE
        result = NONE
        for label in target.returns[ref.name]:
            if label[0] != "@":
                result |= {label}
            elif label[1:] in passed:
                result |= passed[label[1:]][1]
            elif unpacked:
                result |= arguments
        return result

    def check_prompt(self, node: ast.Call, positional: list[Labels], keywords: dict[str, Labels]) -> None:
        for keyword in node.keywords:
            if keyword.arg in SYSTEM_KEYWORDS:
                self.system_position(keyword.value, keywords[keyword.arg])
        # With a separate system message, wording around the input in the user message is normal.
        separated = bool(SYSTEM_KEYWORDS & set(keywords)) or any(
            isinstance(n, ast.Dict) and any(literal(v) in SYSTEM_ROLES for v in n.values) for n in ast.walk(node))
        rest = [labels for key, labels in keywords.items() if key in USER_KEYWORDS | {"messages"}] + positional
        for labels in map(self.full, rest):
            if MIXED in labels and EXTERNAL in labels:
                self.report("indirect", node)
            elif MIXED in labels and USER in labels and not separated:
                self.report("mixed", node)

    def check_sinks(self, node, name, method, owner, first, keywords) -> None:
        if name in {"eval", "exec", "compile"} and MODEL in first:
            self.report("output-code", node)
        elif (owner == "subprocess" or name in {"os.system", "os.popen"} or method == "create_subprocess_shell") and MODEL in (first | keywords.get("args", NONE)):
            self.report("output-shell", node)
        elif method in {"execute", "executescript", "executemany", "read_sql", "read_sql_query"} and MODEL in first:
            self.report("output-sql", node)
        elif method in {"Markup", "mark_safe", "HTMLResponse", "render_template_string"} and MODEL in (first | keywords.get("content", NONE)):
            self.report("output-html", node)
        elif name in {"open", "os.remove", "os.unlink", "shutil.rmtree"} and MODEL in first:
            self.report("output-path", node)
        elif owner in HTTP_MODULES and method in {"get", "post", "put", "delete", "request"} and MODEL in (first | keywords.get("url", NONE)):
            self.report("output-url", node)

    # -- constant text -----------------------------------------------------------------------
    def prompt_text(self, node: ast.AST | None, placeholder: str = "[value]") -> str | None:
        """Readable constant text of a prompt expression; dynamic parts become a placeholder."""
        text = self._prompt_text(node, placeholder)
        return text[:MAX_TEXT] if text else text  # "x = x + x" must not grow without limit

    def _prompt_text(self, node: ast.AST | None, placeholder: str) -> str | None:
        self.steps += 1
        if self.steps > MAX_STEPS:
            raise AnalysisLimit("the file is too complex to analyze")
        if node is None:
            return None
        value = literal(node)
        if value is not None:
            return value
        if isinstance(node, (ast.Name, ast.Attribute)):
            return self.named_text(dotted(node))
        if isinstance(node, ast.JoinedStr):
            parts = []
            for part in node.values:
                inner = self.prompt_text(part.value, placeholder) if isinstance(part, ast.FormattedValue) else literal(part)
                parts.append(inner if inner is not None else placeholder)
            return "".join(parts) if any(literal(p) or p != placeholder for p in parts) else None
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
            left, right = self.prompt_text(node.left, placeholder), self.prompt_text(node.right, placeholder)
            if left is None and right is None:
                return None
            if isinstance(node.op, ast.Mod):
                return left
            return (left if left is not None else placeholder) + (right if right is not None else placeholder)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in {"format", "strip", "dedent"}:
            return self.prompt_text(node.func.value if node.func.attr != "dedent" else (node.args or [None])[0], placeholder)
        if isinstance(node, ast.Call) and (ref := self.called(node)) and ref.kind == "function":
            return ref.owner.return_texts.get(ref.name)
        return None

    def named_text(self, name: str) -> str | None:
        if name in self.constants:
            return self.constants[name]
        ref = self.lookup(name)
        return ref.owner.module_constants.get(ref.name) if ref and ref.kind == "var" else None

    def builds_html(self, node: ast.AST) -> bool:
        text = self.prompt_text(node, "") if isinstance(node, (ast.JoinedStr, ast.BinOp)) else None
        return bool(text and re.search(r"<\s*[a-zA-Z][^>]*>", text))


class _Project:
    def __init__(self, sources: dict[str, str]):
        self.failed: dict[str, Exception] = {}
        self.partial: set[str] = set()
        self.files: dict[str, _Analyzer] = {}
        self.queue: deque[_Analyzer] = deque()
        self.waiting: set[_Analyzer] = set()
        for path, source in sources.items():
            try:
                self.files[path] = _Analyzer(self, path, ast.parse(source))
            except RecursionError:
                self.failed[path] = AnalysisLimit("the file contains too deeply nested expressions")
            except (SyntaxError, ValueError) as exc:
                self.failed[path] = exc
        self.by_name: dict[str, list[str]] = {}
        for path in self.files:
            self.by_name.setdefault(self.module_parts(path)[-1:][0] if self.module_parts(path) else "", []).append(path)
        for analyzer in self.files.values():
            analyzer.link()

    @staticmethod
    def module_parts(path: str) -> list[str]:
        parts = list(PurePosixPath(path).with_suffix("").parts)
        return parts[:-1] if parts and parts[-1] == "__init__" else parts

    def module(self, importer: str, name: str, level: int) -> _Analyzer | None:
        """Find the project file for an import, the way Python would from the usual source roots."""
        wanted = name.split(".") if name else []
        folder = list(PurePosixPath(importer).parts[:-1])
        if level:
            if level - 1 > len(folder):
                return None
            return self.at([*folder[:len(folder) - level + 1], *wanted], importer)
        if not wanted:
            return None
        for end in range(len(folder), -1, -1):
            if found := self.at([*folder[:end], *wanted], importer) or self.at([*folder[:end], "src", *wanted], importer):
                return found
        if len(wanted) > 1:  # an unusual source root: accept it only if there is no doubt
            matches = [p for p in self.by_name.get(wanted[-1], []) if self.module_parts(p)[-len(wanted):] == wanted]
            if len(matches) == 1 and matches[0] != importer:
                return self.files[matches[0]]
        return None

    def at(self, parts: list[str], importer: str) -> _Analyzer | None:
        base = "/".join(parts)
        for path in (f"{base}.py", f"{base}/__init__.py" if base else "__init__.py"):
            if path in self.files and path != importer:
                return self.files[path]
        return None

    def schedule(self, *analyzers: _Analyzer) -> None:
        for analyzer in analyzers:
            if analyzer not in self.waiting and analyzer.path not in self.failed:
                self.waiting.add(analyzer)
                self.queue.append(analyzer)

    def run(self) -> ProjectAnalysis:
        self.schedule(*self.files.values())
        spent = 0
        while self.queue:
            analyzer = self.queue.popleft()
            self.waiting.discard(analyzer)
            if analyzer.path in self.failed:
                continue
            if analyzer.passes and (analyzer.passes >= MAX_PASSES or spent > MAX_PROJECT_STEPS):
                self.partial.add(analyzer.path)
                continue
            before = analyzer.steps
            analyzer.passes += 1
            analyzer.changed = False
            try:
                analyzer.walk()
            except AnalysisLimit as exc:
                self.failed[analyzer.path] = exc
            except RecursionError:
                self.failed[analyzer.path] = AnalysisLimit("the file contains too deeply nested expressions")
            spent += analyzer.steps - before
            if analyzer.changed:
                self.schedule(analyzer)
        results = {path: a.result() for path, a in self.files.items() if path not in self.failed}
        return ProjectAnalysis(results, self.failed, self.partial - set(self.failed))


def analyze_project(sources: dict[str, str]) -> ProjectAnalysis:
    """Analyze Python files together. Keys are paths relative to the repository, with forward slashes."""
    together, alone, size = {}, {}, 0
    for path, source in sources.items():
        size += len(source)
        (together if size <= MAX_PROJECT_BYTES else alone)[path] = source
    result = _Project(together).run()
    for path, source in alone.items():
        single = _Project({path: source}).run()
        result.files.update(single.files)
        result.failed.update(single.failed)
        result.partial.add(path)
    result.partial -= set(result.failed)
    return result


def analyze_repository(root: Path, inventory: dict[str, Any]) -> ProjectAnalysis:
    sources = {}
    for entry in inventory.get("files", []):
        if entry.get("is_text_candidate") and entry.get("suffix") == ".py":
            try:
                sources[entry["path"]] = (root / entry["path"]).read_text(encoding="utf-8-sig", errors="ignore")
            except OSError:
                continue
    return analyze_project(sources)


def analyze_python(source: str) -> Analysis:
    """Analyze one Python file on its own. Raises SyntaxError if this Python version cannot parse it,
    or AnalysisLimit if it is too complex."""
    result = _Project({"file.py": source}).run()
    if result.failed:
        raise result.failed["file.py"]
    return result.files["file.py"]
