"""Static prompt-injection analysis for Python source.

Follows untrusted data through assignments, string building and calls between functions of one
file, and reports where it reaches a model instruction, or where model output reaches a dangerous
operation. Source is parsed, never executed. Flows that cross files are not followed.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field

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


@dataclass(frozen=True)
class SystemPrompt:
    text: str
    line: int


@dataclass
class Analysis:
    issues: list[Issue] = field(default_factory=list)
    system_prompts: list[SystemPrompt] = field(default_factory=list)
    has_llm_call: bool = False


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


def literal(node: ast.AST | None) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


class _Analyzer:
    def __init__(self, tree: ast.Module):
        self.tree = tree
        self.functions = {n.name: n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
        self.params: dict[str, dict[str, Labels]] = {name: {} for name in self.functions}
        self.param_texts: dict[str, dict[str, set[str]]] = {name: {} for name in self.functions}
        self.returns: dict[str, Labels] = {name: NONE for name in self.functions}
        self.globals: dict[str, Labels] = {}
        self.constants: dict[str, str] = {}
        self.issues: dict[tuple[str, int], Issue] = {}
        self.prompts: dict[str, SystemPrompt] = {}
        self.has_llm_call = False
        self.loop_depth = 0
        self.steps = 0
        self.changed = False
        self.current: str | None = None

    # -- driver ------------------------------------------------------------------------------
    def run(self) -> Analysis:
        for _ in range(6):  # labels only grow, so this settles quickly; the cap bounds odd input
            self.changed = False
            self.current = None
            self.block(self.tree.body, self.globals)
            for name, node in self.functions.items():
                self.function(name, node)
            if not self.changed:
                break
        ordered = sorted(self.issues.values(), key=lambda i: (i.line, i.rule_id))
        return Analysis(ordered, list(self.prompts.values()), self.has_llm_call)

    def function(self, name: str, node) -> None:
        env = dict(self.globals)
        env.update(self.params[name])
        if self.is_route(node):
            for arg in [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]:
                if arg.arg not in {"self", "cls", "request", "req", "db", "session", "response", "websocket"}:
                    env[arg.arg] = env.get(arg.arg, NONE) | {USER}
        outer, self.current = self.current, name
        self.block(node.body, env)
        self.current = outer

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
        self.issues.setdefault((rule_id, line), Issue(rule_id, title, line, getattr(node, "end_lineno", line) or line,
                                                      severity, confidence, cwe, spec, description, recommendation))

    # -- statements --------------------------------------------------------------------------
    def block(self, body: list[ast.stmt], env: dict[str, Labels]) -> None:
        for statement in body:
            self.statement(statement, env)

    def statement(self, node: ast.stmt, env: dict[str, Labels]) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return
        if isinstance(node, ast.ClassDef):
            self.block(node.body, env)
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
            if MODEL in labels and self.builds_html(node.value):
                self.report("output-html", node)
            if self.current and not labels <= self.returns[self.current]:
                self.returns[self.current] |= labels
                self.changed = True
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
        if name.startswith("self.") and not labels <= self.globals.get(name, NONE):
            self.globals[name] = self.globals.get(name, NONE) | labels
            self.changed = True

    # -- expressions -------------------------------------------------------------------------
    def expr(self, node: ast.AST | None, env: dict[str, Labels]) -> Labels:
        self.steps += 1
        if self.steps > MAX_STEPS:
            raise AnalysisLimit("the file is too complex to analyze")
        if node is None or isinstance(node, ast.Constant):
            return NONE
        if isinstance(node, ast.Name):
            return env.get(node.id, NONE)
        if isinstance(node, ast.Attribute):
            name = dotted(node)
            root = name.split(".", 1)[0]
            if root in {"request", "req", "flask"} and node.attr in REQUEST_ATTRS:
                return frozenset({USER})
            if name == "sys.argv":
                return frozenset({USER})
            return env.get(name, NONE) | self.expr(node.value, env)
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

    @staticmethod
    def mix(labels: Labels, text: str) -> Labels:
        if labels & UNTRUSTED and len(re.findall(r"[A-Za-z]{2,}", text)) >= 4:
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

        self.check_sinks(node, name, method, owner, first, keywords)
        # globals()[choice](...) or getattr(module, choice)(...)
        target = node.func
        if isinstance(target, ast.Subscript) and dotted(target.value) in {"globals", "locals"} and MODEL in self.expr(target.slice, env):
            self.report("tool-dispatch", node)
        elif isinstance(target, ast.Call) and dotted(target.func) == "getattr" and len(target.args) > 1 and MODEL in self.expr(target.args[1], env):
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
        if method in self.functions:
            self.pass_arguments(method, node, positional, keywords)
            return self.returns[method]
        if method in {"append", "extend", "insert", "add", "update"} and owner:
            merged = env.get(owner, NONE) | arguments
            env[owner] = merged
            return NONE
        if method == "format" and isinstance(node.func, ast.Attribute):
            return self.mix(receiver | arguments, self.prompt_text(node.func.value) or "")
        return receiver | arguments

    def pass_arguments(self, name: str, node: ast.Call, positional: list[Labels], keywords: dict[str, Labels]) -> None:
        spec = self.functions[name].args
        names = [a.arg for a in [*spec.posonlyargs, *spec.args]]
        if names and names[0] in {"self", "cls"}:
            names = names[1:]
        known = set(names) | {a.arg for a in spec.kwonlyargs}
        for param, value in [*zip(names, node.args), *[(k.arg, k.value) for k in node.keywords]]:
            text = self.prompt_text(value)
            seen = self.param_texts[name].setdefault(param, set()) if param in known else None
            if text and seen is not None and text not in seen and len(seen) < 10:
                seen.add(text)
                self.changed = True
        for param, labels in [*zip(names, positional), *keywords.items()]:
            if param in known and not labels <= self.params[name].get(param, NONE):
                self.params[name][param] = self.params[name].get(param, NONE) | labels
                self.changed = True

    def check_prompt(self, node: ast.Call, positional: list[Labels], keywords: dict[str, Labels]) -> None:
        for keyword in node.keywords:
            if keyword.arg in SYSTEM_KEYWORDS:
                self.system_position(keyword.value, keywords[keyword.arg])
        # With a separate system message, wording around the input in the user message is normal.
        separated = bool(SYSTEM_KEYWORDS & set(keywords)) or any(
            isinstance(n, ast.Dict) and any(literal(v) in SYSTEM_ROLES for v in n.values) for n in ast.walk(node))
        rest = [labels for key, labels in keywords.items() if key in USER_KEYWORDS | {"messages"}] + positional
        for labels in rest:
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
            return self.constants.get(dotted(node))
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
        return None

    def builds_html(self, node: ast.AST) -> bool:
        text = self.prompt_text(node, "") if isinstance(node, (ast.JoinedStr, ast.BinOp)) else None
        return bool(text and re.search(r"<\s*[a-zA-Z][^>]*>", text))


def analyze_python(source: str) -> Analysis:
    """Analyze one Python file. Raises SyntaxError if this Python version cannot parse it,
    or AnalysisLimit if it is too complex."""
    try:
        return _Analyzer(ast.parse(source)).run()
    except RecursionError as exc:
        raise AnalysisLimit("the file contains too deeply nested expressions") from exc
