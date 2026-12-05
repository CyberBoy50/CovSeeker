"""Numbered security rules (CS-001 … CS-013), AST-based.

Every rule is pattern-based static analysis over the ``ast`` tree — no code
is executed. Each finding carries the rule id, severity, file:line location
and a plain-words evidence line explaining why it fired.
"""

from __future__ import annotations

import ast
import re

from .models import Finding

RULES: dict[str, dict[str, str]] = {
    "CS-001": {
        "name": "eval() use",
        "severity": "critical",
        "detects": "eval() calls — arbitrary code execution if input reaches it",
    },
    "CS-002": {
        "name": "exec() use",
        "severity": "critical",
        "detects": "exec() calls — arbitrary code execution if input reaches it",
    },
    "CS-003": {
        "name": "Unsafe pickle deserialization",
        "severity": "critical",
        "detects": "pickle.load / pickle.loads — unpickling untrusted data executes code",
    },
    "CS-004": {
        "name": "subprocess with shell=True",
        "severity": "high",
        "detects": "subprocess calls with shell=True — shell injection risk",
    },
    "CS-005": {
        "name": "Hardcoded secret",
        "severity": "high",
        "detects": "password / secret / api_key / token assigned a string literal in code",
    },
    "CS-006": {
        "name": "Bare except",
        "severity": "medium",
        "detects": "except: with no exception type — swallows every error, hides bugs",
    },
    "CS-007": {
        "name": "assert used for validation",
        "severity": "medium",
        "detects": "assert statements in non-test code — stripped under python -O",
    },
    "CS-008": {
        "name": "Insecure random for tokens",
        "severity": "medium",
        "detects": "random module used where a token/secret/OTP is being built — use secrets",
    },
    "CS-009": {
        "name": "SQL built by string formatting",
        "severity": "high",
        "detects": "execute() with % / .format() / f-string / concatenation — SQL injection risk",
    },
    "CS-010": {
        "name": "Weak hash (MD5/SHA1)",
        "severity": "medium",
        "detects": "hashlib.md5 / hashlib.sha1 — broken for security purposes",
    },
    "CS-011": {
        "name": "yaml.load without SafeLoader",
        "severity": "high",
        "detects": "yaml.load() without Loader=SafeLoader — can construct arbitrary objects",
    },
    "CS-012": {
        "name": "os.system / os.popen",
        "severity": "high",
        "detects": "os.system / os.popen — shell command execution, injection risk",
    },
    "CS-013": {
        "name": "TLS verification disabled",
        "severity": "medium",
        "detects": "verify=False in an HTTP call — certificates are not checked (MITM risk)",
    },
}

_SECRET_NAME = re.compile(
    r"(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token"
    r"|private[_-]?key|client[_-]?secret|credentials?)",
    re.IGNORECASE,
)
_TOKEN_CONTEXT = re.compile(
    r"(token|secret|password|passwd|otp|session|auth|pin|api[_-]?key)", re.IGNORECASE
)
_PLACEHOLDERS = {
    "", "changeme", "change-me", "xxx", "xxxx", "example", "test", "testing",
    "placeholder", "none", "null", "todo", "your-password", "your_password",
    "your-api-key", "your_api_key", "redacted", "dummy", "sample",
}
_SUBPROCESS_FUNCS = {"run", "Popen", "call", "check_output", "check_call", "getoutput", "getstatusoutput"}
_SQL_FUNCS = {"execute", "executemany", "executescript"}
_RANDOM_FUNCS = {"choice", "choices", "randint", "randrange", "random", "getrandbits", "sample", "uniform", "randbytes"}
_HTTP_FUNCS = {"get", "post", "put", "patch", "delete", "head", "options", "request"}


def _is_placeholder(value: str) -> bool:
    lowered = value.strip().lower()
    if lowered in _PLACEHOLDERS or lowered.startswith("your") or lowered.startswith("<"):
        return True
    if len(set(lowered)) <= 1:  # "xxxx", "****"
        return True
    return False


def _mask_secret(value: str) -> str:
    if len(value) <= 4:
        return "***"
    return value[:2] + "***" + value[-2:]


class _Aliases:
    """Import alias maps so `import pickle as pk; pk.loads(...)` still fires."""

    def __init__(self, tree: ast.AST) -> None:
        self.modules: dict[str, str] = {}   # local name -> real module
        self.functions: dict[str, str] = {}  # local name -> "module.attr"
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    self.modules[alias.asname or top] = top
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                for alias in node.names:
                    self.functions[alias.asname or alias.name] = f"{top}.{alias.name}"

    def module_of(self, node: ast.AST) -> str | None:
        if isinstance(node, ast.Name):
            return self.modules.get(node.id, node.id)
        return None

    def call_target(self, node: ast.Call) -> tuple[str | None, str | None]:
        """Return (module, attr) for a call, resolving aliases."""
        func = node.func
        if isinstance(func, ast.Attribute):
            return self.module_of(func.value), func.attr
        if isinstance(func, ast.Name):
            qualified = self.functions.get(func.id)
            if qualified:
                module, _, attr = qualified.partition(".")
                return module, attr
            return None, func.id
        return None, None


def _function_ranges(tree: ast.AST) -> list[tuple[int, int, str]]:
    ranges = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            end = getattr(node, "end_lineno", node.lineno)
            ranges.append((node.lineno, end, node.name))
    return ranges


def _enclosing_function(ranges: list[tuple[int, int, str]], line: int) -> str | None:
    best = None
    for start, end, name in ranges:
        if start <= line <= end and (best is None or start > best[0]):
            best = (start, name)
    return best[1] if best else None


def _is_sql_formatted(node: ast.AST) -> bool:
    if isinstance(node, ast.JoinedStr):  # f-string
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Mod, ast.Add)):
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return True
    return False


def scan_source(
    source: str,
    path: str,
    *,
    is_test: bool = False,
    enabled: set[str] | None = None,
) -> tuple[list[Finding], str | None]:
    """Scan one file's source. Returns (findings, parse_error_or_None)."""
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        return [], f"{path}: syntax error at line {exc.lineno}: {exc.msg} (file skipped)"

    lines = source.splitlines()
    aliases = _Aliases(tree)
    ranges = _function_ranges(tree)
    findings: list[Finding] = []

    def add(rule_id: str, node: ast.AST, evidence: str, line_text: str | None = None) -> None:
        if enabled is not None and rule_id not in enabled:
            return
        meta = RULES[rule_id]
        line_no = getattr(node, "lineno", 0)
        if line_text is None and 1 <= line_no <= len(lines):
            line_text = lines[line_no - 1].strip()
        findings.append(
            Finding(
                rule_id=rule_id,
                name=meta["name"],
                severity=meta["severity"],
                path=path,
                line=line_no,
                evidence=evidence,
                line_text=line_text or "",
            )
        )

    def check_secret_value(name: str, value_node: ast.AST, node: ast.AST) -> None:
        if isinstance(value_node, ast.Constant) and isinstance(value_node.value, str):
            value = value_node.value
            if len(value) >= 4 and not _is_placeholder(value):
                add(
                    "CS-005",
                    node,
                    f"'{name}' is assigned a hardcoded string literal ({_mask_secret(value)}); "
                    "load secrets from the environment instead",
                    line_text=f"{name} = {_mask_secret(value)!r}",
                )

    for node in ast.walk(tree):
        # --- calls -------------------------------------------------------
        if isinstance(node, ast.Call):
            module, attr = aliases.call_target(node)
            func = node.func

            if isinstance(func, ast.Name) and func.id == "eval" and module is None:
                add("CS-001", node, "eval() executes a string as code; replace with a safe parser (ast.literal_eval for literals)")
            elif isinstance(func, ast.Name) and func.id == "exec" and module is None:
                add("CS-002", node, "exec() executes a string as code; avoid dynamic code execution")

            if module == "pickle" and attr in ("loads", "load"):
                add("CS-003", node, f"pickle.{attr}() on untrusted data allows arbitrary code execution; use JSON or sign the payload")
            if module == "subprocess" and attr in _SUBPROCESS_FUNCS:
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        add("CS-004", node, f"subprocess.{attr}() with shell=True runs through a shell; pass an argument list with shell=False")
            if module == "os" and attr in ("system", "popen"):
                add("CS-012", node, f"os.{attr}() runs a shell command; use subprocess with an argument list")
            if module == "hashlib" and attr in ("md5", "sha1"):
                add("CS-010", node, f"hashlib.{attr}() is broken for security use; use sha256+ (or a password KDF for passwords)")
            if module == "hashlib" and attr == "new" and node.args:
                first = node.args[0]
                if isinstance(first, ast.Constant) and str(first.value).lower() in ("md5", "sha1"):
                    add("CS-010", node, f"hashlib.new({first.value!r}) is broken for security use; use sha256+")
            if module == "yaml" and attr == "load":
                has_safe = any(
                    kw.arg == "Loader" and "SafeLoader" in ast.unparse(kw.value) for kw in node.keywords
                )
                if not has_safe:
                    add("CS-011", node, "yaml.load() without Loader=SafeLoader can construct arbitrary Python objects; use yaml.safe_load()")
            if attr in _SQL_FUNCS and node.args and _is_sql_formatted(node.args[0]):
                add("CS-009", node, f"{attr}() receives SQL built by string formatting; use parameterised queries (placeholders)")
            if module == "random" and attr in _RANDOM_FUNCS:
                context_names = []
                enclosing = _enclosing_function(ranges, node.lineno)
                if enclosing:
                    context_names.append(enclosing)
                if any(_TOKEN_CONTEXT.search(name) for name in context_names):
                    add("CS-008", node, f"random.{attr}() inside '{enclosing}' — the random module is predictable; use the secrets module for tokens")
            for kw in node.keywords:
                if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                    if attr in _HTTP_FUNCS or module in ("requests", "httpx"):
                        add("CS-013", node, "verify=False disables TLS certificate checking; remove it so certificates are verified")
                if kw.arg and _SECRET_NAME.search(kw.arg):
                    check_secret_value(kw.arg, kw.value, node)

        # --- assignments ---------------------------------------------------
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            value = node.value
            for target in targets:
                name = None
                if isinstance(target, ast.Name):
                    name = target.id
                elif isinstance(target, ast.Attribute):
                    name = target.attr
                if name and _SECRET_NAME.search(name) and value is not None:
                    check_secret_value(name, value, node)
            # random used to build a token-named variable
            if value is not None:
                for sub in ast.walk(value):
                    if isinstance(sub, ast.Call):
                        module, attr = aliases.call_target(sub)
                        if module == "random" and attr in _RANDOM_FUNCS:
                            for target in targets:
                                tname = target.id if isinstance(target, ast.Name) else None
                                if tname and _TOKEN_CONTEXT.search(tname):
                                    add("CS-008", sub, f"random.{attr}() assigned to '{tname}' — the random module is predictable; use the secrets module")

        # --- bare except ---------------------------------------------------
        elif isinstance(node, ast.ExceptHandler):
            if node.type is None:
                add("CS-006", node, "bare 'except:' catches every exception including KeyboardInterrupt; name the exception type")

        # --- assert in production code -------------------------------------
        elif isinstance(node, ast.Assert):
            if not is_test:
                add("CS-007", node, "assert in non-test code is removed under 'python -O'; raise a real exception for validation")

    findings.sort(key=lambda f: (f.line, f.rule_id))
    return findings, None
