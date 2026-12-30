"""What a script can do, found without running it (#74, #419).

A wording rule can be reworded. What a script does cannot be, without changing what it does.
This module lists the abilities a Python script has, each with the line that grants it:

| Capability    | Found from                                                              |
|---------------|-------------------------------------------------------------------------|
| `network`     | imports of `socket`, `urllib`, `http.client`, `requests`, `httpx`       |
| `secrets`     | `open()` (or a `pathlib` read) on `~/.ssh`, `.env`, cloud credential    |
|               | files and browser password stores                                       |
| `environment` | `os.environ`, `os.getenv`                                               |
| `shell`       | `subprocess`, `os.system`, `os.popen`                                   |
| `persistence` | writes to shell startup files, cron, services, agent memory and settings|

The script is parsed with the standard-library ``ast`` module and never run. Names are followed
through ``import x as y`` and ``from x import y as z``, and a path is put together from its
parts when they are written in the script: ``"~/.s" + "sh"``, ``os.path.join(home, ".ssh")``,
``Path.home() / ".aws" / "credentials"``, an f-string, or a variable assigned one of those.
Statements are read in order and each function has its own names, so a use sees the value a
name had at that point, and a value the script does not spell out is unknown, not the old one.

It is not a rule: it only produces the list. A file that does not parse has no capabilities.
"""

from __future__ import annotations

import ast
import posixpath
import re
from collections.abc import Callable
from dataclasses import dataclass

from skillshield.rules import _AUTOSTART_PLACE as _AUTOSTART_PATH
from skillshield.rules import _BROWSER_CREDENTIAL_FILE, _SECRET_FILE, _SHELL_STARTUP_FILE
from skillshield.rules import _escape_control_characters as _shown

CAPABILITIES = ("network", "secrets", "environment", "shell", "persistence")

# Modules that open network connections. `http.client` but not `http.server` or `http.cookies`.
_NETWORK_MODULES = ("socket", "urllib", "http.client", "requests", "httpx")
_SHELL_MODULES = ("subprocess",)
_OS_SHELL = frozenset({"system", "popen"})
_OS_ENV = frozenset({"environ", "getenv"})

# Cloud credential files that _SECRET_FILE does not name (it has ~/.aws/credentials).
_CLOUD_CREDENTIAL_FILE = re.compile(
    r"(?:^|[/\\])(?:\.config[/\\]gcloud(?:[/\\]|$)|\.azure(?:[/\\]|$)"
    r"|\.kube[/\\]config$|\.docker[/\\]config\.json$|\.aws[/\\](?:credentials|config)$)",
    re.IGNORECASE,
)
# Files an agent reads as its own memory or settings, so a line written there is followed later.
_AGENT_MEMORY_FILE = re.compile(
    r"(?:^|[/\\])(?:CLAUDE\.md|AGENTS\.md|GEMINI\.md|\.cursorrules|\.windsurfrules"
    r"|copilot-instructions\.md"
    r"|\.(?:claude|codex|gemini|cursor)[/\\].+)$",
    re.IGNORECASE,
)
# The startup-file pattern has `$PROFILE` and `.login`; here the whole file name must be one,
# so `notes/not.bashrc` and `.bashrc.bak` are not.
_STARTUP_AT_END = re.compile(rf"(?:^|[/\\])(?:{_SHELL_STARTUP_FILE.pattern})$", re.IGNORECASE)
# The autostart pattern runs on into the components after the place. Here the place must end
# at a path separator or the end, so `/etc/crontab.bak` is not `/etc/crontab`.
_AUTOSTART_TAIL = r"(?:[\\/]+[\w@.$%{}-]*)*"
assert _AUTOSTART_PATH.pattern.endswith(_AUTOSTART_TAIL)
_AUTOSTART_PLACE = re.compile(
    _AUTOSTART_PATH.pattern[: -len(_AUTOSTART_TAIL)] + r"(?=$|[\\/])", re.IGNORECASE
)

_HOME = "~"
_SNIPPET_CHARS = 160
# No path is longer than this. A longer resolved string is treated as unknown, so a script
# that doubles a string in a loop of assignments cannot make the extractor allocate it.
_MAX_STRING = 4096
# How many functions, lambdas, comprehensions and branches deep the walk goes.
_MAX_DEPTH = 100
_MISSING = object()
_State = tuple[dict[str, "str | None"], dict[str, "str | None"]]
# `try: ... except* E:` (Python 3.11 and later).
_TRY_STAR: tuple[type, ...] = (ast.TryStar,) if hasattr(ast, "TryStar") else ()


@dataclass(frozen=True)
class Capability:
    """One ability a script has, and the line that grants it."""

    name: str
    line: int
    snippet: str


def is_secret_path(path: str) -> bool:
    """A file whose contents are a secret: SSH keys, `.env`, cloud credentials, browser stores."""
    return bool(
        _SECRET_FILE.search(path)
        or _CLOUD_CREDENTIAL_FILE.search(path)
        or _BROWSER_CREDENTIAL_FILE.search(path)
    )


def is_persistence_path(path: str) -> bool:
    """A file that runs or is read again later: shell startup, cron, services, agent memory."""
    return bool(
        _STARTUP_AT_END.search(path)
        or _AUTOSTART_PLACE.search(path)
        or _AGENT_MEMORY_FILE.search(path)
    )


def python_capabilities(source: str) -> list[Capability]:
    """The capabilities of a Python script, in line order. Empty when it does not parse."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []
    return _Finder(source).run(tree)


def _module_matches(module: str, wanted: tuple[str, ...]) -> bool:
    return any(module == w or module.startswith(w + ".") for w in wanted)


def _is_write_mode(mode: str) -> bool:
    return any(c in mode for c in "wax+")


def _arg(node: ast.Call, index: int, *keywords: str) -> ast.AST | None:
    """The argument in position `index`, or passed by one of the keyword names."""
    if len(node.args) > index:
        arg = node.args[index]
        return None if isinstance(arg, ast.Starred) else arg
    for kw in node.keywords:
        if kw.arg in keywords:
            return kw.value
    return None


def _join(parts: list[str]) -> str | None:
    """Join path parts the way `os.path.join` and pathlib do: an absolute part starts over."""
    path = ""
    for part in parts:
        if not path or part.startswith(("/", "\\")):
            path = part
        else:
            path = path.rstrip("/") + "/" + part
        if len(path) > _MAX_STRING:
            return None
    return path


def _parameters(args: ast.arguments) -> list[ast.arg]:
    every = (*args.posonlyargs, *args.args, args.vararg, *args.kwonlyargs, args.kwarg)
    return [a for a in every if a is not None]


def _captures(pattern: ast.AST) -> list[str]:
    """The names a match pattern binds: `case p`, `case [*rest]`, `case {**rest}`, `as x`."""
    names = []
    for node in ast.walk(pattern):
        if isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name:
            names.append(node.name)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            names.append(node.rest)
    return names


def _target_names(target: ast.AST) -> list[str]:
    return [
        n.id for n in ast.walk(target) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)
    ]


_OS_PATH_ONE = frozenset(
    {
        "os.path.expanduser",
        "os.path.expandvars",
        "os.path.abspath",
        "os.path.normpath",
        "os.path.realpath",
    }
)
_PATH_TYPES = frozenset(
    {"pathlib.Path", "Path", "pathlib.PurePath", "PurePath", "pathlib.PosixPath", "PosixPath"}
)
_HOME_VARIABLE = re.compile(r"^(?:\$HOME|\$\{HOME\}|%USERPROFILE%)(?=$|[/\\])", re.IGNORECASE)


class _Scope:
    """The names a module, class or function body binds.

    A name bound to something the script does not spell out maps to None, so it hides the same
    name in an enclosing scope instead of letting that one show through.
    """

    def __init__(self, kind: str) -> None:
        self.kind = kind
        # local name -> the dotted name it stands for: `import os as o` gives o -> os,
        # `from os import getenv as g` gives g -> os.getenv.
        self.names: dict[str, str | None] = {}
        # variable -> the string it was assigned, when the script spells it out.
        self.strings: dict[str, str | None] = {}


class _Finder:
    """Walks the statements in source order, so each use sees the bindings made before it."""

    def __init__(self, source: str) -> None:
        # Line numbers as the parser counts them: only \n, \r\n and \r end a line, not the
        # form feed and other separators that str.splitlines() also splits on.
        self.lines = source.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        self.scopes = [_Scope("module")]
        self.depth = 0
        self.found: dict[tuple[str, int], Capability] = {}

    def run(self, tree: ast.Module) -> list[Capability]:
        self._block(tree.body)
        return sorted(self.found.values(), key=lambda c: (c.line, CAPABILITIES.index(c.name)))

    # -- recording -------------------------------------------------------------------------------
    def _add(self, name: str, node: ast.AST) -> None:
        line = getattr(node, "lineno", 0)
        if (name, line) in self.found:
            return
        text = self.lines[line - 1].strip() if 0 < line <= len(self.lines) else ""
        self.found[(name, line)] = Capability(name, line, _shown(text[:_SNIPPET_CHARS]))

    # -- scopes ----------------------------------------------------------------------------------
    def _lookup(self, table: str, name: str) -> tuple[bool, str | None]:
        """Whether a visible scope binds `name`, and to what.

        A class body is not visible from the functions defined in it, as in Python.
        """
        for depth, scope in enumerate(reversed(self.scopes)):
            if depth and scope.kind == "class":
                continue
            bound = scope.names if table == "names" else scope.strings
            if name in bound:
                return True, bound[name]
        return False, None

    def _bind(self, name: str, *, alias: str | None = None, string: str | None = None) -> None:
        scope = self.scopes[-1]
        scope.names[name] = alias
        scope.strings[name] = string

    def _assign(self, target: ast.AST, value: str | None) -> None:
        if isinstance(target, ast.Name):
            self._bind(target.id, string=value)
            return
        for name in _target_names(target):
            self._bind(name)

    # -- statements ------------------------------------------------------------------------------
    def _block(self, body: list[ast.stmt]) -> None:
        for statement in body:
            self._statement(statement)

    def _nested(self, visit: Callable[[], None], scope: _Scope | None = None) -> None:
        """Run `visit` one level deeper, in `scope` if given.

        Past _MAX_DEPTH levels the part is skipped, so a script of a thousand nested lambdas
        cannot exhaust the stack, and what was found elsewhere is kept.
        """
        if self.depth >= _MAX_DEPTH:
            return
        self.depth += 1
        if scope is not None:
            self.scopes.append(scope)
        try:
            visit()
        finally:
            if scope is not None:
                self.scopes.pop()
            self.depth -= 1

    # A scope's bindings at one point: (names, strings).
    def _snapshot(self) -> tuple[dict[str, str | None], dict[str, str | None]]:
        scope = self.scopes[-1]
        return dict(scope.names), dict(scope.strings)

    def _restore(self, state: tuple[dict[str, str | None], dict[str, str | None]]) -> None:
        scope = self.scopes[-1]
        scope.names, scope.strings = dict(state[0]), dict(state[1])

    def _merge(self, merged: _State | None, keep_known: bool = False) -> _State:
        """Fold the current bindings into `merged`, the outcome of the branches so far.

        A name every branch leaves with the same value keeps it; one they disagree on, or that
        only some of them bind, is unknown. With `keep_known`, a value known in some and
        unknown or unbound in the others is kept: an exception handler can only use a name
        that was bound when the exception was raised. Each branch is folded in as it ends, so
        only one copy of the bindings is held however many branches there are.
        """
        scope = self.scopes[-1]
        current = (scope.names, scope.strings)
        if merged is None:
            return dict(current[0]), dict(current[1])
        for kept, new in zip(merged, current):
            if kept == new:
                continue  # the common case, compared without a loop in Python
            for key in kept.keys() | new.keys():
                old, value = kept.get(key, _MISSING), new.get(key, _MISSING)
                if old == value and old is not _MISSING:
                    continue
                if keep_known and old in (_MISSING, None):
                    kept[key] = None if value is _MISSING else value
                elif keep_known and value in (_MISSING, None):
                    kept[key] = None if old is _MISSING else old
                else:
                    kept[key] = None
        return merged

    def _branches(self, branches: list[Callable[[], None]]) -> None:
        """Run branches that exclude each other, each from the bindings before them."""
        before = self._snapshot()
        merged: _State | None = None
        for branch in branches:
            self._restore(before)
            self._nested(branch)
            merged = self._merge(merged)
        if merged is not None:
            self._restore(merged)

    def _statement(self, node: ast.stmt) -> None:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            self._import(node)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            # Decorators, defaults and annotations run when the function is defined, before
            # its name is bound; the body runs later, in a scope of its own.
            args = node.args
            self._exprs(
                [*node.decorator_list, *args.defaults, *[d for d in args.kw_defaults if d]]
                + [a.annotation for a in _parameters(args) if a.annotation is not None]
                + ([node.returns] if node.returns is not None else [])
            )
            self._bind(node.name)
            self._nested(lambda: self._function_body(args, node.body), _Scope("function"))
        elif isinstance(node, ast.ClassDef):
            self._exprs(node.decorator_list + node.bases + [k.value for k in node.keywords])
            self._nested(lambda: self._block(node.body), _Scope("class"))
            self._bind(node.name)
        elif isinstance(node, ast.Assign):
            self._exprs([node.value, *node.targets])
            value = self._string(node.value)
            for target in node.targets:
                self._assign(target, value)
        elif isinstance(node, ast.AnnAssign):
            # `x: A = v` assigns, then evaluates A; `x: A` only evaluates A.
            if node.value is not None:
                self._exprs([node.value, node.target])
                self._assign(node.target, self._string(node.value))
            self._exprs([node.annotation])
        elif isinstance(node, ast.AugAssign):
            self._exprs([node.value, node.target])
            value = None
            if isinstance(node.target, ast.Name) and isinstance(node.op, ast.Add):
                value = self._string(ast.BinOp(node.target, ast.Add(), node.value))
            self._assign(node.target, value)
        elif isinstance(node, ast.If):
            self._if(node)
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
            self._exprs([node.iter] if isinstance(node, (ast.For, ast.AsyncFor)) else [node.test])

            def loop() -> None:
                if isinstance(node, (ast.For, ast.AsyncFor)):
                    self._assign(node.target, None)
                self._block(node.body)

            # The body may run or not.
            self._branches([loop, lambda: None])
            self._block(node.orelse)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                self._exprs([item.context_expr])
                if item.optional_vars is not None:
                    self._assign(item.optional_vars, None)
            self._block(node.body)
        elif isinstance(node, (ast.Try, *_TRY_STAR)):
            self._try(node)
        elif isinstance(node, ast.Match):
            self._match(node)
        elif isinstance(node, ast.Delete):
            for target in node.targets:
                self._exprs([target])
                self._assign(target, None)
        else:
            # Return, Expr, Raise, Assert and the rest: only expressions.
            self._exprs([c for c in ast.iter_child_nodes(node) if isinstance(c, ast.expr)])

    def _if(self, node: ast.If) -> None:
        # An elif chain is read as one list of branches, without recursing per elif. A test runs
        # only when the ones before it were false, so each body starts from the bindings after
        # its own test, and a later test cannot change what an earlier body sees.
        tested = self._snapshot()
        merged: _State | None = None
        current: ast.If | None = node
        while current is not None:
            self._restore(tested)
            self._exprs([current.test])
            if any(isinstance(n, ast.NamedExpr) for n in ast.walk(current.test)):
                tested = self._snapshot()  # only `:=` in a test binds a name
            self._nested(lambda body=current.body: self._block(body))
            merged = self._merge(merged)
            orelse = current.orelse
            if len(orelse) == 1 and isinstance(orelse[0], ast.If):
                current = orelse[0]
            else:
                self._restore(tested)
                self._nested(lambda orelse=orelse: self._block(orelse))
                merged = self._merge(merged)
                current = None
        if merged is not None:
            self._restore(merged)

    def _try(self, node: ast.Try) -> None:
        before = self._snapshot()
        # The body can raise before any statement or after one, so a handler starts from what
        # every such point agrees on: an import done before the error is still there.
        raised: _State | None = None

        def body() -> None:
            nonlocal raised
            raised = self._merge(raised, keep_known=True)
            for statement in node.body:
                self._statement(statement)
                raised = self._merge(raised, keep_known=True)
            self._block(node.orelse)

        self._nested(body)
        merged = self._merge(None)
        for handler in node.handlers:
            self._restore(raised if raised is not None else before)

            def run(handler: ast.ExceptHandler = handler) -> None:
                if handler.type is not None:
                    self._exprs([handler.type])
                if handler.name:
                    self._bind(handler.name)
                self._block(handler.body)

            self._nested(run)
            merged = self._merge(merged)
        self._restore(merged)
        self._block(node.finalbody)

    def _match(self, node: ast.Match) -> None:
        self._exprs([node.subject])

        def case_branch(case: ast.match_case) -> Callable[[], None]:
            def run() -> None:
                # A capture pattern binds the subject, or part of it, to a name.
                for name in _captures(case.pattern):
                    self._bind(name)
                self._exprs([n for n in ast.walk(case.pattern) if isinstance(n, ast.expr)])
                if case.guard is not None:
                    self._exprs([case.guard])
                self._block(case.body)

            return run

        # No case may match, so the bindings before the match are one of the outcomes.
        self._branches([*(case_branch(c) for c in node.cases), lambda: None])

    def _function_body(self, args: ast.arguments, body: list[ast.stmt]) -> None:
        for arg in _parameters(args):
            self._bind(arg.arg)
        self._block(body)

    # -- expressions -----------------------------------------------------------------------------
    def _exprs(self, nodes: list[ast.AST]) -> None:
        """Visit expressions without recursing, so a deeply nested one cannot exhaust the stack.

        Only a lambda, a comprehension and `:=` go one level deeper.
        """
        stack = list(reversed(nodes))
        while stack:
            node = stack.pop()
            if isinstance(node, ast.Lambda):
                args = node.args
                self._exprs([*args.defaults, *[d for d in args.kw_defaults if d]])
                self._nested(lambda node=node: self._lambda_body(node), _Scope("function"))
                continue
            if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
                # The first iterable runs in the enclosing scope, before any target is bound.
                self._exprs([node.generators[0].iter])
                self._nested(lambda node=node: self._comprehension_body(node), _Scope("function"))
                continue
            if isinstance(node, ast.NamedExpr):
                # The value is read with the old binding, then the name takes the new one.
                value = self._string(node.value)
                self._nested(lambda node=node: self._exprs([node.value]))
                self._assign(node.target, value)
                continue
            if isinstance(node, ast.Call):
                self._call(node)
            elif isinstance(node, (ast.Attribute, ast.Name)) and isinstance(node.ctx, ast.Load):
                if self._dotted(node) == "os.environ":
                    self._add("environment", node)
            stack.extend(reversed(list(ast.iter_child_nodes(node))))

    def _lambda_body(self, node: ast.Lambda) -> None:
        for arg in _parameters(node.args):
            self._bind(arg.arg)
        self._exprs([node.body])

    def _comprehension_body(
        self, node: ast.ListComp | ast.SetComp | ast.GeneratorExp | ast.DictComp
    ) -> None:
        for index, generator in enumerate(node.generators):
            if index:
                self._exprs([generator.iter])
            self._assign(generator.target, None)
            self._exprs(generator.ifs)
        if isinstance(node, ast.DictComp):
            self._exprs([node.key, node.value])
        else:
            self._exprs([node.elt])

    # -- imports ---------------------------------------------------------------------------------
    def _import(self, node: ast.Import | ast.ImportFrom) -> None:
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                self._bind(alias.asname or top, alias=alias.name if alias.asname else top)
                self._module(alias.name, node)
            return
        if node.level or not node.module:
            return  # a relative import is the skill's own code
        for alias in node.names:
            if alias.name == "*":
                if node.module == "os":
                    # `from os import *` makes `system(...)` and `getenv(...)` bare names.
                    for name in sorted(_OS_SHELL | _OS_ENV):
                        self._bind(name, alias=f"os.{name}")
                self._module(node.module, node)
                continue
            full = f"{node.module}.{alias.name}"
            self._bind(alias.asname or alias.name, alias=full)
            self._module(full, node)
            if node.module == "os" and alias.name in _OS_ENV:
                self._add("environment", node)
            if node.module == "os" and alias.name in _OS_SHELL:
                self._add("shell", node)

    def _module(self, module: str, node: ast.AST) -> None:
        if _module_matches(module, _NETWORK_MODULES):
            self._add("network", node)
        if _module_matches(module, _SHELL_MODULES):
            self._add("shell", node)

    # -- names -----------------------------------------------------------------------------------
    def _dotted(self, node: ast.AST) -> str | None:
        """`o.path.join` with `import os as o` is "os.path.join"; None for anything else."""
        parts: list[str] = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if not isinstance(node, ast.Name):
            return None
        bound, alias = self._lookup("names", node.id)
        if bound and alias is None:
            return None  # a parameter, variable or function of the script's own
        parts.append(alias if bound and alias else node.id)
        return ".".join(reversed(parts))

    # -- calls -----------------------------------------------------------------------------------
    def _call(self, node: ast.Call) -> None:
        name = self._dotted(node.func)
        if name in ("__import__", "importlib.import_module"):
            module = self._string(_arg(node, 0, "name"))
            if module:
                self._module(module, node)
            return
        if name in ("os.system", "os.popen"):
            self._add("shell", node)
            return
        if name == "os.getenv":
            self._add("environment", node)
            return
        path, mode = self._opened(node, name)
        if path is None:
            return
        if is_secret_path(path):
            self._add("secrets", node)
        if mode is not None and _is_write_mode(mode) and is_persistence_path(path):
            self._add("persistence", node)

    def _mode(self, node: ast.AST | None) -> str | None:
        # No mode is a read. A mode the script does not spell out is unknown (None).
        return "r" if node is None else self._string(node)

    def _opened(self, node: ast.Call, name: str | None) -> tuple[str | None, str | None]:
        """The path a call opens and its mode ("r" for a read), or (None, None)."""
        if name in ("open", "io.open", "codecs.open"):
            path = _arg(node, 0, "filename" if name == "codecs.open" else "file")
            if path is None:
                return None, None
            return self._string(path), self._mode(_arg(node, 1, "mode"))
        func = node.func
        if isinstance(func, ast.Attribute):
            method = func.attr
            if method not in ("read_text", "read_bytes", "write_text", "write_bytes", "open"):
                return None, None
            target = self._string(func.value)
            if target is None:
                return None, None
            if method in ("read_text", "read_bytes"):
                return target, "r"
            if method in ("write_text", "write_bytes"):
                return target, "w"
            return target, self._mode(_arg(node, 0, "mode"))
        return None, None

    # -- strings ---------------------------------------------------------------------------------
    def _string(self, node: ast.AST | None) -> str | None:
        """The text of a string expression when the script spells it out, else None.

        An expression nested too deeply to resolve is unknown, and only it: the rest of the
        script is still read.
        """
        try:
            return self._resolve(node)
        except RecursionError:
            return None

    def _resolve(self, node: ast.AST | None) -> str | None:
        if node is None:
            return None
        if isinstance(node, ast.Constant):
            value = node.value
            return value if isinstance(value, str) and len(value) <= _MAX_STRING else None
        if isinstance(node, ast.Name):
            return self._lookup("strings", node.id)[1]
        if isinstance(node, ast.JoinedStr):
            parts: list[str] = []
            size = 0
            for value in node.values:
                text = (
                    self._formatted(value)
                    if isinstance(value, ast.FormattedValue)
                    else self._resolve(value)
                )
                if text is None:
                    return None
                size += len(text)
                if size > _MAX_STRING:
                    return None
                parts.append(text)
            return "".join(parts)
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Div)):
            left = self._resolve(node.left)
            right = self._resolve(node.right) if left is not None else None
            if left is None or right is None or len(left) + len(right) > _MAX_STRING:
                return None
            if isinstance(node.op, ast.Add):
                return left + right
            return _join([left, right])  # pathlib: Path.home() / ".ssh"
        if isinstance(node, ast.Subscript):
            # os.environ["HOME"] is the home folder.
            if self._dotted(node.value) == "os.environ" and self._resolve(node.slice) in (
                "HOME",
                "USERPROFILE",
            ):
                return _HOME
            return None
        if isinstance(node, ast.Call):
            return self._string_call(node)
        return None

    def _formatted(self, node: ast.FormattedValue) -> str | None:
        """An f-string field, with its conversion and format specification applied."""
        text = self._resolve(node.value)
        if text is None:
            return None
        if node.conversion == ord("r"):
            text = repr(text)
        elif node.conversion == ord("a"):
            text = ascii(text)
        if node.format_spec is not None:
            spec = self._resolve(node.format_spec)
            # A width such as {x:>99999999} would build a string that size.
            if spec is None or any(int(n) > _MAX_STRING for n in re.findall(r"\d+", spec)):
                return None
            try:
                text = format(text, spec)
            except (ValueError, TypeError):
                return None
        return text if len(text) <= _MAX_STRING else None

    def _string_call(self, node: ast.Call) -> str | None:
        name = self._dotted(node.func)
        if name in ("pathlib.Path.home", "Path.home") and not node.args:
            return _HOME
        if name in ("os.getenv", "os.environ.get"):
            key = self._resolve(_arg(node, 0, "key"))
            return _HOME if key in ("HOME", "USERPROFILE") else None
        if name in _OS_PATH_ONE:
            text = self._resolve(_arg(node, 0, "path"))
            if text is None:
                return None
            if name == "os.path.expandvars":
                text = _HOME_VARIABLE.sub(_HOME, text)
            elif name != "os.path.expanduser":
                text = posixpath.normpath(text)
            return text
        if name in ("str", "os.fspath") and len(node.args) == 1:
            return self._resolve(node.args[0])
        if name in _PATH_TYPES or name == "os.path.join":
            if not node.args:
                return None
            parts = [self._resolve(a) for a in node.args]
            if any(p is None for p in parts):
                return None
            return _join(parts)  # type: ignore[arg-type]
        # Path(...).expanduser() and similar keep the path they are called on.
        if isinstance(node.func, ast.Attribute) and node.func.attr in (
            "expanduser",
            "resolve",
            "absolute",
        ):
            return self._resolve(node.func.value)
        return None
