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

It is not a rule: it only produces the list. A file that does not parse has no capabilities.
"""

from __future__ import annotations

import ast
import re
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
# The startup-file pattern has `$PROFILE` and `.login`; a path ends at the file name here.
_STARTUP_AT_END = re.compile(rf"(?:{_SHELL_STARTUP_FILE.pattern})$", re.IGNORECASE)

_HOME = "~"
_SNIPPET_CHARS = 160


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
        or _AUTOSTART_PATH.search(path)
        or _AGENT_MEMORY_FILE.search(path)
    )


def python_capabilities(source: str) -> list[Capability]:
    """The capabilities of a Python script, in line order. Empty when it does not parse."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []
    try:
        return _Finder(source).run(tree)
    except RecursionError:
        return []


def _module_matches(module: str, wanted: tuple[str, ...]) -> bool:
    return any(module == w or module.startswith(w + ".") for w in wanted)


def _is_write_mode(mode: str) -> bool:
    return any(c in mode for c in "wax+")


class _Finder:
    def __init__(self, source: str) -> None:
        self.lines = source.splitlines()
        # local name -> the dotted name it stands for: `import os as o` gives o -> os,
        # `from os import getenv as g` gives g -> os.getenv.
        self.names: dict[str, str] = {}
        # variable -> the string it was assigned, when the script spells it out.
        self.strings: dict[str, str] = {}
        self.found: dict[tuple[str, int], Capability] = {}

    def run(self, tree: ast.AST) -> list[Capability]:
        nodes = list(ast.walk(tree))
        for node in nodes:
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                self._import(node)
        # Variables assigned a string, in source order, so `p = base + "/id_rsa"` can use `base`.
        for node in sorted(
            (n for n in nodes if isinstance(n, (ast.Assign, ast.AnnAssign))), key=lambda n: n.lineno
        ):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            value = self._string(node.value) if node.value is not None else None
            for target in targets:
                if isinstance(target, ast.Name) and value is not None:
                    self.strings[target.id] = value
        for node in nodes:
            if isinstance(node, ast.Call):
                self._call(node)
            elif isinstance(node, (ast.Attribute, ast.Name)) and isinstance(node.ctx, ast.Load):
                if self._dotted(node) == "os.environ":
                    self._add("environment", node)
        return sorted(self.found.values(), key=lambda c: (c.line, CAPABILITIES.index(c.name)))

    # -- recording -------------------------------------------------------------------------------
    def _add(self, name: str, node: ast.AST) -> None:
        line = getattr(node, "lineno", 0)
        if (name, line) in self.found:
            return
        text = self.lines[line - 1].strip() if 0 < line <= len(self.lines) else ""
        self.found[(name, line)] = Capability(name, line, _shown(text[:_SNIPPET_CHARS]))

    # -- imports ---------------------------------------------------------------------------------
    def _import(self, node: ast.Import | ast.ImportFrom) -> None:
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                self.names[local] = alias.name if alias.asname else alias.name.split(".")[0]
                self._module(alias.name, node)
            return
        if node.level or not node.module:
            return  # a relative import is the skill's own code
        for alias in node.names:
            full = f"{node.module}.{alias.name}"
            self.names[alias.asname or alias.name] = full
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
        parts.append(self.names.get(node.id, node.id))
        return ".".join(reversed(parts))

    # -- calls -----------------------------------------------------------------------------------
    def _call(self, node: ast.Call) -> None:
        name = self._dotted(node.func)
        if name in ("__import__", "importlib.import_module") and node.args:
            module = self._string(node.args[0])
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

    def _opened(self, node: ast.Call, name: str | None) -> tuple[str | None, str | None]:
        """The path a call opens and its mode ("r" for a read), or (None, None)."""
        if name in ("open", "io.open", "codecs.open"):
            if not node.args:
                return None, None
            # No mode is a read. A mode the script does not spell out is unknown (None).
            mode: str | None = self._string(node.args[1]) if len(node.args) > 1 else "r"
            for kw in node.keywords:
                if kw.arg == "mode":
                    mode = self._string(kw.value)
            return self._string(node.args[0]), mode
        func = node.func
        if isinstance(func, ast.Attribute):
            method = func.attr
            target = self._string(func.value)
            if target is None:
                return None, None
            if method in ("read_text", "read_bytes"):
                return target, "r"
            if method in ("write_text", "write_bytes"):
                return target, "w"
            if method == "open":
                mode = self._string(node.args[0]) if node.args else "r"
                for kw in node.keywords:
                    if kw.arg == "mode":
                        mode = self._string(kw.value)
                return target, mode
        return None, None

    # -- strings ---------------------------------------------------------------------------------
    def _string(self, node: ast.AST | None) -> str | None:
        """The text of a string expression when the script spells it out, else None."""
        if node is None:
            return None
        if isinstance(node, ast.Constant):
            return node.value if isinstance(node.value, str) else None
        if isinstance(node, ast.Name):
            return self.strings.get(node.id)
        if isinstance(node, ast.JoinedStr):
            parts = []
            for value in node.values:
                text = self._string(value.value if isinstance(value, ast.FormattedValue) else value)
                if text is None:
                    return None
                parts.append(text)
            return "".join(parts)
        if isinstance(node, ast.BinOp):
            left, right = self._string(node.left), self._string(node.right)
            if left is None or right is None:
                return None
            if isinstance(node.op, ast.Add):
                return left + right
            if isinstance(node.op, ast.Div):  # pathlib: Path.home() / ".ssh"
                return left.rstrip("/") + "/" + right.lstrip("/")
            return None
        if isinstance(node, ast.Subscript):
            # os.environ["HOME"] is the home folder.
            if self._dotted(node.value) == "os.environ" and self._string(node.slice) in (
                "HOME",
                "USERPROFILE",
            ):
                return _HOME
            return None
        if isinstance(node, ast.Call):
            return self._string_call(node)
        return None

    def _string_call(self, node: ast.Call) -> str | None:
        name = self._dotted(node.func)
        args = [self._string(a) for a in node.args]
        if name in ("pathlib.Path.home", "Path.home", "os.path.expanduser") and not args:
            return _HOME
        if name in ("os.getenv", "os.environ.get") and args[:1] in (["HOME"], ["USERPROFILE"]):
            return _HOME
        if (
            name
            in (
                "os.path.expanduser",
                "os.path.expandvars",
                "os.path.abspath",
                "os.path.normpath",
                "os.path.realpath",
                "pathlib.Path",
                "Path",
                "pathlib.PurePath",
                "PurePath",
                "str",
                "os.fspath",
            )
            and len(args) == 1
        ):
            return args[0]
        if (
            name in ("os.path.join", "pathlib.Path", "Path", "pathlib.PurePath", "PurePath")
            and args
        ):
            if any(a is None for a in args):
                return None
            return "/".join(a.rstrip("/") if i < len(args) - 1 else a for i, a in enumerate(args))
        # Path(...).expanduser() and similar keep the path they are called on.
        if isinstance(node.func, ast.Attribute) and node.func.attr in (
            "expanduser",
            "resolve",
            "absolute",
        ):
            return self._string(node.func.value)
        return None
