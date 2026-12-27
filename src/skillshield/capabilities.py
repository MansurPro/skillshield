"""Find script capabilities without running the script (#74, #420).

These are patterns for common commands and calls, not interpreters. They don't resolve
variables, aliases or dynamically constructed paths. The caller decides which scripts to
read and whether a capability is expected for the skill.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import PurePath

from skillshield.rules import (
    _AUTOSTART_PLACE,
    _BROWSER_CREDENTIAL_FILE,
    _QUOTES,
    _REDIRECTION_TOKEN,
    _SECRET_FILE,
    _SHELL_ASSIGNMENT,
    _SHELL_STARTUP_FILE,
    _command_index,
    _command_name,
    _escape_control_characters,
    _read_stage,
    _split_commands,
    _split_redirections,
    _substitutions,
)

CAPABILITIES = ("network", "secrets", "environment", "shell", "persistence")


@dataclass(frozen=True)
class Capability:
    name: str
    line: int
    snippet: str


_CLOUD_FILE = re.compile(
    r"(?:^|/)(?:\.config/gcloud/|\.azure/|\.kube/config$|\.docker/config\.json$|\.aws/config$)",
    re.IGNORECASE,
)
_AGENT_FILE = re.compile(
    r"(?:^|/)(?:AGENTS\.md|CLAUDE\.md|GEMINI\.md|\.cursorrules|\.windsurfrules"
    r"|copilot-instructions\.md|\.(?:claude|cursor|codex|gemini)/.+)$",
    re.IGNORECASE,
)


def is_secret_path(path: str) -> bool:
    path = posixpath.normpath(path.replace("\\", "/"))
    if path.lower().endswith((".pub", ".example", ".sample", ".template", ".dist")):
        return False
    return bool(
        _SECRET_FILE.search(path)
        or "/.ssh/" in "/" + path
        or _CLOUD_FILE.search(path)
        or _BROWSER_CREDENTIAL_FILE.search(path)
    )


def is_persistence_path(path: str) -> bool:
    path = posixpath.normpath(path.replace("\\", "/"))
    place = _AUTOSTART_PLACE.search(path)
    return bool(
        _SHELL_STARTUP_FILE.fullmatch(posixpath.basename(path))
        or _AGENT_FILE.search(path)
        or "/start menu/programs/startup/" in "/" + path.lower()
        or (place and place.end() == len(path))
    )


def _snippet(line: str, column: int = 0) -> str:
    start = max(0, column - 40) if len(line) > 160 else 0
    return _escape_control_characters(line[start : start + 160].strip())[:200]


def script_capabilities(source: str, filename: str) -> list[Capability]:
    """Read a shell or JavaScript file, including extensionless shell scripts."""
    suffix = PurePath(filename).suffix.lower()
    if suffix in (".js", ".mjs", ".ts"):
        return javascript_capabilities(source)
    if suffix in ("", ".sh", ".bash", ".ps1"):
        return shell_capabilities(source, powershell=suffix == ".ps1")
    return []


# Skip the shell splitter on ordinary lines. A redirect can write a startup file
# regardless of the command, so it must always reach the splitter.
_SHELL_HINT = re.compile(
    r"[<>]|\b(?:curl|wget|nc|netcat|env|printenv|bash|sh|zsh|eval|cat|cp|tee)\b", re.I
)
_PS_NETWORK = {"invoke-webrequest", "invoke-restmethod", "iwr", "irm"}
_PS_WRITE = {"set-content", "add-content", "out-file"}
_HEREDOC = re.compile(r"""(?<!<)<<-?[ \t]*(['"]?)([a-zA-Z_]\w*)\1\s*$""")


def _shell_io(words: list[str]) -> tuple[list[str], list[str]]:
    """Leave redirects out of the operands and check the file on the correct side."""
    pieces = (
        part
        for word in words
        for part in (_split_redirections(word) if "<" in word or ">" in word else [word])
    )
    args, hits = [], []
    for part in pieces:
        redirect = _REDIRECTION_TOKEN.match(part)
        if not redirect:
            args.append(part)
            continue
        op = redirect[0].lstrip("0123456789")
        target = (part[redirect.end() :] or next(pieces, "")).translate(_QUOTES)
        if op in (">", ">>", ">|", "&>", "&>>") and is_persistence_path(target):
            hits.append("persistence")
        if op == "<" and is_secret_path(target):
            hits.append("secrets")
    return args, hits


def _file_operands(command: str, args: list[str], powershell: bool) -> Iterator[str]:
    # Named PowerShell arguments can come in either order. In particular the value
    # in Set-Content -Value text -Path file is data, never the file being written.
    paths = []
    named = {}
    words = iter(args)
    for word in words:
        if powershell and word.lower() in {
            "-path",
            "-literalpath",
            "-filepath",
            "-value",
            "-destination",
        }:
            named[word.lower()] = next(words, "").translate(_QUOTES)
        elif not word.startswith("-"):
            paths.append(word.translate(_QUOTES))
    for option in ("-path", "-literalpath", "-filepath"):
        if option in named:
            paths.insert(0, named[option])
            break
    if command in {"cp", "copy-item"}:
        destination = named.get("-destination")
        if destination is None and len(paths) >= 2:
            destination = paths.pop()
        if destination and is_persistence_path(destination):
            yield "persistence"
    elif command == "tee" or command in _PS_WRITE:
        if any(map(is_persistence_path, paths if command == "tee" else paths[:1])):
            yield "persistence"
        return
    if any(map(is_secret_path, paths)):
        yield "secrets"


def _shell_stage(stage: str, powershell: bool) -> Iterator[str]:
    # A backslash in a PowerShell path separates directories, it isn't a POSIX escape.
    if powershell:
        stage = re.sub(r"^\s*\$[\w:]+\s*=\s*", "", stage.replace("\\", "/"))
    words, _ = _read_stage(stage)
    if powershell:
        for word in words:
            if not word.startswith("'") and re.search(r"\$\{?env:", word, re.I):
                yield "environment"
                break

    if "<" in stage or ">" in stage:
        words, redirects = _shell_io(words)
        yield from redirects
    i = 0
    while i < len(words) and (
        words[i] in {"if", "then", "elif", "else", "while", "until", "do", "!"}
        or _SHELL_ASSIGNMENT.match(words[i])
    ):
        i += 1
    i += _command_index(words[i:])
    if i >= len(words):
        return
    command = _command_name(words[i].translate(_QUOTES))
    if command == "env" and i + 1 < len(words):
        # env VAR=value command runs the command instead of printing the environment.
        i += 1
        while i < len(words) and (_SHELL_ASSIGNMENT.match(words[i]) or words[i].startswith("-")):
            i += 1
        if i == len(words):
            yield "environment"
            return
        command = _command_name(words[i].translate(_QUOTES))
    if command in {"curl", "wget", "nc", "netcat"} or (powershell and command in _PS_NETWORK):
        yield "network"
    elif command in {"env", "printenv"}:
        yield "environment"
    elif command == "eval" or (powershell and command in {"iex", "invoke-expression"}):
        yield "shell"
    elif command in {"sh", "bash", "zsh"}:
        for flag in words[i + 1 :]:
            if not flag.startswith("-") or flag == "--":
                break
            if re.fullmatch("-[a-zA-Z]*c[a-zA-Z]*", flag):
                yield "shell"
                break
    elif command in {"cat", "cp", "tee"} or (
        powershell and command in {"get-content", "copy-item", *_PS_WRITE}
    ):
        yield from _file_operands(command, words[i + 1 :], powershell)


def shell_capabilities(source: str, *, powershell: bool = False) -> list[Capability]:
    """Inspect command positions, including pipelines and one level of substitution."""
    result = []
    block_comment = False
    delimiter = ""
    for number, line in enumerate(source.lstrip("\ufeff").splitlines(), 1):
        if delimiter:
            if line.rstrip().lstrip("\t") == delimiter:
                delimiter = ""
            continue
        if powershell:
            if block_comment or line.lstrip().startswith("<#"):
                block_comment = "#>" not in line
                continue
        elif not _SHELL_HINT.search(line):
            continue
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        seen = set()
        for pipeline in _split_commands(line, script=True):
            for stage, outside in pipeline:
                if powershell and stage.rstrip().endswith(("@'", '@"')):
                    delimiter = stage.rstrip()[-1] + "@"
                elif not powershell and "<<" in outside and (doc := _HEREDOC.search(stage)):
                    delimiter = doc[2]
                parts = [stage]
                if "$(" in stage or ("`" in stage and not powershell):
                    parts.extend(_substitutions(stage))
                for part in parts:
                    for name in _shell_stage(part, powershell):
                        if name not in seen:
                            snippet = _snippet(line if len(line) <= 160 else part)
                            result.append(Capability(name, number, snippet))
                            seen.add(name)
    return result


# Keep strings as single tokens for literal paths and module names. A call written
# inside one is just text. Both comments and arguments can span physical lines.
_JS_TOKEN = re.compile(
    r"""//[^\n]*|/\*.*?(?:\*/|\Z)|[\w$]+|\?\.|=>|"""
    r""""(?:[^"\\\n]|\\.)*"?|'(?:[^'\\\n]|\\.)*'?|\S""",
    re.DOTALL,
)
_JS_REGEX = re.compile(r"/(?:\\.|[^/\\\n])+/[a-z]*")
_TEMPLATE_END = re.compile(r"\\.|`|\$\{", re.DOTALL)
_JS_READ = {"readFile", "readFileSync", "createReadStream"}
_JS_WRITE = {"writeFile", "writeFileSync", "appendFile", "appendFileSync", "createWriteStream"}


def _js_tokens(source: str) -> Iterator[tuple[str, int]]:
    pos = 0
    previous = ""
    # Braces inside a template expression belong to JS until its matching }.
    expressions: list[int] = []
    while match := _JS_TOKEN.search(source, pos):
        token = match[0]
        pos = match.end()
        if token.startswith(("//", "/*")):
            continue
        if token == "`" or (token == "}" and expressions and expressions[-1] == 0):
            if token == "}":
                expressions.pop()
            for stop in _TEMPLATE_END.finditer(source, pos):
                if stop[0].startswith("\\"):
                    continue
                pos = stop.end()
                if stop[0] == "${":
                    expressions.append(0)
                token = source[match.start() : pos]
                break
            else:
                return
        elif expressions and token in {"{", "}"}:
            expressions[-1] += 1 if token == "{" else -1
        if token == "/" and previous in {"", "=", "(", ",", ":", "return", "=>"}:
            literal = _JS_REGEX.match(source, match.start())
            if literal:
                pos = literal.end()
                token = "/regex/"
        previous = "." if token == "?." else token
        yield previous, match.start()


def _js_literal(token: str) -> str:
    if len(token) >= 2 and token[0] in "'\"`" and token[0] == token[-1]:
        return token[1:-1]
    return ""


def _js_hits(source: str) -> Iterator[tuple[str, int]]:
    # Only a small window is needed for a call, a member or a literal
    # argument. Keep offsets so a multiline call points back to the method.
    tokens = _js_tokens(source)
    end = ("", 0)
    before = previous = ""
    current, second, third, fourth = (next(tokens, end) for _ in range(4))
    while current != end:
        fifth = next(tokens, end)
        word, at = current
        a, b, c = second[0], third[0], fourth[0]
        member = previous == "."
        # A method definition such as { fetch(id) { ... } } is not a call.
        method = (b, c) == (")", "{") or (c, fifth[0]) == (")", "{")
        if word == "fetch" and a == "(" and previous != "function" and not method:
            if not member or before in {"window", "globalThis", "self"}:
                yield "network", at
        elif word in {"http", "https"} and not member and (a, b, c) == (".", "request", "("):
            yield "network", at
        elif (
            word == "process"
            and not member
            and ((a, b) == (".", "env") or (a == "[" and _js_literal(b) == "env" and c == "]"))
        ):
            yield "environment", at
        elif word == "eval" and a == "(" and not member:
            yield "shell", at
        elif word in {"require", "import", "from"} and not member:
            module = b if a == "(" and c in {")", ","} else a
            if _js_literal(module) in {"child_process", "node:child_process"}:
                yield "shell", at
        elif member and before in {"fs", "promises"} and a == "(" and c in {",", ")"}:
            path = _js_literal(b)
            if path and word in _JS_READ and is_secret_path(path):
                yield "secrets", at
            if path and word in _JS_WRITE and is_persistence_path(path):
                yield "persistence", at
        before, previous = previous, word
        current, second, third, fourth = second, third, fourth, fifth


def javascript_capabilities(source: str) -> list[Capability]:
    """Read JavaScript or TypeScript, returning one entry per capability and line."""
    source = source.replace("\r\n", "\n").replace("\r", "\n")
    result = []
    number, start, end = 0, 0, -1
    seen: set[str] = set()
    for name, at in _js_hits(source):
        if at > end:
            number += source.count("\n", end + 1, at) + 1
            start = source.rfind("\n", 0, at) + 1
            end = source.find("\n", at)
            if end < 0:
                end = len(source)
            seen.clear()
        if name not in seen:
            result.append(Capability(name, number, _snippet(source[start:end], at - start)))
            seen.add(name)
    return result
