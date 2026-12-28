"""Find script capabilities without running the script (#74, #420).

These are patterns for common commands and calls, not interpreters. They don't resolve
variables, aliases or dynamically constructed paths. Shell commands are read one physical
line at a time, including one level of command substitution. An ordinary quote opened on a
previous line does not hide command-like text on the next line. Here-documents, PowerShell
here-strings and block comments carry across lines. PowerShell also tracks ordinary quotes
across lines specifically to keep comment markers inside strings from hiding later code.
"""

from __future__ import annotations

import posixpath
import re
from collections import deque
from collections.abc import Iterator
from dataclasses import dataclass
from itertools import pairwise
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
_SHELL_QUOTING = str.maketrans("", "", "'\"\\")
_PS_NETWORK = {"invoke-webrequest", "invoke-restmethod", "iwr", "irm"}
_PS_WRITE = {"set-content", "add-content", "out-file"}
_HEREDOC = re.compile(r"""<<(-?)[ \t]*(['"]?)(\\?)([\w.-]+)\2(?=\s|$)""")


def _shell_io(words: list[str]) -> tuple[list[str], list[tuple[str, str]]]:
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
        raw_target = part[redirect.end() :] or next(pieces, "")
        target = raw_target.translate(_QUOTES)
        if op in (">", ">>", ">|", "&>", "&>>") and is_persistence_path(target):
            hits.append(("persistence", raw_target))
        if op == "<" and is_secret_path(target):
            hits.append(("secrets", raw_target))
    return args, hits


def _file_operands(command: str, args: list[str], powershell: bool) -> Iterator[str]:
    # Named PowerShell arguments can come in either order. In particular the value
    # in Set-Content -Value text -Path file is data, never the file being written.
    paths = []
    named = {}
    words = iter(args)
    for word in words:
        if not powershell and word == "--":
            paths.extend(w.translate(_QUOTES) for w in words)
            break
        if command == "cp" and not powershell and word.startswith(("-t", "--target-directory")):
            if word in {"-t", "--target-directory"}:
                target = next(words, "")
            elif word.startswith("-t"):
                target = word[2:]
            elif word.startswith("--target-directory="):
                target = word.partition("=")[2]
            else:
                continue
            named["-destination"] = target.translate(_QUOTES)
        elif powershell and word.startswith("-"):
            # Only the first colon can bind a value. A drive letter may follow.
            option, _, value = word.partition(":")
            option = option.lower()
            if option in {"-path", "-literalpath", "-filepath", "-value", "-destination"}:
                named[option] = (value or next(words, "")).translate(_QUOTES)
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


def _shell_stage(stage: str, powershell: bool) -> Iterator[tuple[str, str]]:
    """Yield the capability and the word to keep in its source snippet."""
    # A backslash in a PowerShell path separates directories, it isn't a POSIX escape.
    if powershell:
        stage = re.sub(r"^\s*\$[\w:]+\s*=\s*", "", stage.replace("\\", "/"))
    words, _ = _read_stage(stage)
    if powershell:
        for word in words:
            if not word.startswith("'") and (ref := re.search(r"\$\{?env:", word, re.I)):
                yield "environment", ref[0]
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
            yield "environment", command
            return
        command = _command_name(words[i].translate(_QUOTES))
    evidence = words[i]
    if command in {"curl", "wget", "nc", "netcat"} or (powershell and command in _PS_NETWORK):
        yield "network", evidence
    elif command in {"env", "printenv"}:
        yield "environment", evidence
    elif command == "eval" or (powershell and command in {"iex", "invoke-expression"}):
        yield "shell", evidence
    elif command in {"sh", "bash", "zsh"}:
        for flag in words[i + 1 :]:
            if not flag.startswith("-") or flag == "--":
                break
            if re.fullmatch("-[a-zA-Z]*c[a-zA-Z]*", flag):
                yield "shell", evidence
                break
    elif command in {"cat", "cp", "tee"} or (
        powershell and command in {"get-content", "copy-item", *_PS_WRITE}
    ):
        for name in _file_operands(command, words[i + 1 :], powershell):
            yield name, evidence


def _powershell_code(line: str, state: str = "") -> tuple[str, str]:
    """Remove block comments, remembering an open <#, single quote or double quote."""
    if state != "<#" and "<#" not in line and "'" not in line and '"' not in line:
        return line, state
    pieces = []
    start = i = 0
    while i < len(line):
        if state == "<#":
            end = line.find("#>", i)
            if end < 0:
                return "".join(pieces), state
            start = i = end + 2
            state = ""
            continue
        ch = line[i]
        if ch == "`" and state != "'":
            i += 2
            continue
        if state:
            if ch == state:
                state = ""
        elif ch in "'\"":
            state = ch
        elif ch == "#":  # The rest of this line cannot open a block comment.
            break
        elif line.startswith("<#", i):
            pieces.extend((line[start:i], " "))
            state = "<#"
            i += 2
            continue
        i += 1
    if state != "<#":
        pieces.append(line[start:])
    return "".join(pieces), state


@dataclass(frozen=True)
class _HereDoc:
    end: str
    expand: bool
    strip_tabs: bool = False


def _here_docs(stage: str, powershell: bool) -> Iterator[_HereDoc]:
    if powershell:
        stage = stage.rstrip()
        if stage.endswith(("@'", '@"')):
            yield _HereDoc(stage[-1] + "@", stage[-1] == '"')
    elif "<<" in stage:
        # Split only at real redirects. A shift in $((a<<b)) and quoted << text
        # are operands, while <<'END' >out has two independent redirects.
        command = stage.lstrip()
        if command.startswith("(") and not command.startswith("(("):
            command = command[1:]
        for piece in _split_redirections(command):
            if doc := _HEREDOC.match(piece):
                yield _HereDoc(doc[4], not (doc[2] or doc[3]), bool(doc[1]))


def _script_stages(text: str, powershell: bool) -> Iterator[str]:
    for pipeline in _split_commands(text, script=True, powershell=powershell):
        for stage, _ in pipeline:
            yield stage


def _inner_stages(text: str, powershell: bool, *, here_doc: bool = False) -> Iterator[str]:
    for body in _substitutions(text, powershell=powershell, here_doc=here_doc):
        if not powershell and body.startswith("(") and body.endswith(")"):
            continue  # $((...)) is arithmetic.
        if powershell:
            body, _ = _powershell_code(body)
        yield from _script_stages(body, powershell)


def _shell_parts(source: str, powershell: bool) -> Iterator[tuple[int, str, str]]:
    """Yield the physical source line and each stage, descending one level only."""
    ps_state = ""
    # Multiple redirects, even on different stages, consume bodies left to right.
    documents: deque[_HereDoc] = deque()
    source = source.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    for number, line in enumerate(source.split("\n"), 1):
        if documents:
            doc = documents[0]
            if (line.lstrip("\t") if doc.strip_tabs else line) == doc.end:
                documents.popleft()
            elif doc.expand:
                for part in _inner_stages(line, powershell, here_doc=True):
                    yield number, line, part
            continue
        code = line
        if powershell:
            code, ps_state = _powershell_code(line, ps_state)
        elif not _SHELL_HINT.search(line):
            # Only the prefilter sees flattened fragments. The splitter still
            # needs the original quoting to distinguish arguments from commands.
            if "'" not in line and '"' not in line and "\\" not in line:
                continue
            if not _SHELL_HINT.search(line.translate(_SHELL_QUOTING)):
                continue
        if not code.strip() or code.lstrip().startswith("#"):
            continue
        for stage in _script_stages(code, powershell):
            documents.extend(_here_docs(stage, powershell))
            if powershell and documents:
                ps_state = ""  # The here-string owns its opening quote.
            yield number, line, stage
            if "$(" in stage or ("`" in stage and not powershell):
                for part in _inner_stages(stage, powershell):
                    yield number, line, part


def _shell_column(stage: str, word: str, powershell: bool) -> int:
    if powershell:
        return stage.replace("\\", "/").find(word)
    column = stage.find(word)
    if column >= 0 or "\\" not in stage:
        return column
    # _read_stage consumes unquoted backslashes. Map a match back to the
    # original text, including any escapes before the command.
    offset = stage.replace("\\", "").find(word.replace("\\", ""))
    for i, char in enumerate(stage):
        if offset <= 0:
            return i
        if char != "\\":
            offset -= 1
    return 0


def shell_capabilities(source: str, *, powershell: bool = False) -> list[Capability]:
    """Inspect command positions, including pipelines and one level of substitution."""
    result = []
    last: dict[str, int] = {}
    for number, line, part in _shell_parts(source, powershell):
        for name, word in _shell_stage(part, powershell):
            if last.get(name) == number:
                continue
            if len(line) <= 160:
                snippet = _snippet(line)
            else:
                evidence = part.lstrip()
                snippet = _snippet(evidence, _shell_column(evidence, word, powershell))
            result.append(Capability(name, number, snippet))
            last[name] = number
    return result


# Keep strings as single tokens for literal paths and module names. A call written
# inside one is just text. Both comments and arguments can span physical lines.
_JS_TOKEN = re.compile(
    r"""//[^\n]*|/\*.*?(?:\*/|\Z)|[\w$]+|\?\.|\?\?|=>|"""
    r""""(?:[^"\\\n]|\\.)*"?|'(?:[^'\\\n]|\\.)*'?|\S""",
    re.DOTALL,
)
# In an ordinary character class both / and [ are data until an unescaped ].
_JS_REGEX = re.compile(r"/(?:\\.|[^/\\\n\[]|\[(?:\\.|[^\]\\\n])*\])+/[a-z]*")
_REGEX_PREFIXES = {"=", "(", "[", "{", ",", ":", ";", "?", "??", "=>", "~", "&", "|"}
_TEMPLATE_END = re.compile(r"\\.|`|\$\{", re.DOTALL)
_JS_READ = {"readFile", "readFileSync", "createReadStream"}
_JS_WRITE = {"writeFile", "writeFileSync", "appendFile", "appendFileSync", "createWriteStream"}


def _js_tokens(source: str) -> Iterator[tuple[str, int]]:
    pos = 0
    retry_regex_at = 0
    before = previous = ""
    conditions: list[bool] = []
    can_start_regex = True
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
        if token == "/" and can_start_regex and match.start() >= retry_regex_at:
            literal = _JS_REGEX.match(source, match.start())
            if literal:
                pos = literal.end()
                token = "/regex/"
            else:
                # An unclosed class can span the rest of the line. Keep reading
                # ordinary tokens, but don't rescan that suffix at every slash.
                end = source.find("\n", pos)
                retry_regex_at = end if end >= 0 else len(source)
        # A statement can start with a regex after if (...) or while (...).
        # After an ordinary call, even obj.if(...), the slash means division.
        # A prefix ! still expects an operand. A TypeScript postfix ! leaves
        # a completed expression, so a following slash still means division.
        if token != "!":
            can_start_regex = token in _REGEX_PREFIXES or (
                token in {"return", "typeof", "void", "delete"} and previous not in {".", "#"}
            )
        if token == "(":
            conditions.append(
                previous in {"if", "while", "for", "with"} and before not in {".", "#"}
            )
        elif token == ")" and conditions:
            can_start_regex = conditions.pop()
        before, previous = previous, "." if token == "?." else token
        yield previous, match.start()


def _js_literal(token: str) -> str:
    if len(token) >= 2 and token[0] in "'\"`" and token[0] == token[-1]:
        return token[1:-1]
    return ""


_OBJECT_PREFIXES = {"=", "(", "[", ",", "?", "??", "return", "default", "&", "|"}
_MEMBER_PREFIXES = {
    "{",
    "}",
    ",",
    ";",
    "*",
    "async",
    "static",
    "public",
    "private",
    "protected",
    "override",
}


def _fetch_methods(source: str) -> set[int]:
    """Pair parameter lists inside class and object bodies, excluding statement blocks."""
    methods: set[int] = set()
    if "fetch" not in source:
        return methods
    pending: dict[int, int] = {}
    # For each open brace, remember the depth at which it admits methods.
    # None marks a statement block, including the body of a method itself.
    members: list[int | None] = []
    # A property inside the first branch cannot consume an outer ternary colon.
    questions = [0]
    class_head = None
    type_depth = 0
    depth = 0
    previous = ""
    for (word, at), (following, _) in pairwise(_js_tokens(source)):
        if word in {"(", "[", "{"}:
            questions.append(0)
        elif word in {")", "]", "}"} and len(questions) > 1:
            questions.pop()
        elif word == "?" and following != ":":
            questions[-1] += 1
        elif word == ":" and questions[-1]:
            questions[-1] -= 1
            previous = "?"  # Either branch begins an expression.
            continue

        if word in {"class", "interface"} and previous != "." and following not in {":", "("}:
            class_head = depth
            type_depth = 0
        elif word == "<" and class_head == depth:
            type_depth += 1
        elif word == ">" and class_head == depth and type_depth:
            type_depth -= 1
        elif word == "{":
            # A type constraint can have its own braces before a class body.
            class_body = class_head == depth and not type_depth
            member_body = class_body or previous in _OBJECT_PREFIXES
            if previous == ":" and members and members[-1] == depth:
                member_body = True  # Nested property, not a label or a switch case.
            members.append(depth if member_body else None)
            if class_body:
                class_head = None
        elif word == "}" and members:
            members.pop()
        elif (
            word == "fetch"
            and following == "("
            and members
            and members[-1] == depth
            and previous in _MEMBER_PREFIXES
        ):
            pending[depth] = at
        elif word == "(":
            depth += 1
        elif word == ")" and depth:
            depth -= 1
            candidate = pending.pop(depth, None)
            # A TypeScript return annotation starts with a colon. Its type can
            # contain braces, so don't hunt forward for the next opening brace.
            if candidate is not None and following in {"{", ":"}:
                methods.add(candidate)
        previous = word
    return methods


def _js_hits(source: str) -> Iterator[tuple[str, int]]:
    # Only a small window is needed for a call, a member or a literal
    # argument. Keep offsets so a multiline call points back to the method.
    methods = _fetch_methods(source)
    tokens = _js_tokens(source)
    end = ("", 0)
    before = previous = ""
    current, second, third = (next(tokens, end) for _ in range(3))
    while current != end:
        fourth = next(tokens, end)
        word, at = current
        a, b, c = second[0], third[0], fourth[0]
        member = previous == "."
        if word == "fetch" and a == "(" and previous != "function" and at not in methods:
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
        current, second, third = second, third, fourth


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
