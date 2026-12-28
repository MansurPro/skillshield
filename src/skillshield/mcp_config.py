"""Read the MCP servers an MCP client is set up to start or connect to."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from skillshield.rules import runner_packages

# The key each client keeps its servers under: VS Code uses "servers", the others "mcpServers".
SERVER_KEYS = ("mcpServers", "servers")

# A package name and version as a registry writes them. Anything else, such as a git URL, can
# hold a credential, so it is never shown.
_PACKAGE_SPEC = re.compile(
    r"(?P<name>(?:@[\w.-]{1,100}/)?[\w.-]{1,100})(?:\[[\w,.-]{1,100}\])?"
    r"(?:(?:@|==)(?P<version>[\w.+-]{1,64}))?"
)


class ConfigError(ValueError):
    """An MCP client config that cannot be read."""


@dataclass(frozen=True)
class ServerConfig:
    """One server entry. Only env, headers, packages and host are safe to show."""

    command: object
    args: object
    url: object
    settings: object
    env: list[str]
    headers: list[str]
    packages: list[str]
    host: str | None


def _names(name: str, entry: dict, field: str) -> list[str]:
    values = entry.get(field)
    if values is None:
        return []
    if not isinstance(values, dict):
        raise ConfigError(f"invalid {field} for {name!r}")
    return sorted(values)


def _packages(command: object, args: object) -> list[str]:
    """The registry packages a runner such as npx downloads, as "name version"."""
    words = [command, *(args if isinstance(args, list) else [])]
    if not all(isinstance(word, str) for word in words):
        return []
    if len(words) == 1:
        if any(mark in words[0] for mark in "\"'\\"):
            return []  # A quoted value can hold spaces, and part of it would look like a package.
        words = words[0].split()
    shown = []
    for spec in runner_packages(words):
        match = _PACKAGE_SPEC.fullmatch(spec)
        if match:
            shown.append(f"{match['name']} {match['version'] or '(no version)'}")
    return shown


def _host(url: object) -> str | None:
    if not isinstance(url, str):
        return None
    try:
        return urlsplit(url).hostname
    except ValueError:
        return None


def parse_config(text: str) -> dict[str, ServerConfig] | None:
    """The servers in an MCP client config by name, or None when the text is not one."""
    text = text[1:] if text.startswith("\ufeff") else text
    repeated = False

    def read_object(pairs: list[tuple[str, object]]) -> dict:
        nonlocal repeated
        data = dict(pairs)
        repeated = repeated or len(data) != len(pairs)
        return data

    try:
        data = json.loads(text, object_pairs_hook=read_object)
    except json.JSONDecodeError as exc:
        if not any(f'"{key}"' in text for key in SERVER_KEYS):
            return None
        raise ConfigError(f"invalid JSON: line {exc.lineno}: {exc.msg}") from None
    if not isinstance(data, dict):
        return None
    groups = {key: data[key] for key in SERVER_KEYS if key in data}
    if not groups:
        return None
    if repeated:
        # Clients differ on which of two equal keys they use, so neither can be trusted.
        raise ConfigError("a key is repeated in one object")
    for group, entries in groups.items():
        if not isinstance(entries, dict):
            raise ConfigError(f"invalid {group}: expected an object of servers")
    servers: dict[str, ServerConfig] = {}
    for group, entries in groups.items():
        for name, entry in entries.items():
            if not name.strip() or name in servers:
                raise ConfigError(f"empty or repeated server name: {name!r}")
            if not isinstance(entry, dict):
                raise ConfigError(f"invalid entry for server {name!r}")
            command, args, url = (entry.get(key) for key in ("command", "args", "url"))
            known = {"command", "args", "url", "env", "headers"}
            servers[name] = ServerConfig(
                command=command,
                args=args,
                url=url,
                settings=[group, {key: entry[key] for key in entry if key not in known}],
                env=_names(name, entry, "env"),
                headers=_names(name, entry, "headers"),
                packages=_packages(command, args),
                host=_host(url),
            )
    return servers


def is_config(target: Path) -> bool:
    """Whether a file is an MCP client config. One that is broken still counts."""
    try:
        return parse_config(target.read_text(encoding="utf-8")) is not None
    except ConfigError:
        return True
    except (ValueError, RecursionError):
        return False
