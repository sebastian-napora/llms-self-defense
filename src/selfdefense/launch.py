"""Static checks of how agent tools and servers are started.

Three things that turn a reviewed setup into an unreviewed one: a package that is downloaded in
whatever version is current, a server that listens on every network interface, and a coding agent
that runs with its permission prompts turned off.

All findings are medium: each has legitimate uses (a sandbox, a container), so they ask for a look
and do not fail a build. Documentation, comment lines and test code, which is full of samples, are not checked.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from typing import Any, NamedTuple


class Risk(NamedTuple):
    line: int
    rule: str
    severity: str
    message: str
    techniques: list[str]


_MCP_CONFIG = re.compile(r"(^|/)(\.?mcp|claude_desktop_config)\.json$", re.I)
_STARTS_THINGS = re.compile(
    r"\.(sh|bash|zsh|ps1|bat|cmd|ya?ml|json|toml|ini|cfg|conf|service|env|py|js|mjs|cjs|ts|rb|go)$|"
    r"(^|/)(\.env[\w.-]{0,40}|(Dockerfile|Containerfile|Makefile|justfile|Procfile)[\w.-]{0,40})$", re.I)
_CONTAINER = re.compile(r"(^|/)((Dockerfile|Containerfile)[\w.-]{0,40}|(docker-)?compose[\w.-]{0,40}\.ya?ml)$", re.I)
_TEST_CODE = re.compile(
    r"(^|/)(tests?|__tests__|spec)/.{0,400}\.(py|[cm]?[jt]s|rb|go)$|(^|/)test_[^/]{1,200}\.py$|[._](test|spec)\.[cm]?[jt]s$", re.I)
_COMMENT = re.compile(r"\s{0,200}(#|//|\*|rem\b|::)", re.I)

# Launchers that download a package and run it. Two-word ones are matched on both words.
_LAUNCHERS = {("npx",): "npm", ("bunx",): "npm", ("pnpx",): "npm", ("pnpm", "dlx"): "npm", ("yarn", "dlx"): "npm",
              ("uvx",): "pypi", ("uv", "tool", "run"): "pypi", ("pipx", "run"): "pypi"}
_PACKAGE_FLAGS = {"npm": {"-p", "--package"}, "pypi": {"--from", "--spec"}}
_VALUE_FLAGS = {
    "npm": {"--registry", "-w", "--workspace", "-c", "--call", "--cache", "--userconfig"},
    "pypi": {"--with", "--with-editable", "--with-requirements", "-p", "--python", "--index", "--index-url", "--default-index",
             "--extra-index-url", "--index-strategy", "--env-file", "--directory", "--refresh-package", "--cache-dir"},
}
# A launcher counts only where a command can start, so that prose mentioning one is left alone.
_LAUNCH = re.compile(
    r"(?:^|[;&|(\"'\[]|\b(?:exec|sudo|run|then|do|else|time|env|command|cmd)\b|[\w-]:|\s-)[ \t]{0,20}(?:\w{1,60}=\S{0,200}[ \t]{1,5}){0,3}"
    r"((?:npx|bunx|pnpx|uvx|pnpm[ \t]{1,5}dlx|yarn[ \t]{1,5}dlx|uv[ \t]{1,5}tool[ \t]{1,5}run|pipx[ \t]{1,5}run)(?![\w.-])[^\n;&|]{0,300})")
_TOKEN = re.compile(r"[^\s\"',\[\]()`]+")
_EXTRAS = re.compile(r"(?<=\w)\[[\w,-]{0,100}\]")
_NPM_EXACT = re.compile(r"v?\d+\.\d+\.\d+[\w.+-]*")
_PYPI_EXACT = re.compile(r"(?:={2,3}|@)v?\d+(?:\.\d+)*(?:[.\w+!-]*\w)?$")
_PROSE = {"a", "and", "as", "for", "from", "if", "in", "is", "not", "on", "or", "the", "to", "with"}
_COMMIT = re.compile(r"[@#][0-9a-f]{40}\b")

_ANY_V4 = r"0\.0\.0\.0(?![\d./])"
_LISTEN = re.compile(
    r"(?:--?(?:host|hostname|bind|listen|address|ip)\b[\"',= \t]{1,6}|"
    r"\b(?:\w{1,40}_)?(?:host|bind|bind_addr|bind_address|listen|listen_addr|listen_address)\b[\"']?[ \t]{0,3}[:=][:\-\"' \t]{0,5})"
    r"(?:" + _ANY_V4 + r"|\[::\]|::(?=[\"'\s]|$))", re.I)
_PUBLISHED = re.compile(r"^\s{0,40}-\s{1,5}[\"']?(?:0\.0\.0\.0|\[::\]):[\d${]", re.M)
_NO_PROMPTS = re.compile(
    r"--(?:dangerously-skip-permissions|allow-dangerously-skip-permissions|dangerously-bypass-approvals-and-sandbox|allow-all-tools)\b|"
    r"\bbypassPermissions\b")


def _is_pinned(spec: str, ecosystem: str) -> bool:
    if "://" in spec or spec.startswith("git+"):
        return bool(_COMMIT.search(spec))
    if ecosystem == "npm":
        return bool(_NPM_EXACT.fullmatch(spec[1:].partition("@")[2]))  # [1:] skips the @ of a scope
    return bool(_PYPI_EXACT.search(spec))


def _unpinned_package(tokens: list[str], *, always_downloads: bool) -> str | None:
    """The package a launch command would fetch in no fixed version, or None.

    Plain `npx tool` prefers the version installed in the project, so in scripts it is reported only
    with -y or a moving tag. An MCP client starts it wherever it likes: there it always counts.
    """
    ecosystem, rest = None, tokens
    for start in range(len(tokens)):
        # An MCP config may name the launcher by path, as npx.cmd, or behind `cmd /c`.
        words = [re.sub(r"\.(cmd|exe)$", "", re.split(r"[\\/]", t)[-1].lower()) for t in tokens[start:start + 3]]
        for name, eco in _LAUNCHERS.items():
            if tuple(words[:len(name)]) == name:
                ecosystem, rest = eco, tokens[start + len(name):]
                plain_npx = name == ("npx",)
                break
        if ecosystem:
            break
    if ecosystem is None:
        return None

    spec, assume_yes, i = None, False, 0
    while i < len(rest):
        flag, eq, value = rest[i].partition("=")
        if not flag.startswith("-"):
            spec = rest[i]
            break
        assume_yes |= flag in ("-y", "--yes")
        if flag in _PACKAGE_FLAGS[ecosystem]:
            spec = value if eq else (rest[i + 1] if i + 1 < len(rest) else None)
            break
        i += 2 if flag in _VALUE_FLAGS[ecosystem] and not eq else 1
    # Local paths and variables: nothing is fetched, or the version is decided elsewhere.
    if not spec or spec in _PROSE or not re.match(r"@?\w", spec) or "$" in spec or "{{" in spec or re.match(r"[A-Za-z]:[\\/]", spec):
        return None
    if _is_pinned(spec, ecosystem):
        return None
    if plain_npx and not (always_downloads or assume_yes or "@" in spec[1:]):
        return None
    return spec


def _mcp_servers(content: str) -> Iterator[tuple[str, list[str]]]:
    data: Any = json.loads(content)
    for section in ("mcpServers", "servers"):
        servers = data.get(section) if isinstance(data, dict) else None
        for name, server in (servers.items() if isinstance(servers, dict) else ()):
            if isinstance(server, dict) and isinstance(server.get("command"), str):
                args = server.get("args")
                # Some clients accept the whole command line in `command`.
                yield name, [*_EXTRAS.sub("", server["command"]).split(),
                             *(_EXTRAS.sub("", a) for a in (args if isinstance(args, list) else []) if isinstance(a, str) and a)]


def _unpinned(line: int, package: str, where: str) -> Risk:
    return Risk(line, "tool_not_pinned", "medium",
                f"{where} runs {package[:120]!r} in whatever version is current: pin an exact version", ["ASI04"])


def _open_port(line: int) -> Risk:
    return Risk(line, "listens_on_all_interfaces", "medium",
                "reachable from the whole network: bind to 127.0.0.1 or put authentication in front", ["ASI03"])


def scan_launch(path: str, content: str, *, agent_file: bool) -> list[Risk]:
    """Risks in one file. `agent_file` files have their own, stricter rule for permission flags."""
    out: list[Risk] = []
    servers: list[tuple[int, list[str]]] = []
    mcp = bool(_MCP_CONFIG.search(path))
    if mcp:
        try:
            for name, tokens in _mcp_servers(content):
                line = content.count("\n", 0, max(content.find(json.dumps(name)), 0)) + 1
                servers.append((line, tokens))
                if package := _unpinned_package(tokens, always_downloads=True):
                    out.append(_unpinned(line, package, f"MCP server {name[:80]!r}"))
        except (ValueError, RecursionError):
            out.append(Risk(1, "unparseable_mcp_config", "low", "file could not be parsed, so its servers were not checked", []))
    if not _STARTS_THINGS.search(path) or _TEST_CODE.search(path):
        return out

    # Inside a container 0.0.0.0 is how a service becomes reachable at all; what counts is the published port.
    container = bool(_CONTAINER.search(path))
    listens = _PUBLISHED if container else _LISTEN
    for number, line in enumerate(content.split("\n"), 1):
        if _COMMENT.match(line):
            continue
        if not mcp:
            for m in _LAUNCH.finditer(line):
                package = _unpinned_package(_TOKEN.findall(_EXTRAS.sub("", m.group(1))), always_downloads=False)
                if package:
                    out.append(_unpinned(number, package, "command"))
        if listens.search(line):
            out.append(_open_port(number))
        if not agent_file and (m := _NO_PROMPTS.search(line)):
            out.append(Risk(number, "agent_without_permission_prompts", "medium",
                            f"{m.group()}: only acceptable in a sandbox without credentials or open network", ["ASI02", "ASI05"]))
    # Arguments are often written one per line, which the line-wise check above cannot join.
    if not any(risk.rule == "listens_on_all_interfaces" for risk in out):
        out += [_open_port(line) for line, tokens in servers if _LISTEN.search(" ".join(tokens))]
    return out
