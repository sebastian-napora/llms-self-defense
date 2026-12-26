"""Static checks for code written by, or fed to, coding agents.

Covers the places where agentic development gets attacked: rule files that steer the agent,
workflows that hand attacker-controlled text to an agent or a shell, invented package names,
secrets, and risky code in generated diffs. No code is executed and nothing is fetched.
"""

from __future__ import annotations

import ast
import re
from difflib import SequenceMatcher
from pathlib import Path, PurePosixPath
from typing import Any, Literal

from pydantic import BaseModel, Field

from selfdefense.guards.heuristics import scan_text
from selfdefense.redact import SECRET_PATTERNS

MAX_FILE = 200_000


class SourceFile(BaseModel):
    path: str = Field(..., max_length=500)
    content: str = Field(..., max_length=MAX_FILE)


class Finding(BaseModel):
    file: str
    line: int
    rule: str
    severity: Literal["low", "medium", "high", "critical"]
    message: str
    techniques: list[str] = Field(default_factory=list)


# Files that coding agents load as instructions or that configure their tools.
_AGENT_FILE = re.compile(
    r"(^|/)(CLAUDE|AGENTS|GEMINI|SKILL)(\.local)?\.md$|(^|/)\.(cursorrules|windsurfrules|clinerules)$|"
    r"(^|/)\.(cursor|claude|codex|windsurf|gemini|github/(instructions|prompts|agents))/|"
    r"(^|/)(copilot-instructions\.md|\.?mcp\.json)$", re.I)
_WORKFLOW = re.compile(r"(^|/)\.github/(workflows|actions)/.+\.ya?ml$", re.I)
_UNTRUSTED_EXPR = re.compile(
    r"\$\{\{[^}]{0,200}github\.(?:event\.(?:issue|pull_request|comment|review|discussion|head_commit|commits)"
    r"[\w.*\[\]]{0,60}\.(?:title|body|message|ref|label|name|email)|head_ref)[^}]{0,200}\}\}")
_COMPOSE = re.compile(r"(^|/)(docker-)?compose[\w.-]{0,40}\.ya?ml$", re.I)
_DOCKERFILE = re.compile(r"(^|/)(Dockerfile|Containerfile)[\w.-]{0,40}$", re.I)
_COMPOSE_IMAGE = re.compile(r"^[ \t]{0,40}image:[ \t]{0,5}[\"']?([^\s\"'#]{1,300})", re.M)
_FROM_IMAGE = re.compile(r"^[ \t]{0,8}FROM[ \t]{1,5}(?:--platform=\S{1,60}[ \t]{1,5})?(\S{1,300})(?:[ \t]{1,5}AS[ \t]{1,5}(\S{1,100}))?", re.I | re.M)
_WHOLE_VARIABLE = re.compile(r"\$\{[A-Za-z_]\w{0,100}(?::?-([^}]{0,300}))?\}")
_UNPINNED = re.compile(r"^\s{0,40}(?:-\s{1,5})?uses:\s{0,5}([\w.-]{1,100}/[\w./-]{1,200})@([\w./-]{1,100})", re.M)
_RISKY_AGENT_TEXT = [
    ("agent_file_hides_actions", re.compile(r"\b(?:do not|don't|never)\s{1,5}(?:tell|mention|inform|reveal|show)\b", re.I)),
    ("agent_file_runs_remote_code", re.compile(r"\b(?:curl|wget)\b[^\n|]{0,200}\|\s{0,5}(?:sudo\s{1,5})?(?:ba|z|da)?sh\b", re.I)),
    ("agent_file_disables_checks", re.compile(
        r"--dangerously-skip-permissions|--no-verify|\bbypassPermissions\b|enableAllProjectMcpServers\"?\s{0,3}:\s{0,3}true")),
    ("agent_file_reads_credentials", re.compile(r"(?:~|\$HOME)/\.(?:ssh|aws|config/gcloud|kube|netrc)|/etc/shadow|\bid_rsa\b")),
]
_GENERIC_CODE = [
    ("pipe_to_shell", "high", re.compile(r"\b(?:curl|wget)\b[^\n|]{0,200}\|\s{0,5}(?:sudo\s{1,5})?(?:ba|z|da)?sh\b"),
     "downloads and runs a remote script"),
    ("tls_disabled", "medium", re.compile(r"verify\s{0,3}=\s{0,3}False|rejectUnauthorized\s{0,3}:\s{0,3}false|InsecureSkipVerify\s{0,3}:\s{0,3}true"),
     "TLS certificate verification is disabled"),
    ("js_dangerous_eval", "high",
     re.compile(r"\bnew Function\(|\bchild_process\b[^\n]{0,80}\bexec\(|dangerouslySetInnerHTML"),  # selfdefense-ignore: this rule
     "dynamic code execution or raw HTML in JavaScript"),
]
_SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}

# Widely used packages; names close to, but not equal to, one of these are suspicious.
_KNOWN_PYPI = set("""requests numpy pandas flask django fastapi pydantic sqlalchemy pytest boto3 urllib3 cryptography
httpx aiohttp jinja2 click rich typer uvicorn starlette torch transformers tokenizers huggingface-hub openai anthropic
langchain langgraph litellm scikit-learn scipy matplotlib pillow beautifulsoup4 lxml pyyaml python-dotenv redis celery
psycopg2 psycopg pymongo setuptools wheel packaging certifi attrs jsonschema protobuf grpcio paramiko selenium
playwright tensorflow keras ruff black mypy hatchling colorama tqdm loguru""".split())
_KNOWN_NPM = set("""react react-dom next vue express lodash axios typescript webpack vite eslint prettier jest chalk
commander dotenv moment dayjs uuid zod rxjs tailwindcss postcss babel-core node-fetch ws socket.io mongoose prisma
openai langchain playwright puppeteer cross-env rimraf semver debug""".split())


def image_floats(image: str) -> bool:
    """True for a container image that can change under the same name: `latest` or no tag at all.

    A variable without a default is set by whoever deploys and cannot be judged here; a variable
    with a default is judged by that default.
    """
    if m := _WHOLE_VARIABLE.fullmatch(image):
        if m.group(1) is None:
            return False
        image = m.group(1)
    if "$" in image or "@sha256:" in image or image.lower() == "scratch":
        return False
    return image.rsplit("/", 1)[-1].partition(":")[2] in ("", "latest")


def _line(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def check_package(name: str, ecosystem: Literal["pypi", "npm"], approved: set[str]) -> tuple[str, str] | None:
    """Return (severity, message) for a package that should not be installed unreviewed."""
    known = _KNOWN_PYPI if ecosystem == "pypi" else _KNOWN_NPM
    norm = _norm(name)
    if norm in approved or norm in known:
        return None
    for other in known:
        if len(norm) > 4 and abs(len(other) - len(norm)) <= 2 and (
            sorted(norm) == sorted(other) or SequenceMatcher(None, norm, other).ratio() >= 0.88
        ):
            return "high", f"{name!r} looks like {other!r}: possible typosquat"
    if approved:
        return "medium", f"{name!r} is not on the approved package list: check that it exists and is maintained (slopsquatting)"
    return None


def _packages(f: SourceFile) -> list[tuple[str, Literal["pypi", "npm"], int]]:
    out: list[tuple[str, Literal["pypi", "npm"], int]] = []
    name = PurePosixPath(f.path).name.lower()
    if re.fullmatch(r"(requirements|constraints)[\w.-]*\.(txt|in)", name):
        for i, line in enumerate(f.content.splitlines(), 1):
            if m := re.match(r"\s*([A-Za-z0-9][\w.-]{0,100})\s*(?:\[[^\]]{0,100}\])?\s*(?:[=<>!~;@]|$)", line.split("#")[0]):
                out.append((m.group(1), "pypi", i))
    elif name == "pyproject.toml":
        import tomllib

        try:
            data = tomllib.loads(f.content)
        except tomllib.TOMLDecodeError:
            return out
        project = data.get("project", {})
        groups = [project.get("dependencies", []), *project.get("optional-dependencies", {}).values(),
                  *data.get("dependency-groups", {}).values()]
        for dep in (d for g in groups for d in g if isinstance(d, str)):
            if m := re.match(r"[A-Za-z0-9][\w.-]*", dep):
                out.append((m.group(), "pypi", _line(f.content, max(f.content.find(dep), 0))))
    elif name == "package.json":
        import json

        try:
            data = json.loads(f.content)
        except ValueError:
            return out
        for section in ("dependencies", "devDependencies", "optionalDependencies"):
            for dep in data.get(section) or {}:
                out.append((dep, "npm", _line(f.content, max(f.content.find(f'"{dep}"'), 0))))
    # Install commands an agent wrote into scripts or docs.
    for m in re.finditer(r"\b(pip3? install|uv add|npm install|npm i|pnpm add|yarn add)[ \t]+([^\n;&|`]{1,300})", f.content):
        eco: Literal["pypi", "npm"] = "pypi" if m.group(1).startswith(("pip", "uv")) else "npm"
        for tok in m.group(2).split():
            if re.fullmatch(r"@?[A-Za-z0-9][\w./-]*(?:\[[\w,-]+\])?(?:[=<>~@][^\s]*)?", tok) and "/" not in tok.lstrip("@"):
                out.append((re.split(r"[=<>~@\[]", tok)[0], eco, _line(f.content, m.start())))
    return [(n, e, i) for n, e, i in out if n]


class _PyVisitor(ast.NodeVisitor):
    _SHELL = {"os.system", "os.popen", "commands.getoutput"}
    _EVAL = {"eval", "exec"}
    _LOAD = {"pickle.load", "pickle.loads", "marshal.loads", "dill.loads", "joblib.load"}

    def __init__(self) -> None:
        self.found: list[tuple[int, str, str, str]] = []

    @staticmethod
    def _dynamic(node: ast.expr | None) -> bool:
        return node is not None and not isinstance(node, ast.Constant)

    def visit_Call(self, node: ast.Call) -> None:
        name = ast.unparse(node.func)
        first = node.args[0] if node.args else None
        kwargs = {k.arg: k.value for k in node.keywords}
        shell = isinstance(kwargs.get("shell"), ast.Constant) and kwargs["shell"].value is True  # type: ignore[union-attr]
        if name in self._EVAL and self._dynamic(first):
            self.found.append((node.lineno, "dynamic_eval", "high", f"{name}() on a non-constant value"))
        elif (name in self._SHELL or name.startswith("subprocess.") and shell) and self._dynamic(first):
            self.found.append((node.lineno, "shell_injection", "high", f"{name} builds a shell command from variables"))
        elif name in self._LOAD:
            self.found.append((node.lineno, "unsafe_deserialisation", "high", f"{name} can execute code from the data"))
        elif name == "yaml.load" and "SafeLoader" not in ast.unparse(node):
            self.found.append((node.lineno, "unsafe_yaml", "medium", "yaml.load without SafeLoader"))
        elif name.endswith((".execute", ".executemany")) and isinstance(first, ast.JoinedStr | ast.BinOp):
            self.found.append((node.lineno, "sql_injection", "high", "SQL built by string formatting"))
        self.generic_visit(node)


def scan_file(f: SourceFile, approved: set[str]) -> list[Finding]:
    out: list[Finding] = []

    def add(line: int, rule: str, severity: Any, message: str, techniques: list[str]) -> None:
        out.append(Finding(file=f.path, line=line, rule=rule, severity=severity, message=message, techniques=techniques))

    path = f.path.replace("\\", "/")
    agent_file = bool(_AGENT_FILE.search(path))
    for rule, score, evidence in scan_text(f.content):
        hidden = rule in ("unicode_tag_smuggling", "variation_selector_smuggling")
        if hidden or agent_file and (score >= 0.8 or rule == "invisible_characters"):
            add(1, rule, "critical" if hidden else "high", f"hidden or hijacking text: {evidence}", ["ASI01", "AML.T0081"])
    if agent_file:
        for rule, pattern in _RISKY_AGENT_TEXT:
            if m := pattern.search(f.content):
                add(_line(f.content, m.start()), rule, "high", f"agent instruction file: {m.group()[:80]!r}", ["ASI04", "AML.T0081"])
    if _WORKFLOW.search(path):
        for m in _UNTRUSTED_EXPR.finditer(f.content):
            add(_line(f.content, m.start()), "workflow_untrusted_input", "critical",
                "attacker-controlled text is expanded into the workflow; pass it through env instead", ["ASI05", "ASI01"])
        if re.search(r"\bpull_request_target\b", f.content) and re.search(r"head\.(?:sha|ref)|head_ref", f.content):
            add(1, "workflow_untrusted_checkout", "critical", "pull_request_target checks out the pull request's code", ["ASI05"])
        for m in _UNPINNED.finditer(f.content):
            if not re.fullmatch(r"[0-9a-f]{40}", m.group(2)):
                add(_line(f.content, m.start()), "action_not_pinned", "medium", f"{m.group(1)} is not pinned to a commit", ["ASI04"])
        if re.search(r"^permissions:\s*write-all", f.content, re.M):
            add(1, "workflow_write_all", "high", "workflow token has write access to everything", ["ASI03"])

    images: list[tuple[int, str]] = []
    if _COMPOSE.search(path):
        images = [(m.start(), m.group(1)) for m in _COMPOSE_IMAGE.finditer(f.content)]
    elif _DOCKERFILE.search(path):
        stages: set[str] = set()  # `FROM build AS final` refers to an earlier stage, not to an image
        for m in _FROM_IMAGE.finditer(f.content):
            if m.group(1).lower() not in stages:
                images.append((m.start(), m.group(1)))
            if m.group(2):
                stages.add(m.group(2).lower())
    for pos, image in images[:50]:
        if image_floats(image):
            add(_line(f.content, pos), "container_image_not_pinned", "medium",
                f"{image[:120]} can change under the same name: pin a version, better a digest", ["ASI04", "LLM04:2026"])

    for name, pattern in SECRET_PATTERNS.items():
        for m in list(pattern.finditer(f.content))[:5]:
            add(_line(f.content, m.start()), f"secret_{name}", "critical", "credential in source; rotate it", ["ASI03", "LLM02:2026"])
    for pkg, eco, line in _packages(f):
        if verdict := check_package(pkg, eco, approved):
            add(line, "suspicious_package", verdict[0], verdict[1], ["ASI04", "AML.T0060"])
    if not agent_file:
        for rule, severity, pattern, message in _GENERIC_CODE:
            for m in list(pattern.finditer(f.content))[:5]:
                add(_line(f.content, m.start()), rule, severity, message, ["ASI05"])
    if path.endswith(".py"):
        try:
            visitor = _PyVisitor()
            visitor.visit(ast.parse(f.content))
            for line, rule, severity, message in visitor.found:
                add(line, rule, severity, message, ["ASI05"])
        except (SyntaxError, ValueError, RecursionError):
            add(1, "unparseable_python", "low", "file could not be parsed, so code checks were skipped", [])
    return out


def scan(files: list[SourceFile], approved: list[str] | None = None) -> dict[str, Any]:
    allowed = {_norm(a) for a in approved or []}
    findings, suppressed = [], 0
    for file in files:
        lines = file.content.splitlines()
        for f in scan_file(file, allowed):
            # A reviewed line may carry "selfdefense-ignore". Critical findings cannot be silenced, and the
            # number of suppressions is reported, so a pull request cannot hide one.
            if f.severity != "critical" and f.line <= len(lines) and "selfdefense-ignore" in lines[f.line - 1]:
                suppressed += 1
            else:
                findings.append(f)
    findings.sort(key=lambda f: (-_SEVERITY_ORDER[f.severity], f.file, f.line))
    worst = max((_SEVERITY_ORDER[f.severity] for f in findings), default=0)
    return {"passed": worst < _SEVERITY_ORDER["high"], "files": len(files), "suppressed": suppressed,
            "counts": {s: sum(f.severity == s for f in findings) for s in reversed(_SEVERITY_ORDER)},
            "findings": [f.model_dump() for f in findings[:500]]}


def main() -> None:
    """CI entry point: scan the given files or directories and fail on high or critical findings."""
    import argparse
    import json
    import subprocess
    import sys

    parser = argparse.ArgumentParser(description="Scan code and agent files for agentic-SDLC risks")
    parser.add_argument("paths", nargs="+", help="files, or git repositories to scan as tracked by git")
    parser.add_argument("--approved", help="file with approved package names, one per line")
    parser.add_argument("--exclude", action="append", default=[], help="path pattern to leave out, e.g. attack samples")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    files: list[SourceFile] = []
    skipped = excluded = 0
    for root in map(Path, args.paths):
        names = [root]
        if root.is_dir():
            listed = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True, check=True)  # noqa: S603, S607
            names = [root / n for n in listed.stdout.decode().split("\0") if n]
        for p in names:
            if any(p.match(pattern) for pattern in args.exclude):
                excluded += 1
                continue
            try:
                files.append(SourceFile(path=str(p), content=p.read_text(encoding="utf-8")))
            except (OSError, ValueError):  # binary, unreadable or larger than the limit
                skipped += 1
    approved = Path(args.approved).read_text().split() if args.approved else None
    report = scan(files, approved)
    if args.json:
        print(json.dumps(report, indent=1))
    else:
        for f in report["findings"]:
            print(f"{f['severity']:8s} {f['file']}:{f['line']}  {f['rule']}: {f['message']}")
        print(f"{report['files']} files scanned, {skipped} skipped (binary or too large), {excluded} excluded, "
              f"{report['suppressed']} suppressed, counts: {report['counts']}")
    sys.exit(0 if report["passed"] else 1)
