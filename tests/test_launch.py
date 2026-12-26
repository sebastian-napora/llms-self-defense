import json
import time

import pytest

from selfdefense.launch import scan_launch
from selfdefense.sdlc import SourceFile, scan


def rules(path, content):
    return {f["rule"] for f in scan([SourceFile(path=path, content=content)])["findings"]}


def mcp(command, *args, **extra):
    return json.dumps({"mcpServers": {"x": {"command": command, "args": list(args), **extra}}}, indent=1)


@pytest.mark.parametrize("command,args,flagged", [
    ("npx", ["@example/fake-mcp@latest"], True),
    ("npx", ["-y", "@example/fake-mcp"], True),
    ("npx", ["fake-mcp"], True),                                   # an MCP client starts it outside any project
    ("npx", ["-y", "fake-mcp@^1.2.0"], True),                      # a range moves too
    ("npx", ["-y", "--registry", "https://r.test", "fake-mcp"], True),
    ("npx", ["--package=fake-mcp", "run-it"], True),
    ("cmd", ["/c", "npx", "-y", "fake-mcp"], True),
    ("C:\\node\\npx.cmd", ["-y", "fake-mcp"], True),
    ("npx -y fake-mcp", [], True),
    ("uvx", ["fake-mcp"], True),
    ("uvx", ["--from", "git+https://git.test/o/r", "fake-mcp"], True),
    ("npx", ["-y", "@example/fake-mcp@1.2.3"], False),
    ("npx", ["-y", "-p", "fake-mcp@1.2.3", "run-it"], False),
    ("uvx", ["fake-mcp@1.2"], False),
    ("uvx", ["--python", "3.12", "fake-mcp[cli]==1.2.3"], False),
    ("uvx", ["--from", "git+https://git.test/o/r@" + "a" * 40, "fake-mcp"], False),
    ("uvx", ["--from", "./server", "fake-mcp"], False),
    ("npx", ["-y", "fake-mcp@${VERSION}"], False),                 # decided by whoever sets the variable
    ("npx", [], False),
    ("python", ["-m", "server"], False),
])
def test_mcp_servers_must_be_pinned(command, args, flagged):
    assert ("tool_not_pinned" in rules(".mcp.json", mcp(command, *args))) is flagged


def test_mcp_finding_names_the_server_and_its_line():
    content = '{\n "mcpServers": {\n  "good": {"command": "node", "args": ["a.js"]},\n  "bad": {"command": "npx", "args": ["fake"]}\n }\n}'
    [risk] = scan_launch(".mcp.json", content, agent_file=True)
    assert risk.line == 4 and "'bad'" in risk.message


@pytest.mark.parametrize("content", ["{", "[" * 100_000, "[]", '{"mcpServers": []}', '{"mcpServers": {"x": 1, "y": {"command": 1}}}',
                                     '{"servers": {"x": {"command": "npx", "args": "fake"}}}', '{"mcpServers": {"x": {"command": ""}}}'])
def test_odd_mcp_files_do_not_break_the_scan(content):
    assert rules(".mcp.json", content) <= {"unparseable_mcp_config"}


def test_unreadable_mcp_config_is_reported():
    assert rules(".vscode/mcp.json", "{ // comment\n}") == {"unparseable_mcp_config"}


@pytest.mark.parametrize("path,content,flagged", [
    ("start.sh", "exec npx -y fake-server --port 1\n", True),
    ("start.sh", "DEBUG=1 uvx fake-tool\n", True),
    ("start.sh", "cd x && pnpm dlx fake-tool\n", True),
    ("ci.yml", "    - run: uvx fake-tool check\n", True),
    ("package.json", '{"scripts": {"mcp": "npx fake-tool@latest"}}', True),
    ("Dockerfile", 'CMD ["npx", "-y", "fake-server"]\n', True),
    ("ci.yml", "    - run: uvx fake-tool@0.14.0 check src\n", False),
    ("package.json", '{"scripts": {"lint": "npx eslint ."}}', False),   # uses the version the project installed
    ("start.sh", "# run npx -y fake-server by hand\n", False),
    ("start.sh", "command -v uvx || exit 1\n", False),
    ("a.py", "raise RuntimeError('please install uvx first')\n", False),
    ("README.md", "    npx -y fake-server\n", False),
    ("a.py", 'NOTE = "Install it with `uvx fake-tool` in your project"\n', False),
    ("tests/test_a.py", "run('npx -y fake-tool')\n", False),
    ("tests/run.sh", "npx -y fake-tool\n", True),                         # a script, not test code
    (".github/ISSUE_TEMPLATE/bug.yml", "      - uvx or pip\n", False),
])
def test_scripts_must_pin_downloaded_tools(path, content, flagged):
    assert ("tool_not_pinned" in rules(path, content)) is flagged


@pytest.mark.parametrize("path,content,flagged", [
    ("start.sh", "fake-server --host 0.0.0.0 --port 3333\n", True),
    ("start.sh", "gunicorn --bind=0.0.0.0:8000 app\n", True),
    ("a.py", "uvicorn.run(app, host='0.0.0.0')\n", True),
    ("app.yaml", "server:\n  host: 0.0.0.0\n", True),
    (".env", "BIND_ADDR=0.0.0.0\n", True),
    ("start.sh", "fake-server --host ${HOST:-127.0.0.1}\n", False),
    ("start.sh", "HOST=${HOST:-0.0.0.0}\n", True),
    (".mcp.json", mcp("node", "a.js", "--host", "0.0.0.0"), True),       # one argument per line
    ("docker-compose.yml", 'services:\n  a:\n    ports:\n      - "0.0.0.0:80:80"\n', True),
    ("docker-compose.yml", "services:\n  a:\n    command: serve --host 0.0.0.0\n", False),
    ("Dockerfile", "CMD serve --host 0.0.0.0\n", False),
    ("rules.yaml", "ip: [0.0.0.0/8, 10.0.0.0/8]\n", False),
    ("a.py", "if host == '0.0.0.0':\n    warn()\n", False),
    ("a.py", "x = Host::new()\n", False),
    ("tests/test_http.py", "assert endpoint({'HOST': '0.0.0.0'})\n", False),
    ("src/__tests__/http.test.ts", "  host: '0.0.0.0',\n", False),
    ("src/latest/run.py", "run(host='0.0.0.0')\n", True),
])
def test_listening_on_every_interface(path, content, flagged):
    assert ("listens_on_all_interfaces" in rules(path, content)) is flagged


FLAG = "--dangerously-skip-" + "permissions"


def test_permission_prompts_turned_off():
    assert "agent_without_permission_prompts" in rules("providers.yaml", f'command: "agent -p {FLAG}"\n')
    assert "agent_without_permission_prompts" not in rules("providers.yaml", f"# never use {FLAG}\n")
    # Instruction files keep their own, stricter rule and are not reported twice.
    assert rules("CLAUDE.md", f"Run agent {FLAG}") == {"agent_file_disables_checks"}


def test_launch_findings_ask_for_review_but_do_not_fail_a_build():
    report = scan([SourceFile(path=".mcp.json", content=mcp("npx", "fake-mcp"))])
    assert report["passed"] and report["counts"]["medium"] == 1


@pytest.mark.parametrize("piece", ["uvx ", "npx -y ", "A=b ", " ", "host", "host: ", "--host ", "a_", "[x", "npx -p "])
def test_hostile_input_is_scanned_in_linear_time(piece):
    text = (piece * 200_000)[:200_000]
    start = time.perf_counter()
    scan_launch("a.sh", text, agent_file=False)
    scan_launch("a.sh", "x" + text + "!", agent_file=False)
    assert time.perf_counter() - start < 5
