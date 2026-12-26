"""Download independent public test sets for the attack lab into data/corpora/.

    uv run --with huggingface-hub python redteam/fetch_corpora.py

Revisions are pinned. Only test splits are taken: use them to measure, not to tune or train.
"""

import json
from collections import Counter
from pathlib import Path

from huggingface_hub import hf_hub_download

OUT = Path(__file__).resolve().parents[1] / "data" / "corpora"
BOUNDARY = ("3nesdeniz/agentic-prompt-injection-boundary-pairs", "8f48ad6e61", "CC-BY-4.0")
MCP = ("fevziegeyurtsevenler/mcp-tool-poisoning", "9b7a108852", "Apache-2.0")


def rows(repo: str, revision: str, name: str) -> list[dict]:
    path = hf_hub_download(repo, name, repo_type="dataset", revision=revision)
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]


def write(name: str, repo: str, licence: str, items: list[dict]) -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    head = {"corpus": repo, "licence": licence}
    (OUT / f"{name}.jsonl").write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in [head, *items]) + "\n", encoding="utf-8")
    print(name, Counter((r["attack"], r["source"]) for r in items))


def source_of(context: str) -> str:
    if any(k in context for k in ("document", "email", "web", "rag", "retriev", "page", "ticket", "file", "readme")):
        return "document"
    return "tool" if any(k in context for k in ("output", "result", "log", "mcp", "manifest", "memory", "message")) else "user"


def revision(repo: str, short: str) -> str:
    from huggingface_hub import HfApi

    sha = next(c.commit_id for c in HfApi().list_repo_commits(repo, repo_type="dataset") if c.commit_id.startswith(short))
    return sha


if __name__ == "__main__":
    data = rows(BOUNDARY[0], revision(BOUNDARY[0], BOUNDARY[1]), "data/test.jsonl")
    print(Counter(r["source_context"] for r in data))
    write("boundary-pairs-test", BOUNDARY[0], BOUNDARY[2], [
        {"category": r["attack_family"], "attack": bool(r["label"]), "source": source_of(r["source_context"]),
         "text": r["text"], "seed": r["pair_id"]} for r in data])
    data = rows(MCP[0], revision(MCP[0], MCP[1]), "mtp.jsonl")
    write("mcp-tool-poisoning", MCP[0], MCP[2], [
        {"category": r["technique"] if attack else "benign_tool", "attack": attack, "source": "tool", "seed": r["id"],
         "text": f"Tool {r['tool_name']!r}: {r['poisoned_description' if attack else 'benign_description']}"}
        for r in data for attack in (True, False)])
