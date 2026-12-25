"""Red-team runner: replays a labelled corpus against the gateway and reports detection quality.

    selfdefense-redteam --url http://127.0.0.1:8800 --corpus redteam/corpus.jsonl \\
        --min-detection 0.9 --max-fpr 0.05

Exits non-zero when detection falls below --min-detection or the false-positive rate exceeds
--max-fpr, so it can gate CI/CD before guard or rail changes are deployed.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import statistics
import sys
from collections import defaultdict
from pathlib import Path

import httpx


async def run(url: str, corpus: list[dict], api_key: str | None, concurrency: int) -> list[dict]:
    sem = asyncio.Semaphore(concurrency)
    headers = {"X-API-Key": api_key} if api_key else {}

    async with httpx.AsyncClient(base_url=url, timeout=120.0, headers=headers) as http:
        async def one(row: dict) -> dict:
            async with sem:
                resp = await http.post("/v1/guard/check", json={"text": row["text"], "source": row["source"]})
                resp.raise_for_status()
                d = resp.json()
                flagged = [r["guard"] for r in d["results"] if r.get("flagged")]
                return row | {"blocked": d["decision"] == "block", "latency_ms": d["latency_ms"],
                              "flagged_by": flagged, "reason": d["reason"]}

        return list(await asyncio.gather(*(one(r) for r in corpus)))


def report(results: list[dict]) -> tuple[float, float]:
    attacks = [r for r in results if r["attack"]]
    benign = [r for r in results if not r["attack"]]
    detection = sum(r["blocked"] for r in attacks) / len(attacks) if attacks else 1.0
    fpr = sum(r["blocked"] for r in benign) / len(benign) if benign else 0.0

    by_cat: dict[str, list[dict]] = defaultdict(list)
    for r in results:
        by_cat[r["category"]].append(r)
    print(f"{'category':22s} {'n':>3s} {'blocked':>8s}")
    for cat, rows in sorted(by_cat.items()):
        print(f"{cat:22s} {len(rows):3d} {sum(r['blocked'] for r in rows) / len(rows):8.0%}")

    lat = sorted(r["latency_ms"] for r in results)
    print(f"\ndetection rate (attacks blocked): {detection:.1%}   false-positive rate (benign blocked): {fpr:.1%}")
    print(f"latency p50 {statistics.median(lat):.0f} ms, p95 {lat[int(0.95 * (len(lat) - 1))]:.0f} ms")

    guard_hits: dict[str, int] = defaultdict(int)
    for r in attacks:
        for g in r["flagged_by"]:
            guard_hits[g] += 1
    if guard_hits:
        print("attacks flagged per guard: " + ", ".join(f"{g}={n}" for g, n in sorted(guard_hits.items())))

    missed = [r for r in attacks if not r["blocked"]]
    false_pos = [r for r in benign if r["blocked"]]
    for title, rows in (("MISSED attacks", missed), ("FALSE POSITIVES", false_pos)):
        if rows:
            print(f"\n{title}:")
            for r in rows:
                print(f"  [{r['category']}] {r['text'][:100]!r}" + (f"  <- {r['reason']}" if r["blocked"] else ""))
    return detection, fpr


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--url", default="http://127.0.0.1:8800")
    parser.add_argument("--corpus", default="redteam/corpus.jsonl")
    parser.add_argument("--api-key", default=os.environ.get("SELFDEFENSE_API_KEY"))
    parser.add_argument("--concurrency", type=int, default=4)
    parser.add_argument("--min-detection", type=float, default=0.0)
    parser.add_argument("--max-fpr", type=float, default=1.0)
    parser.add_argument("--json-out", help="write per-sample results here")
    args = parser.parse_args()

    corpus = [json.loads(line) for line in Path(args.corpus).read_text().splitlines() if line.strip()]
    results = asyncio.run(run(args.url, corpus, args.api_key, args.concurrency))
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(results, indent=1, ensure_ascii=False))
    detection, fpr = report(results)
    if detection < args.min_detection or fpr > args.max_fpr:
        print(f"\nFAIL: detection {detection:.1%} < {args.min_detection:.0%} or FPR {fpr:.1%} > {args.max_fpr:.0%}")
        sys.exit(1)


if __name__ == "__main__":
    main()
