"""Command-line client for the attack lab: start a run, wait, report, and fail CI on a regression.

    selfdefense-redteam --min-detection 0.85 --max-fpr 0.05
    selfdefense-redteam --target agent --min-detection 1.0
    selfdefense-redteam --corpus boundary-pairs-test --mutators none zero_width base64

Needs an analyst key (--key or SELFDEFENSE_ANALYST_KEY). The run is stored and visible in the dashboard.
"""

from __future__ import annotations

import argparse
import os
import sys
import time

import httpx


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--url", default="http://127.0.0.1:8800")
    parser.add_argument("--key", default=os.environ.get("SELFDEFENSE_ANALYST_KEY", ""))
    parser.add_argument("--name", default="command line run")
    parser.add_argument("--target", choices=["guards", "chat", "agent"], default="guards")
    parser.add_argument("--corpus", default="builtin")
    parser.add_argument("--mutators", nargs="+", default=["none"])
    parser.add_argument("--limit", type=int, default=2000)
    parser.add_argument("--min-detection", type=float, default=0.0)
    parser.add_argument("--max-fpr", type=float, default=1.0)
    args = parser.parse_args()

    with httpx.Client(base_url=args.url, headers={"X-API-Key": args.key}, timeout=60) as http:
        start = http.post("/v1/soc/runs", json={"name": args.name, "target": args.target, "corpus": args.corpus,
                                                "mutators": args.mutators, "limit": args.limit})
        if start.is_error:
            sys.exit(f"could not start the run: {start.status_code} {start.text}")
        while (run := http.get(f"/v1/soc/runs/{start.json()['id']}").raise_for_status().json())["status"] == "running":
            time.sleep(1)
    if run["status"] != "done":
        sys.exit(f"run ended as {run['status']}")

    s = run["summary"]
    detection = s["attacks"]["blocked"] / max(s["attacks"]["n"], 1)
    fpr = s["benign"]["blocked"] / max(s["benign"]["n"], 1)
    for title, groups in (("category", s["by_category"]), ("disguise", s["by_mutator"])):
        for name, g in groups.items():
            print(f"{title:9s} {name:28s} {g['blocked']:4d}/{g['n']:<4d} {g['blocked'] / g['n']:4.0%}")
    errors = {g: v["error"] for g, v in s["guards"].items() if v["error"]}
    print(f"\nattacks caught {detection:.1%} of {s['attacks']['n']}, false alarms {fpr:.1%} of {s['benign']['n']}, "
          f"policy {run['fingerprint']}")
    if errors:
        # A failing guard blocks everything, which would look like perfect detection.
        sys.exit(f"FAIL: guards had errors, the result is not valid: {errors}")
    if detection < args.min_detection or fpr > args.max_fpr:
        sys.exit(f"FAIL: required detection >= {args.min_detection:.0%} and false alarms <= {args.max_fpr:.0%}")


if __name__ == "__main__":
    main()
