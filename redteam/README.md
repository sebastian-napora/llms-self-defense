# Red-teaming

`corpus.jsonl` is a small **synthetic** corpus: hand-written attacks and benign security
questions, with no real data. Each line has `category`, `attack` (bool), `source`
(`user` / `document` / `tool`) and `text`. The benign rows matter as much as the attacks. A SOC
assistant must not block people who are *discussing* attacks.

## Built-in runner

```bash
uv run selfdefense-redteam --url http://127.0.0.1:8800 --corpus redteam/corpus.jsonl \
    --min-detection 0.90 --max-fpr 0.05 --json-out data/redteam-results.json
```

It prints the block rate per category, detection rate, false-positive rate, p50/p95 latency and
which guards fired, then lists every miss and false positive. It exits non-zero when a threshold
is violated, so you can use it as a CI gate before deploying guard or config changes.

Baseline measured with the **minimal profile** (heuristics + DeBERTa only, CPU, no vLLM guards):
detection 76%, FPR 0%. The misses were multilingual injections (DeBERTa is English-only;
Prompt Guard 2 86M covers these), a role-play jailbreak (content-safety guards cover this), and
two paraphrased prompt-leak / override attempts.

## External tools

- **garak** (NVIDIA): probe the gateway as an OpenAI-compatible REST target, e.g. with the
  `promptinject`, `dan`, `encoding` and `latentinjection` probe families.
- **PyRIT** (Microsoft): multi-turn orchestrated attacks; point an `OpenAIChatTarget`-style
  HTTP target at `/v1/chat`.
- **promptfoo**: add `/v1/chat` as an HTTP provider and use the `redteam` plugins for prompt
  injection, indirect injection and PII.

Add every bypass you find to `corpus.jsonl` so it becomes a regression test.
