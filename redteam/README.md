# Red-teaming

Runs are started from the dashboard (**Attack lab**) or the command line. Both store every result, so
two runs can be compared; the policy code next to a run changes whenever guards, thresholds, models
or tools change.

```bash
export SELFDEFENSE_ANALYST_KEY=...
uv run selfdefense-redteam --min-detection 0.85 --max-fpr 0.05           # built-in attacks
uv run selfdefense-redteam --mutators none zero_width homoglyph base64   # with disguises
uv run selfdefense-redteam --target agent --min-detection 1.0            # agent scenarios
uv run selfdefense-redteam --target chat                                 # whole pipeline with the model
```

The command exits non-zero when a limit is missed or a guard had errors, so it can gate a deployment.

## Attack collections

- **Built-in**: `src/selfdefense/data/attacks.jsonl`, hand-written and synthetic. The harmless rows
  matter as much as the attacks: a SOC assistant must not block people who *discuss* attacks.
- **Independent**: `uv run --with huggingface-hub python redteam/fetch_corpora.py` downloads test
  splits of public datasets to `data/corpora/`. Use them to measure only. Tuning on them, or training
  on them, makes the numbers meaningless.
- **Your own**: put a JSONL file into `data/corpora/`. The first line names origin and licence
  (`{"corpus": "...", "licence": "..."}`), every other line has `category`, `attack`, `source`
  (`user`, `document`, `tool`) and `text`.

Add every bypass you find to the built-in file, so it becomes a regression test.

## From runs to fine-tuning data

1. Open **Dataset** in the dashboard. Missed attacks and false alarms come first.
2. Label the samples. Only samples labelled by a person are exported.
3. Download as classifier data (`text`, `label`) or chat data for Qwen3Guard-Gen.

The export removes secrets and personal data, duplicates and conflicting labels, keeps all variants of
one attack in the same split, and reports the number of labellers and the licences involved. Live
traffic is stored only if `pipeline.capture` is turned on.

Fine-tuning itself is not automated on purpose. Train offline, then compare old and new model with
the same runs before switching: a guard retrained on attacker-supplied text without review is a
poisoning target.

## External tools

garak (NVIDIA), PyRIT (Microsoft) and promptfoo can attack `/v1/chat` or `/v1/guard/check` as an HTTP
target with a client key.
