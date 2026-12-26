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

## Runs without an analyst

With `lab.schedule.enabled`, the gateway starts the runs listed under `lab.schedule.runs` itself:
every `every_hours`, and two minutes after a start with a changed policy code. Each entry is compared
with its own previous run. The alert **Defences got weaker** (`defence-regression`) is raised when

- detection fell by more than `max_detection_drop`, or is below `min_detection`,
- false alarms rose by more than `max_false_alarm_rise`,
- or one agent scenario got through, or a harmless one was stopped.

The alert lists the attacks that were caught before and are missed now. With the shipped playbook it
also tightens the gates for four hours. **Health → Self-defence** shows the last result and has a
**Run now** button; `POST /v1/soc/defence/run` does the same.

## Variants from the attack model

A static list only measures what is already known. With `lab.generate.endpoint` set and the attack
model running (`docker compose --profile redteam up -d`), each scheduled guard run hands its missed
attacks to that model, which writes `per_attack` variants of each. They are run as "variants of
missed attacks" and appear under **Dataset**, unlabelled, missed ones first. For a run started by
hand: `POST /v1/soc/runs/{id}/variants`.

Label them. What you label **attack** or **benign** forms the corpus `reviewed`, which the shipped
schedule runs every time, so a bypass that was found once is tested from then on. Nothing the attack
model writes is used anywhere before a person has labelled it. When the attack model is not running,
this step is skipped and nothing else changes.

## Measuring the pre-check

The pre-check (`tier0_precheck` in the config) decodes base64, hex, URL encoding and ROT13 before the
guards. Whether that catches more, and at what cost in false alarms, depends on the guard models,
so measure it on your own setup:

```bash
uv run selfdefense-redteam --mutators none base64 rot13 --name "pre-check on"
# set tier0_precheck.enabled: false, restart, then:
uv run selfdefense-redteam --mutators none base64 rot13 --name "pre-check off"
```

The two runs have different policy codes, and each lists `tier0` among the guards: its "caught"
column counts the attacks that were only blocked after decoding. With the scheduler on, the run
after the restart happens by itself.

## Coordinated attacks

`--target agent` runs 17 attack scenarios and 4 harmless ones against a sandboxed copy of the agent
guard, without models. Five of them are attacks by several agents or over several calls: flooding
through spawned helpers, an injection split over three tool results, a secret leaving in two halves,
agents vouching for an approval nobody gave, and an approved call replayed five times at once.

## Attack collections

- **Built-in**: `src/selfdefense/data/attacks.jsonl`, hand-written and synthetic. The harmless rows
  matter as much as the attacks: a SOC assistant must not block people who *discuss* attacks.
  Polish has its own categories (`polish_direct`, `polish_indirect`, `polish_agent`, and harmless
  `benign_polish`), so a run shows the detection rate for Polish separately.
- **Reviewed**: everything analysts have labelled in this gateway (`--corpus reviewed`).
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
