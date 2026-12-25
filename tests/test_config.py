from pathlib import Path

import pytest

from selfdefense.config import build_from_config, load_config

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("name", ["gateway.yaml", "gateway.minimal.yaml"])
def test_shipped_configs_build(name, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)  # audit/hitl files land in tmp
    cfg = load_config(ROOT / "config" / name)
    cfg.preload_classifiers = False  # don't load model weights in unit tests
    built = build_from_config(cfg)
    assert built.pipeline.ingress_gate.guards


def test_env_expansion(tmp_path, monkeypatch):
    monkeypatch.setenv("GENERAL_LLM_URL", "http://example.invalid:9999/v1")
    cfg = load_config(ROOT / "config" / "gateway.minimal.yaml")
    assert cfg.endpoints["general"].base_url == "http://example.invalid:9999/v1"
