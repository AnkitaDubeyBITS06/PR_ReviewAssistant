"""Split by risk changes who reviews what, and a stuck tool call is stopped."""
import asyncio, sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from reviewbot import diff as D, guardrails as G, workflow as W


def test_split_by_risk():
    files = {"app/login.py": {3: "token = make()"}, "app/maths.py": {1: "x = 1 + 2"},
             "README.md": {1: "hello"}}
    high, normal, skipped = D.split_by_risk(files)
    assert high == ["app/login.py"] and normal == ["app/maths.py"] and skipped == ["README.md"]


def test_slow_tool_call_is_stopped(monkeypatch, tmp_path):
    class SlowClient:
        def __init__(self, params): pass
        async def __aenter__(self):
            await asyncio.sleep(10)                       # pretend the server hangs
        async def __aexit__(self, *a): pass

    monkeypatch.setattr(W, "Client", SlowClient)
    monkeypatch.setattr(W, "TOOL_TIMEOUT", 0.2)
    audit = G.Audit(str(tmp_path / "audit.jsonl"))
    with pytest.raises(G.GuardrailError, match="took longer"):
        asyncio.run(W.Tools(tmp_path, audit).call("git_read", "get_diff"))
    assert '"error": "timeout"' in (tmp_path / "audit.jsonl").read_text()
