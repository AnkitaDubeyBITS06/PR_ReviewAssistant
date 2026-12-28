import asyncio, json
from types import SimpleNamespace as NS
import anthropic
from reviewbot import guardrails as G, reviewer as R, workflow as W


def test_llm_path_retries_then_parses(tmp_path, monkeypatch):
    replies = iter(["not json", '[{"line":1,"code":"x = 1","rule":"STD-004","severity":"high","message":"off by one","confidence":0.9}]'])

    class Fake:
        def __init__(self, **kw):
            self.messages = self

        def create(self, **kw):
            return NS(usage=NS(input_tokens=10, output_tokens=10), content=[NS(type="text", text=next(replies))])

    monkeypatch.setenv("LLM_PROVIDER", "anthropic")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "x")
    monkeypatch.setattr(anthropic, "Anthropic", Fake)
    rules = [dict(id="STD-004", title="t", text="t")]
    out = R.llm_review("a.py", "x = 1", {1: "x = 1"}, rules, R.Budget(), G.Audit(str(tmp_path / "a.jsonl")))
    assert out[0]["rule"] == "STD-004"


def test_security_agent_down_is_reported_and_nothing_posts(tmp_path, monkeypatch):
    monkeypatch.setattr(W, "SECURITY_URL", "http://127.0.0.1:1")
    _, body = asyncio.run(W.run(W.ROOT / "fixtures/pr1", lambda b: False, str(tmp_path / "a.jsonl")))
    assert "Security review did NOT complete" in body
    events = [json.loads(x) for x in (tmp_path / "a.jsonl").read_text().splitlines()]
    assert sum(e["event"] == "retry" for e in events) == 3
    assert events[-1]["event"] == "post_rejected"


def test_ollama_path_retries_then_parses(tmp_path, monkeypatch):
    import httpx
    replies = iter(["not json", '{"findings": [{"line":1,"code":"x = 1","rule":"STD-004","severity":"high","message":"off by one","confidence":0.9}]}'])

    class Reply:
        def __init__(self, text):
            self.text = text

        def raise_for_status(self):
            pass

        def json(self):
            return {"message": {"content": self.text}, "prompt_eval_count": 10, "eval_count": 5}

    monkeypatch.setenv("LLM_PROVIDER", "ollama")
    monkeypatch.setattr(R, "ollama_ready", lambda: True)          # pretend Ollama is running
    monkeypatch.setattr(httpx, "post", lambda *a, **k: Reply(next(replies)))
    budget = R.Budget()
    out = R.llm_review("a.py", "x = 1", {1: "x = 1"}, [dict(id="STD-004", title="t", text="t")],
                       budget, G.Audit(str(tmp_path / "a.jsonl")))
    assert out[0]["rule"] == "STD-004" and out[0]["source"] == "ollama"
    assert budget.tokens == 30 and budget.usd == 0       # two calls counted, no cost


def test_no_model_when_ollama_not_running(monkeypatch):
    monkeypatch.delenv("LLM_PROVIDER", raising=False)             # the default: Ollama
    monkeypatch.setattr(R, "OLLAMA_URL", "http://127.0.0.1:1")   # nothing listens here
    assert R.provider() is None


def test_model_line_must_match_its_quoted_code():
    added = {10: "    total = a + b", 11: "    return total * 2"}
    assert R.check_line(10, "total = a + b", added) == 10          # quote is on that line: keep
    assert R.check_line(11, "total = a + b", added) == 10          # miscounted line: move to the right one
    assert R.check_line(10, "not in the file", added) is None      # quote not on any changed line: drop
    assert R.check_line(10, "", added) is None                     # no quote: drop


def test_model_mistakes_from_a_real_run_are_filtered(tmp_path, monkeypatch):
    """Replays what qwen2.5-coder:7b reported on pr1: wrong lines, security rules and repeats."""
    added = {n: t for n, t in enumerate((W.ROOT / "fixtures/pr1/head/app/service.py").read_text().splitlines(), 1) if n > 2}
    source = (W.ROOT / "fixtures/pr1/head/app/service.py").read_text()
    reply = json.dumps({"findings": [
        {"line": 25, "code": "verify=False", "rule": "SEC-006", "severity": "critical", "message": "tls", "confidence": 0.9},
        {"line": 28, "code": "pickle.loads(blob)", "rule": "SEC-005", "severity": "critical", "message": "pickle", "confidence": 0.9},
        {"line": 29, "code": "requests.get(url", "rule": "STD-003", "severity": "high", "message": "timeout", "confidence": 0.9},
        {"line": 17, "code": "shell=True", "rule": "STD-004", "severity": "high", "message": "shell", "confidence": 0.9},
        {"line": 22, "code": "eval(expression)", "rule": "STD-004", "severity": "high", "message": "eval", "confidence": 0.9}]})
    monkeypatch.setattr(R, "provider", lambda: "ollama")
    monkeypatch.setattr(R, "_ask_ollama", lambda *a: reply)
    out = R.llm_review("app/service.py", source, added, [dict(id="STD-004", title="t", text="t")],
                       R.Budget(), G.Audit(str(tmp_path / "a.jsonl")))
    # security and timeout rules are not the model's job; the two STD-004 ones land on the right lines
    assert sorted((f["line"], f["rule"]) for f in out) == [(17, "STD-004"), (21, "STD-004")]
    # and those two repeat lines that other checks report, so the merge step drops them
    others = [dict(file="app/service.py", line=17, rule="SEC-003", severity="critical", message="m", source="security-agent"),
              dict(file="app/service.py", line=21, rule="SEC-004", severity="critical", message="m", source="security-agent")]
    kept = W.remove_duplicates(others + [{**f, "file": "app/service.py"} for f in out])
    assert all(f["source"] != "ollama" for f in kept)


def test_misspelled_module_name_is_reported():
    code = "import json\n\ndef save(x):\n    return jsons.dumps(x)\n"
    found = R.static_review("a.py", code, {4: "    return jsons.dumps(x)"})
    assert [(f["line"], f["rule"]) for f in found] == [(4, "STD-004")]


def test_known_names_are_not_reported():
    code = "import os.path\nfrom math import ceil as c\n\ndef f(items):\n    for x in items:\n        x.strip()\n    return os.path.join('a', str(c(1.5)))\n"
    assert R.static_review("a.py", code, {n: "" for n in range(1, 8)}) == []
