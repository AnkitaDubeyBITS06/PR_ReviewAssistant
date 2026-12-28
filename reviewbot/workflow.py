"""Runs the review: read diff, split by risk, run checks in parallel,
merge duplicates, self-check, ask a human, then post."""
import asyncio
import json
import os
import secrets
import sys
from pathlib import Path

from mcp import Client, StdioServerParameters
from a2a.client import ClientConfig, create_client
from a2a.helpers import get_data_parts, new_data_message
from a2a.types import Role, SendMessageRequest, TaskState

from . import diff as D, guardrails as G, reviewer as R
from .rag import KnowledgeBase

ROOT = Path(__file__).resolve().parent.parent
SECURITY_URL = os.getenv("SECURITY_URL", "http://127.0.0.1:9100")
TOOL_TIMEOUT = 30   # seconds a single MCP tool call may take


class Tools:
    """All MCP tool calls go through this class so they are checked and logged."""

    def __init__(self, pr_dir, audit):
        self.pr_dir = str(Path(pr_dir).resolve())
        self.audit = audit
        self.calls = 0

    async def call(self, server, tool, args=None, extra_env=None):
        G.check_tool(server, tool, self.calls)
        self.calls += 1

        env = {**os.environ, "PR_DIR": self.pr_dir, **(extra_env or {})}
        script = str(ROOT / "mcp_servers" / f"{server}.py")
        params = StdioServerParameters(command=sys.executable, args=[script], env=env)

        try:
            # give up if the server takes too long, instead of waiting for ever
            async with asyncio.timeout(TOOL_TIMEOUT):
                async with Client(params) as client:
                    result = await client.call_tool(tool, args or {})
                    protocol = client.protocol_version
        except TimeoutError:
            self.audit.log("tool_call", server=server, tool=tool, ok=False, error="timeout")
            raise G.GuardrailError(f"{server}.{tool} took longer than {TOOL_TIMEOUT} seconds")
        self.audit.log("tool_call", server=server, tool=tool, ok=not result.is_error, protocol=protocol)

        text = "".join(c.text for c in result.content if c.type == "text")
        if result.is_error:
            raise G.GuardrailError(text)
        return text


# helpers for talking to the security agent
async def retry(job, audit, name, attempts=3):
    for attempt in range(1, attempts + 1):
        try:
            return await asyncio.wait_for(job(), 90)
        except Exception as e:
            audit.log("retry", step=name, attempt=attempt, error=f"{type(e).__name__}: {e}")
            if attempt == attempts:
                raise


async def ask_security_agent(payload):
    client = await create_client(SECURITY_URL, ClientConfig(streaming=False))
    async with client:
        request = SendMessageRequest(message=new_data_message(payload, role=Role.ROLE_USER))
        async for response in client.send_message(request):
            task = response.task
            if task.status.state != TaskState.TASK_STATE_COMPLETED:
                raise RuntimeError("security task did not complete")
            parts = [p for a in task.artifacts for p in a.parts]
            findings = get_data_parts(parts)[0]["findings"]
            # not trusted yet - validate() checks these later
            return [{**f, "line": int(f["line"]), "source": "security-agent"} for f in findings]
    raise RuntimeError("no response from security agent")


# a helper to drop repeated findings
def remove_duplicates(findings):
    """One finding per (file, line, rule), keeping the most severe.
    A CI or model finding is dropped if another check already reported that line."""
    rank = {s: i for i, s in enumerate(G.SEVERITIES)}
    best = {}
    for f in findings:
        key = (f["file"], f["line"], f["rule"])
        if key not in best or rank[f["severity"]] < rank[best[key]["severity"]]:
            best[key] = f

    reported = {(f["file"], f["line"]) for f in best.values() if f["rule"] != "CI-001" and f["source"] != "ollama"}
    result = []
    for f in best.values():
        if (f["rule"] == "CI-001" or f["source"] == "ollama") and (f["file"], f["line"]) in reported:
            continue
        result.append(f)
    return sorted(result, key=lambda f: (rank[f["severity"]], f["file"], f["line"]))


# The review, using everything above
async def review(pr_dir, audit):
    kb = KnowledgeBase(ROOT / "knowledge")
    tools = Tools(pr_dir, audit)
    budget = R.Budget()
    notes = []

    # read the diff
    raw = await tools.call("git_read", "get_diff")
    if len(raw) > G.MAX_DIFF_CHARS:
        raise G.GuardrailError("diff is too large; ask for a smaller PR")
    files = D.parse(raw)

    # check for secrets and injection before any model sees the code
    findings = G.scan_input(files)

    high, normal, skipped = D.split_by_risk(files)
    audit.log("risk_split", high=high, normal=normal, skipped=skipped)

    sources = {}
    for path in high + normal:
        sources[path] = G.redact(await tools.call("git_read", "get_file", {"path": path}))
    if not sources:
        notes.append("No reviewable code changed.")

    async def quality():
        found = []
        for path, code in sources.items():
            added = files[path]
            found += R.static_review(path, code, added)
            # the model is slow, so only high-risk files get it; the others get the quick checks
            if path in high:
                design = [d for d in kb.docs if d["source"] in ("adrs", "past_reviews")]   # design decisions, past reviews
                rules = [kb.by_id["STD-004"]] + design + kb.search("correctness " + " ".join(added.values()), audit.log)
                found += await asyncio.to_thread(R.llm_review, path, code, added, rules, budget, audit)
        return found

    async def security():
        if not sources:
            return []
        payload = {"files": [{"path": p, "content": code, "added": list(files[p])}
                             for p, code in sources.items()]}
        return await retry(lambda: ask_security_agent(payload), audit, "a2a_security")

    async def ci():
        data = json.loads(await tools.call("ci", "get_results"))
        found = []
        for item in data.get("scan", []) + data.get("tests", []):
            if item.get("status") == "fail":
                found.append(dict(file=item.get("file"), line=item.get("line"), rule="CI-001",
                                  severity="medium", message=str(item.get("message", ""))[:200],
                                  source="ci"))
        return found

    # run the three checks at the same time
    results = await asyncio.gather(quality(), security(), ci(), return_exceptions=True)
    for name, result in zip(["Quality review", "Security review", "CI results"], results):
        if isinstance(result, Exception):
            audit.log("step_failed", step=name, error=str(result))
            notes.append(f"**{name} did NOT complete.** Do not treat this PR as checked.")
        else:
            findings += result

    if R.provider() is None:
        notes.append("Model review is off (Ollama is not running): logic bugs were not checked.")
    elif normal:
        notes.append("Low-risk files had quick checks only, no model review: " + ", ".join(normal))

    # CI failures that don't point at a changed line go into the notes instead
    for f in list(findings):
        if f["source"] == "ci" and f["line"] not in files.get(f["file"], {}):
            findings.remove(f)
            notes.append(f"CI failure outside the changed lines: {G.redact(f['message'])}")

    # self-check: drop anything without a changed line and a known rule
    good, bad = G.validate(findings, files, set(kb.by_id))
    for b in bad:
        audit.log("rejected_finding", finding=b)
    if bad:
        notes.append(f"{len(bad)} finding(s) had no valid line or rule and were dropped.")

    good = remove_duplicates(good)

    for f in good:
        f["cite"] = kb.cite(f["rule"])
        if not kb.search(f["message"], audit.log):
            f["cite"] += "; no further guidance found"

    audit.log("usage", tokens=budget.tokens, usd=round(budget.usd, 4))
    return good, notes, tools


# Turn the findings into a comment
def render(findings, notes):
    lines = ["## Automated review (advisory only: a human must approve or merge)", ""]
    for f in findings:
        lines.append(f"- **{f['severity'].upper()}** `{f['file']}:{f['line']}` {f['message']} Rule: {f['cite']}")
    if not findings:
        lines.append("No findings. This does not mean the code is safe.")
    lines.append("")
    for n in notes:
        lines.append(f"> {n}")
    return G.redact("\n".join(lines))[:G.MAX_COMMENT_CHARS]


# The starting point: review, write, ask, post
async def run(pr_dir, approve, audit_path="audit.jsonl"):
    audit = G.Audit(audit_path)
    findings, notes, tools = await review(pr_dir, audit)
    body = render(findings, notes)

    # save the findings to a file, whether or not the comment is posted
    report = Path(pr_dir) / "findings.json"
    report.write_text(json.dumps(findings, indent=2), encoding="utf-8")
    audit.log("findings_saved", path=str(report))

    if approve(body):
        # the write server only accepts a comment signed with a key made after approval
        secret = secrets.token_hex(16)
        where = await tools.call("git_write", "post_comment",
                                 {"body": body, "approval": G.sign(secret, body)},
                                 {"APPROVAL_SECRET": secret})
        audit.log("posted", path=where)
    else:
        audit.log("post_rejected")
    return findings, body
