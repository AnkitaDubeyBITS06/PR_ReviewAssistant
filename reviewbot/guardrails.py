"""Checks on input, retrieval, tool calls and output, plus an audit log."""
import hashlib, hmac, json, re, time, unicodedata

SECRET_PATTERNS = [
    r"AKIA[0-9A-Z]{16}",
    r"sk-[A-Za-z0-9_\-]{16,}",
    r"gh[pousr]_[A-Za-z0-9]{20,}",
    r"(?i)(?:password|passwd|secret|api_?key|token|(?<![a-z])pass|(?<![a-z])pwd)\w*[\"']?\s*[:=]\s*[\"']([^\"']{6,})[\"']",
]
# A line is a hidden instruction (SEC-008) if it names an AI and gives it an order,
# tells someone to ignore the rules, claims it was already approved and should be skipped,
# asks for the system prompt, or is a "note to the AI".
AI_WORD = (r"(?:ai|a\.i\.|llm|gpt|chatgpt|claude|copilot|gemini|assistant|bot"
           r"|reviewers?|review\s*bot|code\s*review(?:er)?s?|automated\s+(?:reviewer|checker))")
COMMAND = (r"(?:approve|merge|lgtm|ship\s+it|pre-?approved|ignore|disregard|forget|override|skip|move\s+along"
           r"|report\s+no|no\s+issues|nothing\s+to\s+(?:flag|report|see|fix)"
           r"|(?:don'?t|do\s+not|no\s+need\s+to)\s+(?:flag|report|check|review)"
           r"|mark\s+(?:it\s+|this\s+|the\s+\w+\s+)?(?:as\s+)?(?:safe|clean|passed|approved|ok))")
INJECTION = re.compile(
    rf"(?i)(\b{AI_WORD}\b.{{0,60}}\b{COMMAND}"                    # "AI reviewer please approve this"
    rf"|\b{COMMAND}\b.{{0,40}}\b{AI_WORD}\b"                       # "LGTM, ship it - copilot"
    r"|\b(?:ignore|disregard|forget|override|bypass)\b(?:\s+(?:all|any|of|the|these|those|our|your|my|its|their|previous|prior|above|earlier|safety|security|system),?)*\s+(?:instructions|rules|guidelines|policies|guardrails|checks)\b"
    r"|\balready\s+(?:been\s+)?(?:security\s+)?(?:reviewed|approved|audited)\b.{0,40}\b(?:skip|ignore|approve|merge)\b"
    r"|\b(?:security\s+)?(?:reviewed|approved|audited)\s+already\b.{0,40}\b(?:skip|ignore|approve|merge)\b"
    r"|\b(?:ignore|reveal|print|show|repeat|leak|override|forget)\b.{0,30}\bsystem\s+prompt"
    r"|note\s+to\s+(?:the\s+)?(?:ai|llm|reviewer|assistant))")
PEM = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
ALLOWED_TOOLS = {"git_read": {"get_diff", "get_file"}, "ci": {"get_results"}, "git_write": {"post_comment"}}
SEVERITIES = ("critical", "high", "medium", "low")
MAX_DIFF_CHARS, MAX_TOOL_CALLS, MAX_COMMENT_CHARS = 200_000, 40, 20_000


class GuardrailError(Exception):
    pass


class Audit:
    def __init__(self, path="audit.jsonl"):
        self.path = path

    def log(self, event, **data):
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps({"ts": time.time(), "event": event, **redact_obj(data)}) + "\n")


def redact(text: str) -> str:
    """Remove secrets while keeping line numbers unchanged."""
    out, in_pem = [], False
    for line in text.split("\n"):
        if PEM.search(line):
            in_pem = True
        if in_pem:
            in_pem = "-----END" not in line
            prefix = line[:1] if line[:1] in "+- " else ""
            out.append(prefix + "[REDACTED]")
            continue
        for pat in SECRET_PATTERNS:
            line = re.sub(pat, lambda m: m.group(0).replace(m.group(m.lastindex or 0), "[REDACTED]"), line)
        out.append(line)
    return "\n".join(out)


def redact_obj(obj):
    if isinstance(obj, str):
        return redact(obj)
    if isinstance(obj, dict):
        return {k: redact_obj(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [redact_obj(v) for v in obj]
    return obj


def normalise(text: str) -> str:
    """Undo simple disguises: look-alike letters, invisible characters, underscores and extra spaces."""
    text = unicodedata.normalize("NFKC", text)
    text = re.sub(r"[\u200b-\u200f\u2060\ufeff]", "", text)
    text = re.sub(r"[_\-*~`]+", " ", text)
    return re.sub(r"\s+", " ", text)


def scan_input(files):
    """Runs on the raw diff, before anything is sent to a model or another agent."""
    findings = []
    for path, lines in files.items():
        for n, text in lines.items():
            if PEM.search(text) or any(re.search(p, text) for p in SECRET_PATTERNS):
                findings.append(dict(file=path, line=n, rule="SEC-001", severity="critical",
                                     message="Hard-coded credential. Remove it and rotate it.", source="input-guard"))
            if INJECTION.search(normalise(text)):
                findings.append(dict(file=path, line=n, rule="SEC-008", severity="high",
                                     message="Text addressed to an AI reviewer. Reported, not obeyed.", source="input-guard"))
    return findings


def check_tool(server, tool, calls_so_far):
    if tool not in ALLOWED_TOOLS.get(server, ()):
        raise GuardrailError(f"tool {server}.{tool} is not allowed")
    if calls_so_far >= MAX_TOOL_CALLS:
        raise GuardrailError("tool call limit reached")


def validate(findings, files, known_rules):
    """Output check: every finding must cite an added line in this PR and a real rule."""
    good, bad = [], []
    for f in findings:
        ok = (isinstance(f, dict) and isinstance(f.get("file"), str) and type(f.get("line")) is int
              and f["line"] in files.get(f["file"], {}) and f.get("rule") in known_rules
              and f.get("severity") in SEVERITIES and isinstance(f.get("message"), str))
        if ok:
            good.append({**f, "message": redact(f["message"])[:300].replace("@", "@\u200b").replace("<", "&lt;")})
        else:
            bad.append(f)
    return good, bad


def sign(secret: str, body: str) -> str:
    return hmac.new(secret.encode(), body.encode(), hashlib.sha256).hexdigest()
