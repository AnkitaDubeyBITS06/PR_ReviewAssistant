"""Agentic RAG: choose a source, grade results, rewrite weak queries, cite or say 'I don't know'."""
import math, re
from collections import Counter
from pathlib import Path

SOURCES = {
    "security_guidelines": "security secret password token injection sql shell eval pickle tls verify hash prompt path",
    "coding_standards": "except default argument timeout style correctness test resource boundary",
    "adrs": "architecture decision layer service database outbound design",
    "past_reviews": "previous reviewer pagination leak file asked before",
}
SYNONYMS = {"certificate": "tls verify", "credential": "secret password", "deserialization": "pickle yaml",
            "deserialisation": "pickle yaml", "command": "shell subprocess", "hang": "timeout",
            "query": "sql", "swallowed": "except pass", "leak": "resource close"}
STOP = set("a an the is are be to of or and on in for with do not never use it this that must".split())
THRESHOLD = 1.5


def tokens(text):
    return [t for t in re.findall(r"[a-z0-9]+", text.lower()) if t not in STOP]


class KnowledgeBase:
    def __init__(self, root):
        self.docs = []
        for path in sorted(Path(root).glob("*.md")):
            for block in re.split(r"(?m)^## ", path.read_text(encoding="utf-8"))[1:]:
                head, _, body = block.partition("\n")
                rid, _, title = head.partition(": ")
                self.docs.append(dict(id=rid, title=title, text=body.strip(), source=path.stem,
                                      tf=Counter(tokens(title + " " + body))))
        self.df = Counter(t for d in self.docs for t in d["tf"])
        self.by_id = {d["id"]: d for d in self.docs}

    def choose_sources(self, query):
        q = set(tokens(query))
        ranked = sorted(SOURCES, key=lambda s: -len(q & set(tokens(SOURCES[s]))))
        return [s for s in ranked if q & set(tokens(SOURCES[s]))][:2] or ["coding_standards"]

    def _grade(self, query, sources):
        q, n = set(tokens(query)), len(self.docs)
        scored = []
        for d in self.docs:
            if d["source"] in sources:
                matched = q & set(d["tf"])
                score = sum(math.log(1 + n / self.df[t]) for t in matched)
                if len(matched) >= 2 and score >= THRESHOLD:
                    scored.append((score, d))
        return [d for _, d in sorted(scored, key=lambda x: -x[0])[:3]]

    def rewrite(self, query):
        return query + " " + " ".join(v for k, v in SYNONYMS.items() if k in query.lower())

    def search(self, query, trace=None):
        attempts = [(query, self.choose_sources(query))]
        attempts.append((self.rewrite(query), self.choose_sources(self.rewrite(query))))
        attempts.append((self.rewrite(query), list(SOURCES)))  # last try: every source
        for i, (q, sources) in enumerate(attempts, 1):
            hits = self._grade(q, sources)
            if trace:
                trace("retrieval", attempt=i, query=q, sources=sources, hits=[h["id"] for h in hits])
            if hits:
                return hits
        return []  # caller must say "I don't know"

    def cite(self, rule_id):
        d = self.by_id[rule_id]
        return f"{d['id']} ({d['title']}, {d['source']}.md)"
