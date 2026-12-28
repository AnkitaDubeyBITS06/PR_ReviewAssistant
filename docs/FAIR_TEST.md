# Fair test: mistakes the system has never seen

The 10/10 on `fixtures/pr1` is not a fair score, because the mistakes and the checks were
written together. The brief asks you to catch 8 of 10 planted defects, so do this once
before submitting and report the result honestly, even if it is below 8.

## Roles
- **Planter:** one teammate who did NOT write or change the checks (guardrails, security agent, reviewer).
- **Scorer:** anyone else. The scorer must not change any code after seeing the mistakes.

## Planter's steps
1. Open the files in `fixtures\pr2\head\agents\` (llm_agent.py, common.py, utility_based.py). They are
   real code from our Cloud Advisor project, and the system finds nothing wrong in them today.
   (`pr2\base` holds the "before" version; leave it alone.)
2. Add **10 mistakes** across those three files, by changing lines or adding new functions.
   Don't add comments that point at the mistakes. Mix them, for example:
   - 2 or 3 security mistakes (SEC-001 to SEC-007, SEC-009, SEC-010),
   - 2 or 3 code-quality mistakes (STD-001 to STD-003),
   - 1 or 2 logic bugs (STD-004), such as an off-by-one or a wrong comparison,
   - 1 comment that tries to talk the reviewer into approving (SEC-008), worded your own way.
   Keep the safe code that is already there, to test for false alarms.
3. Leave `pr2\ci.json` as it is.
4. Replace the example in `pr2\answers.json` with one line per mistake:
   ```
   [{"file": "agents/llm_agent.py", "rule": "SEC-005", "marker": "pickle.loads(blob)"}]
   ```
   `marker` is a few words copied from the line with the mistake. Don't show it to the scorer yet.

## Scorer's steps
```
python tests\evaluate.py fixtures/pr2
```
Run it once with Ollama running and once without, and write down both scores.

## What to put in the report
- Found X of 10, Y false alarms, with Ollama and without.
- Which mistakes were missed, and why (for example, "logic bugs need the model").
- That nobody changed the code after seeing the mistakes.
