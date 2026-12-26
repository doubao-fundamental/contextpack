# ContextPack task-success benchmark

Frozen 2026-12-24. Two of the three projects live outside this repo, so a clone re-runs only the ContextPack row; same-candidate dump counts drift as those projects grow.

Real small projects, ground truth (key files/symbols) declared in `benchmark.py` before running. Same budget for ContextPack and head truncation. Symbol presence is an answerability proxy measured offline -- **not** a live LLM task-success rate; no model was called.

| Task | Budget | Same-candidate dump tokens | ContextPack tokens (saved) | Key files: pack / head-cut | Key symbols: pack / head-cut | Focus coverage |
|---|---|---|---|---|---|---|
| contextpack: secret redaction + hard budget | 4,000 | 41,550 | 4,000 (90% saved) | 1/1 / 1/1 | 4/4 / 0/4 | 26% |
| dormlaundry: fair queue, block queue-cuts | 4,000 | 48,767 | 3,999 (92% saved) | 1/1 / 1/1 | 5/5 / 0/5 | 26% |
| agentready: repo scan + fix pack | 4,000 | 21,736 | 3,976 (82% saved) | 2/2 / 0/2 | 3/4 / 0/4 | 27% |

**Summary:** ContextPack saved 88% of same-candidate dump tokens on average while keeping 92% of key symbols in front of the model, vs 0% for head truncation at the same budget. The same-candidate dump keeps 100% only by sending everything, secrets included.

## Same-bug duel: same-candidate dump vs grep vs ContextPack

Three real bug-fix scenarios, same budget for grep and ContextPack. Grep = focus keywords searched, matching files pasted whole most-hits-first (the manual workflow). Same-candidate dump = every candidate file, no budget. **Honest limits: n=3 scenarios only -- a small sample, not a statistical claim; key-symbol presence is an offline answerability proxy, NOT a measured LLM fix rate (no model was called, so no repair pass rate is claimed).**

| Bug scenario | Same-candidate dump tokens / symbols | Grep tokens / symbols | ContextPack tokens / symbols |
|---|---|---|---|
| a secret survives into the pack / pack busts its budget | 41,550 / 100% | 4,000 / 2/4 (50%) | 4,000 / 4/4 (100%) |
| a queue-cutter starts a machine reserved for someone else | 48,767 / 100% | 4,000 / 2/5 (40%) | 3,999 / 5/5 (100%) |
| generated fix pack writes the wrong files on apply | 21,736 / 100% | 4,000 / 0/4 (0%) | 3,976 / 3/4 (75%) |

**Duel summary (n=3, small sample):** at the same budget ContextPack kept 92% of key symbols vs 30% for grep-pasting whole files and 0% for head truncation; the same-candidate dump keeps 100% only by sending everything (the pack saves 88% of those tokens on average), secrets unredacted and no blind-spot audit. Grep also sends no warning about what it left out -- the pack lists its blind spots.
