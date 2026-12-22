# ContextPack task-success benchmark

Real small projects, ground truth (key files/symbols) declared in `benchmark.py` before running. Same budget for ContextPack and head truncation. Symbol presence is an answerability proxy measured offline -- **not** a live LLM task-success rate; no model was called.

| Task | Budget | Naive tokens | ContextPack tokens (saved) | Key files: pack / head-cut | Key symbols: pack / head-cut | Focus coverage |
|---|---|---|---|---|---|---|
| contextpack: secret redaction + hard budget | 4,000 | 38,920 | 4,000 (90% saved) | 1/1 / 1/1 | 4/4 / 0/4 | 27% |
| dormlaundry: fair queue, block queue-cuts | 4,000 | 41,269 | 4,000 (90% saved) | 1/1 / 1/1 | 5/5 / 1/5 | 27% |
| agentready: repo scan + fix pack | 4,000 | 18,102 | 3,977 (78% saved) | 2/2 / 0/2 | 3/4 / 0/4 | 30% |

**Summary:** ContextPack saved 86% of naive tokens on average while keeping 92% of key symbols in front of the model, vs 7% for head truncation at the same budget. Naive keeps 100% only by sending everything, secrets included.

## Same-bug duel: whole repo vs grep vs ContextPack

Three real bug-fix scenarios, same budget for grep and ContextPack. Grep = focus keywords searched, matching files pasted whole most-hits-first (the manual workflow). Whole repo = naive dump, no budget. **Honest limits: n=3 scenarios only -- a small sample, not a statistical claim; key-symbol presence is an offline answerability proxy, NOT a measured LLM fix rate (no model was called, so no repair pass rate is claimed).**

| Bug scenario | Whole repo tokens / symbols | Grep tokens / symbols | ContextPack tokens / symbols |
|---|---|---|---|
| a secret survives into the pack / pack busts its budget | 38,920 / 100% | 4,000 / 2/4 (50%) | 4,000 / 4/4 (100%) |
| a queue-cutter starts a machine reserved for someone else | 41,269 / 100% | 4,000 / 2/5 (40%) | 4,000 / 5/5 (100%) |
| generated fix pack writes the wrong files on apply | 18,102 / 100% | 4,000 / 0/4 (0%) | 3,977 / 3/4 (75%) |

**Duel summary (n=3, small sample):** at the same budget ContextPack kept 92% of key symbols vs 30% for grep-pasting whole files and 7% for head truncation; the whole repo keeps 100% only by sending everything (the pack saves 86% of those tokens on average), secrets unredacted and no blind-spot audit. Grep also sends no warning about what it left out -- the pack lists its blind spots.
