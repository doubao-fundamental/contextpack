# ContextPack task-success benchmark

Real small projects, ground truth (key files/symbols) declared in `benchmark.py` before running. Same budget for ContextPack and head truncation. Symbol presence is an answerability proxy measured offline -- **not** a live LLM task-success rate; no model was called.

| Task | Budget | Naive tokens | ContextPack tokens (saved) | Key files: pack / head-cut | Key symbols: pack / head-cut | Focus coverage |
|---|---|---|---|---|---|---|
| contextpack: secret redaction + hard budget | 4,000 | 38,219 | 4,000 (90% saved) | 1/1 / 1/1 | 4/4 / 0/4 | 27% |
| dormlaundry: fair queue, block queue-cuts | 4,000 | 38,609 | 4,000 (90% saved) | 1/1 / 1/1 | 5/5 / 1/5 | 28% |
| agentready: repo scan + fix pack | 4,000 | 18,102 | 3,977 (78% saved) | 2/2 / 0/2 | 3/4 / 0/4 | 30% |

**Summary:** ContextPack saved 86% of naive tokens on average while keeping 92% of key symbols in front of the model, vs 7% for head truncation at the same budget. Naive keeps 100% only by sending everything, secrets included.
