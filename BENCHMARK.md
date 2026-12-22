# ContextPack task-success benchmark

Real small projects, ground truth (key files/symbols) declared in `benchmark.py` before running. Same budget for ContextPack and head truncation. Symbol presence is an answerability proxy measured offline -- **not** a live LLM task-success rate; no model was called.

| Task | Budget | Naive tokens | ContextPack tokens (saved) | Key files: pack / head-cut | Key symbols: pack / head-cut | Focus coverage |
|---|---|---|---|---|---|---|
| contextpack: secret redaction + hard budget | 4,000 | 30,930 | 4,000 (87% saved) | 1/1 / 1/1 | 4/4 / 0/4 | 29% |
| dormlaundry: fair queue, block queue-cuts | 4,000 | 31,069 | 4,000 (87% saved) | 1/1 / 1/1 | 5/5 / 2/5 | 30% |
| agentready: repo scan + fix pack | 4,000 | 18,102 | 3,946 (78% saved) | 2/2 / 0/2 | 3/4 / 0/4 | 29% |

**Summary:** ContextPack saved 84% of naive tokens on average while keeping 92% of key symbols in front of the model, vs 13% for head truncation at the same budget. Naive keeps 100% only by sending everything, secrets included.
