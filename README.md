# ContextPack

**Task-focused, secret-audited context packs for AI chats** — not another repo dump.

Built in December 2026 for GenHacks (AI, Agentic Systems, Cybersecurity, and Dev Tools track).
Pure Python 3.10+ standard library. No dependencies, no network, runs fully offline.

## Judge quickstart (60 seconds)

```bash
python3 contextpack.py examples/demo-repo --budget 500 --focus "fix auth token refresh" --compare
python3 -m unittest          # 82 tests, stdlib only, offline
python3 benchmark.py         # same-bug duel; see BENCHMARK.md for honest labels
```

Fresh clone runs 1/3 scenarios; the frozen n=3 results include two
external projects and are not fully reproducible from this repo.

What to look for: the pack never exceeds the whole-pack budget, every
omission is named in the blind-spot receipt, secrets are masked by type
(values never shown), and the duel numbers are labelled as a small-sample
offline symbol-hit proxy — not an LLM fix rate.

## Why not just paste the repo (or use a generic packer)?

Repomix and code2prompt pack a repo (or a hand-curated slice) well;
Repomix even scans for secrets and can fail CI over a token budget.
ContextPack answers the prior question: given a task and a hard
ceiling, which files go in, in what form, and what was left out?
The budget is enforced before rendering — files are selected and
degraded to outlines until the whole pack fits — secrets are masked
in place so surrounding context survives, and every omission is
named in a blind-spot receipt.

Plain concatenation or a manually curated dump can include an unintended
`.env`; ContextPack additionally reports what was omitted. It is built
around the three things that actually go wrong:

1. **Relevance.** `--focus "fix auth token refresh"` ranks files by task
   relevance (path, definition names, content mentions) so the budget is
   spent on the code the task touches. Ranking is import-graph aware:
   a file imported by a relevant file ranks up too (`auth.py` imports
   `session_store.py`; only one of them says "token"), one hop, capped
   so a utility imported everywhere cannot outrank the task's own files.
   Coverage is measured over focus-relevant files, so a small on-task
   pack scores honestly. Every included file carries a one-line
   `> Why included:` reason in the pack (focus terms it hits, the
   focus-relevant file importing it, or its README/config/entrypoint
   tier), so "why is this file here?" is answered by the pack itself.
2. **Graceful degradation.** A file that doesn't fit whole becomes an
   **API outline** (Python via `ast`: signatures, docstring first lines,
   constants; JS/TS/Java/Go/Rust/etc. via declaration scan) instead of a
   head-truncation. Head-truncation is deferred to the end, so one huge
   file can never starve smaller files that would have fit whole — with
   one exception: in focus mode, deferred focus-relevant files claim
   their truncated slice *before* any filler file is packed, so under an
   extreme budget small irrelevant files can never eat the space a
   relevant file needed (filler only fills what relevant files leave).
3. **Secrets.** Credential files (`.env*`, `*.pem`, `*.key`, `id_rsa`, `*.tfvars`, `.pgpass`, `kubeconfig`, `service-account*.json`, …)
   are **excluded whole** — redaction is best-effort, and a missed shape in
   a `.env` is a full leak. Everything else is scanned for 24 secret shapes
   (private keys, GitHub/Slack/Google/Stripe/npm/PyPI/GitLab/HuggingFace
   tokens, JWTs, URL credentials, OpenAI/Anthropic/AWS keys,
   SendGrid/Shopify/DigitalOcean/Azure/Supabase tokens, Bearer/Basic
   auth, cookies, webhook URLs, credential assignments) with an audit
   report by type, values never shown. `--fail-on-secret` exits 1 for CI
   and `--fail-over-budget` exits 3 when the whole pack exceeds the
   budget (2 is reserved for usage errors; if both gates fail, both are
   reported and the exit code is 1).
   Symlinks are never followed, so a link can't smuggle `~/.ssh` into a prompt.

Every pack opens with an audit header: focus terms, files included
(full / outline-only / truncated), coverage, a same-candidate dump baseline with
% tokens saved, a deterministic quality score (0–100), the redaction
report, and a **blind-spot report**: what the pack does *not* contain, so
absence is not mistaken for non-existence — by you or by the model.
It lists files imported by included files but left out (with the importer
and the reason where it can be determined: over budget, `--exclude`,
credential, lockfile; gitignored vs `--include`-filtered is stated as
indistinguishable rather than guessed), unresolved imports (a relative
import resolving to nothing is likely a missing/renamed file; a bare
import resolving to nothing is likely third-party, named in a manifest or
not — installation cannot be verified offline, and the report says so),
and config/CI/test files that exist but were not packed. No blind spots
is stated explicitly (`- Blind spots: none detected`), never left silent.
The report lives inside the pack and counts against the budget — capped
at a quarter of it and 15 lines, full list in `--json` — so the audit
itself can never blow the hard ceiling. `--diff` packs only git-changed/untracked files for cheap follow-ups.

A pack with blind spots opens like this (real run):

```text
- Blind spots: 5 detected (see Blind spots section)

## Blind spots

Missing from this pack — absence is not non-existence:

- `db.py` — imported by `auth.py`, not in pack (not collected — gitignored or filtered by --include; exact cause not distinguished)
- `.missing_sibling` — relative import in `auth.py` resolves to nothing in repo; likely a missing/renamed file (or generated)
- `requests` — imported by `auth.py`; not in repo, no manifest read — third-party if installed or missing; cannot verify offline
- `pyproject.toml` — project config exists, not in pack (excluded by --exclude)
- 1 of 1 test file(s) not in pack (e.g. `tests/test_auth.py`; left out: excluded by --exclude)
```
The budget is a whole-pack ceiling, not a target: header/tree/audit overhead
is measured and the content budget shrunk until the rendered pack fits
(budgets smaller than the overhead itself warn instead of returning empty).
Lockfiles, minified bundles, source maps, snapshots, duplicate files and
notebook outputs are excluded or stripped and named in the audit;
`--include`/`--exclude` globs scope a pack by hand when you want to.
Nested `.gitignore` files are honored, GB18030-encoded sources are decoded
instead of dropped, Chinese `--focus` terms rank by character bigrams, and
the pack marks file contents as data, not instructions.

## Usage

```bash
python3 contextpack.py . --focus "fix auth token refresh"
python3 contextpack.py . --diff --budget 8k             # only changed files
python3 contextpack.py . --fail-on-secret --fail-over-budget  # CI gates, exit 1 / 3
python3 contextpack.py . --compare --focus "fix auth"   # same-candidate dump vs pack
python3 contextpack.py . --stdout --focus "fix auth" | pbcopy  # pipe it
python3 contextpack.py . --json                         # machine-readable summary
python3 contextpack.py . --include 'src/**' --exclude 'src/gen/**'
python3 contextpack.py --help                           # examples + exit codes
```

## Example (real run on the shipped demo fixture)

The fixture in `examples/demo-repo/` (5 candidate files + a fake `.env`)
reproduces these numbers exactly — a test asserts them.

```text
$ python3 contextpack.py examples/demo-repo --budget 500 --focus 'fix auth token refresh' --compare
Wrote contextpack.md: 5 files included, 0 skipped, 1 excluded, ~82 content tokens, ~425 whole pack (budget 500), 1 secret masked, 0 blind spots
## Comparison: same-candidate dump vs ContextPack

| Metric | Same-candidate dump | ContextPack |
|---|---|---|
| Tokens sent | ~3,067 (all 5 candidate files, no budget) | ~425 whole pack (budget 500, saved 86% vs same-candidate dump) |
| Files represented | 5 of 5 candidate files, plus 1 excluded file included whole | 5 of 5 candidate files (1 outline-only, 0 truncated), 1 file excluded and audited |
| Candidate coverage (outline = 25% credit) | 100% | 26% |
| Focus-relevant coverage | 100% (dumps everything) | 100% |
| Secret interception | at least 1 secret sent verbatim + 1 credential file included whole | 1 secret masked, 1 credential file excluded whole, 0 known secrets sent |
| Blind spots | unknown (unaudited dump) | none detected (imports resolve in-pack, no config/test file left out) |
| Quality score | n/a (unaudited) | 93/100 |
```

`--compare` prints that table in one command (stderr with `--stdout`,
inside the JSON with `--json`); every number is derived from the same
run's stats, so it is reproducible from `--json` alone. Same-candidate dump tokens
count candidate files only — credential/excluded files are never read,
so a real same-candidate dump is larger and its secret exposure is a floor.

In the pack itself, `src/auth.py` ranked first
(`> Why included: focus hit: auth, token, refresh`) and
`src/session_store.py` second
(`> Why included: imported by src/auth.py (focus-relevant)`) — it
never mentions the task, but auth imports it. Auth's hardcoded key was
masked, the 3,003-token `src/big.py` degraded to a one-line outline,
and `.env` was never packed (the "1 excluded" in the summary, named in
the pack's Skipped audit). Re-running never packs the previous
`contextpack.md` into itself, and bad input (missing path,
`--budget 0`) fails loudly instead of writing an empty pack.

## CI (GitHub Actions)

Gate a workflow on secrets and budget; the pack is still written when
a gate fails, so upload it as an artifact for inspection:

```yaml
name: contextpack
on: [push, pull_request]
jobs:
  contextpack:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Pack context (fail on secret or over budget)
        run: >-
          python3 contextpack.py . --budget 32k
          --focus "fix auth token refresh"
          --compare --fail-on-secret --fail-over-budget
      - name: Upload pack
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: contextpack
          path: contextpack.md
```

Exit codes: `0` pack written, `1` `--fail-on-secret` found a secret
(or the pack could not be written), `2` usage error, `3`
`--fail-over-budget` whole pack exceeds `--budget`. Without
`--fail-over-budget`, an over-budget pack only warns.

## Honest limitations

- Token counts are an estimate (~4 chars/token, CJK ~1 token/char), not a
  per-model tokenizer; counts will differ from Claude/Gemini/GPT reports.
- Redaction is regex-based defence in depth, not a guarantee — review the
  report before sharing a pack. That's why credential files are excluded
  rather than redacted.
- `.gitignore` support covers negation, anchoring, directory patterns and
  nested ignore files, but `**` semantics are fnmatch-approximate.
- Focus ranking is lexical, not semantic; it rewards files that name the
  task's terms. The import graph is one hop and matches by file stem,
  so same-stem files in different folders are all boosted. Blind-spot
  detection shares that stem matching (plus folder aliases for
  `index`/`__init__`), only follows imports of *included* files, and
  cannot verify offline whether an unresolved bare import is installed.

## Tests

```bash
python3 -m unittest -v   # 82 tests
```

## AI tools used

Code was drafted with DeepSeek (V4.1 Flash) via the MegaSeek API over
multiple rounds, then hardened, reviewed, and fixed by the author. All design decisions, testing, and
verification were done by a human.

## Task-success benchmark

`python3 benchmark.py` runs three real projects/tasks with declared ground truth (key files/symbols) at a 4k budget: ContextPack saved 88% of same-candidate dump tokens on average while keeping 100% of key files and 92% of key symbols (counted only inside the key files' own sections), vs 0% of key symbols for head truncation at the same budget (n=3 scenarios, frozen 2026-12-24; two of the three projects live outside this repo, so a clone re-runs only the ContextPack row). Symbol presence is an offline answerability proxy, not a live LLM success rate -- see `BENCHMARK.md`.
