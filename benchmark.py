#!/usr/bin/env python3
"""Task-success benchmark: does saving tokens lose the key context?

Three real small projects, three real tasks, ground truth declared up
front (key files + key symbols a human would need to do the task).
For each task we measure, at the same token budget:

  * same-candidate dump -- every candidate file, no budget (the baseline
                       ContextPack exists to replace)
  * head truncation -- candidate files concatenated in path order and
                       cut at the budget (what "just paste the repo"
                       degrades to when it does not fit)
  * ContextPack     -- focus-ranked pack under the same hard budget
  * grep baseline   -- the manual workflow this replaces: grep the
                       focus keywords, paste the matching files whole
                       (most hits first) until the same budget runs out

The three tasks are framed as bug-fix scenarios (a secret leaking into
a pack, a queue-cut stealing a machine, a fix pack writing wrong
files): same bug, same budget, three ways of feeding context.

Metrics are the ones that can be measured honestly offline: tokens,
key-file hit rate, key-symbol presence in the text the model would
read, and focus coverage. Symbol presence is a proxy for
answerability, NOT a measured LLM task-success rate -- no model is
called here, and the report says so. Run: python3 benchmark.py
"""
import argparse
import json
from pathlib import Path

import contextpack as cp

HERE = Path(__file__).resolve().parent

# Ground truth is declared before running, not fitted afterwards:
# key_files / key_symbols are what the task genuinely touches.
TASKS = [
    {
        "name": "contextpack: secret redaction + hard budget",
        "bug": "a secret survives into the pack / pack busts its budget",
        "root": HERE,
        "focus": "secret redaction hard token budget fail on secret",
        "budget": 4000,
        "key_files": ["contextpack.py"],
        # examples/ is the shipped demo fixture, not project code:
        "exclude": ["benchmark.py", "BENCHMARK.md", "examples/**"],
        "key_symbols": ["redact_with_report", "build_pack",
                        "comparison_stats", "estimate_tokens"],
    },
    {
        "name": "dormlaundry: fair queue, block queue-cuts",
        "bug": "a queue-cutter starts a machine reserved for someone else",
        "root": HERE / "../../cosmo/project",
        "focus": "fair queue block queue cut reservation expiry promote",
        "budget": 4000,
        "key_files": ["app.js"],
        "key_symbols": ["promote", "cutsBlocked", "joinQueue",
                        "reserveMachine", "fairnessTimeline"],
    },
    {
        "name": "agentready: repo scan + fix pack",
        "bug": "generated fix pack writes the wrong files on apply",
        "root": HERE / "../../developerweek",
        "focus": "scan repo score findings generate fixpack apply write files",
        "budget": 4000,
        "key_files": ["agentready/analyzer.py", "agentready/fixpack.py"],
        "key_symbols": ["scan_repo", "grade_for", "generate_fixpack",
                        "apply_fixpack"],
    },
]


def _head_truncation(root, budget, exclude=None):
    """Concatenate candidates in path order, cut at the budget.
    Token estimate matches ContextPack's own estimator."""
    files, texts, _excluded, _over = cp._collect(root, exclude_patterns=exclude)
    parts, used, included = [], 0, []
    for p in sorted(files, key=lambda x: x.relative_to(root).as_posix()):
        rel = p.relative_to(root).as_posix()
        chunk = f"\n## {rel}\n" + texts[p]
        t = cp.estimate_tokens(chunk)
        if used + t <= budget:
            parts.append(chunk)
            used += t
            included.append(rel)
        else:
            # Partial file: keep the head that fits, like a paste cut.
            room = budget - used
            if room > 50:
                parts.append(chunk[: room * 4])
                included.append(rel + " (partial)")
            break
    return "".join(parts), included


def _grep_baseline(root, budget, focus, exclude=None):
    """Manual grep workflow: rank candidate files by total focus-keyword
    hits (case-insensitive substring, like `grep -c`), paste whole
    files most-hits-first until the budget runs out, partial last file.
    No redaction, no outline, no blind-spot audit -- exactly what a
    person pasting grep results into a chat actually sends."""
    files, texts, _excluded, _over = cp._collect(
        root, exclude_patterns=exclude)
    terms = [t.lower() for t in focus.split() if len(t) > 2]
    def hits(p):
        low = texts[p].lower()
        return sum(low.count(t) for t in terms)
    ranked = sorted(files, key=lambda p: (-hits(p),
                    p.relative_to(root).as_posix()))
    parts, used, included = [], 0, []
    for p in ranked:
        if hits(p) == 0:
            break
        rel = p.relative_to(root).as_posix()
        chunk = f"\n## {rel}\n" + texts[p]
        t = cp.estimate_tokens(chunk)
        if used + t <= budget:
            parts.append(chunk); used += t; included.append(rel)
        else:
            room = budget - used
            if room > 50:
                parts.append(chunk[: room * 4])
                included.append(rel + " (partial)")
            break
    return "".join(parts), included


def _key_sections(text, key_files):
    """Text of the key files' own sections only. A symbol merely
    mentioned in a README or a test name is not context the model
    can act on, so it must not count as a hit."""
    out, current = [], False
    for line in text.splitlines(True):
        stripped = line.strip()
        if stripped.startswith("### `") or stripped.startswith("## "):
            current = any(k in stripped for k in key_files)
        if current:
            out.append(line)
    return "".join(out)


def _hits(text, included, task):
    inc = [i.replace(" (partial)", "") for i in included]
    file_hits = sum(1 for k in task["key_files"] if k in inc)
    section = _key_sections(text, task["key_files"])
    sym_hits = sum(1 for s in task["key_symbols"] if s in section)
    return {
        "key_file_hits": f"{file_hits}/{len(task['key_files'])}",
        "key_file_pct": round(100 * file_hits / len(task["key_files"]), 1),
        "key_symbol_hits": f"{sym_hits}/{len(task['key_symbols'])}",
        "key_symbol_pct": round(
            100 * sym_hits / len(task["key_symbols"]), 1),
    }


def run_task(task):
    root = Path(task["root"]).resolve()
    if not root.is_dir():
        return {"name": task["name"], "skipped": f"root missing: {root}"}
    budget = task["budget"]
    md, included, _skip, _tok, _rep, stats = cp.build_pack(
        root, budget, True, focus=task["focus"], return_report=True,
        exclude_patterns=task.get("exclude"))
    pack_included = [i["path"] for i in stats["included"]]
    head_text, head_included = _head_truncation(root, budget, task.get("exclude"))
    grep_text, grep_included = _grep_baseline(
        root, budget, task["focus"], task.get("exclude"))
    naive = stats["naive_tokens"]
    return {
        "name": task["name"],
        "focus": task["focus"],
        "budget": budget,
        "naive_tokens": naive,
        "candidate_files": stats["candidate_files"],
        "contextpack": {
            "tokens": stats["pack_tokens"],
            "saved_pct_vs_naive": round(
                100 * (1 - stats["pack_tokens"] / naive), 1) if naive else 0,
            "focus_coverage_pct": stats["focus_coverage_pct"],
            "secrets_masked": stats["secrets_masked"],
            **_hits(md, pack_included, task),
        },
        "head_truncation": {
            "tokens": cp.estimate_tokens(head_text),
            **_hits(head_text, head_included, task),
        },
        "grep": {
            "tokens": cp.estimate_tokens(grep_text),
            "files_pasted": grep_included,
            **_hits(grep_text, grep_included, task),
        },
        "bug": task.get("bug", ""),
        "naive": {"tokens": naive, "key_file_pct": 100.0,
                  "key_symbol_pct": 100.0},
    }


def format_report(results):
    lines = [
        "# ContextPack task-success benchmark",
        "",
        "Real small projects, ground truth (key files/symbols) declared "
        "in `benchmark.py` before running. Same budget for ContextPack "
        "and head truncation. Symbol presence is an answerability "
        "proxy measured offline -- **not** a live LLM task-success "
        "rate; no model was called.",
        "",
        "| Task | Budget | Same-candidate dump tokens | ContextPack tokens "
        "(saved) | Key files: pack / head-cut | Key symbols: "
        "pack / head-cut | Focus coverage |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in results:
        if "skipped" in r:
            lines.append(f"| {r['name']} | skipped: {r['skipped']} |")
            continue
        c, h = r["contextpack"], r["head_truncation"]
        lines.append(
            f"| {r['name']} | {r['budget']:,} | {r['naive_tokens']:,} "
            f"| {c['tokens']:,} ({c['saved_pct_vs_naive']:.0f}% saved) "
            f"| {c['key_file_hits']} / {h['key_file_hits']} "
            f"| {c['key_symbol_hits']} / {h['key_symbol_hits']} "
            f"| {c['focus_coverage_pct']:.0f}% |")
    done = [r for r in results if "skipped" not in r]
    if done:
        avg_saved = sum(r["contextpack"]["saved_pct_vs_naive"]
                        for r in done) / len(done)
        pack_sym = sum(r["contextpack"]["key_symbol_pct"]
                       for r in done) / len(done)
        head_sym = sum(r["head_truncation"]["key_symbol_pct"]
                       for r in done) / len(done)
        lines += [
            "",
            f"**Summary ({len(done)} of {len(results)} scenarios ran):** "
            f"ContextPack saved {avg_saved:.0f}% of same-candidate dump "
            f"tokens on average while keeping {pack_sym:.0f}% of key "
            f"symbols in front of the model, vs {head_sym:.0f}% for "
            f"head truncation at the same budget. The same-candidate dump keeps 100% "
            f"only by sending everything, secrets included.",
        ]
        grep_sym = sum(r["grep"]["key_symbol_pct"]
                       for r in done) / len(done)
        lines += [
            "",
            "## Same-bug duel: same-candidate dump vs grep vs ContextPack",
            "",
            f"{len(done)} of {len(results)} real bug-fix scenarios ran here "
            "(sibling projects outside this repo are skipped in a "
            "clone; frozen 3-scenario numbers are in BENCHMARK.md), "
            "same budget for grep and "
            "ContextPack. Grep = focus keywords searched, matching "
            "files pasted whole most-hits-first (the manual workflow). "
            "Same-candidate dump = every candidate file, no budget. **Honest limits: "
            f"n={len(done)} scenarios ran -- a small sample, not a statistical "
            "claim; key-symbol presence is an offline answerability "
            "proxy, NOT a measured LLM fix rate (no model was called, "
            "so no repair pass rate is claimed).**",
            "",
            "| Bug scenario | Same-candidate dump tokens / symbols | Grep "
            "tokens / symbols | ContextPack tokens / symbols |",
            "|---|---|---|---|",
        ]
        for r in done:
            lines.append(
                f"| {r['bug']} | {r['naive_tokens']:,} / 100% "
                f"| {r['grep']['tokens']:,} / "
                f"{r['grep']['key_symbol_hits']} "
                f"({r['grep']['key_symbol_pct']:.0f}%) "
                f"| {r['contextpack']['tokens']:,} / "
                f"{r['contextpack']['key_symbol_hits']} "
                f"({r['contextpack']['key_symbol_pct']:.0f}%) |")
        lines += [
            "",
            f"**Duel summary (n={len(done)} ran of {len(results)}, small sample):** at the same "
            f"budget ContextPack kept {pack_sym:.0f}% of key symbols "
            f"vs {grep_sym:.0f}% for grep-pasting whole files and "
            f"{head_sym:.0f}% for head truncation; the same-candidate dump "
            f"keeps 100% only by sending everything (the pack "
            f"saves {avg_saved:.0f}% of those tokens on average), "
            f"secrets unredacted and no "
            f"blind-spot audit. Grep also sends no warning about "
            f"what it left out -- the pack lists its blind spots.",
        ]
    return "\n".join(lines) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(prog="benchmark")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--out", default=None, help="write markdown report")
    args = ap.parse_args(argv)
    results = [run_task(t) for t in TASKS]
    if args.json:
        print(json.dumps(results, indent=1))
    report = format_report(results)
    if args.out:
        Path(args.out).write_text(report, encoding="utf-8")
    if not args.json:
        print(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
