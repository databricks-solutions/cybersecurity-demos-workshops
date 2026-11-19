"""Run the benchmarks of the demo's Genie space and print the result per question (Genie eval API, Beta).

    uv run --frozen python tools/genie_benchmark.py --profile P --space-id S [--run-id R]

Without --run-id it starts a new run (all benchmark questions) and waits for it. Exit code 1 when a
sample question (config.sample_questions) is not correct.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time


def cli(profile: str, *args: str) -> dict:
    out = subprocess.run(["databricks", "genie", *args, "-p", profile, "-o", "json"],
                         capture_output=True, text=True, check=True).stdout
    return json.loads(out or "{}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--profile", required=True)
    ap.add_argument("--space-id", required=True)
    ap.add_argument("--run-id")
    ap.add_argument("--raw", action="store_true", help="print the raw result records")
    args = ap.parse_args()
    run_id = args.run_id or cli(args.profile, "genie-create-eval-run", args.space_id, "--json", "{}")["eval_run_id"]
    while True:
        run = cli(args.profile, "genie-get-eval-run", args.space_id, run_id)
        if run.get("eval_run_status") not in ("RUNNING", "PENDING", "QUEUED"):
            break
        print(f"  {run.get('num_done', 0)}/{run.get('num_questions')} done", file=sys.stderr)
        time.sleep(30)
    results, token = [], None
    while True:
        page = cli(args.profile, "genie-list-eval-results", args.space_id, run_id,
                   *(["--page-token", token] if token else []))
        results += page.get("eval_results", page.get("results", []))
        token = page.get("next_page_token")
        if not token:
            break
    if args.raw:
        print(json.dumps(results[:2], indent=1)[:4000])
    print(f"run {run_id}: {run.get('eval_run_status')}, correct {run.get('num_correct')}/{run.get('num_questions')}, "
          f"needs review {run.get('num_needs_review')}")
    space = cli(args.profile, "get-space", args.space_id, "--include-serialized-space")
    samples = {q["question"][0] for q in
               json.loads(space.get("serialized_space") or "{}").get("config", {}).get("sample_questions", [])}
    bad_samples = 0
    for r in sorted(results, key=lambda r: r.get("question", "")):
        d = cli(args.profile, "genie-get-eval-result-details", args.space_id, run_id, r["result_id"])
        verdict, reasons = d.get("assessment"), ", ".join(d.get("assessment_reasons") or [])
        sample = r.get("question") in samples
        bad_samples += sample and verdict != "GOOD"
        print(f"  {verdict:13} {'*' if sample else ' '} {r.get('question')}" + (f"  [{reasons}]" if reasons else ""))
    print("  (* = sample question; NEEDS_REVIEW with EMPTY_GOOD_SQL = an Agent-mode question, check it by hand)")
    return 1 if bad_samples else 0


if __name__ == "__main__":
    sys.exit(main())
