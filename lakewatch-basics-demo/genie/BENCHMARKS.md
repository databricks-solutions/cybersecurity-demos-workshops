# Genie space benchmarks

Run with `uv run --frozen python tools/genie_benchmark.py --profile <profile> --space-id <id>` (Genie eval
API, Chat mode). Agent-mode questions (no SQL answer, graded by an evaluation note) show as NEEDS_REVIEW
with EMPTY_GOOD_SQL: check them in a Genie conversation.

## Last result (2026-11-10, test workspace, seed of 100,000 events/day, 10 days)

- 22 benchmark questions: 20 with an SQL answer, 2 Agent-mode.
- **18/20 SQL answers correct (90%)**; all 7 recommended questions that have an SQL answer pass.
  The 2 failures change from run to run (both were correct in earlier runs): the judge compares
  the result shape (other columns, another source table for the same answer).
- Agent-mode, checked by hand in a conversation:
  - "Who signed in from a Tor exit node, and what did they run in the hour after?" (recommended):
    correct: alice.suspect, 185.220.101.42, win-ep05, encoded PowerShell 3 minutes after the sign-in.
  - "Show step by step how alice.suspect reached the domain controller.": weak in Chat mode (lists her
    normal Kerberos background). The recommended question for incident G uses the timeline wording
    instead ("Give a timeline of alice.suspect's credential tools, ..."), which answers correctly.

Earlier result (2026-11-09): 20/20 SQL answers correct.

## Tuning history

1. First run 14/17: three answers were right but judged wrong (counts off by one row, top 1 vs top 10,
   one row per mail vs per sender). The expected answers now check only the columns that decide
   correctness (`BENCH_ANSWER` in `build_space.py`).
2. Look-alike domains: SenderFromDomain is often empty. Rule added: take the domain from the address.
3. Tor follow-up: the answer used signal times and all of the user's hosts. Rules added (signal time is
   not the event time; follow the logon from the same IP to that host) + an example query.
4. Lateral movement: Kerberos user names are user@contoso.com in win_logons. Rule added + a timeline
   example query.
5. Final review: the SQL quotes the catalog and schema (a catalog such as my-catalog works), the
   "last 24 hours" questions use 2 days (the planted activity is up to a day old), and more expected
   answers check only the columns that decide correctness.
