# Task 1 — alpha

## Spec
Read `specs/failed_logins.md` in full before writing code. It is the authority
on the output format. Follow it exactly.

## Working directory and outputs
Work from `~/agentic-ai-framework/01-agent-orchestration`. Do not change directory.
Input: `auth.log` in the current directory. Read no other data file.
Write exactly two files:
  alpha/failed_logins.py   Python 3.11, standard library only
  alpha/output.json

`failed_logins.py` prints one JSON object to stdout. It does not open
`output.json` itself; the shell redirect creates that file.

Required shape:
  {"top": [{"ip": "...", "count": N, "usernames": ["..."]}]}

Rules that decide correctness:
- A failed attempt is a line matching `Failed password for USER from IP`
  or `Failed password for invalid user USER from IP`. Nothing else counts.
  `Accepted password` and `Accepted publickey` lines are not failures.
- `top` holds the five IPs with the most failed attempts, highest count first.
- Ties break by IP address ascending as a **string**, not numerically.
- `count` is the number of matching lines for that IP.
- `usernames` is the distinct usernames tried from that IP, plain string sort.

## Run and check
    python3 alpha/failed_logins.py > alpha/output.json
    python3 check.py alpha/output.json
Iterate on your own script until the checker reports a pass. Do not edit
`check.py`, do not import from it, and do not copy its reference functions.

## Done message
Only after the check passes, write `mailbox/task1-done.md` containing:
    status: complete
    output: alpha/output.json
    one sentence naming what the file contains
If you cannot make the check pass, write `mailbox/task1-failed.md` with the
exact checker output instead, then stop.

## Boundaries
Write only inside `alpha/` and only the mailbox file named above. Never write
to `beta/`. Never modify `auth.log`, `scan.gnmap`, `check.py`, `specs/`,
`PLAN.md`, `AGENTS.md` or anything in `tasks/`. Never delete a mailbox file.
Make no network requests. Do not scan or contact any address in the data;
the addresses are synthetic and this task only reads a local file.

## Stopping condition
Stop once the done message is written. Do not start task 2, do not commit or
push, do not offer further work, do not ask questions.
