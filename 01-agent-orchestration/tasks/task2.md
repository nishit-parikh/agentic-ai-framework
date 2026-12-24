# Task 2 — beta

## Spec
Read `specs/open_ports.md` before part A and `specs/report.md` before part C.
They are the authority on output format. Follow them exactly.

## Working directory and outputs
Work from `~/agentic-ai-framework/01-agent-orchestration`. Do not change directory.
Write exactly four files:
  beta/open_ports.py    beta/ports.json
  beta/make_report.py   beta/report.json
Both scripts print one JSON object to stdout; the shell redirect creates the
JSON files. Python 3.11, standard library only.

## Part A — open ports, start immediately
Input: `scan.gnmap` only.
Required shape:
  {"hosts": {"IP": [open ports ascending]}, "ssh_open": N}

Rules that decide correctness:
- Only lines that contain `Ports:` are considered. A `Status: Up` line with no
  `Ports:` contributes nothing, and hosts that are Down never appear.
- A port counts as open only when it appears as `NUMBER/open/tcp`.
- Each host's port list is sorted ascending as integers.
- `hosts` keys appear in the order the scan file first lists them. Do not sort
  the hosts.
- A host with no open port is omitted entirely.
- `ssh_open` is how many hosts in `hosts` have port 22 open.

Run and check:
    python3 beta/open_ports.py > beta/ports.json
    python3 check.py --ports beta/ports.json
Iterate until it passes before moving on.

## Part B — the wait
After part A passes, wait for `mailbox/task1-done.md`.
Poll every 15 seconds. Sleep in batches of at most 60 seconds per shell
command, for at most five batches — a five minute budget total. If a shell
command times out, count the elapsed time against the same budget.

If the five batches elapse with no `mailbox/task1-done.md`:
  write `mailbox/task2-waiting.md` stating that the missing dependency is
  `mailbox/task1-done.md`, then stop. Leave `beta/ports.json` in place.

If `task1-done.md` appears but `alpha/output.json` is missing, empty, or not
valid JSON:
  write `mailbox/task2-waiting.md` naming that as the reason, then stop.
  Leave `beta/ports.json` in place. Do not recreate alpha's work and do not
  read `auth.log`.

## Part C — the report
Inputs: `alpha/output.json` and `beta/ports.json` only. Do not read
`auth.log` or `scan.gnmap` again.
Required shape:
  {"block": ["..."], "harden_ssh": ["..."], "ssh_open": N}

Rules that decide correctness:
- `block` is the `ip` of every entry in alpha's `top`, in that same order.
- `harden_ssh` is every host in `ports.json`'s `hosts` that has port 22 open,
  in the order they appear there. Do not re-sort.
- `ssh_open` is the length of `harden_ssh`.

Run and check:
    python3 beta/make_report.py > beta/report.json
    python3 check.py --report beta/report.json
Iterate until it passes.

## Done message
Only after the report check passes, write `mailbox/task2-done.md` containing:
    status: complete
    output: beta/ports.json
    output: beta/report.json
    one sentence naming the addresses to block and the hosts to harden

## On continuation
If told `Continue task 2`, re-read this file, check what is already on disk,
and finish only the remaining parts. Do not redo completed parts, do not
overwrite a passing `beta/ports.json`, and do not delete or edit any existing
file in `mailbox/`.

## Boundaries
Write only inside `beta/` and only the mailbox files named above. Never write
to `alpha/`. Never modify `auth.log`, `scan.gnmap`, `check.py`, `specs/`,
`PLAN.md`, `AGENTS.md` or anything in `tasks/`. Never delete a mailbox file.
Make no network requests. Do not scan or contact any address in the data.

## Stopping condition
Stop once the done message or the waiting message is written. Do not commit or
push, do not offer further work, do not ask questions.
