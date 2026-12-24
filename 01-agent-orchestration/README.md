# 01 · Agent orchestration

Supervising **multiple autonomous coding agents** running in parallel, each driven
by a written brief rather than step-by-step prompts, with a permission gate on
every action and automated verification of what they produce.

## What it demonstrates

Two agents work at the same time in separate sessions on a small security
log-analysis workload:

- **Agent A** — parse an authentication log and report the source IPs with the
  most failed SSH password attempts.
- **Agent B** — parse an `nmap` scan, report the open ports, then assemble a
  combined JSON report.

Each agent is given only a **task brief** (`tasks/`) and a shared set of
operating rules (`AGENTS.md`). From there it plans, writes code, runs it, checks
its own output, and signals completion — without further instruction.

## How it works

- **Briefs, not babysitting.** Every requirement, ordering rule and tie-break is
  stated up front in the task files, so the run needs no mid-task correction.
- **Permission gate.** The agent cannot touch the filesystem or run a command
  until the action is explicitly allowed, so every side effect is visible and
  approved.
- **Mailbox hand-off.** When an agent finishes, it writes a structured status
  message to `mailbox/` instead of waiting on a human — a simple, auditable
  contract between agents.
- **Automated verification.** `check.py` recomputes the expected answers
  directly from the raw inputs (`auth.log`, `scan.gnmap`) and compares them to
  each agent's output, so "done" means "verified," not "claimed."

## Run

```
python3 check.py                 # verify agent A's failed-login output
python3 check.py --ports         # verify agent B's open-ports output
python3 check.py --report        # verify the combined report
```

## Layout

```
tasks/        the per-agent briefs
specs/        the output specifications each brief is built from
AGENTS.md     shared operating rules for every agent
mailbox/      structured completion / hand-off messages
auth.log      sample authentication log (input)
scan.gnmap    sample nmap scan (input)
check.py      recomputes the answers from the inputs and verifies each output
```
