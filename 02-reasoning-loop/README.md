# 02 · The reasoning loop & context control

The core of the framework: a **ReAct loop** (reason → act → observe) built from
scratch, a **provider-neutral model client**, and the context-management that
keeps long runs inside the model's window.

## What the agent does

Given a task and a set of tools, the agent repeatedly:

1. reads the conversation and decides on the next action,
2. calls a tool (for example, running a shell command in a sandboxed data
   directory),
3. reads the result as an observation,

and continues until it answers, or a step/token limit stops it. The final answer
can be forced to match a **JSON schema**, with the model asked to correct itself
when it doesn't.

## How it works

**The loop** (`agent/loop.py`)
- ReAct dispatch: one model call per step, tool calls executed in order, results
  appended as observations.
- A **submit-style terminator** and hard **step caps** so a run always ends.
- A **repeat guard**: a tool call identical to an earlier one is refused with a
  pointer back to it, which stops the agent getting stuck in a loop.

**The model client** (`agent/client.py`)
- Speaks one neutral message format; this is the only module that knows the
  provider. Works against any OpenAI-compatible endpoint.
- **Structured output** via `response_format`, with a graceful fallback (and a
  hand-written JSON-schema validator) when a provider rejects it.
- **Retries** on rate-limit / 5xx with exponential backoff, honouring
  `Retry-After` and short-circuiting on a daily quota.

**Context control** - the part that makes long runs viable
- **Result clipping**: an oversized tool result is trimmed to its head and tail
  before it ever enters the history, so one noisy command can't flood the window.
- **A sliding window**: only the newest few tool results are sent in full; older
  ones are replaced with a short `[earlier tool result elided: N chars]`
  placeholder. The agent keeps its recent working set without resending
  everything every step.

## Run

```
# one task, answer constrained to a JSON schema
python3 -m agent "Which source IP had the most failed SSH logins, and how many?" \
    --data 02-reasoning-loop/partA/data --tools run_shell \
    --schema 02-reasoning-loop/partA/answer.schema.json \
    --transcript run.json --max-steps 6

# print the exact system prompt the agent would run with
python3 -m agent --show-prompt --tools run_shell

# cap total tokens; the clip + window keep the context bounded
python3 -m agent "..." --data 02-reasoning-loop/partA/data --max-tokens 20000
```

Configure the provider with `AGENT_API_BASE`, `AGENT_API_KEY`, `AGENT_MODEL` and
`AGENT_TIMEOUT` (see the root README).

## Layout

```
partA/   the base loop: provider-neutral calls, structured output, worked examples
partB/   context control: result clipping and the sliding window over old results
```
