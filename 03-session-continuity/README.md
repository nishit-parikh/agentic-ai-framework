# 03 · Session continuity & compaction

Turning the single-shot loop into a **continuing conversation**: many turns over
one session, a way to **correct** the last turn, and **compaction** so the
history never outgrows the context window.

## What the agent does

A session is a sequence of requests that share one system message and one growing
history. The agent answers each request with the full loop from stage 02, then
waits for the next - so later turns can build on earlier ones. A session can be
replayed from a file of requests and recorded to a transcript.

## How it works

- **History carry-over.** The loop accepts an existing message history and
  continues from it, so a session resumes exactly where it left off, with the
  same system message every turn.
- **Correction (`/fix`).** Prefixing a request with `/fix` drops the previous
  turn and runs the correction in its place - the agent revises instead of
  piling a second answer on top of a wrong one.
- **Compaction.** When the history grows past a limit, each earlier turn is
  collapsed to just its request and its final answer; the current turn is kept in
  full. A `compaction` event records how much was folded away. This is what lets
  a long session keep running without the window filling with stale
  intermediate steps.

## Run

```
# replay a scripted session and record it
python3 -m agent.chat --data 03-session-continuity/data --tools run_shell \
    --requests 03-session-continuity/requests.txt \
    --transcript session.json

# enable compaction once the history passes N messages
python3 -m agent.chat --data 03-session-continuity/data \
    --requests 03-session-continuity/requests.txt --max-messages 20

# inspect a recorded session
python3 03-session-continuity/show_session.py session.json
```

## Layout

```
requests.txt           a scripted multi-turn session
data/                  input the session's shell tool runs against
session-before.json    a recorded session before compaction
session-after.json     the same session with compaction applied
show_session.py        pretty-print a recorded session
try_session.py         check that every turn shares one system message
```
