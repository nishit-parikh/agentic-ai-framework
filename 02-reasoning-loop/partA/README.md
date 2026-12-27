# Part A · The base loop

The ReAct loop and the provider-neutral model client in their simplest complete
form: call the model, dispatch a tool, append the observation, stop on an answer
or a step cap, and constrain the final answer to a JSON schema.

## Contents

```
data/                 sample input the sandboxed shell tool runs against
answer.schema.json    the schema the final answer must match
examples/             small, runnable illustrations of each piece:
                        01_call.py            one raw model call
                        02_react_text.py      reason→act parsed from plain text
                        03_tool_call_by_hand.py  a tool call wired up by hand
smoke_call.py         end-to-end sanity call against the configured provider
show.py               pretty-print a recorded transcript
check.py              offline + online checks for the loop and the shell tool
```

## Run

```
python3 02-reasoning-loop/partA/check.py --offline     # no provider needed
python3 02-reasoning-loop/partA/examples/01_call.py    # requires AGENT_API_* set
```
