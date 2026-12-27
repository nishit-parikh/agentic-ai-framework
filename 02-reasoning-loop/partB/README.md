# Part B · Context control

Two additions to the loop that keep a long run inside the model's context window:

- **Result clipping** - before a tool result is stored in history, anything over
  a threshold is trimmed to its first 2,000 and last 800 characters with an
  `[... N characters elided ...]` marker, so a single large command can't flood
  the window or the transcript.
- **The sliding window** - only the newest three tool results are sent to the
  model in full; older ones are replaced with `[earlier tool result elided:
  N chars]` (keeping their ids), and a `window` event records what was hidden.
  The loop's own history stays complete; only what the model *sees* each step is
  bounded.

Both live in `agent/loop.py` (`clip_tool_result()` and the window built just
before each model call).

## Run

```
python3 02-reasoning-loop/partB/try_context.py
```
