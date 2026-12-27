#!/usr/bin/env python3
"""Print a session transcript that python3 -m agent.chat --transcript wrote. From the repository root:

    python3 03-session-continuity/show_session.py 03-session-continuity/session-before.json

For each request: the request, each model call's input and output tokens,
the fix, compaction and window events, each tool call with its state and the
size of its result, and the answer. Then the input tokens of every call,
request by request, with the totals, and the rounds of the conversation at
the end of the session.
"""
import json
import sys

PREVIEW = 100


def one_line(text, limit=PREVIEW):
    text = " ".join((text or "").split())
    return text if len(text) <= limit else text[:limit] + " ..."


def by_request(events):
    """The events of a session, grouped under the request event that starts each round."""
    groups = []
    for e in events:
        if e.get("type") == "request":
            groups.append((e, []))
        elif groups:
            groups[-1][1].append(e)
    return groups


def show(t, path):
    requests = t.get("requests") or []
    usage = t.get("usage") or {}
    print(f"session: {path}")
    print(f"{len(requests)} request(s), {usage.get('calls', 0)} model call(s); tools: "
          f"{', '.join(t.get('tools') or [])}; --max-steps {t.get('max_steps')}; "
          f"--yes: {'yes' if t.get('yes_flag') else 'no'}; gate prompts: {len(t.get('gate') or [])}")

    per_request = []
    for (start, events), entry in zip(by_request(t.get("events") or []), requests):
        print(f"\nrequest {start.get('n')}: {start.get('text')}")
        inputs = []
        for e in events:
            kind = e.get("type")
            if kind == "model":
                u = e.get("usage") or {}
                inputs.append(u.get("input", 0))
                print(f"  [step {e.get('step')}] model: {u.get('input', 0):,} in, {u.get('output', 0):,} out")
            elif kind == "tool_call":
                state = "denied" if e.get("denied") else ("ok" if e.get("ok") else "error")
                args = (e.get("arguments") or {}).get("command") or json.dumps(e.get("arguments"))
                print(f"  [step {e.get('step')}] {e.get('name')}: {one_line(args)} -> {state}, "
                      f"{len(e.get('result') or ''):,} chars")
            else:
                rest = {k: v for k, v in e.items() if k not in ("type", "step")}
                print(f"  [step {e.get('step')}] {kind}: {json.dumps(rest)}")
        stop = entry.get("stop")
        print(f"  stop: {stop}; answer: {one_line(entry.get('answer'), 400) if entry.get('answer') else '(none)'}")
        per_request.append((start.get("n"), inputs))

    print("\ninput tokens per call:")
    for n, inputs in per_request:
        calls = ", ".join(f"{x:,}" for x in inputs) or "none"
        print(f"  request {n}: {calls}; sum {sum(inputs):,}")
    print(f"  the session: {usage.get('input', 0):,} in, {usage.get('output', 0):,} out, "
          f"{usage.get('calls', 0)} call(s)")

    messages = t.get("messages") or []
    rounds = []
    for m in messages[1:]:
        if m.get("role") == "user" or not rounds:
            rounds.append([])
        rounds[-1].append(m)
    print(f"\nthe conversation at the end: {len(messages)} message(s), {len(rounds)} round(s)")
    for i, r in enumerate(rounds, 1):
        print(f"  round {i}: {one_line(r[0].get('content'), 80)} ({len(r)} message(s))")


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: python3 03-session-continuity/show_session.py SESSION.json")
    path = sys.argv[1]
    try:
        with open(path, encoding="utf-8") as f:
            t = json.load(f)
    except (OSError, ValueError) as e:
        sys.exit(f"{path}: {e}")
    show(t, path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
