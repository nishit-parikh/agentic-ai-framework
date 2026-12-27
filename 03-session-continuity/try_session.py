#!/usr/bin/env python3
"""Try a session of four requests without a provider. From the repository root:

    python3 03-session-continuity/try_session.py

A scripted model, the kit's FakeModel, answers four requests through your
loop.run(), one round each. In a round it looks the name up with the tool
look, then answers. The second request has a typo; the third takes it back
with /fix; the fourth asks for every name found so far. The script prints
what the model read on each call, the fix, compaction and window events your
harness emitted, each answer, and the conversation at the end.

In the short form of a message, S is the system message, U a request, C an
assistant message with tool calls, R a tool result and A an answer.
"""
import inspect
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from agent import fake, loop  # noqa: E402

REQUESTS = ["Find alpha.", "Find betta.", "/fix Find beta.", "List what you found."]
SYSTEM = "Look each name up with the tool look, then answer."


def look(name):
    return f"{name}: found"


TOOLS = [{"name": "look", "description": "Look a name up.",
          "parameters": {"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]},
          "fn": look}]
log = []  # ("call", the messages the model read) and ("event", an event), in the order they happened


def model(messages, tools, response_schema):
    log.append(("call", [dict(m) for m in messages]))
    request = [m for m in messages if m["role"] == "user"][-1]["content"]
    if request.startswith("List"):
        names = re.findall(r"^Found (\w+)\.$", "\n".join(
            m.get("content") or "" for m in messages if m["role"] == "assistant" and not m.get("tool_calls")), re.M)
        return {"text": "I found " + ", ".join(dict.fromkeys(names)) + "."}
    name = request.rstrip(".").split()[-1]
    if messages[-1]["role"] == "tool":
        return {"text": f"Found {name}."}
    return {"text": f"I look up {name}.", "tool_calls": [{"name": "look", "arguments": {"name": name}}]}


def short(m):
    if m["role"] == "system":
        return "S"
    if m["role"] == "user":
        return f"U({m.get('content')})"
    if m["role"] == "tool":
        return f"R({m.get('content')})"
    if m.get("tool_calls"):
        return "C(" + ",".join(c["name"] for c in m["tool_calls"]) + ")"
    return f"A({m.get('content')})"


def main():
    if "history" not in inspect.signature(loop.run).parameters:
        print("run() does not take history yet: make the first change, then run this script again.")
        return 1
    fake_model = fake.FakeModel([model])
    history, systems = None, set()
    for n, request in enumerate(REQUESTS, 1):
        print(f"request {n}: {request}")
        del log[:]
        result = loop.run(request, fake_model, TOOLS, system=SYSTEM, max_steps=4, history=history,
                          on_event=lambda e: log.append(("event", e)))
        calls = 0
        for kind, item in log:
            if kind == "call":
                calls += 1
                systems.add(item[0]["content"] if item and item[0]["role"] == "system" else None)
                print(f"  call {calls} read: " + " ".join(short(m) for m in item))
            elif item["type"] in ("fix", "compaction", "window"):
                print(f"  {item['type']}: " + json.dumps({k: v for k, v in item.items() if k != "type"}))
        print(f"  answer: {result['answer']}")
        history = result["messages"]
    print("the conversation at the end:")
    line = []
    for m in history:
        if m["role"] in ("system", "user") and line:
            print("  " + " ".join(line))
            line = []
        line.append(short(m))
    print("  " + " ".join(line))
    print("every call started with the same system message:", "yes" if systems == {SYSTEM} else "no")
    return 0


if __name__ == "__main__":
    sys.exit(main())
