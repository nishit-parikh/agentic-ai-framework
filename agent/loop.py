"""The agent loop: a ReAct loop, the part of the agent you write.

ReAct (reason, then act) is the pattern the loop follows: the model reads the
conversation, states its reasoning and asks for an action (a tool call), the
harness runs the tool and appends the result (the observation), and the model
is asked again, until it answers without a tool call or a limit stops the run.

run() is the loop and dispatch() runs one tool call; both are yours, from the
contracts in their docstrings. SYSTEM, RESULT_CHARS and schemas() are given.
run() takes the model function as an argument, so the checker drives it with
agent.fake.FakeModel and python3 -m agent passes client.complete.
"""
import json

from . import memory
from . import tools as tools_mod

SYSTEM = "You are a careful assistant inside a small harness; use the tools you are given and answer when you know."
# How much of each tool result a tool_call event keeps: more than run_shell's
# 20,000-character cut and the JSON around it, so the trace can count the
# whole tool message the model reads.
RESULT_CHARS = 24000


class StopAgent(Exception):
    """Raised by a tool to end the agent at once, with stop reason `stop` and no answer
    (the project's submit tool, after a second answer that fails its checks)."""

    def __init__(self, stop, message):
        super().__init__(message)
        self.stop = stop


# A tool marked "ends": True (the project's submit tool) ends the loop when it succeeds: its result is
# the answer. While the agent has such a tool, a reply without a tool call is not an answer; it gets
# this reminder, a user message marked "reminder" that compaction does not count as a new round.
# A tool marked "private": True (the Checker's compare_tables) returns its result to the harness only: the
# event keeps it in full, and the model reads this placeholder instead.
PRIVATE = "[the result went to the runner; it is not shown to you]"

REPEATED = ("error: you already ran this at step {step} with exactly these arguments; it was not run again. "
            "Its result will not change: change the arguments, or go on to your next step")

LAST_STEP = "This is your last step: call {name} now"

SKIPPED = "error: not run, because {name} (call {n} of this reply) failed; fix that and send this call again"

REMINDER = ("Your reply had no tool call. Call the next tool your work needs or, when your work is done, "
            "call {name} with your final answer.")


def schemas(tools):
    """The tool definitions the model sees: name, description and parameters, without the Python function."""
    return [{"name": t["name"], "description": t["description"], "parameters": t["parameters"]}
            for t in tools]


def dispatch(call, tools):
    """Run one tool call and return (result_text, ok, denied)."""

    name = call["name"]

    tool = next(
        (t for t in tools if t["name"] == name),
        None,
    )

    if tool is None:
        available = ", ".join(t["name"] for t in tools)
        return (
            f"error: unknown tool {name}; available tools: {available}",
            False,
            False,
        )

    try:
        result = tool["fn"](**call["arguments"])

    except StopAgent:
        raise

    except tools_mod.Denied as e:
        return str(e), False, True

    except Exception as e:
        return (
            f"error: {type(e).__name__}: {e}",
            False,
            False,
        )

    if not isinstance(result, str):
        result = json.dumps(result)

    return result, True, False


def clip_tool_result(text):
    """Clip a long tool result while preserving its beginning and end."""
    if len(text) <= 3000:
        return text

    removed = len(text) - 2800
    return (
        text[:2000]
        + f"\\n[... {removed:,} characters elided ...]\\n"
        + text[-800:]
    )


def compact_messages(messages):
    """Send each earlier round as its request and its answer, and the current round whole.

    Return (compacted, rounds, left_out, left_out_chars): the list to send, the
    current round's number, and the count and content length of the messages
    left out. messages itself is not changed.
    """
    user_indexes = [
        i for i, message in enumerate(messages)
        if message["role"] == "user" and not message.get("reminder")
    ]

    compacted = [messages[0]]
    left_out = 0
    left_out_chars = 0

    for start, end in zip(user_indexes, user_indexes[1:]):
        round_messages = messages[start:end]
        last = round_messages[-1]

        if len(round_messages) > 1 and last["role"] == "assistant" and not last.get("tool_calls"):
            answer = last["content"]
            skipped = round_messages[1:-1]
        else:
            answer = "[no answer]"
            skipped = round_messages[1:]

        compacted.append(round_messages[0])
        compacted.append(
            {
                "role": "assistant",
                "content": answer,
                "tool_calls": [],
            }
        )

        left_out += len(skipped)
        left_out_chars += sum(len(message.get("content") or "") for message in skipped)

    compacted.extend(messages[user_indexes[-1]:])

    return compacted, len(user_indexes), left_out, left_out_chars


def run(task, complete, tools, *, system=None, max_steps=8, max_tokens=None,
        on_event=None, compact=None, max_messages=None, history=None, stop_on_error=False,
        refuse_repeats=False, last_step_submit=False):
    """Run the loop on one task and return what happened.

    stop_on_error (the project's team; the labs leave it off): the tool calls of one reply run in order and
    the first one that fails ends the reply; each call after it is not run and gets SKIPPED as its result.

    refuse_repeats (the project's team; the labs leave it off): the stuck counter. A call whose tool name and
    exact arguments equal those of a call that ran earlier in this run is not run; it gets REPEATED, naming
    that step. The tool that ends the loop (submit) is not refused, so its own failure count still works, and
    neither is a tool marked "repeatable": True, whose result depends on state that other calls change.

    last_step_submit (the project's team; the labs leave it off): on the last step the model gets the user
    message LAST_STEP and is offered only the tool that ends the loop (submit), with the tools that tool lists
    in "with" (what it requires in the same reply: the Checker's compare_tables and verify_patch_list). When
    that submit is refused, there is exactly one more step like it; the caller's call budget still counts it.
    """
    ran = {}   # (name, arguments as canonical JSON) -> the step where that call ran first
    ender = next((t["name"] for t in tools if t.get("ends")), None)
    last_tools = [n for t in tools if t.get("ends") for n in t.get("with", [])] + [ender]
    last_names = last_tools[0] if len(last_tools) == 1 else ", ".join(last_tools[:-1]) + " and " + last_tools[-1]
    limit, extended = max_steps, False     # the last step; one more after a refused submit on it

    # a history already starts with the system message, so system is ignored.
    if history is None:
        messages = [
            {
                "role": "system",
                # a new conversation reads the memory file now, so a change shows next time.
                "content": memory.with_block(system or SYSTEM),
            },
        ]
    else:
        messages = list(history)

    messages.append(
        {
            "role": "user",
            "content": task,
        }
    )

    events = []

    used = {
        "input": 0,
        "output": 0,
        "calls": 0,
    }

    def emit(event):
        events.append(event)

        if on_event is not None:
            on_event(event)

    def finish(answer, stop, steps):
        return {
            "answer": answer,
            "stop": stop,
            "steps": steps,
            "messages": messages,
            "events": events,
            "usage": used,
        }

    # /fix takes the previous round out and runs the correction in its place.
    if task.startswith("/fix "):
        task = task[len("/fix "):]
        messages[-1]["content"] = task
        user_indexes = [
            i for i, message in enumerate(messages[:-1])
            if message["role"] == "user"
        ]

        if user_indexes:
            removed = messages[user_indexes[-1]:-1]
            del messages[user_indexes[-1]:-1]
            emit(
                {
                    "type": "fix",
                    "step": 1,
                    "removed": len(removed),
                    "chars": sum(len(message.get("content") or "") for message in removed),
                    "request": removed[0]["content"],
                }
            )

    step = 0
    while step < limit:
        step += 1
        final = bool(last_step_submit and ender and step == limit)
        offered = [t for t in tools if t["name"] in last_tools] if final else tools
        if final:
            messages.append({"role": "user", "content": LAST_STEP.format(name=last_names), "reminder": True})
            emit({"type": "last_step", "step": step, "tool": ender, "extra": extended})

        # compaction hook
        compacted, rounds, left_out, left_out_chars = compact_messages(messages)

        if left_out:
            emit(
                {
                    "type": "compaction",
                    "step": step,
                    "round": rounds,
                    "sent": len(compacted),
                    "left_out": left_out,
                    "chars": left_out_chars,
                }
            )

        # budget check

        # retry, format check and stuck counter

        # send only the 3 newest tool results in full.
        tool_indexes = [
            i for i, message in enumerate(compacted)
            if message["role"] == "tool"
        ]

        visible_indexes = set(tool_indexes[-3:])
        model_messages = []

        elided = 0
        elided_chars = 0

        for i, message in enumerate(compacted):
            if message["role"] == "tool" and i not in visible_indexes:
                old_content = message["content"]
                elided += 1
                elided_chars += len(old_content)

                model_messages.append(
                    {
                        **message,
                        "content": (
                            f"[earlier tool result elided: "
                            f"{len(old_content)} chars]"
                        ),
                    }
                )
            else:
                model_messages.append(message)

        if elided:
            emit(
                {
                    "type": "window",
                    "step": step,
                    "elided": elided,
                    "chars": elided_chars,
                }
            )

        reply = complete(
            model_messages,
            tools=schemas(offered),
        )

        usage = reply["usage"]
        tool_calls = reply["tool_calls"]

        emit(
            {
                "type": "model",
                "step": step,
                "text": reply["text"],
                "tool_calls": len(tool_calls),
                "usage": usage,
            }
        )

        used["input"] += usage["input"]
        used["output"] += usage["output"]
        used["calls"] += 1

        messages.append(
            {
                "role": "assistant",
                "content": reply["text"],
                "tool_calls": tool_calls,
            }
        )

        if not tool_calls:
            if ender is None:
                return finish(
                    reply["text"],
                    "answer",
                    step,
                )
            messages.append({"role": "user", "content": REMINDER.format(name=ender), "reminder": True})
            emit({"type": "reminder", "step": step, "tool": ender})
            continue

        failed = None   # (name, position) of the first failed call of this reply, with stop_on_error
        for position, call in enumerate(tool_calls, 1):
            tool = next((t for t in offered if t["name"] == call["name"]), None)
            if failed:
                result = SKIPPED.format(name=failed[0], n=failed[1])
                messages.append({"role": "tool", "tool_call_id": call["id"], "content": result})
                emit({"type": "tool_call", "step": step, "id": call["id"], "name": call["name"],
                      "arguments": call["arguments"], "ok": False, "denied": False, "skipped": True,
                      "result": result})
                continue
            key = (call["name"], json.dumps(call["arguments"], sort_keys=True, ensure_ascii=False))
            if refuse_repeats and key in ran and not (tool and (tool.get("ends") or tool.get("repeatable"))):
                result = REPEATED.format(step=ran[key])
                messages.append({"role": "tool", "tool_call_id": call["id"], "content": result})
                emit({"type": "tool_call", "step": step, "id": call["id"], "name": call["name"],
                      "arguments": call["arguments"], "ok": False, "denied": False, "repeat_of": ran[key],
                      "result": result})
                if stop_on_error:
                    failed = (call["name"], position)
                continue
            ran.setdefault(key, step)
            try:
                result, ok, denied = dispatch(
                    call,
                    offered,
                )
            except StopAgent as e:
                result = f"error: {e}"
                messages.append({"role": "tool", "tool_call_id": call["id"], "content": result})
                emit({"type": "tool_call", "step": step, "id": call["id"], "name": call["name"],
                      "arguments": call["arguments"], "ok": False, "denied": False, "result": result[:RESULT_CHARS]})
                return finish(None, e.stop, step)

            # a tool that bounds its own output (search_notes) opts out of the clip,
            # which would cut its JSON in the middle.
            clipped_result = result if tool and tool.get("clip") is False else clip_tool_result(result)
            if ok and tool and tool.get("private"):
                clipped_result = PRIVATE

            messages.append(
                {
                    "role": "tool",
                    "tool_call_id": call["id"],
                    "content": clipped_result,
                }
            )

            emit(
                {
                    "type": "tool_call",
                    "step": step,
                    "id": call["id"],
                    "name": call["name"],
                    "arguments": call["arguments"],
                    "ok": ok,
                    "denied": denied,
                    "result": result[:RESULT_CHARS],
                }
            )

            if ok and tool and tool.get("ends"):
                return finish(result, "answer", step)
            if stop_on_error and not ok:
                failed = (call["name"], position)
            if final and not extended and tool and tool.get("ends") and not ok:
                limit, extended = limit + 1, True      # one more submit-only step after a refused submit

    return finish(
        None,
        "step_cap",
        step,
    )
