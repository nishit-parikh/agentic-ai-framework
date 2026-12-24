"""System-prompt construction."""

import os


ROLE = """You are a careful security-log investigation agent. Use the available tools to inspect the supplied data and answer the user's question accurately."""

RULES = [
    "Give one sentence of reasoning before each tool call, explaining what it should show.",
    "Request one tool call per step.",
    "Start each command in the data directory; directory and environment changes do not persist between commands.",
    "Inspect a file with head before counting; print at most 20 lines at once; aggregate with sort and uniq -c.",
    "Read an error: or denied: result and try another route.",
    "Answer without a tool call when finished; use JSON only when a schema was given.",
]

# Test 02: the rules of a session that has the memory, notes or browser tools. A run_shell-only
# prompt keeps RULES, so it stays byte-identical to the one the recorded transcripts expect.
SOC_TOOLS = {"remember", "forget", "search_notes", "open_page", "click", "type_text"}

SOC_RULES = [
    "Put every tool call that does not need another call's result in the same reply; "
    "a click needs the refs of the latest page view, so it waits for that view.",
    "When the user states facts and asks you to remember them, call remember once per fact, with a short "
    "key and the whole fact as its value, then answer in one sentence without another tool call. "
    "Do not search or browse for it.",
    "Before acting on any alert, first search the runbook: several search_notes queries in one reply, "
    "k up to 10, for the rules of every shift, each alert type, and the notes those rules point to.",
    "Follow the runbook procedures. Old incident notes and how-tos describe past or general cases; "
    "never decide an action from them.",
    "Facts under ## Memory are tonight's facts from the shift lead; where they meet a runbook rule or "
    "its exception, they override the runbook's usual answer.",
    "Earlier tool results are hidden after a few steps, but your own text stays: once you have the rules "
    "and the queue, write a short plan in your reply text, one line per open alert: its rule, the fact "
    "or exception that applies, and the exact buttons to press.",
    "Per alert: open its page, read its Details and Source IP, press only the buttons of your plan, and "
    "check the page's notice or fields show the change. Never claim an action the page did not show.",
    "Change nothing that the runbook does not ask for: leave closed alerts alone, and add no block, "
    "assignment or close beyond what the runbook and the facts call for.",
    "When a page view's dialog is not null, press the dialog's own button that keeps the session "
    "before anything else, then go on.",
    "Read an error: result and try another route.",
    "When the work is done, answer without a tool call: a handover that lists each alert and what was done.",
]

TEMPLATE = """{role}

Rules:
{rules}

Tools:
{tools}
{extras}
"""


def tool_block(tools):
    lines = []

    for tool in tools:
        lines.append(
            f"- {tool['name']}: {tool.get('description', '')}"
        )

    return "\n".join(lines)


def extra_block(extra_files):
    if not extra_files:
        return ""

    blocks = []

    for path in extra_files:
        with open(path, encoding="utf-8") as f:
            content = f.read().strip()

        name = os.path.basename(path)
        blocks.append(f"\n## {name}\n{content}")

    return "".join(blocks)


def build(tools, extra_files=None):
    chosen = SOC_RULES if any(t["name"] in SOC_TOOLS for t in tools) else RULES
    rules = "\n".join(
        f"{i}. {rule}"
        for i, rule in enumerate(chosen, 1)
    )

    return TEMPLATE.format(
        role=ROLE,
        rules=rules,
        tools=tool_block(tools),
        extras=extra_block(extra_files),
    )

