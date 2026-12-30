#!/usr/bin/env python3
"""Try task 2, the search, without a provider. From the repository root:

    python3 04-memory-and-retrieval/try_search.py

A scripted model, the kit's FakeModel, asks for the searches below through your
loop.run(), one call per step: ten on 04-memory-and-retrieval/notes, then three on a small folder
that the script makes, changes and removes, so your notes are not touched.

The script prints each call and the ids of the notes your harness returned, best
first, marks every line that is not what the reference shows with <-- DIFFERENT, and
counts the lines that match. It prints no scores: they depend on the BM25 formula
you chose, and the order does not. It checks the main path only: the instructor's
check tries many more inputs.

Your agent runs as the instructor's check runs it: from a copy of agent/ alone, in
a temporary folder. A tool that reads a file from outside agent/ fails here too.
"""
import json
import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NOTES = os.path.join(ROOT, "04-memory-and-retrieval", "notes")
ERROR, NONE = "error", "no results"
# (arguments, the ids the reference shows, best first; NONE for an empty list, ERROR for an error: result)
ON_NOTES = [
    ({"query": "git-02"}, ["note-07"]),
    ({"query": "CVE-2026-4123"}, ["note-23"]),
    ({"query": "db-12"}, ["note-04"]),
    ({"query": "web-02"}, ["note-39", "note-02"]),
    ({"query": "pipeline credentials jobs"}, ["note-08", "note-04"]),
    ({"query": "Which host has the snapshot problem?", "k": 1}, ["note-24"]),
    ({"query": "which is the"}, NONE),
    ({"query": "printing"}, NONE),
    ({"query": "status", "k": 5}, 5),
    ({"query": "status", "k": 0}, ERROR),
]
SMALL = {"alpha.md": "# Alpha\n\nThe quokka gate is open.\n", "beta.md": "# Beta\n\nThe numbat gate is shut.\n"}
ON_SMALL = [
    ({"query": "quokka"}, ["alpha"], None),
    ({"query": "wombat"}, NONE, None),
    ({"query": "wombat"}, ["gamma"], ("gamma.md", "# Gamma\n\nA wombat came to the gate.\n")),
]


SHAPE = 'not {"query": ..., "results": [{"id": ..., "score": ..., "text": ...}, ...]} and nothing else'


def read(result):
    """(what to compare, what to print) for one tool result."""
    if isinstance(result, str) and result.startswith("error:"):
        return ERROR, ERROR
    try:
        obj = json.loads(result)
        ids = [item["id"] for item in obj["results"]]
    except (TypeError, ValueError, KeyError):
        return result, repr(result)
    if set(obj) != {"query", "results"} or any(set(item) != {"id", "score", "text"} for item in obj["results"]):
        return SHAPE, f"{' '.join(ids) if ids else NONE} ({SHAPE})"
    return ids, " ".join(ids) if ids else NONE


def run(loop, fake, tool_list, calls, before=None):
    """Ask for calls one per step; before(i) runs just before call i is asked for. Returns the tool results."""
    def model(messages, offered, response_schema):
        done = sum(1 for m in messages if m["role"] == "tool")
        if done < len(calls):
            if before:
                before(done)
            return {"tool_calls": [{"name": "search_notes", "arguments": calls[done]}]}
        return {"text": "done"}

    result = loop.run("Search the notes.", fake.FakeModel([model]), tool_list,
                      system="You search notes for the user.", max_steps=len(calls) + 2)
    return [m["content"] for m in result["messages"] if m["role"] == "tool"]


def main():
    copy = tempfile.mkdtemp(prefix="try-search-")
    try:
        shutil.copytree(os.path.join(ROOT, "agent"), os.path.join(copy, "agent"),
                        ignore=shutil.ignore_patterns("__pycache__"))
        os.chdir(copy)
        sys.path.insert(0, copy)
        return searches()
    finally:
        os.chdir(ROOT)
        shutil.rmtree(copy, ignore_errors=True)


def searches():
    from agent import fake, loop, tools
    try:
        tool_list = tools.get(["search_notes"])
    except KeyError as e:
        print(e.args[0])
        print("the tool search_notes is not in agent/tools.py yet: do task 2, then run this script again.")
        return 1
    good = total = 0

    def line(arguments, result, want):
        nonlocal good, total
        got, text = read(result)
        ok = (len(got) == want) if isinstance(want, int) and isinstance(got, list) else \
            got == ([] if want == NONE else want)
        if isinstance(want, int) and isinstance(got, list):
            text = f"{len(got)} notes"
        good, total = good + ok, total + 1
        print(f"search_notes {json.dumps(arguments, ensure_ascii=False)}")
        print(f"  -> {text}" + ("" if ok else "   <-- DIFFERENT"))

    print(f"on 04-memory-and-retrieval/notes, {len([n for n in os.listdir(NOTES) if n.endswith('.md')])} notes:")
    tools.configure(data_dir=NOTES, ask=lambda command: True)
    answers = run(loop, fake, tool_list, [arguments for arguments, _ in ON_NOTES])
    for i, (arguments, want) in enumerate(ON_NOTES):
        line(arguments, answers[i] if i < len(answers) else None, want)

    with tempfile.TemporaryDirectory() as folder:
        for name, text in SMALL.items():
            with open(os.path.join(folder, name), "w", encoding="utf-8") as f:
                f.write(text)
        print("on a folder of two notes, alpha and beta; before the third search, the script adds the note gamma:")
        tools.configure(data_dir=folder, ask=lambda command: True)

        def before(i):
            added = ON_SMALL[i][2]
            if added:
                with open(os.path.join(folder, added[0]), "w", encoding="utf-8") as f:
                    f.write(added[1])

        answers = run(loop, fake, tool_list, [arguments for arguments, _, _ in ON_SMALL], before)
        for i, (arguments, want, _) in enumerate(ON_SMALL):
            line(arguments, answers[i] if i < len(answers) else None, want)
        left = sorted(os.listdir(folder))
        ok = left == ["alpha.md", "beta.md", "gamma.md"]
        good, total = good + ok, total + 1
        print(f"the folder after the searches: {' '.join(left)}" + ("" if ok else "   <-- DIFFERENT"))
    print(f"try_search: {good} of {total} lines as the reference shows")
    return 0 if good == total else 1


if __name__ == "__main__":
    sys.exit(main())
