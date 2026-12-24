"""Agentic AI framework: the package python3 -m agent runs.

Core:
    __main__.py  the command line: flags, the permission gate, the trace, the transcript
    loop.py      the ReAct loop (call, dispatch, append, stop) with compaction and a context window
    client.py    the model call; the only module that knows the provider
    tools.py     run_shell: the containment check, the permission gate, the subprocess
    prompts.py   the system prompt
    fake.py      scripted model stand-ins used by the checks

Capabilities:
    memory.py    facts that persist across sessions
    search.py    BM25 retrieval over notes
    browser.py   browser automation tools
    screen.py    screen and console inspection tools

Multi-agent:
    team.py, run_team.py, teamtools.py  a pipeline of specialised agents with grounded, verified output

Run from the repository root: python3 -m agent --help
"""
