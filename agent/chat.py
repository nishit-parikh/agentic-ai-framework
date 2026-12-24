"""Run a session of several requests from the command line, from the repository root.

    python3 -m agent.chat --data 03-session-continuity/data --tools run_shell \\
        --requests 03-session-continuity/requests.txt --transcript 03-session-continuity/session-before.json

A session is one conversation of several requests. Each request is one
round: the session passes it to loop.run() with the conversation so far
(history=), prints the answer after "agent> ", and keeps the conversation
run() returns for the next request. With --requests the requests come from
a file, one per line (blank lines and lines starting with # are skipped),
each echoed after "you> "; without it, type each request at the "you> "
prompt, and end the session with /quit or end of input. A request that
starts with /fix reaches run() unchanged: what it means is the harness's job.

The gate, the trace and --yes work as in python3 -m agent. --transcript
writes the session as JSON after every event and again at the end: every
request with its answer, stop reason, steps and usage; every event of every
round, with a {"type": "request"} event before each round; the gate answers;
the total usage; and the conversation at the end.

"""
import argparse
import inspect
import os
import sys

from . import client, loop, prompts, tools
from .__main__ import Recorder


class SessionRecorder(Recorder):
    """The recorder of python3 -m agent, keeping a session instead of one run."""

    def __init__(self, args, tool_names):
        super().__init__(args, tool_names)
        self.request = 0
        self.transcript = {"requests": [], "events": [], "gate": [], "steps": 0,
                           "usage": {"input": 0, "output": 0, "calls": 0}, "yes_flag": args.yes,
                           "tools": tool_names, "max_steps": args.max_steps, "messages": []}

    def ask_user(self, command):
        answer = super().ask_user(command)
        self.transcript["gate"][-1]["request"] = self.request
        self.save()
        return answer


def requests_from(path):
    """The requests of the session: the lines of the file, or what the user types."""
    if path:
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    print(f"you> {line}", flush=True)
                    yield line
        return
    while True:
        try:
            line = input("you> ").strip()
        except EOFError:
            print()
            return
        if line == "/quit":
            return
        if line:
            yield line


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python3 -m agent.chat", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", default=".", metavar="DIR",
                    help="the data directory: every command runs there (default: current)")
    ap.add_argument("--tools", default="run_shell", metavar="NAMES",
                    help="comma-separated tool names (default: run_shell)")
    ap.add_argument("--max-steps", type=int, default=8, metavar="N",
                    help="the step cap of each request: at most this many model calls (default 8)")
    ap.add_argument("--requests", metavar="FILE", help="read the requests from this file, one per line")
    ap.add_argument("--transcript", metavar="FILE", help="write the session as JSON to this file, after every event")
    ap.add_argument("--yes", action="store_true", help="answer y at every gate; the transcript records yes_flag")
    args = ap.parse_args(argv)
    args.task, args.system_file, args.max_tokens = None, [], None  # what Recorder reads

    if not os.path.isdir(args.data):
        ap.error(f"--data {args.data}: no such directory")
    if args.requests and not os.path.isfile(args.requests):
        ap.error(f"--requests {args.requests}: no such file")
    if "history" not in inspect.signature(loop.run).parameters:
        print("[session] run() takes no history yet: make the first change in the reference", file=sys.stderr)
        return 2
    try:
        tool_list = tools.get([n for n in args.tools.split(",") if n])
    except KeyError as e:
        ap.error(e.args[0])
    recorder = SessionRecorder(args, [t["name"] for t in tool_list])
    tools.configure(data_dir=args.data, ask=(lambda command: True) if args.yes else recorder.ask_user)
    system = prompts.build(tool_list)
    if args.yes:
        print("[gate] --yes: every command runs without asking", file=sys.stderr)

    t = recorder.transcript
    recorder.save()
    history, failed = None, False
    for n, request in enumerate(requests_from(args.requests), 1):
        recorder.request, recorder.step = n, 0
        t["events"].append({"type": "request", "n": n, "text": request})
        entry = {"n": n, "text": request, "answer": None, "stop": None, "steps": 0, "usage": None}
        t["requests"].append(entry)
        try:
            result = loop.run(request, recorder.complete, tool_list, system=system,
                              max_steps=args.max_steps, on_event=recorder.on_event, history=history)
        except client.ProviderError as e:
            print(f"[error] {e}", file=sys.stderr)
            entry.update(stop="error", steps=recorder.step)
            failed = True
            break
        entry.update(answer=result["answer"], stop=result["stop"], steps=result["steps"], usage=result["usage"])
        history = t["messages"] = result["messages"]
        recorder.save()
        print(f"[stop] {result['stop']} after {result['steps']} step(s)", file=sys.stderr)
        print(f"agent> {result['answer'] if result['answer'] is not None else '(no answer)'}", flush=True)

    t["messages"] = history or []
    used = t["usage"]
    print(f"[session] {len(t['requests'])} request(s), {used['calls']} model call(s), "
          f"{used['input']:,} in, {used['output']:,} out; gate prompts: {len(t['gate'])}", file=sys.stderr)
    if args.transcript:
        recorder.save()
        print(f"[transcript] {args.transcript}", file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
