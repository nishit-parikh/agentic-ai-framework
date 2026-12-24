"""Run the project team, from the repository root.

The results run, on the data or on a sample of it:

    python3 -m agent.run_team --run run1 --request project/requests/results-request.md \\
        --data project/data/sample

starts the Loader, the Analyst, the Prioritizer and the Checker in that
order. Each agent gets the request, its part and its hand-offs: files plus the
sender's JSON answer, never prose (team.AGENTS[...]["handoffs"]). The runner
records each hand-off, with the files' sha256 and size, as a handoff event in
the sender's and the receiver's transcripts and in the manifest; an agent whose
sender has no answer is not started. An agent's final answer is the arguments of
its submit call, a JSON object that must match its schema (team.ANSWERS) and
whose numbers, CVE IDs and hashes must appear in its own tool results; a
second wrong answer stops it with "ungrounded", and an agent at its step cap
stops with "step_cap" and no answer.

The verdict is decided by code: the Checker sends compare_tables and
verify_patch_list in the same reply as its submit (their results are hidden
from it), and the runner reads those results from its events, writes
project/outputs/check-report.md and records the verdict in the manifest. When
tables differ, the Analyst runs once more (-r2) with, for each differing cell,
the table, row, column and its own value, never the Checker's; then the runner
calls compare_tables again, in the Checker's transcript, and reports what
still differs.

A report run, with the Writer alone:

    python3 -m agent.run_team --run milestone --agents writer \\
        --request project/requests/milestone-request.md \\
        --system-file project/requests/milestone-inputs.md --report project/milestone/README.md

Every agent's conversation goes to project/sessions/<run>-<agent>.json (a
second round adds -r2), in the format python3 -m agent --transcript writes,
and the run's summary to project/outputs/<run>-manifest.json. Every tool that
writes or runs code waits at the [gate]; --yes answers y to all of them.
--max-calls caps the model calls of the whole run, retries included (default
30). The tool calls of one reply run in order, and the first one that fails
ends the reply. Model calls are at least 3 s apart, a reply has at most 6,000
tokens, and an HTTP 429 that is not a daily limit is retried once after 60 s.

A run resumes from files. With --agents analyst,checker --run run1b, the
Loader and the Prioritizer do not run: their answers come from the last
manifest in project/outputs, once the runner has checked that every file they
produced or hand on still has the sha256 that manifest recorded. A changed or
missing file stops the run before any model call (exit 2).

    python3 -m agent.run_team --describe project/requests/team.md

writes the team's description, generated from agent/team.py, and stops.
"""
import argparse
import csv
import glob
import hashlib
import json
import os
import re
import sys
import threading
import time
from decimal import Decimal, InvalidOperation
from types import SimpleNamespace

from . import client, loop, team, teamtools
from . import tools as shell_tools
from .__main__ import Recorder

RETRY_STATUS = {429, 500, 502, 503, 504, None}
RETRY_WAIT = 20      # seconds before the one retry of a failed call (a server error or no answer)
RATE_WAIT = 60       # seconds before the one retry after an HTTP 429 that is not a daily limit
DAILY_LIMIT = re.compile(r"per[-_ ]?day|daily|requests? per day|\bRPD\b", re.IGNORECASE)
PACE = 3             # seconds at least between the end of one model call and the start of the next
MAX_TOKENS = 6000    # the most tokens one reply may have
MAX_CALLS = 30       # the default --max-calls of a run
_now, _sleep = time.monotonic, time.sleep    # the tests replace them
CHECK_REPORT = "project/outputs/check-report.md"
FACTS = "project/outputs/facts.json"   # the evidence of a results run; the Writer's numbers come from it
REDO_CELLS = 50     # differing cells listed in the Analyst's redo task
REPORT_CELLS = 50   # differing cells listed per round in check-report.md
ATTACH_CHARS = 6000

# ---------------------------------------------------------------- grounding
# Every number of two or more digits, every decimal, every CVE ID and every hash in a final answer must
# appear in a tool result of the same agent. Values are compared as tokens, not as substrings, so "18" is
# not found inside a hash. A run of 16 or more hex characters counts as a hash and must appear exactly:
# a hash with a character too few or too many (sample4's had 63) is not in any result.
CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
HEX_RUN = re.compile(r"(?<![0-9A-Za-z])[0-9A-Fa-f]{16,}(?![0-9A-Za-z])")
SCIENTIFIC = re.compile(r"\d+(?:\.\d+)?[eE][-+]?\d+")
GROUPED = re.compile(r"\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?")    # 1,122,340 is one number
PLAIN = re.compile(r"\d+(?:\.\d+)?")                                   # 7,100 in a CSV row is 7 and 100


def _number(text):
    """A number in one spelling: no thousands commas, no trailing zeros (0.50000 and 0.5 are the same)."""
    try:
        return format(Decimal(text.replace(",", "")).normalize(), "f")
    except InvalidOperation:
        return text


def facts(text, results=False):
    """The CVE IDs, hashes and numbers in text. With results=True (a tool result), a comma between digits
    is read both ways, so both 1,234 and 1 and 234 are found."""
    found = {("cve", m.upper()) for m in CVE_ID.findall(text)}
    text = CVE_ID.sub(" ", text)
    found |= {("hash", m.lower()) for m in HEX_RUN.findall(text)}
    text = HEX_RUN.sub(" ", text)
    for m in SCIENTIFIC.findall(text):
        found.add(("number", _number(m)))
    text = SCIENTIFIC.sub(" ", text)
    for pattern in (GROUPED, PLAIN) if results else (GROUPED,):
        for m in pattern.findall(text):
            digits = m.replace(",", "")
            if results or "." in digits or len(digits) >= 2:   # an answer's one-digit numbers are not checked
                found.add(("number", _number(m)))
    return found


def ungrounded(answer, events):
    """The values of answer (an object) that appear in none of the agent's tool results, in order.
    The results are the full ones in the events (the loop keeps up to loop.RESULT_CHARS characters),
    not the clipped ones the model saw; submit's own results do not count."""
    seen = set()
    for e in events:
        if e.get("type") == "tool_call" and e.get("name") != "submit":
            seen |= facts(e.get("result") or "", results=True)
    missing = []
    for kind, value in sorted(facts(json.dumps(answer, ensure_ascii=False))):
        if (kind, value) not in seen and value not in missing:
            missing.append(value)
    return missing


SENTENCE_END = re.compile(r"[.!?](?=\s+\S)")   # a sentence end that more text follows


def notes_problem(answer):
    """Why the notes field breaks its rule (at most one sentence, no digits), or ""."""
    notes = answer.get("notes")
    if not isinstance(notes, str):
        return ""
    digits = sorted(set(re.findall(r"\d", notes)))
    if digits:
        return (f"notes may contain no digits, and yours has {', '.join(digits)}: the numbers live in the tables, "
                "not in notes. Write notes as at most one sentence in words")
    if SENTENCE_END.search(notes.strip()):
        return "notes must be at most one sentence; yours has more. Keep one short sentence in words"
    return ""


def submit_tool(name, events):
    """The submit tool of one agent: its arguments are the final answer. A wrong answer gets the error
    once; the second wrong answer stops the agent with stop "ungrounded"."""
    schema = team.ANSWERS[name]
    after = team.AGENTS[name].get("submit_after", [])
    failures = []

    def lacking():
        """The tools that must succeed after the agent's last run_python before it may submit."""
        runs = [i for i, e in enumerate(events) if e.get("type") == "tool_call" and e.get("name") == "run_python"
                and not e.get("skipped") and "repeat_of" not in e]        # a call that was not run does not count
        later = events[runs[-1] + 1:] if runs else events
        done = {e.get("name") for e in later if e.get("type") == "tool_call" and e.get("ok")}
        return [t for t in after if t not in done]

    def submit(**answer):
        errors = client.validate(answer, schema)
        missing_tools = lacking()
        if missing_tools:
            problem = (f"call {' and '.join(missing_tools)} after your last run_python and before submit, "
                       f"in the same reply as submit")
        elif errors:
            problem = "your answer does not match the schema: " + "; ".join(errors)
        elif notes_problem(answer):
            problem = notes_problem(answer)
        else:
            missing = ungrounded(answer, events)
            if not missing:
                return answer
            problem = ("these values are in none of your tool results: " + ", ".join(missing[:12])
                       + (f" and {len(missing) - 12} more" if len(missing) > 12 else "")
                       + ". Copy every number, CVE ID and hash from a tool result, or leave it out")
        failures.append(problem)
        if len(failures) >= 2:
            raise loop.StopAgent("ungrounded", f"stop: ungrounded: {problem}")
        raise teamtools.ToolError(problem + ". This is your one correction; a second wrong answer stops you "
                                            "without an answer.")

    return {"name": "submit", "fn": submit, "ends": True, "with": after, "description": team.SUBMIT,
            "parameters": schema}


class BudgetSpent(Exception):
    """The run has used --max-calls model calls."""


def tables_done(spec):
    """run_python's last line once every expected table is written: what the agent must call next."""
    names = spec.get("submit_after", []) + ["submit"]
    then = names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]
    return f"All expected tables are written. Call {then} now."


def sha256_of(full):
    h = hashlib.sha256()
    with open(full, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def with_deadline(fn, seconds, *args, **kwargs):
    """fn(*args, **kwargs), or ProviderError when it has not returned after seconds.

    client.py's timeout limits each wait for data, and a provider that keeps a slow request
    open by sending filler never reaches it; this limits the whole call. The abandoned call
    finishes in a background thread, and its reply is ignored."""
    box = {}

    def target():
        try:
            box["reply"] = fn(*args, **kwargs)
        except BaseException as e:  # handed to the caller below
            box["error"] = e
    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    thread.join(seconds)
    if thread.is_alive():
        raise client.ProviderError(f"no complete reply within {seconds:g} seconds")
    if "error" in box:
        raise box["error"]
    return box["reply"]


class Run:
    def __init__(self, args):
        self.args = args
        self.calls = 0
        teamtools.reset_run()   # load_and_join waits for verify_data in this run
        self.stopped = None  # why the run stopped early, such as the provider's daily limit
        self.agents = []   # one entry per agent run, for the manifest
        self.answers = {}  # agent -> its latest final answer (the submitted object)
        self.transcripts = {}  # agent -> its transcript file
        self.handoffs = []  # every handoff event, for the manifest
        self.check = None   # the verdict, decided by code, and its evidence
        self.loader = None  # the counts and hashes of verify_data and load_and_join, for the manifest
        self.resumed = {}   # agent -> its entry of an earlier manifest, for an agent this run does not run
        self.runs_of = {}   # agent -> its transcripts in this run, in order (analyst, then analyst-r2)
        self.last_call = None   # when the last model call ended, for the pacing

    # one agent ------------------------------------------------------
    def agent(self, name, tag="", extra=""):
        args = self.args
        spec = team.AGENTS[name]
        left = args.max_calls - self.calls
        if self.stopped or left <= 0:
            why = self.stopped or f"the run has used its {args.max_calls} model calls"
            print(f"[team] {name}{tag}: not started, {why}", file=sys.stderr)
            self.agents.append({"agent": name + tag, "transcript": None, "stop": "error" if self.stopped else "budget",
                                "steps": 0, "answer": None})
            return None
        handoffs, missing = self.handoffs_for(name)
        if missing:
            print(f"[team] {name}{tag}: not started, no hand-off: {missing}", file=sys.stderr)
            self.agents.append({"agent": name + tag, "transcript": None, "stop": "no_handoff", "steps": 0,
                                "answer": None, "why": missing})
            return None
        task = self.task(name, handoffs, extra)
        steps = min(spec["max_steps"], left)
        read, write = team.folders(name, args.data, args.report)
        py_in, py_out = team.python_files(name, args.data, args.report)
        teamtools.configure(root=args.root, read_dirs=read, write_dirs=write, data_dir=args.data,
                            python_inputs=py_in, python_outputs=py_out,
                            write_files=team.write_files(name, args.data, args.report),
                            expected_tables=team.expected_tables(name, args.data, args.report), tables=team.TABLES,
                            write_check=self.writer_check() if name == "writer" else None,
                            tables_done=tables_done(spec))
        if not tag:   # a table, diff or report from an earlier run never counts in this one
            stale = py_out + ([teamtools.CHECK_DIFF, CHECK_REPORT] if name == "checker" else [])
            for rel in stale:
                if os.path.isfile(os.path.join(args.root, rel)):
                    os.remove(os.path.join(args.root, rel))
        extra = args.system_file if name == "writer" else []
        system = team.build_system(name, args.data, args.report, extra)
        path = os.path.join(args.root, "project", "sessions", f"{args.run}-{name}{tag}.json")
        rec = Recorder(SimpleNamespace(transcript=path, task=task, yes=args.yes,
                                       system_file=[os.path.relpath(p, args.root) for p in extra],
                                       max_steps=steps, max_tokens=MAX_TOKENS), spec["tools"])
        rec.transcript.update(agent=name, run=args.run, data=args.data, read_folders=read, write_folders=write)
        shell_tools.configure(ask=(lambda command: True) if args.yes else rec.ask_user)
        for event in handoffs:   # in the receiver's transcript, and in the sender's (when it ran in this run)
            rec.on_event({**event, "step": 0})
            if event["from"] in self.transcripts:
                self.record_in(self.transcripts[event["from"]], {**event, "step": None})
            self.handoffs.append(event)

        def complete(messages, tools=None, response_schema=None):
            for attempt in (1, 2):
                if self.calls >= args.max_calls:
                    raise BudgetSpent()
                self.pace()
                self.calls += 1
                try:
                    return with_deadline(rec.complete, args.call_timeout, messages, tools=tools,
                                         response_schema=response_schema, max_tokens=MAX_TOKENS)
                except client.ProviderError as e:
                    if e.status == 429 and DAILY_LIMIT.search(str(e)):
                        self.stopped = "the provider's daily request limit is used up"
                        raise
                    if attempt == 2 or e.status not in RETRY_STATUS:
                        raise
                    wait = RATE_WAIT if e.status == 429 else RETRY_WAIT
                    print(f"[team] {name}: {e}; trying again in {wait} s", file=sys.stderr)
                    _sleep(wait)
                finally:
                    self.last_call = _now()

        print(f"\n[team] ===== {name}{tag}: up to {steps} step(s); transcript {os.path.relpath(path, args.root)}",
              file=sys.stderr)
        rec.save()
        try:
            tools = teamtools.get(spec["tools"]) + [submit_tool(name, rec.transcript["events"])]
            result = loop.run(task, complete, tools, system=system, max_steps=steps, on_event=rec.on_event,
                              stop_on_error=True, refuse_repeats=True, last_step_submit=True)
        except BudgetSpent:
            result = rec.partial("budget")
        except client.ProviderError as e:
            print(f"[error] {e}", file=sys.stderr)
            result = rec.partial("error")
        if result["stop"] == "step_cap" and result["steps"] < spec["max_steps"]:
            result = {**result, "stop": "budget"}   # its steps were cut to what the run had left
        if result["answer"] is not None:   # the submitted object, which passed the schema and grounding checks
            result = {**result, "answer": json.loads(result["answer"])}
        rec.transcript.update(answer=result["answer"], stop=result["stop"], steps=result["steps"],
                              usage=result.get("usage", rec.transcript["usage"]),
                              messages=result.get("messages", rec.transcript["messages"]))
        rec.save()
        print(f"[team] {name}{tag}: {result['stop']} after {result['steps']} step(s); "
              f"run total {self.calls}/{args.max_calls} model calls", file=sys.stderr)
        self.agents.append({"agent": name + tag, "transcript": os.path.relpath(path, args.root),
                            "stop": result["stop"], "steps": result["steps"], "answer": result["answer"]})
        self.transcripts[name] = path
        self.runs_of.setdefault(name, []).append(path)
        if result["answer"] is not None:
            self.answers[name] = result["answer"]
        if name == "loader":
            self.loader = self.loader_facts(rec.transcript["events"], os.path.relpath(path, args.root))
        return result["answer"]

    def pace(self):
        """Wait until PACE seconds have passed since the last model call ended."""
        if self.last_call is not None:
            gap = PACE - (_now() - self.last_call)
            if gap > 0:
                _sleep(gap)

    # facts.json ---------------------------------------------------------------
    def written_by(self, agent, path, tool):
        """{agent, transcript, step, tool_call_id} of the last successful call of tool that wrote path, searched
        in the agent's transcripts of this run (newest first), then in the run it was resumed from; or None."""
        paths = [os.path.join(self.args.root, p) for p in reversed(self.runs_of.get(agent, []))]
        if agent in self.resumed and self.resumed[agent].get("transcript"):
            paths.append(os.path.join(self.args.root, self.resumed[agent]["transcript"]))
        for full in paths:
            if not os.path.isfile(full):
                continue
            with open(full, encoding="utf-8") as f:
                events = json.load(f).get("events", [])
            for e in reversed(events):
                if e.get("type") != "tool_call" or e.get("name") != tool or not e.get("ok"):
                    continue
                try:
                    result = json.loads(e["result"])
                except (ValueError, TypeError):
                    continue
                if path in (result.get("files_written") or []) or result.get("output") == path:
                    return {"agent": agent, "transcript": os.path.relpath(full, self.args.root),
                            "step": e.get("step"), "tool_call_id": e["id"]}
        return None

    def fact(self, rel, agent, tool, check):
        """One table's or the patch list's entry: file, sha256, rows, the call that wrote it, its check."""
        full = os.path.join(self.args.root, rel)
        entry = {"file": rel, "exists": os.path.isfile(full)}
        if entry["exists"]:
            with open(full, encoding="utf-8", newline="") as f:
                rows = list(csv.reader(f))
            entry.update(sha256=sha256_of(full), bytes=os.path.getsize(full), rows=rows)
        entry.update(written_by=self.written_by(agent, rel, tool), check=check)
        return entry

    def build_facts(self):
        """project/outputs/facts.json: for each table and the patch list, its file, sha256 and rows, the
        transcript, step and tool_call_id of the call that wrote it, and the check verdict; with the data the
        Loader verified and the run's verdict. Written by code after a results run; the Writer's write_file
        refuses a number, CVE ID or hash that is not in it or in the Writer's input files."""
        check = self.check or {}
        rounds = check.get("rounds") or []
        differs = set(rounds[-1]["disagree_tables"]) if rounds else set()
        patch_check = rounds[-1]["verify_patch_list"]["verdict"] if rounds else "not checked"
        tables = {}
        for name in team.TABLES:
            verdict = ("disagree" if name in differs else "agree") if rounds else "not checked"
            tables[name] = self.fact(f"{teamtools.OUTPUTS}/{name}", "analyst", "run_python", verdict)
        facts_ = {"run": self.args.run, "written_by": "agent/run_team.py (code, after the run)",
                  "manifest": f"project/outputs/{self.args.run}-manifest.json",
                  "verdict": check.get("verdict", "not checked"), "check": self.check,
                  "data": self.loader, "tables": tables,
                  "patch_list": self.fact(f"{teamtools.OUTPUTS}/patch-list.csv", "prioritizer", "build_patch_list",
                                          patch_check)}
        out = os.path.join(self.args.root, FACTS)
        with open(out, "w", encoding="utf-8") as f:
            json.dump(facts_, f, indent=2, ensure_ascii=False)
        return FACTS

    def writer_check(self):
        """The Writer's write_file check: every number of two or more digits, decimal, CVE ID and hash of the
        report must be in facts.json, the request or a --system-file input. Returns fn(content) -> problem."""
        args = self.args
        sources, texts = [], []
        for full in [os.path.join(args.root, FACTS), args.request] + list(args.system_file):
            if os.path.isfile(full):
                with open(full, encoding="utf-8", errors="replace") as f:
                    texts.append(f.read())
                sources.append(os.path.relpath(full, args.root))
        seen = facts("\n".join(texts), results=True)
        no_facts = FACTS not in sources

        def check(content):
            missing = []
            for kind, value in sorted(facts(content)):
                if (kind, value) not in seen and value not in missing:
                    missing.append(value)
            if not missing:
                return ""
            shown = ", ".join(missing[:30]) + (f" and {len(missing) - 30} more" if len(missing) > 30 else "")
            why = (f"refused: the report holds {len(missing)} value(s) that are in none of {', '.join(sources)}: "
                   f"{shown}. Take every number, CVE ID and hash from these files (read {FACTS}), or leave it out.")
            if no_facts:
                why += f" {FACTS} does not exist: run the results run first."
            return why
        return check

    # resume ---------------------------------------------------------------
    def files_of(self, name):
        """[{path, sha256, bytes}] of the files an agent produced or hands on, as they are now."""
        files = []
        for pattern in team.produced(name, self.args.data, self.args.report):
            for full in sorted(glob.glob(os.path.join(self.args.root, pattern))):
                if os.path.isfile(full):
                    files.append({"path": os.path.relpath(full, self.args.root), "sha256": sha256_of(full),
                                  "bytes": os.path.getsize(full)})
        return files

    def last_manifest(self):
        """(path, manifest) of the newest run manifest in project/outputs, or None."""
        found = glob.glob(os.path.join(self.args.root, "project", "outputs", "*-manifest.json"))
        if not found:
            return None
        path = max(found, key=lambda p: (os.path.getmtime(p), p))
        with open(path, encoding="utf-8") as f:
            return path, json.load(f)

    def resume(self):
        """For every agent this run starts from but does not run (a hand-off sender, or an agent whose files
        the Checker's tools read): take its answer from the last manifest, after checking that its files are
        still the ones that manifest recorded, by sha256. Returns why the run cannot start, or ""."""
        args = self.args
        wanted = list(dict.fromkeys(dep for name in args.agents for dep in team.needs(name)
                                    if dep not in args.agents))
        if not wanted:
            return ""
        last = self.last_manifest()
        if last is None:
            return (f"--agents {','.join(args.agents)} starts from the work of the {', '.join(wanted)}, and "
                    f"project/outputs has no run manifest; run them too")
        path, manifest = last
        rel = os.path.relpath(path, args.root)
        for dep in wanted:
            entry = (manifest.get("outputs") or {}).get(dep)
            if not entry or entry.get("answer") is None:
                return f"{rel}, the last manifest, has no answer of the {dep}; add it to --agents"
            recorded = {f["path"]: f for f in entry["files"]}
            now = {f["path"]: f for f in self.files_of(dep)}
            for p in sorted(set(recorded) | set(now)):
                if p not in now:
                    return f"{p} ({dep}) is in {rel} but does not exist now; add the {dep} to --agents"
                if p not in recorded:
                    return f"{p} ({dep}) is not in {rel}; add the {dep} to --agents"
                if now[p]["sha256"] != recorded[p]["sha256"]:
                    return (f"{p} ({dep}) changed since {rel}: sha256 {now[p]['sha256']}, the manifest has "
                            f"{recorded[p]['sha256']}; add the {dep} to --agents")
            self.answers[dep] = entry["answer"]
            self.resumed[dep] = {**entry, "manifest": entry.get("manifest") or rel}
            print(f"[team] {dep}: resumed from {rel}; {len(now)} file(s) match their sha256", file=sys.stderr)
        if "loader" in wanted:
            self.loader = manifest.get("loader")
        return ""

    def outputs(self):
        """For the manifest: each agent with an answer, its transcript and the sha256 of its files now."""
        out = {}
        for name, answer in self.answers.items():
            if name in self.resumed:
                out[name] = self.resumed[name]
            else:
                out[name] = {"answer": answer, "transcript": os.path.relpath(self.transcripts[name], self.args.root),
                             "files": self.files_of(name)}
        return out

    @staticmethod
    def loader_facts(events, transcript):
        """What verify_data and load_and_join returned, taken from the events by the runner, with the
        transcript, step and tool_call_id that show it. None when neither tool succeeded."""
        found = {}
        for e in events:
            if e.get("type") == "tool_call" and e.get("ok") and e.get("name") in ("verify_data", "load_and_join"):
                try:
                    found[e["name"]] = {"transcript": transcript, "step": e["step"], "tool_call_id": e["id"],
                                        "result": json.loads(e["result"])}
                except ValueError:
                    continue
        return found or None

    # hand-offs -----------------------------------------------------------
    def handoffs_for(self, name):
        """The handoff events an agent receives, and why it cannot start ("" when it can): a sender with no
        answer, or a hand-off file that does not exist."""
        events, missing = [], []
        for sender, patterns in team.handoffs(name, self.args.data, self.args.report):
            if sender not in self.answers:
                missing.append(f"the {sender} has no answer")
                continue
            files = []
            for pattern in patterns:
                found = sorted(glob.glob(os.path.join(self.args.root, pattern)))
                if not found:
                    missing.append(f"{pattern} does not exist")
                for full in found:
                    files.append({"path": os.path.relpath(full, self.args.root), "sha256": sha256_of(full),
                                  "bytes": os.path.getsize(full)})
            event = {"type": "handoff", "from": sender, "to": name, "files": files, "answer": self.answers[sender]}
            if sender in self.resumed:     # the sender ran in an earlier run
                event["resumed_from"] = {k: self.resumed[sender].get(k) for k in ("manifest", "transcript")}
            events.append(event)
        return events, "; ".join(missing)

    @staticmethod
    def record_in(path, event):
        """Add an event to a saved transcript (the sender's, after it finished)."""
        with open(path, encoding="utf-8") as f:
            transcript = json.load(f)
        transcript["events"].append(event)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(transcript, f, indent=2, ensure_ascii=False)

    # the verdict, by code ----------------------------------------------------
    def check_results(self):
        """The Checker's last successful compare_tables and verify_patch_list after its last run_python that
        ran, from its saved transcript, whether or not it submitted (and the runner's own later call)."""
        path = self.transcripts.get("checker")
        if not path:
            return {}
        with open(path, encoding="utf-8") as f:
            events = json.load(f)["events"]
        runs = [i for i, e in enumerate(events) if e.get("type") == "tool_call" and e.get("name") == "run_python"
                and e.get("ok") and not e.get("skipped") and "repeat_of" not in e]
        found = {}
        for e in events[runs[-1] + 1:] if runs else events:
            if e.get("type") == "tool_call" and e.get("ok") and e.get("name") in ("compare_tables", "verify_patch_list"):
                found[e["name"]] = {"transcript": os.path.relpath(path, self.args.root), "step": e.get("step"),
                                    "tool_call_id": e["id"], "by": e.get("by", "checker"),
                                    "result": json.loads(e["result"])}
        return found

    def full_diff(self):
        with open(os.path.join(self.args.root, teamtools.CHECK_DIFF), encoding="utf-8") as f:
            return json.load(f)

    def verdict(self):
        """Read the Checker's tool results, run the redo round when tables differ, write check-report.md."""
        rounds = []
        found = self.check_results()     # also when the Checker stopped before or at its submit
        if set(found) == {"compare_tables", "verify_patch_list"}:
            rounds.append({"round": 1, **found, "diff": self.full_diff()})
            fixable = [d for d in rounds[0]["diff"]["disagree"]] + \
                      [m for m in rounds[0]["diff"]["missing"] if m["analyst"] == "missing"]
            if rounds[0]["compare_tables"]["result"]["verdict"] == "disagree" and fixable and self.can_redo():
                self.agent("analyst", tag="-r2", extra=self.redo_note(rounds[0]["diff"]))
                teamtools.configure(root=self.args.root, tables=team.TABLES)
                result = teamtools.compare()
                event = {"type": "tool_call", "by": "runner", "step": None, "id": "runner-compare_tables-2",
                         "name": "compare_tables", "arguments": {}, "ok": True, "denied": False,
                         "result": json.dumps(result, ensure_ascii=False)}
                self.record_in(self.transcripts["checker"], event)
                rounds.append({"round": 2, "compare_tables": self.check_results()["compare_tables"],
                               "verify_patch_list": found["verify_patch_list"], "diff": self.full_diff()})
            last = rounds[-1]
            agree = (last["compare_tables"]["result"]["verdict"] == "agree"
                     and last["verify_patch_list"]["result"]["verdict"] == "agree")
            verdict = "agree" if agree else "disagree"
        else:
            verdict = "not checked"
        self.write_report(verdict, rounds)
        return {"verdict": verdict, "report": CHECK_REPORT,
                "rounds": [{"round": r["round"],
                            **{k: {**{x: r[k][x] for x in ("transcript", "step", "tool_call_id", "by")},
                                   "verdict": r[k]["result"]["verdict"]}
                               for k in ("compare_tables", "verify_patch_list")},
                            "differences": r["diff"]["differences"], "disagree_tables": r["diff"]["disagree_tables"]}
                           for r in rounds]}

    def can_redo(self):
        """The Analyst gets a redo when it answered (in this run, or resumed), or when it ran in this run and
        stopped without an answer (at its cap) but left at least one of its tables."""
        if "analyst" in self.answers:
            return True
        return "analyst" in self.runs_of and any(
            os.path.isfile(os.path.join(self.args.root, teamtools.OUTPUTS, t)) for t in team.TABLES)

    @staticmethod
    def redo_note(diff):
        """The Analyst's redo task: each differing cell with its own value only, never the Checker's."""
        lines = []
        for m in diff["missing"]:
            if m["analyst"] == "missing":
                lines.append(f"- {m['table']}: your table is missing")
        for d in diff["disagree"][:REDO_CELLS]:
            where = f"- {d['table']}, row {d['row']}" + (" (the header)" if d["row"] == 0 else
                                                          f" (first cell {json.dumps(d['first_cell'])})"
                                                          if d["first_cell"] is not None else "")
            own = ("your table has no such row or cell" if d["analyst"] is None
                   else f"your value {json.dumps(d['analyst'])}")
            lines.append(f"{where}, column {d['column']}: {own}")
        if len(diff["disagree"]) > REDO_CELLS:
            lines.append(f"- and {len(diff['disagree']) - REDO_CELLS} more cells")
        return ("# The comparison found differences\n\nYour tables were compared cell by cell with tables "
                "computed independently from the raw files. These cells of yours differ; you are not shown the "
                "other values. Check each against the definitions of the request above and fix your program. If "
                "a value of yours follows the definitions, keep it and say why in your notes. Row 0 is the header "
                "line; row 1 is the first data row.\n\n" + "\n".join(lines))

    def write_report(self, verdict, rounds):
        """project/outputs/check-report.md, from the tool results only."""
        lines = ["# Check report", "",
                 f"Run {self.args.run}. Written by the runner (agent/run_team.py) from the results of "
                 "compare_tables and verify_patch_list; the verdict is decided by code, not by a model.", "",
                 f"Verdict: **{verdict}**", ""]
        checker = [a for a in self.agents if a["agent"] == "checker"]
        if rounds and checker and checker[-1]["stop"] != "answer":
            lines += [f"The Checker stopped with {checker[-1]['stop']} before an accepted submit; its "
                      "compare_tables and verify_patch_list ran after its last run_python, so the verdict "
                      "comes from them.", ""]
        if not rounds:
            lines.append("The Checker did not finish with compare_tables and verify_patch_list, so nothing was "
                         "compared.")
        for r in rounds:
            c, v, diff = r["compare_tables"], r["verify_patch_list"], r["diff"]
            title = "Round 1" if r["round"] == 1 else f"Round {r['round']} (after the Analyst's redo)"
            lines += [f"## {title}", "",
                      f"compare_tables (called by the {c['by']}; {c['transcript']}, step {c['step']}, tool_call_id "
                      f"{c['tool_call_id']}): {len(diff['agree'])} of {diff['tables']} tables agree; "
                      f"{diff['differences']} differing cells.", ""]
            for m in diff["missing"]:
                lines.append(f"- {m['table']}: the Analyst's table is {m['analyst']}, the Checker's is {m['checker']}")
            if diff["disagree"]:
                lines += ["", "| table | row | first cell | column | analyst | checker |", "|---|---|---|---|---|---|"]
                for d in diff["disagree"][:REPORT_CELLS]:
                    lines.append(f"| {d['table']} | {d['row']} | {d['first_cell']} | {d['column']} | "
                                 f"{d['analyst']} | {d['checker']} |")
                if len(diff["disagree"]) > REPORT_CELLS:
                    lines.append(f"\n... and {len(diff['disagree']) - REPORT_CELLS} more cells in "
                                 f"{teamtools.CHECK_DIFF}.")
            res = v["result"]
            lines += ["", f"verify_patch_list ({v['transcript']}, step {v['step']}, tool_call_id {v['tool_call_id']}): "
                          f"{res['verdict']}; {res['rows_listed']} rows listed, {res['rows_expected']} expected, "
                          f"{res['missing']} missing, {res['extra']} extra, {res['order_errors']} order errors."]
            lines += [f"- {p}" for p in res["problems"]] + [""]
        if verdict == "disagree":
            last = rounds[-1]["diff"]
            lines += ["## Still differs", ""] + [f"- {t}" for t in last["disagree_tables"]]
            if rounds[-1]["verify_patch_list"]["result"]["verdict"] != "agree":
                lines.append("- the patch list (verify_patch_list)")
        out = os.path.join(self.args.root, CHECK_REPORT)
        os.makedirs(os.path.dirname(out), exist_ok=True)
        with open(out, "w", encoding="utf-8") as f:
            f.write("\n".join(lines).rstrip() + "\n")

    # the task each agent receives --------------------------------------
    def task(self, name, handoffs=(), extra=""):
        spec = team.AGENTS[name]
        parts = [self.request.strip(), f"# Your part ({name})\n\n"
                 + spec["part"].format(data=self.args.data, report=self.args.report or "")]
        for h in handoffs:
            files = "\n".join(f"- {f['path']} ({f['bytes']:,} bytes, sha256 {f['sha256']})" for f in h["files"])
            parts.append(f"# Hand-off from the {h['from']}\n\nFiles:\n{files}\n\nIts answer:\n\n```json\n"
                         f"{json.dumps(h['answer'], indent=2, ensure_ascii=False)}\n```")
        files = self.attached(spec.get("attach", []))
        if files:
            parts.append("# Files handed to you\n\nThese files are copied here, so you do not need to read them "
                         "again; the task message stays in view for the whole run.\n\n" + files)
        if extra:
            parts.append(extra)
        return "\n\n".join(parts)

    def attached(self, items):
        """The text of the hand-off files an agent gets in its task: "path", or "path:header" for the
        first line only. The loop keeps only the 3 newest tool results in view, so a file the agent
        needs all the time belongs in the task, which stays in view."""
        blocks = []
        for item in items:
            path, _, mode = item.partition(":")
            full = os.path.join(self.args.root, path)
            if not os.path.isfile(full):
                blocks.append(f"## {path}\n\n(this file does not exist)")
                continue
            with open(full, encoding="utf-8", errors="replace") as f:
                text = f.readline().rstrip("\n") if mode == "header" else f.read().strip()
            if len(text) > ATTACH_CHARS:
                text = text[:ATTACH_CHARS] + f"\n[... cut at {ATTACH_CHARS} characters ...]"
            label = " (its header line)" if mode == "header" else ""
            blocks.append(f"## {path}{label}\n\n```\n{text}\n```")
        return "\n\n".join(blocks)

    # the whole run ------------------------------------------------------
    def go(self):
        args = self.args
        with open(args.request, encoding="utf-8") as f:
            self.request = f.read()
        why = self.resume()
        if why:
            print(f"[team] not started: {why}", file=sys.stderr)
            return None
        for name in args.agents:  # an agent after the budget is spent is recorded as not started
            self.agent(name)
        if "checker" in args.agents:
            self.check = self.verdict()
        built = None
        if any(name in team.ORDER for name in args.agents):    # a results run, not the Writer's
            built = self.build_facts()
        manifest = {"run": args.run, "request": os.path.relpath(args.request, args.root), "data": args.data,
                    "report": args.report,
                    "system_files": [os.path.relpath(p, args.root) for p in args.system_file], "max_calls": args.max_calls, "model_calls": self.calls,
                    "yes_flag": args.yes, "agents": self.agents, "loader": self.loader,
                    "handoffs": self.handoffs, "check": self.check,
                    "resumed": {k: v["manifest"] for k, v in self.resumed.items()}, "outputs": self.outputs(),
                    "facts": built}
        out = os.path.join(args.root, "project", "outputs", f"{args.run}-manifest.json")
        os.makedirs(os.path.dirname(out), exist_ok=True)
        with open(out, "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2, ensure_ascii=False)
        print(f"\n[team] run {args.run}: {self.calls} model call(s); manifest {os.path.relpath(out, args.root)}",
              file=sys.stderr)
        for a in self.agents:
            print(f"[team]   {a['agent']}: {a['stop']}, {a['steps']} step(s), {a['transcript']}", file=sys.stderr)
        return manifest


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python3 -m agent.run_team", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--run", metavar="NAME", help="the run's name: transcripts are project/sessions/<NAME>-<agent>.json")
    ap.add_argument("--request", metavar="FILE", help="the request file every agent receives")
    ap.add_argument("--agents", default=",".join(team.ORDER), metavar="NAMES",
                    help=f"comma-separated agents, in order (default {','.join(team.ORDER)}); an agent this run "
                         "starts from but does not run is taken from the last manifest in project/outputs, after "
                         "its files are checked against that manifest's sha256")
    ap.add_argument("--data", default="project/data", metavar="DIR",
                    help="the data folder of the run, under project/data (default project/data)")
    ap.add_argument("--report", metavar="FILE", help="the report the Writer writes, such as project/milestone/README.md")
    ap.add_argument("--system-file", action="append", default=[], metavar="PATH",
                    help="an input file added to the Writer's system prompt; repeatable")
    ap.add_argument("--max-calls", type=int, default=MAX_CALLS, metavar="N",
                    help=f"at most N model calls for the whole run, retries included (default {MAX_CALLS})")
    ap.add_argument("--call-timeout", type=float, default=180, metavar="SECONDS",
                    help="give up on one model call after this long and try once more (default 180)")
    ap.add_argument("--yes", action="store_true", help="answer y at every gate; the transcripts record yes_flag")
    ap.add_argument("--root", default=".", metavar="DIR", help="the repository root (default: current folder)")
    ap.add_argument("--describe", metavar="FILE", help="write the team's description to FILE and stop")
    args = ap.parse_args(argv)

    args.root = os.path.realpath(args.root)
    if args.describe:
        with open(os.path.join(args.root, args.describe), "w", encoding="utf-8") as f:
            f.write(team.describe())
        print(f"[team] description written to {args.describe}", file=sys.stderr)
        return 0
    if not args.run or not args.request:
        ap.error("--run and --request are required")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", args.run):
        ap.error("--run: use letters, digits, - _ and . only")
    args.agents = [a for a in args.agents.split(",") if a]
    unknown = [a for a in args.agents if a not in team.AGENTS]
    if unknown:
        ap.error(f"unknown agent(s): {', '.join(unknown)}; known: {', '.join(team.AGENTS)}")
    data = os.path.realpath(os.path.join(args.root, args.data))
    if not (data == os.path.join(args.root, "project", "data") or data.startswith(os.path.join(args.root, "project", "data") + os.sep)):
        ap.error("--data must be project/data or a folder inside it")
    if "writer" in args.agents:
        report = os.path.realpath(os.path.join(args.root, args.report or ""))
        if not args.report or not report.startswith(os.path.join(args.root, "project") + os.sep) \
                or os.path.basename(report) != "README.md":
            ap.error("the Writer needs --report project/<folder>/README.md")
    for path in [args.request] + args.system_file:
        if not os.path.isfile(os.path.join(args.root, path)):
            ap.error(f"{path}: no such file")
    args.request = os.path.join(args.root, args.request)
    args.system_file = [os.path.join(args.root, p) for p in args.system_file]
    os.environ.pop("AGENT_MEMORY", None)  # every agent starts with no memory of other sessions
    if args.yes:
        print("[gate] --yes: every tool runs without asking", file=sys.stderr)
    manifest = Run(args).go()
    if manifest is None:      # a resume whose files do not match: nothing ran
        return 2
    return 0 if all(a["stop"] == "answer" for a in manifest["agents"]) else 1


if __name__ == "__main__":
    sys.exit(main())
