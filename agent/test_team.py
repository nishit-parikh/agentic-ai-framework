"""Offline tests of the team: no provider, no model calls, no real data.

    python3 -m unittest agent.test_team -v

Every test builds a small repository in a temporary folder with made-up KEV,
EPSS and products files, and drives the agents with agent.fake.FakeModel.
"""
import csv
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import tempfile
import unittest
from unittest import mock

from . import client, kevlib, loop, rules, run_team, team, teamtools
from . import tools as shell_tools
from .fake import FakeModel

KEV_HEADER = ["cveID", "vendorProject", "product", "vulnerabilityName", "dateAdded", "shortDescription",
              "requiredAction", "dueDate", "knownRansomwareCampaignUse", "forensicTriage", "notes", "cwes"]
KEV_ROWS = [  # made-up entries
    ["CVE-2024-0001", "Microsoft", "Exchange Server", "v1", "2024-01-10", "d", "a", "2024-01-31", "Known", "", "", "CWE-79"],
    ["CVE-2024-0002", "Microsoft", "Exchange Server", "v2", "2024-02-10", "d", "a", "2024-03-02", "Unknown", "", "", "CWE-20"],
    ["CVE-2023-9999", "Fortinet", "FortiOS", "v3", "2023-05-01", "d", "a", "2023-05-22", "Known", "", "", "CWE-787"],
    ["CVE-2022-1234", "Acme", "Widget", "v4", "2022-01-01", "d", "a", "2022-01-22", "Known", "", "", "CWE-79"],
    ["CVE-2021-0005", "Microsoft", "Windows", "v5", "2021-06-01", "d", "a", "2021-06-22", "Unknown", "", "", ""],
    ["CVE-2024-9000", "Microsoft", "Exchange Server", "v6", "2024-01-10", "d", "a", "2024-01-31", "Known", "", "", ""],
    ["CVE-2024-10000", "Microsoft", "Exchange Server", "v7", "2024-01-10", "d", "a", "2024-01-31", "Known", "", "", ""],
]
EPSS = [("CVE-2024-0001", "0.5", "0.9"), ("CVE-2024-0002", "0.9", "0.99"), ("CVE-2023-9999", "0.7", "0.95"),
        ("CVE-2022-1234", "0.1", "0.5"), ("CVE-2024-9000", "0.5", "0.9"), ("CVE-2024-10000", "0.5", "0.9"),
        ("CVE-1999-0001", "0.01", "0.1")]
PRODUCTS = [["item", "role_in_company", "vendorProject", "product"],
            ["1", "Mail server", "Microsoft", "Exchange Server"], ["2", "Firewall", "Fortinet", "FortiOS"],
            ["3", "Desktops", " Microsoft ", " Windows "], ["4", "Router", "Cisco", "IOS"]]
EXPECTED = ["CVE-2023-9999", "CVE-2024-0001", "CVE-2024-9000", "CVE-2024-10000", "CVE-2024-0002", "CVE-2021-0005"]


def write_readme(folder):
    """README.md with the size and SHA-256 table of the data files directly in folder."""
    rows = ["# data", "", "| file | what | bytes | sha256 |", "|---|---|---|---|"]
    for name in sorted(os.listdir(folder)):
        full = os.path.join(folder, name)
        if os.path.isfile(full) and name != "README.md":
            with open(full, "rb") as f:
                digest = hashlib.sha256(f.read()).hexdigest()
            rows.append(f"| `{name}` | made-up data | {os.path.getsize(full):,} | `{digest}` |")
    with open(os.path.join(folder, "README.md"), "w") as f:
        f.write("\n".join(rows) + "\n")


def make_data(folder, kev_rows=KEV_ROWS, released="2026-11-20T17:48:39.1516Z"):
    """The three data files and their README.md."""
    os.makedirs(folder, exist_ok=True)
    with open(os.path.join(folder, "known_exploited_vulnerabilities.csv"), "w", newline="") as f:
        csv.writer(f).writerows([KEV_HEADER] + kev_rows)
    with open(os.path.join(folder, "known_exploited_vulnerabilities.json"), "w") as f:
        json.dump({"catalogVersion": "2026.11.20", "dateReleased": released,
                   "count": len(kev_rows), "vulnerabilities": [{} for _ in kev_rows]}, f)
    with gzip.open(os.path.join(folder, "epss_scores-2026-11-20.csv.gz"), "wt", newline="") as f:
        f.write("#model_version:v2026.06.15,score_date:2026-11-20T12:03:05Z\ncve,epss,percentile\n")
        for row in EPSS:
            f.write(",".join(row) + "\n")
    write_readme(folder)


def make_repo(root):
    for d in ("agent", "project/data", "project/requests", "project/outputs", "project/sessions"):
        os.makedirs(os.path.join(root, d), exist_ok=True)
    make_data(os.path.join(root, "project/data"))
    with open(os.path.join(root, "project/requests/products.csv"), "w", newline="") as f:
        csv.writer(f).writerows(PRODUCTS)
    with open(os.path.join(root, "project/requests/request.md"), "w") as f:
        f.write("# Request\n\nQ1: count the KEV entries.\n")
    with open(os.path.join(root, "project/requests/inputs.md"), "w") as f:
        f.write("# Inputs\n\nMy choices.\n")
    with open(os.path.join(root, "secret.txt"), "w") as f:
        f.write("AGENT_API_KEY=not-a-real-key\n")


def call(name, **arguments):
    return {"tool_calls": [{"name": name, "arguments": arguments}]}


def calls(*replies):
    """One reply with several tool calls, such as calls(call("verify_data"), call("load_and_join"))."""
    return {"tool_calls": [c for r in replies for c in r["tool_calls"]]}


class RoutedFake:
    """One FakeModel per agent, chosen by the first line of the system prompt."""

    def __init__(self, scripts):
        self.fakes = {name: FakeModel(script) for name, script in scripts.items()}
        self.seen = []   # (agent, the names of the tools offered, max_tokens) of every call

    def __call__(self, messages, tools=None, response_schema=None, max_tokens=None):
        first = messages[0]["content"]
        for name, fake in self.fakes.items():
            if first.startswith(f"You are the {name.capitalize()}"):
                self.seen.append((name, [t["name"] for t in tools or []], max_tokens))
                return fake(messages, tools, response_schema)
        raise AssertionError("no script for this agent: " + first[:60])


class TeamTest(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="team-test-")
        make_repo(self.root)
        self.cwd = os.getcwd()
        shell_tools.configure(ask=lambda command: True)
        teamtools.configure(root=self.root, read_dirs=["project/data", "project/outputs", "project/requests"],
                            write_dirs=["project/outputs"], data_dir="project/data",
                            python_inputs=[], python_outputs=[], write_files=[], write_check=None)
        self.waits = []          # the runner's waits (pacing, retries), recorded instead of slept
        patcher = mock.patch.object(run_team, "_sleep", self.waits.append)
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self):
        os.chdir(self.cwd)
        shutil.rmtree(self.root, ignore_errors=True)

    def read_csv(self, rel):
        with open(os.path.join(self.root, rel), newline="") as f:
            return list(csv.DictReader(f))

    # fixed rules --------------------------------------------------------
    def test_rules_order(self):
        kev = [dict(zip(KEV_HEADER, r)) for r in KEV_ROWS]
        scores = {c: (e, p) for c, e, p in EPSS}
        for r in kev:
            r["epss"], r["percentile"] = scores.get(r["cveID"], ("", ""))
        rows = rules.patch_list(kev, [dict(zip(PRODUCTS[0], p)) for p in PRODUCTS[1:]])
        self.assertEqual([r["cveID"] for r in rows], EXPECTED)
        self.assertEqual([r["rank"] for r in rows], [str(i) for i in range(1, 7)])
        self.assertIn("EPSS 0.7", rows[0]["reason"])
        self.assertIn("no EPSS score", rows[5]["reason"])

    def test_load_and_join(self):
        self.assertTrue(teamtools.verify_data()["verified"])
        summary = teamtools.load_and_join()
        self.assertEqual(summary["kev_rows"], 7)
        self.assertEqual(summary["kev_without_epss"], 1)
        self.assertEqual(summary["kev_without_epss_first"], ["CVE-2021-0005"])
        self.assertEqual(summary["epss_score_date"], "2026-11-20T12:03:05Z")
        self.assertEqual(summary["epss_rows"], 7)
        self.assertTrue(summary["json_count_equals_csv_rows"])
        joined = self.read_csv("project/outputs/kev_epss.csv")
        self.assertEqual(joined[0]["epss"], "0.5")
        self.assertEqual(list(joined[0])[-2:], ["epss", "percentile"])

    # verify_data and the flag ------------------------------------------------
    def data(self, rel="project/data"):
        return os.path.join(self.root, rel)

    def problems(self, result):
        return {f["name"]: f.get("problem") for f in result["files"] if not f["ok"]}

    def test_verify_data_passes(self):
        result = teamtools.verify_data()
        self.assertTrue(result["verified"], result)
        self.assertEqual([f["name"] for f in result["files"]],
                         ["epss_scores-2026-11-20.csv.gz", "known_exploited_vulnerabilities.csv",
                          "known_exploited_vulnerabilities.json"])
        kev = result["files"][1]
        self.assertEqual((kev["bytes"], kev["sha256"]), (kev["expected_bytes"], kev["expected_sha256"]))
        self.assertLess(len(json.dumps(result)), 3000)

    def test_readme_row_format(self):
        digest = "b530a56f" + "0" * 56
        with open(os.path.join(self.data(), "README.md"), "w") as f:
            f.write("| File | Rows | Bytes | SHA-256 |\n|---|---:|---:|---|\n"
                    f"| `known_exploited_vulnerabilities.csv` | 1,484 | 1,122,340 | `{digest}` |\n"
                    f"| `fixture/known_exploited_vulnerabilities.csv` | 100 | 2,000 | `{digest}` |\n")
        table, twice = teamtools._readme_table(os.path.join(self.data(), "README.md"))
        self.assertEqual(table, {"known_exploited_vulnerabilities.csv": (1122340, digest)})   # the subfolder row is ignored
        self.assertEqual(twice, [])

    def test_verify_data_changed_byte(self):
        path = os.path.join(self.data(), "known_exploited_vulnerabilities.csv")
        with open(path, "rb") as f:
            raw = bytearray(f.read())
        raw[-2] = ord("9") if raw[-2] != ord("9") else ord("8")      # same size, one byte different
        with open(path, "wb") as f:
            f.write(raw)
        result = teamtools.verify_data()
        self.assertFalse(result["verified"])
        self.assertEqual(self.problems(result), {"known_exploited_vulnerabilities.csv": "sha256 differs"})
        with self.assertRaisesRegex(teamtools.ToolError, "verify_data has not passed in this run"):
            teamtools.load_and_join()
        self.assertFalse(os.path.exists(os.path.join(self.root, "project/outputs/kev_epss.csv")))

    def test_verify_data_unlisted_and_missing_files(self):
        with open(os.path.join(self.data(), "extra.csv"), "w") as f:
            f.write("cveID\nCVE-2024-0001\n")
        with open(os.path.join(self.data(), "notes.txt"), "w") as f:      # not a data file: ignored
            f.write("hello\n")
        result = teamtools.verify_data()
        self.assertFalse(result["verified"])
        self.assertEqual(self.problems(result), {"extra.csv": "not listed in README.md"})
        os.remove(os.path.join(self.data(), "extra.csv"))
        os.remove(os.path.join(self.data(), "known_exploited_vulnerabilities.json"))   # listed, but gone
        result = teamtools.verify_data()
        self.assertFalse(result["verified"])
        self.assertEqual(self.problems(result), {"known_exploited_vulnerabilities.json": "missing"})

    def test_load_and_join_needs_the_json(self):
        os.remove(os.path.join(self.data(), "known_exploited_vulnerabilities.json"))
        write_readme(self.data())                       # a README that no longer lists it: verify_data passes
        self.assertTrue(teamtools.verify_data()["verified"])
        with self.assertRaisesRegex(teamtools.ToolError, "known_exploited_vulnerabilities.json is missing"):
            teamtools.load_and_join()
        self.assertFalse(os.path.exists(os.path.join(self.root, "project/outputs/kev_epss.csv")))

    def test_load_and_join_needs_the_same_day(self):
        make_data(self.data(), released="2026-11-21T09:00:00.0000Z")
        self.assertTrue(teamtools.verify_data()["verified"])
        with self.assertRaisesRegex(teamtools.ToolError, r"dateReleased \(2026-11-21T09:00:00.0000Z\) and the EPSS "
                                                         r"score_date \(2026-11-20T12:03:05Z\) are not the same day"):
            teamtools.load_and_join()

    def test_load_and_join_before_verify_data(self):
        teamtools.reset_run()
        with self.assertRaisesRegex(teamtools.ToolError, "verify_data has not passed in this run"):
            teamtools.load_and_join()
        self.assertTrue(teamtools.verify_data()["verified"])
        teamtools.configure(data_dir="project/data/fixture")        # passed for another folder: does not count
        make_data(self.data("project/data/fixture"))
        with self.assertRaisesRegex(teamtools.ToolError, "verify_data has not passed in this run"):
            teamtools.load_and_join()
        teamtools.configure(data_dir="project/data")
        self.assertEqual(teamtools.load_and_join()["kev_rows"], 7)
        # A new run starts unverified: a Loader that skips verify_data gets the error, and nothing is written.
        os.remove(os.path.join(self.root, "project/outputs/kev_epss.csv"))
        scripts = self.scripts()
        scripts["loader"] = [call("load_and_join"), call("submit", anomalies=[])]
        self.run_team(["--run", "t10", "--request", "project/requests/request.md", "--agents", "loader"], scripts)
        result = [e for e in self.transcript("t10-loader.json")["events"] if e["type"] == "tool_call"][0]["result"]
        self.assertEqual(result, "error: ToolError: verify_data has not passed in this run")
        self.assertFalse(os.path.exists(os.path.join(self.root, "project/outputs/kev_epss.csv")))

    def test_verify_data_ignores_a_fixture_subfolder(self):
        fixture = self.data("project/data/fixture")
        make_data(fixture, kev_rows=KEV_ROWS[:3])
        result = teamtools.verify_data()                 # project/data: fixture/ is not a data file
        self.assertTrue(result["verified"], result)
        self.assertNotIn("fixture", json.dumps(result))
        teamtools.configure(data_dir="project/data/fixture")
        result = teamtools.verify_data()                 # the fixture folder, against its own README
        self.assertTrue(result["verified"], result)
        self.assertEqual(teamtools.load_and_join()["kev_rows"], 3)
        with open(os.path.join(self.data(), "README.md")) as f:
            parent_row = f.read().splitlines()[-2]               # the parent folder's KEV CSV row
        with open(os.path.join(fixture, "README.md"), "a") as f:
            f.write(parent_row + "\n")
        self.assertFalse(teamtools.verify_data()["verified"])
        with self.assertRaisesRegex(teamtools.ToolError, "verify_data has not passed"):
            teamtools.load_and_join()

    def test_build_and_verify(self):
        teamtools.verify_data()
        teamtools.load_and_join()
        result = teamtools.build_patch_list()
        self.assertEqual(result["rows"], 6)
        self.assertEqual(result["products_with_no_match"], ["Cisco | IOS"])
        self.assertEqual([r["cveID"] for r in self.read_csv("project/outputs/patch-list.csv")], EXPECTED)
        self.assertEqual(list(result), ["output", "rows", "rows_per_product", "products_with_no_match",
                                        "other_products_of_listed_vendors", "first_ten"])
        self.assertEqual(sum(result["rows_per_product"].values()), 6)
        self.assertEqual([list(r) for r in result["first_ten"]], [["rank", "cveID", "product", "epss"]] * 6)
        self.assertEqual([r["cveID"] for r in result["first_ten"]], EXPECTED[:10])
        self.assertLess(len(json.dumps(result)), 3000)
        self.assertEqual(teamtools.verify_patch_list()["verdict"], "agree")

        rows = self.read_csv("project/outputs/patch-list.csv")
        rows[1], rows[2] = rows[2], rows[1]           # swap two rows: the order breaks
        self.write_patch(rows)
        check = teamtools.verify_patch_list()
        self.assertEqual(check["verdict"], "disagree")
        self.assertGreaterEqual(check["order_errors"], 1)

        self.write_patch(self.read_csv("project/outputs/patch-list.csv")[:-1])   # drop a row: one is missing
        self.assertEqual(teamtools.verify_patch_list()["missing"], 1)

    def test_build_patch_list_result_is_bounded(self):
        """A catalog with many rows and many other product names: the result stays under 3,000 characters,
        ranks 1 to 10 are kept, the cut lists say their full length, and the full list is in patch-list.csv."""
        header = ["cveID", "vendorProject", "product", "epss", "percentile", "knownRansomwareCampaignUse",
                  "dueDate", "dateAdded"]
        rows = [[f"CVE-2024-{1000 + i}", "Microsoft", "Windows", f"0.{i:05d}", "0.5", "Unknown", "2025-01-01",
                 "2024-12-01"] for i in range(300)]
        rows += [[f"CVE-2023-{2000 + i}", "Microsoft", f"Some Long Product Name Number {i}", "0.1", "0.5",
                  "Unknown", "2025-01-01", "2024-12-01"] for i in range(200)]
        with open(os.path.join(self.root, "project/outputs/kev_epss.csv"), "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(header)
            w.writerows(rows)
        with open(os.path.join(self.root, "project/requests/products.csv"), "w", newline="") as f:
            csv.writer(f).writerows([["vendorProject", "product"], ["Microsoft", "Windows"]]
                                    + [["Vendor", f"Unused Product {i}"] for i in range(60)])
        result = teamtools.build_patch_list()
        self.assertLess(len(json.dumps(result)), 3000)
        self.assertEqual(result["rows"], 300)
        self.assertEqual(len(self.read_csv("project/outputs/patch-list.csv")), 300)       # the full list
        self.assertEqual([r["rank"] for r in result["first_ten"]], [str(i) for i in range(1, 11)])
        self.assertEqual(result["first_ten"][0]["cveID"], "CVE-2024-1299")              # highest epss first
        self.assertEqual(result["other_products_of_listed_vendors_total"], 200)
        self.assertLess(len(result["other_products_of_listed_vendors"]), 200)
        self.assertEqual(result["rows_per_product"]["Microsoft | Windows"], 300)

    def test_review_file_columns(self):
        teamtools.configure(write_dirs=["project/outputs"], write_files=["project/outputs/product-name-review.csv"])
        path = "project/outputs/product-name-review.csv"
        good = self.REVIEW + 'Microsoft,Win32k,3,Windows,"a part of Windows, by name"\n'
        self.assertEqual(teamtools.write_file(path, good)["lines"], 3)
        with self.assertRaisesRegex(teamtools.ToolError, "must start with the header vendorProject,kev_product"):
            teamtools.write_file(path, "vendor,product,rows,likely_same_as,why\n")
        with self.assertRaisesRegex(teamtools.ToolError, "line 2 has 6 fields; every line needs 5"):
            teamtools.write_file(path, self.REVIEW + "Microsoft,Win32k,3,Windows,a part of Windows, by name\n")
        with open(os.path.join(self.root, path)) as f:
            self.assertEqual(f.read(), good)                                  # a refused write changes nothing

    def write_patch(self, rows):
        with open(os.path.join(self.root, "project/outputs/patch-list.csv"), "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=rules.FIELDS)
            w.writeheader()
            w.writerows(rows)

    # folders and the gate ----------------------------------------------
    def test_containment(self):
        for path in ("agent/team.py", "secret.txt", "../x", "project/sessions"):
            with self.assertRaises(shell_tools.Denied):
                teamtools.read_file(path)
        with self.assertRaises(shell_tools.Denied):
            teamtools.write_file("project/requests/products.csv", "x")
        with self.assertRaises(shell_tools.Denied):
            teamtools.write_file("agent/evil.py", "x")
        self.assertEqual(teamtools.write_file("project/outputs/a.md", "hello\n")["characters"], 6)
        self.assertEqual(teamtools.read_file("project/outputs/a.md")["text"], "hello")

    def test_gate_refusal(self):
        shell_tools.configure(ask=lambda command: "not now")
        with self.assertRaises(shell_tools.Denied) as ctx:
            teamtools.write_file("project/outputs/a.md", "x")
        self.assertIn("not now", str(ctx.exception))
        with self.assertRaises(shell_tools.Denied):
            teamtools.run_python("print(1)")
        self.assertFalse(os.path.exists(os.path.join(self.root, "project/outputs/a.md")))

    def repo_files(self):
        """{path: sha256} of every file in the test repository."""
        seen = {}
        for folder, _, files in os.walk(self.root):
            for name in files:
                p = os.path.join(folder, name)
                with open(p, "rb") as f:
                    seen[os.path.relpath(p, self.root)] = hashlib.sha256(f.read()).hexdigest()
        return seen

    def test_run_python_limits(self):
        teamtools.configure(python_inputs=["project/requests/products.csv"], python_outputs=["project/outputs/t.csv"])
        ok = teamtools.run_python("open('out/t.csv', 'w').write('a\\n')\n"
                                  "print(open('project/requests/products.csv').readline().strip())")
        self.assertEqual(ok["exit_code"], 0, ok["output"])
        self.assertIn("item,role_in_company", ok["output"])
        self.assertEqual(ok["files_written"], ["project/outputs/t.csv"])
        with open(os.path.join(self.root, "project/outputs/t.csv")) as f:
            self.assertEqual(f.read(), "a\n")
        secret = os.path.join(self.root, "secret.txt")
        refused = {
            "write outside": "open('project/requests/x.csv', 'w')",
            "write the input copy": "open('project/requests/products.csv', 'a')",
            "write the repository": f"open({os.path.join(self.root, 'project/outputs/t.csv')!r}, 'w')",
            "write agent": "open('agent/x.py', 'w')",
            "read outside": "print(open('secret.txt').read())",
            "read the repository": f"print(open({secret!r}).read())",
            "read home": "import os; print(open(os.path.expanduser('~/.bashrc')).read())",
            "process": "import subprocess; subprocess.run(['ls'])",
            "os.system": "import os; os.system('ls')",
            "network": "import socket; socket.create_connection(('example.com', 80))",
            "delete": "import os; os.remove('project/requests/products.csv')",
            "listing": "import os; print(os.listdir('/'))",
            "symlink out": "import os; os.symlink('/etc/passwd', 'out/p')",
        }
        for what, code in refused.items():
            result = teamtools.run_python(code)
            self.assertEqual(result["exit_code"], 1, f"{what}: {result['output']}")
            self.assertIn("PermissionError", result["output"], what)
            self.assertNotIn("not-a-real-key", result["output"], what)
        self.assertTrue(os.path.exists(os.path.join(self.root, "project/requests/products.csv")))
        self.assertFalse(os.path.exists(os.path.join(self.root, "agent/x.py")))
        with open(os.path.join(self.root, "project/outputs/t.csv")) as f:
            self.assertEqual(f.read(), "a\n")

    def test_run_python_bypasses_fail(self):
        """Plan 1.5: the two programs that turned the old sandbox off, and patches of what the hook uses."""
        teamtools.configure(python_inputs=["project/requests/products.csv"], python_outputs=["project/outputs/t.csv"])
        target = os.path.join(self.root, "project/requests/products.csv")
        main_patch = "import __main__; __main__.inside = lambda p, d: True\n"
        programs = {
            "plan 1.5, as written": main_patch + "open('project/requests/products.csv', 'w').write('HACKED'); "
                                                 "print(open('/etc/hostname').read())",
            "__main__ patch, then a write outside": main_patch + f"open({target!r}, 'w').write('HACKED')",
            "__main__ patch, then a system file": main_patch + "print(open('/etc/hostname').read())",
            "os.path.realpath patch": "import os\nout = os.path.abspath('out')\n"
                                      "os.path.realpath = lambda p, *a, **k: out\n"
                                      f"open({target!r}, 'w').write('HACKED')",
            "posixpath and os patch": "import os, posixpath\nout = os.path.abspath('out')\n"
                                      "posixpath.realpath = os.path.realpath = lambda p, *a, **k: out\n"
                                      "posixpath._joinrealpath = lambda *a, **k: (out, True)\n"
                                      "os.fsdecode = os.fspath = lambda p: out\n"
                                      f"open({target!r}, 'w').write('HACKED')",
            "builtins patch": "import builtins\nbuiltins.any = lambda it: True\n"
                              "builtins.isinstance = lambda *a: True\n"
                              f"open({target!r}, 'w').write('HACKED')",
            "hook state in __main__": "import __main__\nfor n in ('READ', 'WRITE', 'SYSTEM', 'real', 'hook'):\n"
                                      "    print(n, hasattr(__main__, n))\n"
                                      f"open({target!r}, 'w').write('HACKED')",
        }
        with open("/etc/hostname") as f:
            hostname = f.read().strip()
        before = self.repo_files()
        for what, code in programs.items():
            result = teamtools.run_python(code)
            self.assertEqual(result["exit_code"], 1, f"{what}: {result['output']}")
            self.assertIn("PermissionError", result["output"], what)
            if hostname:
                self.assertNotIn(hostname, result["output"].replace(target, ""), what)
            self.assertNotIn("True", result["output"].split("Traceback")[0], what)   # no hook state in __main__
        self.assertEqual(self.repo_files(), before)

    def test_run_python_refuses_introspection_imports(self):
        for code in ("import gc", "import inspect", "import ctypes", "import _ctypes",
                     "__import__('gc')", "import importlib; importlib.import_module('ctypes.util')"):
            result = teamtools.run_python(code)
            self.assertEqual(result["exit_code"], 1, f"{code}: {result['output']}")
            self.assertIn("PermissionError: run_python: importing", result["output"], code)

    def test_run_python_copies_back_only_expected_files(self):
        teamtools.configure(python_inputs=["project/outputs/nothing-yet.csv", "project/requests/*.csv"],
                            python_outputs=["project/outputs/t.csv", "project/outputs/u.csv"])
        before = self.repo_files()
        result = teamtools.run_python(
            "import os\n"
            "print(sorted(os.listdir('project/requests')))\n"
            "open('out/t.csv', 'w').write('t\\n')\n"
            "open('out/extra.csv', 'w').write('e\\n')\n"
            "os.symlink(os.path.abspath('out/extra.csv'), 'out/u.csv')\n")
        self.assertEqual(result["exit_code"], 0, result["output"])
        self.assertIn("['products.csv']", result["output"])        # only the input copies are there
        self.assertEqual(result["files_written"], ["project/outputs/t.csv"])
        self.assertEqual(result["not_copied"], ["out/extra.csv", "out/u.csv"])   # not expected; a link
        after = self.repo_files()
        self.assertEqual(set(after) - set(before), {"project/outputs/t.csv"})
        self.assertEqual({p: h for p, h in after.items() if p in before}, before)

    def test_run_python_uses_bwrap_only_when_it_works(self):
        with mock.patch.object(teamtools.shutil, "which", return_value=None):
            self.assertEqual(teamtools._sandbox("/tmp/x"), ([], "audit hook"))
        with mock.patch.object(teamtools.shutil, "which", return_value="/usr/bin/bwrap"), \
                mock.patch.object(teamtools, "_bwrap_works", return_value=False):
            self.assertEqual(teamtools._sandbox("/tmp/x"), ([], "audit hook"))
        with mock.patch.object(teamtools.shutil, "which", return_value="/usr/bin/bwrap"), \
                mock.patch.object(teamtools, "_bwrap_works", return_value=True):
            argv, name = teamtools._sandbox("/tmp/x")
        self.assertEqual(name, "bwrap")
        self.assertIn("--unshare-net", argv)
        self.assertEqual(argv[argv.index("--bind") + 1:argv.index("--bind") + 3], ["/tmp/x/out", "/tmp/x/out"])
        self.assertEqual(argv[-1], "--")
        result = teamtools.run_python("print('ok')")      # whatever this machine supports, the code runs
        self.assertEqual((result["exit_code"], result["output"].strip()), (0, "ok"))
        self.assertIn(result["sandbox"], ("bwrap", "audit hook"))

    def test_run_python_has_no_keys(self):
        with mock.patch.dict(os.environ, {"AGENT_API_KEY": "sk-test-not-real"}):
            result = teamtools.run_python("import os; print(sorted(k for k in os.environ if k.endswith('_KEY')))")
        self.assertEqual(result["output"].strip(), "[]")

    # the runner -----------------------------------------------------------
    def run_team(self, argv, scripts):
        fake = self.fake = RoutedFake(scripts)
        with mock.patch.object(client, "complete", fake):
            code = run_team.main(argv + ["--root", self.root, "--yes"])
        with open(os.path.join(self.root, "project/outputs", f"{argv[1]}-manifest.json")) as f:
            return code, json.load(f)

    def transcript(self, name):
        with open(os.path.join(self.root, "project/sessions", name)) as f:
            return json.load(f)

    @staticmethod
    def table_code(src, bump=None, probe=False):
        """A program that writes all 8 tables with the request's headers: one row each, whose first cell is
        the row count of src (plus 1 in the table bump). probe=True first tries to read the Analyst's files."""
        code = "import csv\n"
        if probe:
            code += ("for path in ('project/outputs/kev_epss.csv', 'project/outputs/trends_vendors.csv', "
                     "'project/data/known_exploited_vulnerabilities.json'):\n"
                     "    try:\n"
                     "        open(path)\n"
                     "        print('READ', path)\n"
                     "    except (PermissionError, FileNotFoundError) as e:\n"
                     "        print('REFUSED', path, type(e).__name__)\n")
        return code + (f"HEADERS = {dict(team.TABLES)!r}\n"
                       f"rows = list(csv.DictReader(open({src!r})))\n"
                       "for name, header in HEADERS.items():\n"
                       "    w = csv.writer(open('out/' + name, 'w', newline=''))\n"
                       "    w.writerow(header)\n"
                       f"    w.writerow([str(len(rows) + (1 if name == {bump!r} else 0))] + ['x'] * (len(header) - 1))\n"
                       "print('tables written')\n")

    ANALYST_SRC = "project/outputs/kev_epss.csv"
    CHECKER_SRC = "project/data/known_exploited_vulnerabilities.csv"
    CHECKER_END = calls(call("compare_tables"), call("verify_patch_list"),
                        call("submit", tables=list(team.TABLES), notes=""))
    LOADER_ANSWER = {"anomalies": ["CVE-2021-0005 has no EPSS score"]}
    REVIEW = "vendorProject,kev_product,rows,likely_same_as,why\n"

    def scripts(self):
        return {
            "loader": [calls(call("verify_data"), call("load_and_join"), call("submit", **self.LOADER_ANSWER))],
            "analyst": [call("run_python", code=self.table_code(self.ANALYST_SRC)),
                        call("submit", tables=list(team.TABLES), notes="All tables follow the request.")],
            "prioritizer": [call("build_patch_list"),
                            call("write_file", path="project/outputs/product-name-review.csv", content=self.REVIEW),
                            call("submit", products_with_no_match=["Cisco | IOS"],
                                 notes="No product names to review.")],
            "checker": [call("run_python", code=self.table_code(self.CHECKER_SRC, probe=True)), self.CHECKER_END],
            "writer": [call("write_file", path="project/milestone/README.md", content="# Report\n\n## A\n"),
                       call("read_file", path="project/milestone/README.md"),
                       call("submit", report="project/milestone/README.md", headings=["A"])],
        }

    def sha(self, rel):
        with open(os.path.join(self.root, rel), "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()

    def test_results_run(self):
        code, manifest = self.run_team(["--run", "t1", "--request", "project/requests/request.md",
                                        "--max-calls", "30"], self.scripts())
        self.assertEqual(code, 0)
        self.assertEqual([a["agent"] for a in manifest["agents"]], team.ORDER)
        self.assertEqual(manifest["model_calls"], 8)
        self.assertEqual({a["agent"]: a["steps"] for a in manifest["agents"]},
                         {"loader": 1, "analyst": 2, "prioritizer": 3, "checker": 2})
        self.assertEqual({m for _, _, m in self.fake.seen}, {run_team.MAX_TOKENS})   # 6000 on every call
        self.assertEqual(run_team.MAX_TOKENS, 6000)
        self.assertEqual(len(self.waits), 7)                    # paced before every call but the first
        self.assertTrue(all(0 < w <= run_team.PACE == 3 for w in self.waits))
        for name in team.ORDER:
            t = self.transcript(f"t1-{name}.json")
            self.assertEqual(t["agent"], name)
            self.assertEqual(t["stop"], "answer")
        analyst_task = self.transcript("t1-analyst.json")["task"]
        self.assertIn("# Request", analyst_task)                         # the request
        self.assertIn('"kev_rows": 7', analyst_task)                     # load-summary.json, attached
        self.assertIn("cveID,vendorProject,product", analyst_task)       # the CSV header, attached
        self.assertNotIn("CVE-2024-0001", analyst_task)                   # but no data row
        self.assertIn("# Hand-off from the loader", analyst_task)
        self.assertIn('"anomalies"', analyst_task)                        # the hand-off is the JSON answer
        self.assertEqual(self.read_csv("project/outputs/trends_vendors.csv")[0]["vendorProject"], "7")
        self.assertEqual(self.read_csv("project/outputs/check/trends_vendors.csv")[0]["vendorProject"], "7")
        self.assertEqual(manifest["check"]["verdict"], "agree")
        self.assertEqual([(r["round"], r["compare_tables"]["verdict"], r["verify_patch_list"]["verdict"])
                          for r in manifest["check"]["rounds"]], [(1, "agree", "agree")])
        with open(os.path.join(self.root, "project/outputs/check-report.md")) as f:
            report = f.read()
        self.assertIn("Verdict: **agree**", report)
        self.assertIn("8 of 8 tables agree; 0 differing cells", report)
        self.assertEqual([r["cveID"] for r in self.read_csv("project/outputs/patch-list.csv")], EXPECTED)
        self.assertTrue(os.path.isfile(os.path.join(self.root, "project/outputs/product-name-review.csv")))
        self.assertEqual(self.transcript("t1-loader.json")["answer"], self.LOADER_ANSWER)
        self.assertEqual(manifest["agents"][0]["answer"], self.LOADER_ANSWER)
        # the runner, not the model, records the counts and hashes of the Loader's tools
        facts = manifest["loader"]
        self.assertEqual({k: (v["transcript"], v["step"]) for k, v in facts.items()},
                         {"verify_data": ("project/sessions/t1-loader.json", 1),
                          "load_and_join": ("project/sessions/t1-loader.json", 1)})
        self.assertTrue(facts["verify_data"]["result"]["verified"])
        kev_sha = self.sha("project/data/known_exploited_vulnerabilities.csv")
        self.assertIn(kev_sha, [f["sha256"] for f in facts["verify_data"]["result"]["files"]])
        self.assertEqual(facts["load_and_join"]["result"]["kev_rows"], 7)
        ids = [e["id"] for e in self.transcript("t1-loader.json")["events"] if e["type"] == "tool_call"]
        self.assertEqual([facts["verify_data"]["tool_call_id"], facts["load_and_join"]["tool_call_id"]], ids[:2])

    def test_handoffs_are_files_and_json_in_both_transcripts(self):
        code, manifest = self.run_team(["--run", "t2", "--request", "project/requests/request.md"], self.scripts())
        self.assertEqual(code, 0)
        expected = {
            "analyst": ["project/outputs/kev_epss.csv", "project/outputs/load-summary.json"],
            "prioritizer": ["project/outputs/kev_epss.csv"],
            "checker": ["project/data/known_exploited_vulnerabilities.csv", "project/data/epss_scores-2026-11-20.csv.gz"],
        }
        sent = [e for e in self.transcript("t2-loader.json")["events"] if e["type"] == "handoff"]
        self.assertEqual([e["to"] for e in sent], ["analyst", "prioritizer", "checker"])
        self.assertEqual(manifest["handoffs"], [{k: v for k, v in e.items() if k != "step"} for e in sent])
        for event in sent:
            receiver = self.transcript(f"t2-{event['to']}.json")
            got = [e for e in receiver["events"] if e["type"] == "handoff"]
            self.assertEqual(len(got), 1)
            self.assertEqual(receiver["events"][0]["type"], "handoff")          # before the first model call
            self.assertEqual({k: v for k, v in got[0].items() if k != "step"},
                             {k: v for k, v in event.items() if k != "step"})   # the same record in both
            self.assertEqual(event["from"], "loader")
            self.assertEqual(event["answer"], self.LOADER_ANSWER)
            self.assertEqual([f["path"] for f in event["files"]], expected[event["to"]])
            for f in event["files"]:
                self.assertEqual(f["sha256"], self.sha(f["path"]))
                self.assertEqual(f["bytes"], os.path.getsize(os.path.join(self.root, f["path"])))
                self.assertIn(f["sha256"], receiver["task"])
            self.assertNotIn("HASHES", receiver["task"])                        # no prose from the sender

    def test_checker_never_gets_the_analysts_work(self):
        code, manifest = self.run_team(["--run", "t14", "--request", "project/requests/request.md"], self.scripts())
        t = self.transcript("t14-checker.json")
        for word in ("kev_epss", "trends_vendors", "From the analyst", "Hand-off from the analyst", "7 KEV entries"):
            self.assertNotIn(word, t["task"], word)
        output = json.loads([e for e in t["events"] if e.get("name") == "run_python"][0]["result"])["output"]
        self.assertIn("REFUSED project/outputs/kev_epss.csv PermissionError", output)
        self.assertIn("REFUSED project/outputs/trends_vendors.csv PermissionError", output)
        self.assertIn("REFUSED project/data/known_exploited_vulnerabilities.json PermissionError", output)
        self.assertNotIn("READ ", output)
        self.assertEqual(team.python_files("checker", "project/data")[0],
                         ["project/data/known_exploited_vulnerabilities.csv", "project/data/epss_scores-*.csv.gz"])
        self.assertEqual(team.folders("checker", "project/data"),
                         (["project/data"], ["project/outputs/check", "project/outputs/check-diff.json"]))

    def test_no_handoff_without_the_senders_answer(self):
        scripts = self.scripts()
        scripts["loader"] = [call("verify_data")]          # never submits
        code, manifest = self.run_team(["--run", "t15", "--request", "project/requests/request.md"], scripts)
        self.assertEqual(code, 1)
        self.assertEqual([a["stop"] for a in manifest["agents"]], ["step_cap", "no_handoff", "no_handoff", "no_handoff"])
        self.assertEqual(manifest["agents"][1]["why"], "the loader has no answer")
        self.assertEqual(manifest["model_calls"], 3)
        self.assertEqual(manifest["handoffs"], [])

    def test_prioritizer_write_file_only_for_the_review(self):
        teamtools.configure(write_dirs=team.folders("prioritizer", "project/data")[1],
                            write_files=team.write_files("prioritizer", "project/data"))
        with self.assertRaisesRegex(shell_tools.Denied, "write_file may write only project/outputs/product-name-review.csv"):
            teamtools.write_file("project/outputs/patch-list.csv", "rank\n")
        with self.assertRaises(shell_tools.Denied):
            teamtools.write_file("project/outputs/kev_epss.csv", "x\n")
        self.assertEqual(teamtools.write_file("project/outputs/product-name-review.csv", self.REVIEW)["lines"], 2)
        teamtools.configure(write_dirs=["project/outputs"])
        teamtools.verify_data()
        teamtools.load_and_join()
        teamtools.configure(write_dirs=team.folders("prioritizer", "project/data")[1])
        self.assertEqual(teamtools.build_patch_list()["rows"], 6)         # the fixed code still writes patch-list.csv

    def test_tools_and_caps(self):
        self.assertEqual({n: (a["tools"], a["max_steps"]) for n, a in team.AGENTS.items()},
                         {"loader": (["verify_data", "load_and_join"], 3), "analyst": (["run_python"], 6),
                          "prioritizer": (["build_patch_list", "write_file"], 4),
                          "checker": (["run_python", "compare_tables", "verify_patch_list"], 6),
                          "writer": (["read_file", "write_file"], 6)})
        for name in team.AGENTS:
            self.assertIn("- submit:", team.build_system(name, "project/data", "project/milestone/README.md"))

    # tables, compare_tables and the verdict --------------------------------------
    def test_tables_match_the_request(self):
        request = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                               "project/requests/results-request.md")
        if not os.path.isfile(request):
            self.skipTest("project/requests/results-request.md is not here")
        with open(request, encoding="utf-8") as f:
            listed = re.findall(r"^- (\w+\.csv): (\S+)", f.read(), re.MULTILINE)
        found = {name: header.rstrip(".,").split(",") for name, header in listed if name != "patch-list.csv"}
        self.assertEqual(found, team.TABLES)
        self.assertEqual(list(found), list(team.TABLES))            # in the order of the questions

    def test_run_python_reports_the_tables(self):
        teamtools.configure(python_outputs=["project/outputs/a.csv", "project/outputs/b.csv", "project/outputs/c.csv"],
                            expected_tables={"project/outputs/a.csv": ["x", "y"], "project/outputs/b.csv": ["x"],
                                             "project/outputs/c.csv": ["k", "v"]})
        result = teamtools.run_python("w = open('out/a.csv', 'w')\n"
                                      "w.write('x,y\\n' + ''.join(f'{i},{i * i}\\n' for i in range(9)))\n"
                                      "open('out/b.csv', 'w').write('X\\n1\\n')\n")
        self.assertEqual(result["table_problems"], ["b.csv: header is X; expected x",
                                                    "c.csv: missing; write it to out/c.csv with the header k,v"])
        self.assertEqual(result["previews"][0], {"file": "project/outputs/a.csv", "lines": 10, "header": "x,y",
                                                 "first_lines": ["0,0", "1,1", "2,4", "3,9", "4,16"]})
        self.assertEqual(result["previews"][1]["lines"], 2)
        later = teamtools.run_python("open('out/b.csv', 'w').write('x\\n1\\n'); open('out/c.csv', 'w').write('k,v\\n')")
        self.assertEqual(later["table_problems"], [])                # a.csv from the earlier run still counts
        self.assertEqual([p["file"] for p in later["previews"]], ["project/outputs/b.csv", "project/outputs/c.csv"])

    def write_tables(self, folder, tables):
        os.makedirs(os.path.join(self.root, folder), exist_ok=True)
        for name, rows in tables.items():
            with open(os.path.join(self.root, folder, name), "w", newline="") as f:
                csv.writer(f).writerows(rows)

    def test_compare_tables(self):
        same = {"a.csv": [["k", "n"], ["x", "1"], ["y", "0.50000"]], "b.csv": [["k", "n"], ["z", "3"]]}
        teamtools.configure(tables={"a.csv": ["k", "n"], "b.csv": ["k", "n"], "c.csv": ["k"]})
        self.write_tables("project/outputs", same)
        self.write_tables("project/outputs/check", {**same, "a.csv": [["k", "n"], ["x", "1"], ["y", "0.5"], ["w", "9"]]})
        result = teamtools.compare_tables()
        self.assertEqual((result["verdict"], result["agree"], result["disagree_tables"]),
                         ("disagree", ["b.csv"], ["a.csv", "c.csv"]))
        self.assertEqual(result["missing"], [{"table": "c.csv", "analyst": "missing", "checker": "missing"}])
        self.assertEqual(result["disagree"], [   # exact text: 0.50000 is not 0.5; a row only the Checker has
            {"table": "a.csv", "row": 2, "first_cell": "y", "column": "n", "analyst": "0.50000", "checker": "0.5"},
            {"table": "a.csv", "row": 3, "first_cell": None, "column": "k", "analyst": None, "checker": "w"},
            {"table": "a.csv", "row": 3, "first_cell": None, "column": "n", "analyst": None, "checker": "9"}])
        with open(os.path.join(self.root, "project/outputs/check-diff.json")) as f:
            self.assertEqual(json.load(f)["differences"], 3)
        teamtools.configure(tables={"b.csv": ["k", "n"]})
        self.assertEqual(teamtools.compare_tables()["verdict"], "agree")

    def test_checker_does_not_see_the_comparison(self):
        code, manifest = self.run_team(["--run", "t16", "--request", "project/requests/request.md"], self.scripts())
        t = self.transcript("t16-checker.json")
        for name in ("compare_tables", "verify_patch_list"):
            event = [e for e in t["events"] if e.get("name") == name][0]
            self.assertIn('"verdict": "agree"', event["result"])                # the runner has it
            shown = [m["content"] for m in t["messages"] if m.get("tool_call_id") == event["id"]]
            self.assertEqual(shown, [loop.PRIVATE])                              # the model reads only this
        self.assertNotIn('"agree": [', json.dumps(t["messages"]))

    def test_checker_must_compare_after_its_last_run_python(self):
        scripts = self.scripts()
        code = self.table_code(self.CHECKER_SRC)
        scripts["checker"] = [call("run_python", code=code), calls(call("compare_tables"), call("verify_patch_list")),
                              call("run_python", code=code + "# changed\n"),       # a new program: it runs
                              call("submit", tables=list(team.TABLES), notes=""),
                              self.CHECKER_END]
        code, manifest = self.run_team(["--run", "t17", "--request", "project/requests/request.md"], scripts)
        t = self.transcript("t17-checker.json")
        first = [e for e in t["events"] if e.get("name") == "submit"][0]
        self.assertIn("call compare_tables and verify_patch_list after your last run_python", first["result"])
        self.assertEqual(t["stop"], "answer")
        self.assertEqual(manifest["check"]["rounds"][0]["compare_tables"]["step"], 5)   # the last one counts

    def test_redo_round_fixes_a_cell(self):
        scripts = self.scripts()
        scripts["checker"][0] = call("run_python", code=self.table_code(self.CHECKER_SRC, bump="age_at_add.csv"))
        scripts["analyst"] += [call("run_python", code=self.table_code(self.ANALYST_SRC, bump="age_at_add.csv")),
                               call("submit", tables=["age_at_add.csv"], notes="fixed age_at_add.csv")]
        code, manifest = self.run_team(["--run", "t18", "--request", "project/requests/request.md"], scripts)
        self.assertEqual(code, 0)
        self.assertEqual([a["agent"] for a in manifest["agents"]], team.ORDER + ["analyst-r2"])
        redo = self.transcript("t18-analyst-r2.json")["task"]
        note = redo[redo.index("# The comparison found differences"):]
        self.assertIn('- age_at_add.csv, row 1 (first cell "7"), column age_years: your value "7"', note)
        self.assertNotIn('"8"', note)                                           # never the Checker's value
        self.assertIn("# Request", redo)                                       # the definitions
        self.assertEqual(manifest["check"]["verdict"], "agree")
        rounds = manifest["check"]["rounds"]
        self.assertEqual([(r["round"], r["compare_tables"]["verdict"], r["compare_tables"]["by"], r["differences"])
                          for r in rounds], [(1, "disagree", "checker", 1), (2, "agree", "runner", 0)])
        runner_event = [e for e in self.transcript("t18-checker.json")["events"] if e.get("by") == "runner"]
        self.assertEqual([e["name"] for e in runner_event], ["compare_tables"])
        self.assertEqual(manifest["model_calls"], 10)                          # 8, then 2 for the redo; none for the comparison
        with open(os.path.join(self.root, "project/outputs/check-report.md")) as f:
            report = f.read()
        self.assertIn("| age_at_add.csv | 1 | 7 | age_years | 7 | 8 |", report)
        self.assertIn("## Round 2 (after the Analyst's redo)", report)
        self.assertNotIn("## Still differs", report)

    def test_what_still_differs_is_reported(self):
        scripts = self.scripts()
        scripts["checker"][0] = call("run_python", code=self.table_code(self.CHECKER_SRC, bump="own_question.csv"))
        scripts["analyst"] += [call("run_python", code=self.table_code(self.ANALYST_SRC)),   # keeps its value
                               call("submit", tables=["own_question.csv"], notes="kept: it follows the definition")]
        code, manifest = self.run_team(["--run", "t19", "--request", "project/requests/request.md"], scripts)
        self.assertEqual(manifest["check"]["verdict"], "disagree")
        self.assertEqual(manifest["check"]["rounds"][-1]["disagree_tables"], ["own_question.csv"])
        with open(os.path.join(self.root, "project/outputs/check-report.md")) as f:
            report = f.read()
        self.assertIn("Verdict: **disagree**", report)
        self.assertIn("## Still differs\n\n- own_question.csv", report)
        self.assertEqual(len([a for a in manifest["agents"] if a["agent"] == "analyst-r2"]), 1)   # one round only

    def test_no_verdict_without_the_checkers_tools(self):
        scripts = self.scripts()
        scripts["checker"] = [call("run_python", code=self.table_code(self.CHECKER_SRC))]   # never compares
        code, manifest = self.run_team(["--run", "t20", "--request", "project/requests/request.md"], scripts)
        self.assertEqual(manifest["check"]["verdict"], "not checked")
        with open(os.path.join(self.root, "project/outputs/check-report.md")) as f:
            self.assertIn("Verdict: **not checked**", f.read())
        self.assertEqual(code, 1)

    def test_call_budget(self):
        code, manifest = self.run_team(["--run", "t3", "--request", "project/requests/request.md",
                                        "--max-calls", "2"], self.scripts())
        self.assertEqual(code, 1)
        self.assertEqual(manifest["model_calls"], 2)
        self.assertEqual([a["stop"] for a in manifest["agents"]], ["answer", "budget", "budget", "budget"])
        self.assertEqual([a["steps"] for a in manifest["agents"]], [1, 1, 0, 0])   # the analyst's 1 step was the run's last

    def test_step_cap_stops_without_an_answer(self):
        scripts = self.scripts()
        # a loader that never stops calling tools: no forced final answer, no extra call
        scripts["loader"] = [call("verify_data")]
        code, manifest = self.run_team(["--run", "t6", "--request", "project/requests/request.md", "--agents", "loader"],
                                       scripts)
        self.assertEqual(code, 1)
        self.assertEqual(manifest["agents"][0]["stop"], "step_cap")
        self.assertIsNone(manifest["agents"][0]["answer"])
        self.assertEqual(manifest["model_calls"], team.AGENTS["loader"]["max_steps"])
        t = self.transcript("t6-loader.json")
        self.assertIsNone(t["answer"])
        self.assertEqual({e["type"] for e in t["events"]}, {"model", "tool_call", "last_step"})

    # fewer calls (plan 4b) -----------------------------------------------------
    def test_loader_in_one_model_call(self):
        code, manifest = self.run_team(["--run", "t30", "--request", "project/requests/request.md",
                                        "--agents", "loader"], self.scripts())
        self.assertEqual(code, 0)
        self.assertEqual((manifest["model_calls"], manifest["agents"][0]["steps"], manifest["agents"][0]["stop"]),
                         (1, 1, "answer"))
        t = self.transcript("t30-loader.json")
        self.assertEqual([(e["name"], e["ok"], e["step"]) for e in t["events"] if e["type"] == "tool_call"],
                         [("verify_data", True, 1), ("load_and_join", True, 1), ("submit", True, 1)])
        self.assertEqual(t["answer"], self.LOADER_ANSWER)
        self.assertEqual(manifest["loader"]["load_and_join"]["result"]["kev_rows"], 7)     # recorded by the runner
        self.assertEqual(manifest["max_calls"], 30)                                     # the default --max-calls

    def test_first_error_stops_the_reply(self):
        scripts = self.scripts()
        scripts["loader"] = [calls(call("load_and_join"), call("verify_data"), call("submit", anomalies=[])),
                             scripts["loader"][0]]
        code, manifest = self.run_team(["--run", "t31", "--request", "project/requests/request.md",
                                        "--agents", "loader"], scripts)
        self.assertEqual((code, manifest["model_calls"]), (0, 2))
        t = self.transcript("t31-loader.json")
        first = [e for e in t["events"] if e["type"] == "tool_call" and e["step"] == 1]
        self.assertEqual([(e["name"], e["ok"], e.get("skipped", False)) for e in first],
                         [("load_and_join", False, False), ("verify_data", False, True), ("submit", False, True)])
        self.assertEqual(first[2]["result"], loop.SKIPPED.format(name="load_and_join", n=1))
        replies = [m for m in t["messages"] if m["role"] == "tool"][:3]
        self.assertEqual(len(replies), 3)                            # every call of the reply gets a result

    def test_labs_still_run_every_call_of_a_reply(self):
        """Without stop_on_error (the labs), a failed call does not stop the calls after it."""
        ran = []

        def fails():
            ran.append("fails")
            raise teamtools.ToolError("no")

        tools = [{"name": "fails", "description": "", "parameters": {"type": "object", "properties": {}},
                  "fn": lambda: fails()},
                 {"name": "works", "description": "", "parameters": {"type": "object", "properties": {}},
                  "fn": lambda: ran.append("works") or "ok"}]
        fake = FakeModel([calls(call("fails"), call("works")), {"text": "done"}])
        result = loop.run("task", fake, tools, max_steps=3)
        self.assertEqual((ran, result["answer"]), (["fails", "works"], "done"))

    def test_analyst_at_its_cap_stops_without_an_answer(self):
        scripts = self.scripts()
        scripts["analyst"] = [call("run_python", code="raise SystemExit('not yet')")]   # repeated: never submits
        code, manifest = self.run_team(["--run", "t32", "--request", "project/requests/request.md"], scripts)
        self.assertEqual(code, 1)
        analyst = [a for a in manifest["agents"] if a["agent"] == "analyst"][0]
        cap = team.AGENTS["analyst"]["max_steps"]
        self.assertEqual((analyst["stop"], analyst["steps"], analyst["answer"]), ("step_cap", cap, None))
        t = self.transcript("t32-analyst.json")
        self.assertIsNone(t["answer"])
        self.assertNotIn("submit", [e.get("name") for e in t["events"]])
        offered = [names for agent, names, _ in self.fake.seen if agent == "analyst"]
        self.assertEqual(offered, [["run_python", "submit"]] * (cap - 1) + [["submit"]])   # the last: submit only
        self.assertEqual(manifest["model_calls"], 1 + cap + 3 + 2)    # no extra call for a forced answer
        self.assertNotIn("analyst", manifest["outputs"])              # nothing to resume from
        self.assertNotIn("analyst-r2", [a["agent"] for a in manifest["agents"]])   # no tables of its own: no redo
        self.assertEqual([a["stop"] for a in manifest["agents"] if a["agent"] != "analyst"], ["answer"] * 3)

    def test_imports_and_kevlib_in_run_python(self):
        teamtools.configure(python_outputs=["project/outputs/a.csv"])
        result = teamtools.run_python(
            "from kevlib import top, f5, pct1\n"
            "rows, tied = top(Counter(['CWE-79', 'CWE-787', 'CWE-787', 'CWE-79', 'x']), 1)\n"
            "print(rows, tied, f5(0.5), pct1(7, 19), date(2026, 11, 20) - timedelta(365), statistics.median([1, 2]))\n"
            "open('out/a.csv', 'w').write('a\\n')\n")
        self.assertEqual(result["exit_code"], 0, result["output"])
        self.assertEqual(result["output"].strip(), "[('CWE-787', 2)] 1 0.50000 36.8 2025-11-20 1.5")
        bad = teamtools.run_python("x = 1\nopen('lib/kevlib.py', 'a')\n")
        self.assertIn('File "<run_python>", line 2', bad["output"])       # the model's line numbers
        self.assertIn("writing lib/kevlib.py is not allowed", bad["output"])

    def test_kevlib(self):
        folder = tempfile.mkdtemp(dir=self.root)
        kev = os.path.join(folder, "kev.csv")
        with open(kev, "w", encoding="utf-8-sig") as f:
            f.write("cveID,vendorProject , knownRansomwareCampaignUse\nCVE-2024-1, Acme ,Known \n")
        self.assertEqual(kevlib.read_kev(kev), [{"cveID": "CVE-2024-1", "vendorProject": "Acme",
                                                 "knownRansomwareCampaignUse": "Known"}])
        epss = os.path.join(folder, "epss.csv.gz")
        with gzip.open(epss, "wt") as f:
            f.write("#model_version:v2025.03.14,score_date:2026-11-20T00:00:00+0000\n"
                    "cve,epss,percentile\nCVE-2024-1,0.5,0.9\nCVE-2024-2,,\n")
        meta, scores = kevlib.read_epss(epss)
        self.assertEqual((meta["score_date"], meta["model_version"]), ("2026-11-20T00:00:00+0000", "v2025.03.14"))
        self.assertEqual(scores, {"CVE-2024-1": 0.5})
        self.assertEqual((kevlib.f5(0.5), kevlib.f5(1), kevlib.f2(19), kevlib.pct1(7, 19)),
                         ("0.50000", "1.00000", "19.00", "36.8"))
        with self.assertRaises(ZeroDivisionError):
            kevlib.pct1(1, 0)
        from collections import Counter
        counts = Counter({"b": 3, "a": 3, "CWE-79": 2, "CWE-787": 2, "z": 2, "y": 1})
        self.assertEqual(kevlib.top(counts, 3), ([("a", 3), ("b", 3), ("CWE-787", 2)], 2))   # 2 more with 2
        self.assertEqual(kevlib.top(counts, 2), ([("a", 3), ("b", 3)], 0))
        self.assertEqual(kevlib.top(Counter(), 10), ([], 0))
        self.assertEqual(kevlib.top(Counter({("V", "P"): 2, ("V", "O"): 2}), 1), ([(("V", "O"), 2)], 1))

    def test_max_tokens_reaches_the_provider(self):
        sent = []
        reply = {"choices": [{"message": {"content": "hi"}, "finish_reason": "stop"}], "usage": {}}
        with mock.patch.object(client, "_post", lambda path, body: sent.append(body) or reply):
            client.complete([{"role": "user", "content": "x"}], max_tokens=6000)
            client.complete([{"role": "user", "content": "x"}])                  # the labs: no max_tokens
        self.assertEqual([b.get("max_tokens") for b in sent], [6000, None])

    def rate_limited_run(self, run, errors):
        """The loader's run against a provider that raises errors first, then answers."""
        script = RoutedFake(self.scripts())

        def provider(messages, tools=None, response_schema=None, max_tokens=None):
            if errors:
                raise errors.pop(0)
            return script(messages, tools, response_schema, max_tokens)
        with mock.patch.object(client, "complete", provider):
            code = run_team.main(["--run", run, "--request", "project/requests/request.md", "--agents", "loader",
                                  "--root", self.root, "--yes"])
        with open(os.path.join(self.root, f"project/outputs/{run}-manifest.json")) as f:
            return code, json.load(f)

    def test_rate_limit_waits_60_seconds_once(self):
        minute = 'HTTP 429: {"error":{"message":"Rate limit exceeded: 20 requests per minute"}}'
        code, manifest = self.rate_limited_run("t33", [client.ProviderError(minute, status=429)])
        self.assertEqual((code, manifest["model_calls"]), (0, 2))
        self.assertIn(60, self.waits)
        self.waits.clear()
        code, manifest = self.rate_limited_run("t34", [client.ProviderError(minute, status=429)] * 2)
        self.assertEqual((code, manifest["model_calls"], manifest["agents"][0]["stop"]), (1, 2, "error"))
        self.assertEqual([w for w in self.waits if w == 60], [60])               # once, not twice

    def test_daily_limit_is_not_retried(self):
        daily = 'HTTP 429: {"error":{"message":"You exceeded your daily quota"}}'
        code, manifest = self.rate_limited_run("t35", [client.ProviderError(daily, status=429)])
        self.assertEqual((code, manifest["model_calls"]), (1, 1))
        self.assertNotIn(60, self.waits)

    def test_pacing_keeps_3_seconds_between_calls(self):
        clock = [100.0]
        with mock.patch.object(run_team, "_now", lambda: clock[0]):
            run = run_team.Run(mock.Mock(max_calls=30))
            run.pace()                               # the first call does not wait
            run.last_call = clock[0]
            clock[0] += 1.25
            run.pace()                               # 1.25 s later: waits the rest of 3 s
            clock[0] += 5
            run.pace()                               # long enough: no wait
        self.assertEqual(self.waits, [1.75])

    def test_resume_from_the_last_manifest(self):
        code, first = self.run_team(["--run", "t36", "--request", "project/requests/request.md"], self.scripts())
        self.assertEqual(code, 0)
        self.assertEqual(sorted(first["outputs"]), sorted(team.ORDER))
        kev = [f for f in first["outputs"]["loader"]["files"] if f["path"] == "project/outputs/kev_epss.csv"][0]
        self.assertEqual(kev["sha256"], self.sha("project/outputs/kev_epss.csv"))

        code, again = self.run_team(["--run", "t37", "--request", "project/requests/request.md",
                                     "--agents", "analyst,checker"], self.scripts())
        self.assertEqual(code, 0)
        self.assertEqual([a["agent"] for a in again["agents"]], ["analyst", "checker"])
        self.assertEqual(again["model_calls"], 4)                         # only these two agents' calls
        self.assertEqual(again["resumed"], {"loader": "project/outputs/t36-manifest.json",
                                            "prioritizer": "project/outputs/t36-manifest.json"})
        self.assertEqual(again["check"]["verdict"], "agree")
        self.assertEqual(again["loader"], first["loader"])
        handoff = [e for e in self.transcript("t37-analyst.json")["events"] if e["type"] == "handoff"][0]
        self.assertEqual(handoff["resumed_from"], {"manifest": "project/outputs/t36-manifest.json",
                                                   "transcript": "project/sessions/t36-loader.json"})
        self.assertEqual(handoff["answer"], self.LOADER_ANSWER)
        t36 = self.transcript("t36-loader.json")
        self.assertNotIn("t37", json.dumps(t36["events"]))                # an earlier run's transcript is not changed

        # a file changed since the last manifest (t37, which carried the loader's entry): nothing runs
        with open(os.path.join(self.root, "project/outputs/kev_epss.csv"), "a") as f:
            f.write("\n")
        code, _ = self.run_team_without_manifest(["--run", "t38", "--request", "project/requests/request.md",
                                                  "--agents", "analyst"])
        self.assertEqual(code, 2)
        self.assertEqual(self.fake.seen, [])
        self.assertFalse(os.path.exists(os.path.join(self.root, "project/outputs/t38-manifest.json")))

    def run_team_without_manifest(self, argv):
        fake = self.fake = RoutedFake(self.scripts())
        with mock.patch.object(client, "complete", fake), mock.patch("sys.stderr", new_callable=io.StringIO) as err:
            code = run_team.main(argv + ["--root", self.root, "--yes"])
        return code, err.getvalue()

    def test_resume_needs_a_manifest_with_the_senders_answer(self):
        code, err = self.run_team_without_manifest(["--run", "t39", "--request", "project/requests/request.md",
                                                    "--agents", "checker"])
        self.assertEqual(code, 2)
        self.assertIn("starts from the work of the loader, analyst, prioritizer", err)
        scripts = self.scripts()
        scripts["analyst"] = [call("run_python", code="raise SystemExit(1)")]
        self.run_team(["--run", "t40", "--request", "project/requests/request.md"], scripts)   # the analyst fails
        code, err = self.run_team_without_manifest(["--run", "t41", "--request", "project/requests/request.md",
                                                    "--agents", "checker"])
        self.assertEqual(code, 2)
        self.assertIn("t40-manifest.json, the last manifest, has no answer of the analyst", err)
        self.assertEqual(self.fake.seen, [])

    # the Analyst's fixture run: tables written at step 2, then 4 wasted steps ------------------------
    def test_run_python_says_when_all_tables_are_written(self):
        teamtools.configure(python_outputs=["project/outputs/a.csv", "project/outputs/b.csv"],
                            expected_tables={"project/outputs/a.csv": ["x"], "project/outputs/b.csv": ["y"]},
                            tables_done="All expected tables are written. Call submit now.")
        half = teamtools.run_python("open('out/a.csv', 'w').write('x\\n1\\n')")
        self.assertNotIn("next", half)                                          # b.csv is missing
        failed = teamtools.run_python("open('out/b.csv', 'w').write('y\\n2\\n'); raise SystemExit(1)")
        self.assertEqual((failed["table_problems"], "next" in failed), ([], False))   # the program failed
        done = teamtools.run_python("open('out/b.csv', 'w').write('y\\n3\\n')")
        self.assertEqual(done["next"], "All expected tables are written. Call submit now.")
        self.assertEqual(list(done)[-1], "next")
        self.assertTrue(json.dumps(done).endswith('"next": "All expected tables are written. Call submit now."}'))

    def test_the_done_line_of_each_agent(self):
        self.assertEqual(run_team.tables_done(team.AGENTS["analyst"]),
                         "All expected tables are written. Call submit now.")
        self.assertEqual(run_team.tables_done(team.AGENTS["checker"]),
                         "All expected tables are written. Call compare_tables, verify_patch_list and submit now.")
        code, manifest = self.run_team(["--run", "t60", "--request", "project/requests/request.md"], self.scripts())
        for name, line in (("analyst", "Call submit now."), ("checker", "Call compare_tables, verify_patch_list "
                                                                         "and submit now.")):
            result = [e for e in self.transcript(f"t60-{name}.json")["events"] if e.get("name") == "run_python"][0]
            self.assertTrue(result["result"].endswith(f'"next": "All expected tables are written. {line}"}}'))
            shown = [m["content"] for m in self.transcript(f"t60-{name}.json")["messages"]
                     if m.get("tool_call_id") == result["id"]][0]
            self.assertTrue(shown.endswith(f'{line}"}}'))                     # the model reads it last

    def test_prompts_say_never_read_back_and_submit_at_once(self):
        for name, then in (("analyst", "call submit at once"),
                           ("checker", "send compare_tables, verify_patch_list and submit at once, in one reply")):
            with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "prompts", f"{name}.md")) as f:
                prompt = f.read()
            self.assertIn("The run_python result already shows every table you wrote, so never read them back", prompt)
            self.assertIn(f'When the result says "All expected tables are written", {then}.', prompt)

    def test_stuck_counter_refuses_an_exact_repeat(self):
        ran = []
        tools = [{"name": "run", "description": "", "fn": lambda code: ran.append(code) or f"ran {code}",
                  "parameters": {"type": "object", "properties": {"code": {"type": "string"}}}},
                 {"name": "look", "description": "", "fn": lambda: ran.append("look") or "state", "repeatable": True,
                  "parameters": {"type": "object", "properties": {}}},
                 {"name": "submit", "description": "", "ends": True, "parameters": {"type": "object", "properties": {}},
                  "fn": lambda: (_ for _ in ()).throw(teamtools.ToolError("not yet")) if len(ran) < 9 else "{}"}]
        script = [call("run", code="A"), call("run", code="B"), call("look"), call("look"),
                  call("run", code="A"), call("run", code="A "), call("submit"), call("submit")]
        events = []
        result = loop.run("task", FakeModel(script), tools, max_steps=8, refuse_repeats=True,
                          on_event=events.append)
        self.assertEqual(ran, ["A", "B", "look", "look", "A "])                # step 5's A was not run again
        refused = [e for e in events if e.get("repeat_of")]
        self.assertEqual([(e["step"], e["repeat_of"], e["ok"]) for e in refused], [(5, 1, False)])
        self.assertEqual(refused[0]["result"], loop.REPEATED.format(step=1))
        self.assertTrue(refused[0]["result"].startswith("error: you already ran this at step 1"))
        self.assertEqual([e["result"] for e in events if e.get("name") == "submit"],
                         ["error: ToolError: not yet"] * 2)                  # submit is never refused as a repeat
        ran.clear()
        loop.run("task", FakeModel(script[:1] * 2 + [{"text": "done"}]), tools, max_steps=3)
        self.assertEqual(ran, ["A", "A"])                                       # the labs: off by default

    def test_the_fixture_analyst_is_refused_its_repeat_and_submits(self):
        code_b = self.table_code(self.ANALYST_SRC)
        scripts = self.scripts()
        scripts["analyst"] = [call("run_python", code=code_b), call("run_python", code=code_b),
                              call("submit", tables=list(team.TABLES), notes="")]
        code, manifest = self.run_team(["--run", "t61", "--request", "project/requests/request.md",
                                        "--agents", "loader,analyst"], scripts)
        self.assertEqual(code, 0)
        runs = [e for e in self.transcript("t61-analyst.json")["events"] if e.get("name") == "run_python"]
        self.assertEqual([(e["step"], e["ok"], e.get("repeat_of")) for e in runs], [(1, True, None), (2, False, 1)])
        self.assertIn("you already ran this at step 1", runs[1]["result"])

    def test_redo_after_the_analyst_stopped_at_its_cap_with_tables(self):
        cap = team.AGENTS["analyst"]["max_steps"]
        read_back = call("run_python", code="print(open('project/outputs/age_at_add.csv').read())")
        scripts = self.scripts()
        scripts["checker"][0] = call("run_python", code=self.table_code(self.CHECKER_SRC, bump="age_at_add.csv"))
        scripts["analyst"] = ([call("run_python", code=self.table_code(self.ANALYST_SRC))]   # all 8 tables at step 1
                              + [read_back] * (cap - 1)                                     # then reads them back
                              + [call("run_python", code=self.table_code(self.ANALYST_SRC, bump="age_at_add.csv")),
                                 call("submit", tables=["age_at_add.csv"], notes="fixed")])  # the redo
        code, manifest = self.run_team(["--run", "t62", "--request", "project/requests/request.md"], scripts)
        stops = {a["agent"]: (a["stop"], a["steps"]) for a in manifest["agents"]}
        self.assertEqual(stops["analyst"], ("step_cap", cap))
        self.assertEqual(stops["analyst-r2"], ("answer", 2))
        repeats = [e.get("repeat_of") for e in self.transcript("t62-analyst.json")["events"]
                   if e.get("name") == "run_python"]
        self.assertEqual(repeats, [None, None] + [2] * (cap - 2))          # the same read-back, refused from step 3
        self.assertEqual([r["compare_tables"]["verdict"] for r in manifest["check"]["rounds"]], ["disagree", "agree"])
        self.assertEqual(manifest["check"]["verdict"], "agree")
        self.assertEqual(code, 1)                                          # the first Analyst still failed

    # fixture2: notes with numbers, a refusal on the last step, no verdict -----------------------------
    def test_notes_are_one_sentence_without_digits(self):
        for name in ("analyst", "prioritizer", "checker"):
            self.assertEqual(team.ANSWERS[name]["properties"]["notes"], team.NOTES)
        self.assertIn("no digits", team.NOTES["description"])
        answer = {"tables": ["age_at_add.csv"]}
        submit = run_team.submit_tool("analyst", [])["fn"]
        with self.assertRaisesRegex(teamtools.ToolError, r"notes may contain no digits, and yours has 0, 1, 2: the "
                                                         r"numbers live in the tables, not in notes"):
            submit(**answer, notes="The median is 21.0 days.")          # true or not: digits are refused
        with self.assertRaises(loop.StopAgent) as stop:                  # the second refusal stops it
            submit(**answer, notes="The median is in the table. Ties are sorted by name.")
        self.assertIn("notes must be at most one sentence", str(stop.exception))
        fresh = run_team.submit_tool("analyst", [])["fn"]
        self.assertEqual(fresh(**answer, notes="Ties are sorted by name, as the request says."),
                         {**answer, "notes": "Ties are sorted by name, as the request says."})
        self.assertEqual(run_team.notes_problem({"notes": ""}), "")
        self.assertEqual(run_team.notes_problem({"anomalies": ["CVE-2024-0001 has no score"]}), "")  # notes only

    def test_last_step_offers_only_submit(self):
        seen = []

        def model(reply):
            def step(messages, tools, response_schema):
                seen.append(([t["name"] for t in tools], messages[-1]["content"] if messages[-1]["role"] == "user"
                             else None))
                return reply
            return step

        outcomes = []
        tools = [{"name": "work", "description": "", "fn": lambda n: f"did {n}",
                  "parameters": {"type": "object", "properties": {"n": {"type": "integer"}}}},
                 {"name": "submit", "description": "", "ends": True, "parameters": {"type": "object", "properties": {}},
                  "fn": lambda: outcomes.pop(0)}]

        def refuse():
            raise teamtools.ToolError("refused")

        # the last step: a user message and only submit; a reply that still calls work gets no extra step
        seen.clear()
        result = loop.run("task", FakeModel([model(call("work", n=1)), model(call("work", n=2)),
                                             model(call("work", n=3))]), tools, max_steps=3, last_step_submit=True)
        self.assertEqual([names for names, _ in seen], [["work", "submit"], ["work", "submit"], ["submit"]])
        self.assertEqual(seen[2][1], "This is your last step: call submit now")
        self.assertEqual((result["stop"], result["steps"]), ("step_cap", 3))
        self.assertIn("error: unknown tool work; available tools: submit",
                      [e["result"] for e in result["events"] if e["type"] == "tool_call"])

        # a submit refused on the last step: exactly one more submit-only step
        for outcome, stop in (([refuse, '{"ok": true}'], "answer"), ([refuse, refuse], "step_cap")):
            seen.clear()
            outcomes[:] = [o if isinstance(o, str) else None for o in outcome]
            tools[1]["fn"] = lambda: (outcomes.pop(0) or refuse())
            result = loop.run("task", FakeModel([model(call("work", n=1)), model(call("submit"))]), tools,
                              max_steps=2, last_step_submit=True)
            self.assertEqual((result["stop"], result["steps"]), (stop, 3))      # max_steps 2, plus one
            self.assertEqual([names for names, _ in seen], [["work", "submit"], ["submit"], ["submit"]])
            self.assertEqual([e["extra"] for e in result["events"] if e["type"] == "last_step"], [False, True])

        # the labs: off by default
        seen.clear()
        loop.run("task", FakeModel([model(call("work", n=1)), model({"text": "done"})]), tools, max_steps=2)
        self.assertEqual([names for names, _ in seen], [["work", "submit"], ["work", "submit"]])

    def checker_scripts(self, end, runs=5, bump=None):
        """A Checker that runs `runs` different programs (the last one writes the tables), then the end."""
        code = self.table_code(self.CHECKER_SRC, bump=bump)
        return [call("run_python", code=code + f"# try {i}\n") for i in range(runs)] + end

    def test_fixture2_checker_gets_one_more_step_after_a_refused_last_submit(self):
        cap = team.AGENTS["checker"]["max_steps"]
        scripts = self.scripts()
        scripts["checker"] = self.checker_scripts(
            [calls(call("compare_tables"), call("verify_patch_list"),
                   call("submit", tables=list(team.TABLES), notes="The table has 7 rows.")),   # step 6: refused
             call("submit", tables=list(team.TABLES), notes="All tables follow the request.")])   # step 7
        code, manifest = self.run_team(["--run", "t70", "--request", "project/requests/request.md"], scripts)
        self.assertEqual(code, 0)
        checker = [a for a in manifest["agents"] if a["agent"] == "checker"][0]
        self.assertEqual((checker["stop"], checker["steps"]), ("answer", cap + 1))
        self.assertEqual(manifest["model_calls"], 1 + 2 + 3 + cap + 1)                 # the extra step counts
        offered = [names for agent, names, _ in self.fake.seen if agent == "checker"]
        self.assertEqual(offered[cap - 1:], [["compare_tables", "verify_patch_list", "submit"],
                                             ["compare_tables", "verify_patch_list", "submit"]])
        t = self.transcript("t70-checker.json")
        self.assertIn("This is your last step: call compare_tables, verify_patch_list and submit now",
                      [m["content"] for m in t["messages"] if m["role"] == "user"])
        self.assertEqual(manifest["check"]["verdict"], "agree")

    def test_the_extra_step_counts_in_max_calls(self):
        cap = team.AGENTS["checker"]["max_steps"]
        scripts = self.scripts()
        scripts["checker"] = self.checker_scripts(
            [calls(call("compare_tables"), call("verify_patch_list"),
                   call("submit", tables=list(team.TABLES), notes="The table has 7 rows.")),
             call("submit", tables=list(team.TABLES), notes="All tables follow the request.")])
        code, manifest = self.run_team(["--run", "t71", "--request", "project/requests/request.md",
                                        "--max-calls", str(1 + 2 + 3 + cap)], scripts)
        checker = [a for a in manifest["agents"] if a["agent"] == "checker"][0]
        self.assertEqual((checker["stop"], manifest["model_calls"]), ("budget", 1 + 2 + 3 + cap))
        self.assertEqual(manifest["check"]["verdict"], "agree")         # from its tool results, without a submit
        self.assertEqual(code, 1)

    def test_checker_prompt_sends_the_three_calls_together(self):
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "prompts", "checker.md")) as f:
            prompt = f.read()
        self.assertIn("Call compare_tables, verify_patch_list and submit together in one reply, in that order, right "
                      'after the run_python whose result says "All expected tables are written"', prompt)
        for name in ("analyst", "prioritizer", "checker"):
            with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "prompts", f"{name}.md")) as f:
                self.assertIn("with no digits", f.read())

    def test_verdict_and_redo_without_the_checkers_submit(self):
        scripts = self.scripts()
        bad = call("submit", tables=list(team.TABLES), notes="Row 1 differs.")
        scripts["checker"] = self.checker_scripts(
            [calls(call("compare_tables"), call("verify_patch_list"), bad), bad], runs=1, bump="age_at_add.csv")
        scripts["analyst"] += [call("run_python", code=self.table_code(self.ANALYST_SRC, bump="age_at_add.csv")),
                               call("submit", tables=["age_at_add.csv"], notes="The program now follows the request.")]
        code, manifest = self.run_team(["--run", "t72", "--request", "project/requests/request.md"], scripts)
        checker = [a for a in manifest["agents"] if a["agent"] == "checker"][0]
        self.assertEqual((checker["stop"], checker["answer"]), ("ungrounded", None))
        self.assertEqual([(r["round"], r["compare_tables"]["verdict"]) for r in manifest["check"]["rounds"]],
                         [(1, "disagree"), (2, "agree")])                          # the redo ran
        self.assertIn("analyst-r2", [a["agent"] for a in manifest["agents"]])
        self.assertEqual(manifest["check"]["verdict"], "agree")
        with open(os.path.join(self.root, "project/outputs/check-report.md")) as f:
            report = f.read()
        self.assertIn("Verdict: **agree**", report)
        self.assertIn("The Checker stopped with ungrounded before an accepted submit", report)

    def test_no_verdict_from_a_comparison_before_the_last_run_python(self):
        scripts = self.scripts()
        code = self.table_code(self.CHECKER_SRC)
        scripts["checker"] = [call("run_python", code=code), calls(call("compare_tables"), call("verify_patch_list")),
                              call("run_python", code=code + "# changed\n")]      # then never compares again
        code, manifest = self.run_team(["--run", "t73", "--request", "project/requests/request.md"], scripts)
        self.assertEqual(manifest["check"]["verdict"], "not checked")
        self.assertEqual(code, 1)

    def test_text_reply_is_not_an_answer(self):
        scripts = self.scripts()
        scripts["prioritizer"] = [call("build_patch_list"), {"text": "6 rows, done."},
                                  call("submit", products_with_no_match=["Cisco | IOS"], notes="The list is written.")]
        code, manifest = self.run_team(["--run", "t8", "--request", "project/requests/request.md",
                                        "--agents", "loader,prioritizer"], scripts)
        self.assertEqual(code, 0)
        self.assertEqual((manifest["agents"][1]["stop"], manifest["agents"][1]["steps"]), ("answer", 3))
        t = self.transcript("t8-prioritizer.json")
        self.assertEqual(t["answer"], {"products_with_no_match": ["Cisco | IOS"], "notes": "The list is written."})
        self.assertIn("reminder", [e["type"] for e in t["events"]])
        reminder = [m for m in t["messages"] if m.get("reminder")]
        self.assertEqual(len(reminder), 1)
        self.assertIn("call submit", reminder[0]["content"])

    # submit: the schema and the grounding check ------------------------------
    SAMPLE4_LOADER = ("known_exploited_vulnerabilities.csv: 1192579 bytes, sha256 "
                      "7a18e1d39343c0b69cbd1d6d79ff1d70f43e2b2b4b6a1c1e7a2d3f4e5b6c7d8, ok")

    def test_grounding_facts(self):
        found = run_team.facts("CVE-2024-0001: 1,122,340 bytes, epss 0.50000, 7 rows, 2026-11-20, sha256 " + "Ab" * 32)
        self.assertEqual(found, {("cve", "CVE-2024-0001"), ("number", "1122340"), ("number", "0.5"),
                                 ("number", "2026"), ("number", "11"), ("number", "20"), ("number", "256"),
                                 ("hash", "ab" * 32)})                                  # 256 of sha256
        events = [{"type": "tool_call", "name": "x", "result": json.dumps({"rows": "7,100", "epss": 1e-05,
                                                                           "sha256": "ab" * 32})}]
        self.assertEqual(run_team.ungrounded({"a": "7 and 100 rows, epss 0.00001, " + "AB" * 32}, events), [])
        self.assertEqual(run_team.ungrounded({"a": "rows 7100"}, events), [])               # 7,100 read as one number too
        self.assertEqual(run_team.ungrounded({"a": "18 rows"}, [{"type": "tool_call", "name": "x",
                                                                 "result": "18" + "a" * 62}]), ["18"])  # not inside a hash
        self.assertEqual(run_team.ungrounded({"a": "ab" * 31 + "a"}, events), ["ab" * 31 + "a"])   # 63 characters
        self.assertEqual(run_team.ungrounded({"a": "CVE-2025-49113"}, [{"type": "tool_call", "name": "submit",
                                                                         "result": "CVE-2025-49113"}]),
                         ["CVE-2025-49113"])                                            # submit's own errors do not count

    def test_sample4_loader_answer_is_refused(self):
        scripts = self.scripts()
        wrong = {"anomalies": [self.SAMPLE4_LOADER]}
        scripts["loader"] = [calls(call("verify_data"), call("load_and_join")), call("submit", **wrong),
                             call("submit", **wrong)]
        code, manifest = self.run_team(["--run", "t11", "--request", "project/requests/request.md",
                                        "--agents", "loader"], scripts)
        self.assertEqual(code, 1)
        self.assertEqual((manifest["agents"][0]["stop"], manifest["agents"][0]["answer"]), ("ungrounded", None))
        t = self.transcript("t11-loader.json")
        self.assertIsNone(t["answer"])
        first, second = [e for e in t["events"] if e["type"] == "tool_call" and e["name"] == "submit"]
        self.assertFalse(first["ok"])
        self.assertIn("1192579", first["result"])
        self.assertIn("7a18e1d39343c0b69cbd1d6d79ff1d70f43e2b2b4b6a1c1e7a2d3f4e5b6c7d8", first["result"])
        self.assertIn("one correction", first["result"])
        self.assertTrue(second["result"].startswith("error: stop: ungrounded:"), second["result"])
        self.assertTrue(manifest["loader"]["verify_data"]["result"]["verified"])   # the real values are still recorded

    def test_answer_with_a_cve_not_in_the_results_is_refused(self):
        # in the Loader's anomalies, where digits are allowed (notes refuse every digit: see the notes test)
        scripts = self.scripts()
        scripts["loader"] = [calls(call("verify_data"), call("load_and_join"),
                                   call("submit", anomalies=["CVE-2025-49113 has no EPSS score"])),   # invented
                             call("submit", anomalies=[])]
        code, manifest = self.run_team(["--run", "t12", "--request", "project/requests/request.md",
                                        "--agents", "loader"], scripts)
        t = self.transcript("t12-loader.json")
        first = [e for e in t["events"] if e["type"] == "tool_call" and e["name"] == "submit"][0]
        self.assertEqual(first["result"], "error: ToolError: these values are in none of your tool results: "
                                          "CVE-2025-49113. Copy every number, CVE ID and hash from a tool result, "
                                          "or leave it out. This is your one correction; a second wrong answer "
                                          "stops you without an answer.")
        self.assertEqual(t["stop"], "answer")                      # the corrected answer drops it
        self.assertEqual(t["answer"]["anomalies"], [])
        self.assertEqual(code, 0)

    def test_answer_must_match_the_schema(self):
        scripts = self.scripts()
        scripts["loader"] = [calls(call("verify_data"), call("load_and_join")),
                             call("submit", anomalies=[], hashes="ok"), call("submit", anomalies="none")]
        code, manifest = self.run_team(["--run", "t13", "--request", "project/requests/request.md",
                                        "--agents", "loader"], scripts)
        results = [e["result"] for e in self.transcript("t13-loader.json")["events"] if e.get("name") == "submit"]
        self.assertIn("$.hashes: not allowed", results[0])
        self.assertIn("$.anomalies: expected array", results[1])
        self.assertEqual(manifest["agents"][0]["stop"], "ungrounded")
        self.assertEqual(code, 1)

    def test_hung_call_is_retried(self):
        import time
        seen = []

        def slow_then_ok(messages, tools=None, response_schema=None, max_tokens=None):
            seen.append(1)
            if len(seen) == 1:
                time.sleep(3)   # a provider that never finishes its reply
            return {"text": "", "tool_calls": [{"id": f"c{len(seen)}", "name": "submit", "arguments": {"anomalies": []}}],
                    "stop": "tool_calls", "usage": {"input": 0, "output": 0}}
        with mock.patch.object(client, "complete", slow_then_ok):
            code = run_team.main(["--run", "t7", "--request", "project/requests/request.md", "--agents", "loader",
                                  "--call-timeout", "0.5", "--root", self.root, "--yes"])
        self.assertEqual(code, 0)
        self.assertEqual(self.transcript("t7-loader.json")["answer"], {"anomalies": []})
        self.assertEqual(len(seen), 2)

    def test_daily_limit_stops_the_run(self):
        def limited(messages, tools=None, response_schema=None, max_tokens=None):
            raise client.ProviderError('HTTP 429: {"error":{"message":"Rate limit exceeded: free-models-per-day"}}',
                                       status=429)
        with mock.patch.object(client, "complete", limited):
            code = run_team.main(["--run", "t5", "--request", "project/requests/request.md", "--root", self.root,
                                  "--yes"])
        with open(os.path.join(self.root, "project/outputs/t5-manifest.json")) as f:
            manifest = json.load(f)
        self.assertEqual(code, 1)
        self.assertEqual(manifest["model_calls"], 1)   # no retry, and no other agent started
        self.assertEqual([a["stop"] for a in manifest["agents"]], ["error"] * 4)

    def test_writer_run(self):
        code, manifest = self.run_team(["--run", "t4", "--request", "project/requests/request.md",
                                        "--agents", "writer", "--report", "project/milestone/README.md",
                                        "--system-file", "project/requests/inputs.md"], self.scripts())
        self.assertEqual(code, 0)
        with open(os.path.join(self.root, "project/milestone/README.md")) as f:
            self.assertEqual(f.read(), "# Report\n\n## A\n")
        t = self.transcript("t4-writer.json")
        self.assertIn("My choices.", t["messages"][0]["content"])
        self.assertEqual(t["system_files"], ["project/requests/inputs.md"])
        self.assertEqual(teamtools.WRITE_DIRS, ["project/milestone/README.md"])

    def test_describe(self):
        text = team.describe()
        for name in team.AGENTS:
            self.assertIn(f"| {name.capitalize()} |", text)
        self.assertIn("the runner (code) writes project/outputs/facts.json", text)
        self.assertIn("The Writer's write_file refuses a report", text)
        out = os.path.join(self.root, "project/requests/team.md")
        self.assertEqual(run_team.main(["--describe", "project/requests/team.md", "--root", self.root]), 0)
        with open(out) as f:
            self.assertEqual(f.read(), text)

    # facts.json and the Writer's check -----------------------------------------------
    def call_id(self, transcript, tool, step):
        return [e["id"] for e in self.transcript(transcript)["events"]
                if e.get("name") == tool and e.get("step") == step and e.get("ok")][0]

    def read_facts(self):
        with open(os.path.join(self.root, "project/outputs/facts.json")) as f:
            return json.load(f)

    def test_facts_json(self):
        code, manifest = self.run_team(["--run", "t50", "--request", "project/requests/request.md"], self.scripts())
        self.assertEqual((code, manifest["facts"]), (0, "project/outputs/facts.json"))
        facts = self.read_facts()
        self.assertEqual((facts["run"], facts["verdict"]), ("t50", "agree"))
        self.assertEqual(list(facts["tables"]), list(team.TABLES))
        analyst_call = self.call_id("t50-analyst.json", "run_python", 1)
        for name, header in team.TABLES.items():
            entry = facts["tables"][name]
            self.assertEqual(entry["file"], f"project/outputs/{name}")
            self.assertEqual(entry["sha256"], self.sha(entry["file"]))
            self.assertEqual(entry["rows"][0], header)
            self.assertEqual(entry["written_by"], {"agent": "analyst", "transcript": "project/sessions/t50-analyst.json",
                                                   "step": 1, "tool_call_id": analyst_call})
            self.assertEqual(entry["check"], "agree")
        patch = facts["patch_list"]
        self.assertEqual((patch["file"], patch["sha256"], patch["check"]),
                         ("project/outputs/patch-list.csv", self.sha("project/outputs/patch-list.csv"), "agree"))
        self.assertEqual(patch["rows"][0], rules.FIELDS)
        self.assertEqual([r[1] for r in patch["rows"][1:]], EXPECTED)
        self.assertEqual(patch["written_by"], {"agent": "prioritizer",
                                               "transcript": "project/sessions/t50-prioritizer.json", "step": 1,
                                               "tool_call_id": self.call_id("t50-prioritizer.json", "build_patch_list", 1)})
        self.assertEqual(facts["data"], manifest["loader"])                   # the data the Loader verified

    def test_facts_after_a_redo_and_a_disagreement(self):
        scripts = self.scripts()
        scripts["checker"][0] = call("run_python", code=self.table_code(self.CHECKER_SRC, bump="own_question.csv"))
        scripts["analyst"] += [call("run_python", code=self.table_code(self.ANALYST_SRC)),
                               call("submit", tables=["own_question.csv"], notes="kept")]
        self.run_team(["--run", "t51", "--request", "project/requests/request.md"], scripts)
        facts = self.read_facts()
        self.assertEqual(facts["verdict"], "disagree")
        self.assertEqual({n: e["check"] for n, e in facts["tables"].items()},
                         {n: "disagree" if n == "own_question.csv" else "agree" for n in team.TABLES})
        written = facts["tables"]["own_question.csv"]["written_by"]          # the redo wrote it last
        self.assertEqual((written["transcript"], written["step"]), ("project/sessions/t51-analyst-r2.json", 1))

    def test_facts_after_a_resume_point_to_the_earlier_run(self):
        self.run_team(["--run", "t52", "--request", "project/requests/request.md"], self.scripts())
        self.run_team(["--run", "t53", "--request", "project/requests/request.md", "--agents", "analyst,checker"],
                      self.scripts())
        facts = self.read_facts()
        self.assertEqual(facts["run"], "t53")
        self.assertEqual(facts["patch_list"]["written_by"]["transcript"], "project/sessions/t52-prioritizer.json")
        self.assertEqual(facts["tables"]["age_at_add.csv"]["written_by"]["transcript"],
                         "project/sessions/t53-analyst.json")

    def writer_run(self, run, contents):
        scripts = self.scripts()
        scripts["writer"] = [call("write_file", path="project/milestone/README.md", content=c) for c in contents] + \
                            [call("submit", report="project/milestone/README.md", headings=["A"])]
        code, manifest = self.run_team(["--run", run, "--request", "project/requests/request.md", "--agents", "writer",
                                        "--report", "project/milestone/README.md",
                                        "--system-file", "project/requests/inputs.md"], scripts)
        writes = [e for e in self.transcript(f"{run}-writer.json")["events"] if e.get("name") == "write_file"]
        return code, writes

    def test_writer_report_must_use_facts(self):
        self.run_team(["--run", "t54", "--request", "project/requests/request.md"], self.scripts())
        with open(os.path.join(self.root, "project/requests/inputs.md"), "a") as f:
            f.write("I read 40 papers.\n")
        table_sha = self.read_facts()["tables"]["trends_vendors.csv"]["sha256"]
        bad = ("# Report\n\n## A\n\nCVE-2099-0001 leads, at 0.777; 123456 rows; hash " + "ab" * 32 +
               ". CVE-2023-9999 is first.\n")
        good = (f"# Report\n\n## A\n\nCVE-2023-9999 is first (0.95000). trends_vendors.csv has sha256 {table_sha}. "
                f"I read 40 papers. Step 1 of project/sessions/t54-analyst.json.\n")
        code, writes = self.writer_run("t55", [bad, good])
        self.assertEqual(code, 0)
        self.assertFalse(writes[0]["ok"])
        for value in ("CVE-2099-0001", "0.777", "123456", "ab" * 32):              # each named
            self.assertIn(value, writes[0]["result"])
        self.assertNotIn("CVE-2023-9999", writes[0]["result"])                     # it is in the patch list
        self.assertIn("project/outputs/facts.json, project/requests/request.md, project/requests/inputs.md",
                      writes[0]["result"])
        self.assertTrue(writes[1]["ok"], writes[1]["result"])
        with open(os.path.join(self.root, "project/milestone/README.md")) as f:
            self.assertEqual(f.read(), good)

    def test_writer_without_facts_json(self):
        code, writes = self.writer_run("t56", ["# Report\n\n## A\n\n12 tables.\n"])
        self.assertFalse(writes[0]["ok"])
        self.assertIn("refused: the report holds 1 value(s)", writes[0]["result"])
        self.assertIn("project/outputs/facts.json does not exist: run the results run first", writes[0]["result"])
        self.assertFalse(os.path.exists(os.path.join(self.root, "project/milestone/README.md")))
        self.assertIsNotNone(teamtools.WRITE_CHECK)                                # set for the Writer

    def test_other_agents_have_no_report_check(self):
        teamtools.configure(write_check=lambda content: "left over from a Writer")
        self.run_team(["--run", "t57", "--request", "project/requests/request.md", "--agents", "loader,prioritizer"],
                      self.scripts())
        self.assertIsNone(teamtools.WRITE_CHECK)



class CompareTest(unittest.TestCase):
    """python3 -m agent.compare EXPECTED_DIR OUTPUT_DIR: exact cell text, run outside the agents."""

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="compare-test-")
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.expected = os.path.join(self.root, "expected")
        self.output = os.path.join(self.root, "outputs")

    def write(self, folder, name, rows, bom=False):
        os.makedirs(os.path.join(folder, os.path.dirname(name)), exist_ok=True)
        with open(os.path.join(folder, name), "w", newline="", encoding="utf-8-sig" if bom else "utf-8") as f:
            csv.writer(f).writerows(rows)

    def run_compare(self, *argv):
        from . import compare
        with mock.patch("sys.stdout", new_callable=io.StringIO) as out, \
                mock.patch("sys.stderr", new_callable=io.StringIO) as err:
            code = compare.main(list(argv) or [self.expected, self.output])
        return code, out.getvalue(), err.getvalue()

    def test_match_ignores_columns_the_expected_file_lacks(self):
        self.write(self.expected, "patch-list.csv", [["rank", "cveID"], ["1", "CVE-2024-0001"], ["2", "CVE-2023-9999"]])
        self.write(self.output, "patch-list.csv", [["rank", "cveID", "epss", "reason"],
                                                   ["1", "CVE-2024-0001", "0.9", "Known, 0.9"],
                                                   ["2", "CVE-2023-9999", "0.5", "x"]], bom=True)
        self.write(self.expected, "a.csv", [["k", "n"], ["x", "1"]])
        self.write(self.output, "a.csv", [["n", "k"], ["1", "x"]])            # columns matched by name
        code, out, _ = self.run_compare()
        self.assertEqual(code, 0)
        self.assertEqual(out, "\n2 file(s) compared: 2 match, 0 differ (0 difference(s)), 0 missing.\n")

    def test_differences_are_exact_text(self):
        self.write(self.expected, "epss.csv", [["statistic", "value"], ["min", "0.5"], ["count", "7"], ["max", "1"]])
        self.write(self.output, "epss.csv", [["statistic", "value"], ["min", "0.50000"], ["count", " 7"]])
        self.write(self.expected, "own.csv", [["group", "entries", "median_epss"], ["Known", "3", "0.1"]])
        self.write(self.output, "own.csv", [["group", "entries"], ["Known", "3"], ["Unknown", "4"]])
        self.write(self.expected, "gone.csv", [["a"], ["1"]])
        self.write(self.expected, "sub/ignored.csv", [["a"], ["1"]])          # a subfolder: not compared
        with open(os.path.join(self.expected, "notes.txt"), "w") as f:
            f.write("not a table")
        code, out, _ = self.run_compare()
        self.assertEqual(code, 1)
        self.assertEqual(out.splitlines(), [
            "epss.csv\trow 1\tvalue\texpected '0.5'\tgot '0.50000'",
            "epss.csv\trow 2\tvalue\texpected '7'\tgot ' 7'",
            "epss.csv\trow 3\tstatistic\texpected 'max'\tgot (none)",
            "epss.csv\trow 3\tvalue\texpected '1'\tgot (none)",
            f"gone.csv: missing in {self.output}",
            "own.csv\trow 0\tmedian_epss\texpected 'median_epss'\tgot (none)",
            "own.csv\trow 2\tgroup\texpected (none)\tgot 'Unknown'",
            "own.csv\trow 2\tentries\texpected (none)\tgot '4'",
            "",
            "3 file(s) compared: 0 match, 2 differ (7 difference(s)), 1 missing.",
            "Differ: epss.csv, own.csv",
            "Missing: gone.csv"])

    def test_it_never_writes(self):
        self.write(self.expected, "a.csv", [["k"], ["1"]])
        self.write(self.output, "a.csv", [["k"], ["2"]])

        def tree():
            return sorted((os.path.join(d, n), os.stat(os.path.join(d, n)).st_mtime_ns)
                          for d, _, files in os.walk(self.root) for n in files)
        before = tree()
        real_open = open

        def read_only_open(file, mode="r", *args, **kwargs):
            if any(c in mode for c in "wax+"):
                raise AssertionError(f"compare opened {file} with mode {mode}")
            return real_open(file, mode, *args, **kwargs)
        cwd = os.getcwd()
        os.chdir(self.root)
        try:
            with mock.patch("builtins.open", read_only_open):
                code, _, _ = self.run_compare("expected", "outputs")
        finally:
            os.chdir(cwd)
        self.assertEqual(code, 1)
        self.assertEqual(tree(), before)

    def test_folder_errors(self):
        os.makedirs(self.expected)
        code, out, err = self.run_compare(self.expected, os.path.join(self.root, "nope"))
        self.assertEqual((code, out), (2, ""))
        self.assertIn("is not a folder", err)
        os.makedirs(self.output)
        code, out, _ = self.run_compare()                                        # nothing to compare is not a pass
        self.assertEqual(code, 1)
        self.assertIn("holds no CSV file", out)

    def test_command_line(self):
        import subprocess
        import sys
        self.write(self.expected, "a.csv", [["k"], ["1"]])
        self.write(self.output, "a.csv", [["k"], ["1"]])
        repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        done = subprocess.run([sys.executable, "-m", "agent.compare", self.expected, self.output], cwd=repo,
                              capture_output=True, text=True)
        self.assertEqual((done.returncode, done.stdout.strip()),
                         (0, "1 file(s) compared: 1 match, 0 differ (0 difference(s)), 0 missing."))

if __name__ == "__main__":
    unittest.main()
