"""Compare expected tables with a run's tables, outside the agents.

    python3 -m agent.compare EXPECTED_DIR OUTPUT_DIR

For every CSV file in EXPECTED_DIR (not its subfolders), reads the file of the
same name in OUTPUT_DIR and compares them cell by cell as exact text:

- columns are matched by their header name; a column that only the output
  file has (such as reason in patch-list.csv) is ignored; a column of the
  expected file that the output file lacks is a difference;
- rows are compared in order: row 1 is the first row after the header; a
  row that only one file has is a difference in every compared column;
- nothing is stripped or converted: 0.5 and 0.50000 differ, as do "7" and " 7"
  (a UTF-8 byte order mark at the start of a file is not part of a cell).

It prints each difference as file, row, column, expected, got, then a summary,
and exits 0 when everything matches, 1 when something differs or is missing,
and 2 when a folder does not exist. It never writes a file.
"""
import argparse
import csv
import os
import sys


def read(path):
    """(header, rows) of a CSV file, cells as exact text."""
    with open(path, encoding="utf-8-sig", newline="") as f:
        table = list(csv.reader(f))
    return (table[0], table[1:]) if table else ([], [])


def compare_file(expected_path, output_path):
    """The differences of one file: [(row, column, expected, got)]; got is None for a missing row or column."""
    exp_header, exp_rows = read(expected_path)
    out_header, out_rows = read(output_path)
    where = {name: i for i, name in reversed(list(enumerate(out_header)))}   # first column of each name
    diffs = []
    for name in exp_header:
        if name not in where:
            diffs.append((0, name, name, None))          # the header line: the output has no such column
    for r in range(max(len(exp_rows), len(out_rows))):
        exp = exp_rows[r] if r < len(exp_rows) else None
        out = out_rows[r] if r < len(out_rows) else None
        for c, name in enumerate(exp_header):
            want = exp[c] if exp is not None and c < len(exp) else None
            got = out[where[name]] if out is not None and name in where and where[name] < len(out) else None
            if name not in where and out is not None and exp is not None:
                continue                                  # already reported once, on the header line
            if want != got:
                diffs.append((r + 1, name, want, got))
    return diffs


def show(value):
    return "(none)" if value is None else repr(value)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python3 -m agent.compare", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("expected_dir", metavar="EXPECTED_DIR")
    ap.add_argument("output_dir", metavar="OUTPUT_DIR")
    args = ap.parse_args(argv)
    for folder in (args.expected_dir, args.output_dir):
        if not os.path.isdir(folder):
            print(f"compare: {folder} is not a folder", file=sys.stderr)
            return 2
    names = sorted(n for n in os.listdir(args.expected_dir)
                   if n.endswith(".csv") and os.path.isfile(os.path.join(args.expected_dir, n)))
    matching, differing, missing, cells = [], [], [], 0
    for name in names:
        output_path = os.path.join(args.output_dir, name)
        if not os.path.isfile(output_path):
            print(f"{name}: missing in {args.output_dir}")
            missing.append(name)
            continue
        diffs = compare_file(os.path.join(args.expected_dir, name), output_path)
        for row, column, want, got in diffs:
            print(f"{name}\trow {row}\t{column}\texpected {show(want)}\tgot {show(got)}")
        cells += len(diffs)
        (differing if diffs else matching).append(name)
    print(f"\n{len(names)} file(s) compared: {len(matching)} match, {len(differing)} differ "
          f"({cells} difference(s)), {len(missing)} missing.")
    if differing:
        print("Differ: " + ", ".join(differing))
    if missing:
        print("Missing: " + ", ".join(missing))
    if not names:
        print(f"{args.expected_dir} holds no CSV file.")
    return 0 if names and not differing and not missing else 1


if __name__ == "__main__":
    sys.exit(main())
