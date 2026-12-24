"""Fixed helpers for the code the Analyst and the Checker write in run_python.

run_python puts this file in the sandbox, so the model's code may write
`from kevlib import read_kev, read_epss, f5, f2, pct1, top`. The helpers read
the files and write the number formats of the request, so the model writes
the logic of each question and does not invent formats.

- read_kev(path): the rows of a KEV CSV (the raw catalog or kev_epss.csv) as
  dicts, keys and values stripped of spaces.
- read_epss(path): (meta, scores) from an EPSS file, .csv.gz or .csv. meta
  holds the comment line's fields, such as score_date and model_version;
  scores maps each CVE ID to its epss as a float.
- f5(x): an epss value with 5 decimals, "0.50000".
- f2(x): 2 decimals, "19.00" (the mean of days).
- pct1(a, b): 100 * a / b with 1 decimal and no % sign, "36.8".
- top(counter, n): the n most common (key, count) pairs, count highest first,
  then key in plain text order, and how many keys left out have the same
  count as the last pair kept (tied_with_10th when n is 10).

Only the standard library; no file is written.
"""
import csv
import gzip
import io

__all__ = ["read_kev", "read_epss", "f5", "f2", "pct1", "top"]


def read_kev(path):
    """The rows of a KEV CSV as dicts; keys and values stripped (the request compares stripped text)."""
    with open(path, encoding="utf-8-sig", newline="") as f:
        return [{(k or "").strip(): (v or "").strip() for k, v in row.items()} for row in csv.DictReader(f)]


def read_epss(path):
    """(meta, scores): the comment line's fields, and {cveID: epss as float} of every scored CVE."""
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rb") as f:
        text = io.TextIOWrapper(f, encoding="utf-8-sig", newline="")
        meta, scores, reader = {}, {}, None
        for line in text:
            if reader is None and line.startswith("#"):
                meta.update(part.split(":", 1) for part in line.strip().lstrip("#").split(",") if ":" in part)
                continue
            if reader is None:
                header = [h.strip() for h in next(csv.reader([line]))]
                cve, epss = header.index("cve"), header.index("epss")
                reader = True
                continue
            row = next(csv.reader([line]))
            if len(row) > max(cve, epss) and row[epss].strip():
                scores[row[cve].strip()] = float(row[epss])
    return {k.strip(): v.strip() for k, v in meta.items()}, scores


def f5(x):
    """An epss value with 5 decimals: 0.5 -> "0.50000"."""
    return f"{float(x):.5f}"


def f2(x):
    """2 decimals: 19 -> "19.00"."""
    return f"{float(x):.2f}"


def pct1(a, b):
    """100 * a / b with 1 decimal, without the % sign: (7, 19) -> "36.8". b must not be 0."""
    if not b:
        raise ZeroDivisionError(f"pct1({a!r}, {b!r}): the share of an empty group is not defined")
    return f"{100 * a / b:.1f}"


def top(counter, n):
    """([(key, count), ...], tied): the n most common keys of a Counter (or dict), count highest first, then
    key in plain text order (sorted on the key, so CWE-787 before CWE-79); tied is the number of keys left out
    that have the same count as the last key kept, 0 when there is none."""
    ranked = sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))
    kept = ranked[:n]
    if not kept:
        return [], 0
    last = kept[-1][1]
    return kept, sum(1 for _, count in ranked[n:] if count == last)
