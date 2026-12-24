"""The Checker's fixed check of project/outputs/patch-list.csv.

This module does not import rules.py and does not read kev_epss.csv: it reads
the raw KEV CSV and the raw EPSS file again, finds the matching entries with
its own code, and compares the list with them row by row:

- the list holds exactly the KEV entries whose vendorProject and product,
  trimmed, equal one row of products.csv;
- every row's fields equal the raw KEV and EPSS values;
- the ranks are 1, 2, 3, ... and every pair of neighbours is in the order of
  the rule (ransomware Known first, higher epss, earlier dueDate, lower cveID);
- the first ten rows carry a reason that names the row's epss and dueDate.
"""
import csv
import gzip
import io

MAX_PROBLEMS = 20


def _read_kev(path):
    with open(path, encoding="utf-8-sig", newline="") as f:
        return list(csv.reader(f))


def _read_epss(path, wanted):
    scores = {}
    with gzip.open(path, "rt", encoding="utf-8", newline="") as f:
        lines = (line for line in f if not line.startswith("#"))
        reader = csv.reader(lines)
        header = next(reader)
        i_cve, i_epss, i_pct = header.index("cve"), header.index("epss"), header.index("percentile")
        for row in reader:
            if row and row[i_cve] in wanted:
                scores[row[i_cve]] = (row[i_epss], row[i_pct])
    return scores


def _number(text):
    text = (text or "").strip()
    return float(text) if text else 0.0


def _cve_parts(cve_id):
    try:
        _, year, num = cve_id.split("-")
        return (0, int(year), int(num), "")
    except ValueError:
        return (1, 0, 0, cve_id)


def _in_order(a, b):
    """True when row a may come before row b under the rule."""
    ra = a["knownRansomwareCampaignUse"] == "Known"
    rb = b["knownRansomwareCampaignUse"] == "Known"
    if ra != rb:
        return ra
    ea, eb = _number(a["epss"]), _number(b["epss"])
    if ea != eb:
        return ea > eb
    da, db = a["dueDate"] or "9999-12-31", b["dueDate"] or "9999-12-31"
    if da != db:
        return da < db
    return _cve_parts(a["cveID"]) < _cve_parts(b["cveID"])


def verify(kev_csv, epss_gz, products_csv, patch_csv):
    """Return a dict: counts, the first problems found, and verdict agree or disagree."""
    problems = []

    def problem(text):
        if len(problems) < MAX_PROBLEMS:
            problems.append(text)

    table = _read_kev(kev_csv)
    head, body = table[0], table[1:]
    col = {name: head.index(name) for name in
           ("cveID", "vendorProject", "product", "knownRansomwareCampaignUse", "dueDate", "dateAdded")}

    wanted_products = {}
    with open(products_csv, encoding="utf-8-sig", newline="") as f:
        for r in csv.DictReader(f):
            wanted_products.setdefault(r["vendorProject"].strip(), set()).add(r["product"].strip())

    expected = {}
    for row in body:
        if not row:
            continue
        vendor, product = row[col["vendorProject"]].strip(), row[col["product"]].strip()
        if product in wanted_products.get(vendor, ()):
            expected[row[col["cveID"]].strip()] = row
    scores = _read_epss(epss_gz, set(expected))

    with open(patch_csv, encoding="utf-8", newline="") as f:
        listed = list(csv.DictReader(io.StringIO(f.read())))

    seen = set()
    for i, r in enumerate(listed, 1):
        cve = r.get("cveID", "").strip()
        if r.get("rank", "").strip() != str(i):
            problem(f"row {i}: rank is {r.get('rank')!r}, expected {i}")
        if cve in seen:
            problem(f"row {i}: {cve} is listed twice")
        seen.add(cve)
        raw = expected.get(cve)
        if raw is None:
            problem(f"row {i}: {cve} does not match a product of products.csv")
            continue
        for name in ("vendorProject", "product", "knownRansomwareCampaignUse", "dueDate", "dateAdded"):
            if r.get(name, "").strip() != raw[col[name]].strip():
                problem(f"row {i}: {cve} {name} is {r.get(name)!r}, the KEV file says {raw[col[name]].strip()!r}")
        epss, pct = scores.get(cve, ("", ""))
        if _number(r.get("epss")) != _number(epss) or _number(r.get("percentile")) != _number(pct):
            problem(f"row {i}: {cve} epss/percentile {r.get('epss')!r}/{r.get('percentile')!r}, "
                    f"the EPSS file says {epss!r}/{pct!r}")
        if i <= 10:
            text = r.get("reason", "")
            if not text.strip() or (epss and epss not in text) or (r.get("dueDate", "").strip() not in text):
                problem(f"row {i}: {cve} reason does not name its epss and dueDate: {text!r}")
    missing = sorted(set(expected) - seen)
    for cve in missing[:MAX_PROBLEMS]:
        problem(f"{cve} matches a product but is not in the list")

    order_errors = 0
    for i in range(len(listed) - 1):
        a, b = listed[i], listed[i + 1]
        if not _in_order(a, b):
            order_errors += 1
            problem(f"rows {i + 1} and {i + 2}: {a.get('cveID')} before {b.get('cveID')} breaks the rule")

    return {"rows_listed": len(listed), "rows_expected": len(expected), "missing": len(missing),
            "extra": len(seen - set(expected)), "order_errors": order_errors,
            "problems": problems, "verdict": "agree" if not problems else "disagree"}
