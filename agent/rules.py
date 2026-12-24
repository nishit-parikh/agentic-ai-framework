"""The fixed rules of the patch list, in code so that no model chooses them.

Matching rule: a KEV entry matches the company's list when its vendorProject
and product are equal, after trimming spaces, to the vendorProject and product
of one row of project/requests/products.csv. No fuzzy matching.

Ordering rule, applied in this order:
1. knownRansomwareCampaignUse = Known before Unknown (anything else counts as Unknown);
2. higher epss first; an entry without an EPSS score counts as 0;
3. earlier dueDate first (an entry without a dueDate goes last);
4. cveID in ascending order, by year and then by number, so that there are no ties.

The Prioritizer's tool build_patch_list uses these functions. The Checker's
tool verify_patch_list (checks.py) does not: it checks the list with its own code.
"""

FIELDS = ["rank", "cveID", "vendorProject", "product", "knownRansomwareCampaignUse",
          "epss", "percentile", "dueDate", "dateAdded", "reason"]
REASONS = 10  # the first ten rows carry a reason


def product_keys(product_rows):
    """The (vendorProject, product) pairs of products.csv, trimmed."""
    return {(r.get("vendorProject", "").strip(), r.get("product", "").strip()) for r in product_rows}


def matches(kev_row, keys):
    return (kev_row.get("vendorProject", "").strip(), kev_row.get("product", "").strip()) in keys


def epss_value(text):
    """The epss score as a number; no score counts as 0."""
    try:
        return float(text) if str(text).strip() else 0.0
    except ValueError:
        return 0.0


def cve_key(cve_id):
    """CVE-2021-44228 -> (2021, 44228); an ID of another shape sorts last, by its text."""
    parts = cve_id.strip().split("-")
    try:
        return (0, int(parts[1]), int(parts[2]), "")
    except (IndexError, ValueError):
        return (1, 0, 0, cve_id.strip())


def sort_key(row):
    ransomware = 0 if row.get("knownRansomwareCampaignUse", "").strip() == "Known" else 1
    due = row.get("dueDate", "").strip() or "9999-12-31"
    return (ransomware, -epss_value(row.get("epss", "")), due, cve_key(row.get("cveID", "")))


def reason(row):
    """A one-line reason made only of the values in the row."""
    epss = row.get("epss", "").strip()
    pct = row.get("percentile", "").strip()
    score = f"EPSS {epss} (percentile {pct})" if epss else "no EPSS score (counted as 0)"
    return (f"Ransomware use {row.get('knownRansomwareCampaignUse', '').strip() or 'Unknown'}; {score}; "
            f"due {row.get('dueDate', '').strip() or 'none'}; added {row.get('dateAdded', '').strip()}")


def patch_list(kev_rows, product_rows):
    """The matching KEV rows in patch order, as dicts with the columns FIELDS."""
    keys = product_keys(product_rows)
    rows = sorted((r for r in kev_rows if matches(r, keys)), key=sort_key)
    out = []
    for rank, r in enumerate(rows, 1):
        out.append({"rank": str(rank), "cveID": r.get("cveID", "").strip(),
                    "vendorProject": r.get("vendorProject", "").strip(), "product": r.get("product", "").strip(),
                    "knownRansomwareCampaignUse": r.get("knownRansomwareCampaignUse", "").strip(),
                    "epss": r.get("epss", "").strip(), "percentile": r.get("percentile", "").strip(),
                    "dueDate": r.get("dueDate", "").strip(), "dateAdded": r.get("dateAdded", "").strip(),
                    "reason": reason(r) if rank <= REASONS else ""})
    return out
