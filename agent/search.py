"""search_notes, a BM25 search over the notes in the data directory.

Every call lists and reads the notes as they are on disk at that moment, so notes
added, changed or removed between two calls are seen; it writes no file. The
formula is Okapi BM25 with k1 = 1.5, b = 0.75 and the non-negative IDF
ln(1 + (N - n + 0.5) / (n + 0.5)), so a word found in every note still scores above 0.
"""
import json
import math
import os
import re

from . import tools as tools_mod

K1 = 1.5
B = 0.75
DEFAULT_K = 3
MAX_K = 10
TEXT_CHARS = 2000
WORD = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
STOP_WORDS = frozenset("""
a an and are as at be by did do does for from has have how in is it of on or
that the this to was were what when where which who why with
""".split())


def words(text):
    """The words of text, in lower case, without stop words."""
    return [w for w in WORD.findall(text.lower()) if w not in STOP_WORDS]


def notes(folder):
    """[(id, text)] for each file directly in folder whose name ends in .md, in lower case."""
    try:
        entries = list(os.scandir(folder))
    except OSError:  # no folder: no notes
        return []
    found = []
    for entry in entries:
        if not entry.name.endswith(".md"):
            continue
        try:
            if not entry.is_file():
                continue
            with open(entry.path, "rb") as f:
                text = f.read().decode("utf-8", errors="replace")
        except OSError:  # removed or unreadable since the listing
            continue
        found.append((entry.name[:-len(".md")], text))
    return found


def check_k(k):
    if k is None:
        return DEFAULT_K
    if isinstance(k, bool) or not isinstance(k, (int, float)):
        raise ValueError(f"k must be a whole number from 1 to {MAX_K}, not {json.dumps(k)}")
    if isinstance(k, float):
        if not k.is_integer():
            raise ValueError(f"k must be a whole number from 1 to {MAX_K}, not {k}")
        k = int(k)
    if not 1 <= k <= MAX_K:
        raise ValueError(f"k must be a whole number from 1 to {MAX_K}, not {k}")
    return k


def shown(text):
    if len(text) <= TEXT_CHARS:
        return text
    return text[:TEXT_CHARS] + f"\n[truncated: {len(text)} characters in total]"


def search(query, k, folder):
    """The results list: at most k notes that hold a query word, best BM25 score first, ties by id."""
    terms = set(words(query))
    if not terms:
        return []
    docs = [(note_id, text, words(text)) for note_id, text in notes(folder)]
    if not docs:
        return []
    n_docs = len(docs)
    avgdl = sum(len(w) for _, _, w in docs) / n_docs or 1.0
    counts = []
    df = dict.fromkeys(terms, 0)
    for note_id, text, doc_words in docs:
        tf = {}
        for w in doc_words:
            if w in terms:
                tf[w] = tf.get(w, 0) + 1
        for w in tf:
            df[w] += 1
        if tf:
            counts.append((note_id, text, len(doc_words), tf))
    idf = {w: math.log(1 + (n_docs - n + 0.5) / (n + 0.5)) for w, n in df.items()}
    scored = []
    for note_id, text, dl, tf in counts:
        norm = K1 * (1 - B + B * dl / avgdl)
        score = sum(idf[w] * f * (K1 + 1) / (f + norm) for w, f in sorted(tf.items()))
        scored.append((round(score, 6), note_id, text))
    scored.sort(key=lambda item: (-item[0], item[1]))
    return [{"id": note_id, "score": score, "text": shown(text)} for score, note_id, text in scored[:k]]


def search_notes(query=None, k=None):
    if not isinstance(query, str):
        return "error: query is required and must be text"
    try:
        k = check_k(k)
    except ValueError as e:
        return f"error: {e}"
    return json.dumps({"query": query, "results": search(query, k, tools_mod.DATA_DIR)})


SEARCH_NOTES = {
    "name": "search_notes",
    "description": ("Search the notes in the data directory by words and return the best matches "
                    "first, each with its id (the file name without .md), its BM25 score and its text. "
                    "Use this instead of grep and cat to find notes: one call, no permission needed. "
                    "Words match whole and in any case (git-02 and cve-2026-4107 are one word each; "
                    "git does not match git-02); common words such as 'the' or 'which' are ignored. "
                    "A note is found only if it shares a word with the query, so try synonyms when "
                    "nothing comes back. To cover several topics, send several calls in one reply. Returns {\"query\", \"results\": [{\"id\", \"score\", \"text\"}]}; "
                    "an empty list means no note holds any of the words."),
    "parameters": {"type": "object",
                   "properties": {"query": {"type": "string",
                                            "description": "A few words to look for, e.g. 'pipeline credentials jobs' or 'git-02'"},
                                  "k": {"type": "integer", "minimum": 1, "maximum": MAX_K,
                                        "description": f"How many notes to return, 1 to {MAX_K}; {DEFAULT_K} when left out"}},
                   "required": ["query"],
                   "additionalProperties": False},
    "fn": search_notes,
    # Each note is already cut at 2,000 characters; the loop's 3,000-character clip
    # would cut the JSON of a k-note result in the middle, so the loop leaves it whole.
    "clip": False,
}
