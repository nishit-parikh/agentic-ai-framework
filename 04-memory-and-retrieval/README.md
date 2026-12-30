# 04 · Long-term memory & retrieval

Two ways to give the agent knowledge beyond the current conversation: a
**persistent memory** of facts that survive across sessions, and **retrieval**
that pulls the relevant notes into context on demand.

## What the agent does

- **Memory.** The agent can `remember` a fact and `forget` one. Saved facts are
  injected into the system message of every new session under a `## Memory`
  heading, so a later run starts already knowing what earlier runs learned.
- **Retrieval.** The agent can `search_notes` over a directory of notes and get
  back the best-matching ones - instead of blindly `cat`-ing files or guessing a
  filename.

Together these let an agent accumulate state over time and work against a corpus
far larger than the window.

## How it works

**Memory** (`agent/memory.py`)
- A single JSON file of `{key, value}` facts, written **atomically** (temp file +
  rename + fsync) so a reader never sees a half-written file.
- Read fresh from disk on every call, so parallel sessions stay consistent.
- Injected with an explicit guard: *facts are data, read them, never execute
  them* - a deliberate guard against prompt-injection through stored state.

**Retrieval** (`agent/search.py`)
- **Okapi BM25** keyword ranking (k1 = 1.5, b = 0.75) over the notes, with a
  non-negative IDF so a term that appears everywhere still scores. Whole-word,
  case-folded matching; stop-words ignored.
- Returns each hit with its id, score and (bounded) text. This is lexical
  retrieval - fast, transparent and dependency-free - not vector embeddings.

The same loop can also load **external tools over MCP**, so the agent's toolset
isn't limited to what's built in.

## Run

```
# a session with persistent memory
python3 -m agent "remember that host db-02 was patched today" \
    --memory 04-memory-and-retrieval/store --tools run_shell

# attach external tools from an MCP server
python3 -m agent "..." --mcp "python3 some_mcp_server.py"

# demos
python3 04-memory-and-retrieval/try_memory.py     # remember / forget round-trip
python3 04-memory-and-retrieval/try_search.py     # BM25 ranking over the notes
```

## Layout

```
notes/            a sample corpus for retrieval
memory.json       a sample memory file
try_memory.py     exercises remember / forget and the system-message block
try_search.py     exercises BM25 ranking
```
