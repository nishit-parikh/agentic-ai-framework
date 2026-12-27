# Agentic AI Framework

A from-scratch **agentic AI framework** in Python - no agent libraries, just the
standard library and a model endpoint. It implements the hard parts of a
production-style agent directly: a ReAct loop with context compaction, a
provider-neutral model client with structured output and retries, persistent
memory, lexical retrieval, browser and screen tooling, and a verifiable
multi-agent pipeline.

Built as a progression of five self-contained stages, each adding one capability
to a shared engine (`agent/`).

## Architecture

```
                         ┌──────────────────────────────┐
   task ───────────────► │          agent/loop.py        │ ──► answer
                         │  ReAct: reason → act → observe │
                         │  compaction · context window   │
                         │  step caps · repeat guard       │
                         └───┬───────────┬────────────┬───┘
                             │           │            │
                   agent/client.py   agent/tools.py   capabilities
                   provider-neutral  gated shell +    memory · search
                   structured output  tool dispatch   browser · screen
                   retries/backoff
```

The engine speaks one neutral message format; `client.py` is the only module
that knows the provider, so any OpenAI-compatible endpoint works.

## Capabilities

| Stage | Capability | What it adds |
|---|---|---|
| [01](01-agent-orchestration) | **Agent orchestration** | supervising parallel autonomous agents with briefs, a permission gate, mailbox hand-off and automated verification |
| [02](02-reasoning-loop) | **Reasoning loop & context control** | the ReAct loop, provider-neutral client with structured output + retries, result clipping and a sliding context window |
| [03](03-session-continuity) | **Session continuity** | multi-turn sessions, a `/fix` correction path, and compaction for long runs |
| [04](04-memory-and-retrieval) | **Memory & retrieval** | a persistent fact store across sessions and BM25 note retrieval (plus external tools over MCP) |
| [05](05-web-and-screen-tools) | **Web & screen tools** | origin-locked browser automation vs. a pixel/screenshot view, with a comparison of which an agent drives better |

## Quickstart

The core needs only Python 3 and **any OpenAI-compatible endpoint** (OpenAI,
Azure OpenAI, OpenRouter, Together, Groq, a local server such as Ollama, LM Studio
or vLLM - and Anthropic and Google both expose OpenAI-compatible endpoints too).
There is no dependency on OpenAI itself. Point it at whichever provider you like
by setting four env vars:

```
export AGENT_API_BASE=https://your-provider/v1   # any OpenAI-compatible endpoint
export AGENT_API_KEY=...                          # the key that provider issues (if any)
export AGENT_MODEL=your-model                      # whichever model it serves
# optional: AGENT_TIMEOUT (seconds), AGENT_MEMORY (memory file)

python3 -m agent "Which source IP had the most failed SSH logins, and how many?" \
    --data 02-reasoning-loop/partA/data --tools run_shell --max-steps 6
```

The key is whatever your chosen provider requires - a local server may need none
at all. See each stage's README for its own commands. Stage 05 additionally needs
Playwright; the rest are standard-library only.

## Design notes

- **Provider-neutral** - any OpenAI-compatible provider (OpenAI, OpenRouter,
  Anthropic, Google, local servers, ...) works out of the box by setting four env
  vars; any other API shape is a one-file change, since `agent/client.py` is the
  only module that speaks to a provider.
- **Safe by construction** - a permission gate on shell actions, an origin lock
  on the browser, atomic memory writes, and "stored facts are data, not
  instructions" guards against prompt injection.
- **Bounded context** - clipping and windowing keep long runs inside the model's
  window instead of growing without limit.
- **Verifiable** - outputs are checked against recomputed ground truth rather
  than trusted because the model claimed them.
