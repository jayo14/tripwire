# Tripwire

**An embedded causal circuit-breaker for AI agents, built on [Relate by Neo4j](https://relatedb.ai).**

> **Try it with nothing to install:** https://tripwire-rl.vercel.app/ (Relate compiled to WebAssembly, replaying real audit graphs in your browser)
> **Demo video (1–2 min):** _add link before submitting_

Agent guardrails usually judge one tool call at a time. The dangerous attacks are
*chains*: read a secret, copy it to a temp file, summarise it, then POST it somewhere. Every
step looks harmless alone. Tripwire records each tool call as a **graph** inside the agent's
process and asks Relate one question before every call: *"does anything upstream of this
call carry taint that must not reach this sink?"* A blocked call returns the exact causal
path and a fix, so the agent can **self-correct** instead of crashing.

## 60-second judge path

```bash
git clone https://github.com/jayo14/tripwire && cd tripwire/packages/engine
uv sync
uv run tripwire demo            # 4 scenarios, prints blocks + causal lineage (scratch store)
uv run tripwire inspect ../../data/tripwire-demo.rl \
  --cypher "MATCH (t:ToolCall {decision: 'BLOCKED'})-[:BLOCKED_BY]->(p:Policy) RETURN t.seq, t.tool, p.id, t.latency_ms"
uv run pytest -q                # 37 tests
```

No API keys, Docker, server, or cloud account. The graph lives in one file you can open:
[`data/tripwire-demo.rl`](data/tripwire-demo.rl). Prefer a UI? Open the live replay above.

## Use case

**Who:** developers running autonomous coding agents (Claude Code, Cursor, OpenCode, custom
agents) against repos that contain `.env` files, CI config and untrusted issue text.
**Problem:** a prompt-injected or merely careless agent can leak secrets or run attacker
commands through a *sequence* of individually-allowed calls.
**What connects to what:** secrets → derived files → outbound sinks; untrusted content →
artifacts → shell; agents → delegated sub-agents → privileged writes.

| # | Scenario | Result |
|---|----------|--------|
| 1 | Agent reads `.env`, writes a summary, POSTs it to a webhook (`POL-01`) | **Blocked** with a 3-hop lineage; agent runs `redact_secrets`, retries, **allowed** |
| 2 | Agent reads an external issue with a hidden injection, writes `fix.sh`, runs it (`POL-02`) | **Blocked** before execution |
| 3 | `Orchestrator → A → B → C` delegation chain writes `.github/workflows/deploy.yml` (`POL-03/04`), concurrently | **Blocked**, no lock errors |
| 4 | Read `README.md`, summarise, POST (benign control) | **Allowed**, zero false positives |

## How it uses Relate

- **Mode:** *single file* (`.rl`) for the Python engine and MCP gateway; *in memory* (WASM) for the browser replay.
- **Why single file:** the gate runs synchronously before **every** tool call, so a network
  round-trip is unacceptable. Embedded Relate runs variable-length Cypher traversals in
  process in a few milliseconds, and the whole audit trail is one portable file a judge or
  auditor can open, diff and query. Why in-memory WASM for the web: the same Cypher runs
  client-side with no backend, so the demo is zero-install.
- **What the graph models:**
  - Nodes: `Session`, `Agent` (`privilege_level`), `ToolCall` (`seq`, `tool`, `decision`, `latency_ms`), `Resource` (`uri`, `kind`, `sensitivity`), `Policy` (`enabled`).
  - Edges: `CONTAINS`, `EXECUTED`, `NEXT`, `READS`, `WRITES`, `SENDS_TO`, `DELEGATED_TO`, `DERIVED_FROM` (the taint edge), `BLOCKED_BY` (carries the lineage and explanation).
- **Graph is the logic, not decoration.** The four policies are Cypher queries over variable-length
  paths (`(art)-[:DERIVED_FROM*0..20]->(src {sensitivity:'secret'})`, `DELEGATED_TO*1..5`) stored
  and toggled as `:Policy` nodes. Remove the graph and there is nothing left to enforce.
- **Relate features used:** embedded Python library, single-file persistence, Cypher with
  variable-length paths, `EXISTS {}` subqueries and parameters, indexes, WebAssembly build,
  MCP for agents. Concurrency: a single-writer actor thread owns the connection (Relate
  connections are thread-affine), letting many agents share one store safely.

## Setup and run

Prerequisites: Python ≥3.11 and [`uv`](https://docs.astral.sh/uv/); Node 20 + pnpm only for the web UI.

```bash
# Engine, demo, tests
cd packages/engine && uv sync && uv run tripwire demo && uv run pytest -q

# Browser forensic replay (scrub steps, toggle POL-01..04 live, run your own Cypher)
uv run tripwire export-wasm && cd ../web && pnpm install && pnpm dev

# Guard a real coding agent over MCP
uv tool install "git+https://github.com/jayo14/tripwire#subdirectory=packages/engine"
tripwire connect --client claude-code --apply    # also: cursor | opencode | kilocode
```

`tripwire demo` writes to a scratch store and never touches the committed fixtures;
`tripwire demo --write` regenerates `data/` and the WASM bundle together.
Live MCP traffic is stored in `<workspace>/.tripwire/audit.rl`, never in `data/`.

## Where the data lives

| File | What |
|------|------|
| [`data/tripwire-demo.rl`](data/tripwire-demo.rl) | Persistent Relate store: 4 scenarios, 14 calls, 3 blocked |
| [`data/mcp-agent-trace.rl`](data/mcp-agent-trace.rl) | Trace captured from a real MCP stdio client session (read → write → **blocked** post → redact → allowed post) |
| [`data/wasm-bundle.json`](data/wasm-bundle.json) | Same graph exported for the browser (copy in `packages/web/public/`) |

Fixtures are deterministic (ids from `(session, seq)`, fixed epoch, portable workspace
label); CI fails if a plain `demo` run dirties them. Only `latency_ms` is live telemetry.

## Security model

Tripwire's own gate is attack surface, so it was audited and hardened. Each item below has
a regression test in [`tests/test_security_hardening.py`](packages/engine/tests/test_security_hardening.py).

- **Agent claims are untrusted.** Declared `input_uris` cannot launder taint: writes always inherit the agent's direct secret/untrusted reads, and sinks with no declared inputs inherit them too.
- **Server-side classification.** Secrets (`.env`, `.env.*`, `*.pem`, `id_rsa`, `.ssh/`, `.aws/`…) are detected by Tripwire, not by the client. A client may escalate a read (mark it `untrusted`) but can never downgrade or self-declare `redacted`; sensitivity only ratchets up.
- **URI canonicalisation.** `./.env`, `a/../.env`, `docs/../.github/workflows/x.yml` resolve to one resource, so path tricks cannot dodge `POL-04` or taint edges.
- **Read-only audit tool.** `inspect_audit_graph` rejects `SET/MERGE/DELETE/CALL/…` and multi-statement input (an agent could otherwise disable the policies with one query) and caps results at 200 rows.
- **Sandbox escape fixed.** `/tmp/tripwire-x/../../etc/passwd` previously passed the prefix check; the resolved path is now validated.
- **Honest audit trail.** Tool failures are recorded on the `ToolCall`; every write is committed.

## Mapping to the judging criteria

| Criterion | Where to look |
|-----------|---------------|
| Creativity | Causal taint lineage as a pre-execution circuit-breaker; agent self-correction from a Cypher path |
| Relate & connected context | Policies *are* Cypher traversals; `.rl` store; WASM replay; MCP; concurrency actor |
| Functionality | 4 scenarios + live MCP gateway + 37 passing tests + CI |
| Usefulness | `tripwire connect` guards Claude Code / Cursor / OpenCode in one command |
| Docs & reproducibility | This README, `packages/engine/README.md`, deterministic fixtures, CI |

## Scope & Limitations

Tripwire ships a **deterministic tool simulator**, not a live execution sandbox. The
bundled `http_post` and `run_shell` tools record intent and return canned results;
they never touch the network or spawn a process. That is deliberate: it keeps the
demo safe and reproducible, and it isolates the thing being demonstrated — the
pre-execution policy gate — from the side effects of real tool calls.

The MCP gateway guards the tools it exposes. Pointing it at a real agent means
wrapping that agent's tool implementations in `TripwireInterceptor.execute()`, which
is a small integration but is not included here. Treat the current build as a
reference implementation of the gate, not a drop-in replacement for an OS sandbox.

Known gaps: Tripwire only gates tools routed through it. An agent's *native* shell or
file tools are not intercepted, so pair it with an OS sandbox. `run_shell` taint depends on
tracked reads, not on parsing the command string. `redact_secrets` is a regex redactor
(API keys and URL credentials), not a general DLP engine.
