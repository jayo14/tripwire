# Tripwire

**Embedded Causal Policy & Taint Circuit-Breaker for AI Agents — powered by Relate by Neo4j.**

> **Live Browser WASM Forensic Replay (Zero Install):** https://tripwire-rl.vercel.app/

Tripwire embeds Relate directly inside an AI agent's tool boundary to block multi-hop data exfiltration, prompt-injection chains, and delegation privilege escalation in milliseconds—returning structured Cypher lineage paths so agents can automatically self-correct instead of crashing.

---

## Use Case

Autonomous coding agents read `.env` secrets, write temporary files, fetch external issues, spawn sub-agents, and call HTTP webhooks or shells. Single-call guardrails fail on **multi-hop causal attacks** where every individual step looks harmless in isolation:

1. **Indirect Secret Exfiltration (`POL-01`) + Self-Correction:** An agent reads `.env`, writes `/tmp/tripwire-debug-summary.md`, and attempts `http_post` to an external webhook. Tripwire blocks the exfiltration, returns the multi-hop Cypher lineage + `remediation_hint`, and the agent calls `redact_secrets` and retries cleanly.
2. **Prompt-Injection Confused Deputy (`POL-02`):** An agent fetches an external GitHub issue (`untrusted`), drafts `/tmp/tripwire-fix.sh`, and attempts `run_shell` (`privileged_sink`). Blocked before execution.
3. **Multi-Agent Delegation & Concurrency Escalation (`POL-03`, `POL-04`):** `Orchestrator` -> `SubAgent-A` -> `SubAgent-B` -> `SubAgent-C` (depth 3, privilege escalation) concurrently attempts to write `.github/workflows/deploy.yml`. Blocked transactionally without lock errors.
4. **Benign Control (`Scenario 4`):** Reading `README.md` (`internal`), summarizing to `/tmp/tripwire-public-notes.md`, and posting to a webhook passes with zero false positives.

---

## How It Uses Relate

* **Mode:**
  * **Python Engine (`packages/engine`):** Embedded single-file persistent Relate store (`relate-db` at `data/tripwire-demo.rl`) wrapped in a dedicated single-writer actor thread (`TripwireStore`) for thread-safe multi-agent concurrency.
  * **Browser Forensic Replay (`packages/web`):** In-memory `@relate/relate-wasm` (`RelateDb`) executing real Cypher queries client-side with zero backend server.
* **Why This Mode:**
  * A pre-execution security circuit-breaker runs synchronously before **every** tool call. A 100–200ms cloud database round-trip breaks agent responsiveness and fails offline. Embedded Relate executes variable-length Cypher traversals in-process in milliseconds, persists the full audit graph locally in one portable `.rl` file, and replays identically in the browser via `@relate/relate-wasm`.
* **What the Graph Models:**
  * **Nodes:** `:Session`, `:Agent` (`privilege_level`), `:ToolCall` (`seq`, `tool`, `decision`, `latency_ms`), `:Resource` (`uri`, `kind`, `sensitivity`), and `:Policy` (`POL-01`–`POL-04`, `enabled`).
  * **Relationships:** `(:Session)-[:CONTAINS]->(:ToolCall)`, `(:Agent)-[:EXECUTED]->(:ToolCall)`, `(:Agent)-[:DELEGATED_TO]->(:Agent)`, `(:ToolCall)-[:NEXT]->(:ToolCall)`, `(:ToolCall)-[:READS|WRITES|SENDS_TO]->(:Resource)`, `(:Resource)-[:DERIVED_FROM]->(:Resource)`, and `(:ToolCall)-[:BLOCKED_BY]->(:Policy)`.

---

## Setup and Run

Requires **zero external API keys, zero Docker containers, and zero cloud accounts**.

### 1. Run the Embedded Python Engine & Demo (under 60 seconds)
```bash
cd packages/engine
uv sync
uv run tripwire demo
```
`demo` writes to a scratch store under `.tripwire-workspace/` by default, so it never
modifies the committed fixtures. Add `--out <path>` to write somewhere specific, or
`--write` to regenerate `data/tripwire-demo.rl` and the WASM bundle together.

### 2. Inspect the Committed Relate Store & Run Tests
```bash
cd packages/engine
uv run tripwire inspect ../../data/tripwire-demo.rl \
  --cypher "MATCH (t:ToolCall {decision: 'BLOCKED'})-[:BLOCKED_BY]->(p:Policy) RETURN t.tool, p.id, t.latency_ms"
uv run pytest -v
```

### 3. Export & Launch Browser WASM Forensic Replay (`@relate/relate-wasm`)
```bash
cd packages/engine && uv run tripwire export-wasm
cd ../web && pnpm install && pnpm dev
```
Open the local Vite URL to scrub Steps `1..N`, inspect nodes/edges, toggle `POL-01`–`POL-04` live in `@relate/relate-wasm`, and run custom Cypher queries in the **Live Cypher Policy Lab**.

### 4. Plug-and-Play Install & Connect Any Coding Agent via MCP
Install globally with `uv` (no manual clone needed):
```bash
uv tool install "git+https://github.com/jayo14/tripwire#subdirectory=packages/engine"
```
Then inside any project, auto-configure your coding agent in one command:
```bash
tripwire connect --client claude-code --apply   # writes .mcp.json
tripwire connect --client cursor --apply        # writes .cursor/mcp.json
tripwire connect --client opencode --apply      # writes opencode.json
tripwire connect --client kilocode --apply      # writes .kilocode/mcp.json
```
Or run directly from the repo with `uv run tripwire mcp`.

---

## Where the Data Lives

* **Persistent Relate Store:** [data/tripwire-demo.rl](data/tripwire-demo.rl) (committed single-file Relate database generated by `tripwire demo --write`).
* **Browser WASM Bundle:** [data/wasm-bundle.json](data/wasm-bundle.json) (and synced copy at [packages/web/public/wasm-bundle.json](packages/web/public/wasm-bundle.json) generated by `tripwire demo --write` or `tripwire export-wasm`).

### Reproducible fixtures

The committed artifacts are a frozen snapshot. Regenerating them is reproducible:
call IDs are derived from `(session, seq)`, timestamps come from a fixed fixture
epoch, and workspace paths are stored as a portable label, so two runs produce an
identical graph. The only field that differs between runs is `latency_ms`, which is
the measured policy-evaluation time — live telemetry rather than fixture data.

`tripwire demo` defaults to a scratch store precisely so that a fresh clone stays
clean after you run it. `tripwire demo --write` is the only command that rewrites
`data/`, and it always rewrites the store and the WASM bundle together so the CLI
and browser views cannot drift apart.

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
