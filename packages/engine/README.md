# tripwire (engine)

Embedded causal policy and taint circuit-breaker for AI agents, backed by an
embedded Relate graph store. This package provides the interceptor, the four
Cypher policies, the CLI, and the MCP gateway.

## Install

```bash
uv sync   # from packages/engine
```

Requires Python 3.11+.

## Commands

| Command | Purpose |
| --- | --- |
| `tripwire demo` | Run the four deterministic scenarios against a scratch store |
| `tripwire demo --write` | Regenerate the committed fixtures in `data/` |
| `tripwire demo --out <path>` | Write the store to a specific path |
| `tripwire inspect [store] --cypher "..."` | Summarise a store or run ad-hoc Cypher |
| `tripwire export-wasm` | Export a store to the browser replay bundle |
| `tripwire mcp` | Start the MCP stdio gateway |
| `tripwire connect --client <c> --apply` | Write MCP config for Claude Code, Cursor, OpenCode or KiloCode |

`demo` writes to `.tripwire-workspace/demo-scratch.rl` by default so a clone stays
clean. Only `--write` touches the tracked fixtures, and it regenerates the store and
the WASM bundle together.

## Architecture

```
cli.py          Typer commands
interceptor.py  synchronous pre-execution gate, taint propagation
policies.py     POL-01..POL-04 Cypher policies + denial formatting
store.py        thread-safe single-writer actor around embedded Relate
scenarios.py    the four demo scenarios
exporter.py     store -> browser JSON bundle (scrubs host paths)
mcp_server.py   MCP tools wrapped in the gate
tools.py        deterministic, zero-network tool simulator
```

Every tool call is evaluated **before** execution: the proposed `:ToolCall` node and
its `READS`/`WRITES`/`SENDS_TO` edges are written to the graph, the policies run
against that graph, and only an `ALLOW` verdict invokes the underlying tool. A
`BLOCKED` verdict returns a `PolicyDenial` with the causal path and a remediation
hint so the agent can self-correct.

`TripwireStore` routes all Cypher through one owner thread because Relate
connections are thread-affine and hold an exclusive lock on the `.rl` file. That
keeps multi-agent writes serialised without exposing lock errors to callers.

## Policies

| ID | Name | Blocks |
| --- | --- | --- |
| POL-01 | NoIndirectSecretExfil | secret-tainted artifacts reaching external sinks |
| POL-02 | NoUntrustedToPrivileged | untrusted input driving shell or privileged sinks |
| POL-03 | MaxDelegationAndPrivilege | delegation depth > 2, or privilege escalation |
| POL-04 | ProtectedInfraGuard | sub-agents or tainted sessions editing `.env`, workflows, Makefile |

Policies live as `:Policy` nodes, so `store.set_policy_enabled()` flips a policy for
the next evaluation — that is what the browser policy toggles exercise.

## Determinism

Fixtures are reproducible: call IDs derive from `(session, seq)`, timestamps come
from a fixed epoch, and workspace paths are stored as a portable label. Only
`latency_ms` varies between runs because it is measured.

## Tests

```bash
uv run pytest -q
```

The suite covers each attack chain, the benign control (zero false positives),
concurrent delegation, MCP end-to-end blocking plus self-correction, sandbox
containment, and fixture reproducibility.

## Security hardening

See "Security model" in the root README. In short: taint cannot be laundered through
declared `input_uris`, secrets are classified server-side, URIs are canonicalised,
`inspect_audit_graph` is read-only and row-capped, and the sandbox validates resolved
paths. Regression tests: `tests/test_security_hardening.py`.
