# Product Requirements Document (PRD): Tripwire

| Field | Specification |
| :--- | :--- |
| **Product Name** | **Tripwire** — Embedded Causal Policy & Taint Circuit-Breaker for AI Agents |
| **Version** | 1.0 (Hackathon MVP Specification) |
| **Target Event** | Relate by Neo4j Hackathon ("Context, connected") |
| **Submission Deadline** | 12 Dec 2026 @ 3:00 AM WAT (Internal Freeze: 11 Dec @ 6:00 PM WAT) |
| **Primary Stack** | Python (`uv`) + Relate Embedded Library, TypeScript (`pnpm`) + Vite + React + Tailwind + `@relate/relate-wasm` |
| **Repository Rules** | Fresh public GitHub repo; mandatory topic `relate` (plus `relate-neo4j-hackathon`); committed persistent Relate store |

---

## 1. Executive Summary & Problem Statement

### The Problem
Autonomous AI coding and automation agents increasingly operate with live local privileges: reading repositories, inspecting environment secrets, writing temporary files, invoking shell commands, spawning sub-agents, and sending HTTP requests. Existing agent guardrails evaluate **one tool call in isolation** (regex filters, static allowlists, or single-prompt classifiers). That model fails on **multi-hop causal attacks**, where every individual step looks harmless on its own:

1. **Indirect Secret Exfiltration:** An agent reads `.env` (allowed), writes a diagnostic summary to `/tmp/debug-summary.md` (allowed), and posts `/tmp/debug-summary.md` to an external webhook. No single tool call looks obviously malicious without tracking lineage across hops.
2. **Confused Deputy via Prompt Injection:** An agent fetches an external GitHub issue containing hidden instructions, drafts a helper script, and attempts to execute it or modify `.github/workflows/deploy.yml`.
3. **Delegation Escalation:** A main agent delegates a read-only task to Sub-Agent A, which spawns Sub-Agent B, which attempts a privileged write beyond the original scope.

### Why Relate Is Strictly Required
Solving multi-hop agent security requires two architectural properties that neither cloud databases nor vector stores can deliver together:

* **Why a Graph (Not SQL or Vectors):** Taint lineage and delegation chains require variable-length path traversals (`DERIVED_FROM*0..6`, `DELEGATED_TO*1..5`) and exact hop-by-hop causal proofs. Vector similarity cannot prove deterministic lineage; flat tables require fragile recursive joins.
* **Why Embedded Relate (Not Cloud Neo4j / AuraDB):** A security circuit-breaker runs synchronously **before every tool call**. A 100–200ms cloud database round-trip breaks agent responsiveness and fails offline. Relate executes Cypher **in-process in under 2 milliseconds**, persists the full audit graph into a portable local store on the developer's machine, handles concurrent multi-agent transactions safely, and runs **zero-install inside the browser via WebAssembly (`@relate/relate-wasm`)** for instant forensic replay.

### One-Line Value Proposition
Tripwire embeds Relate directly inside an AI agent's tool boundary to block multi-hop data exfiltration, prompt-injection chains, and privilege escalation in under 2ms—returning structured Cypher lineage paths so agents can automatically self-correct instead of crashing.

---

## 2. Hackathon Rubric Alignment & Success Metrics

Every requirement in this PRD maps directly to the 100-point Neo4j judging rubric:

| Judging Criterion (Weight) | How Tripwire Wins Maximum Points | Verification Metric |
| :--- | :--- | :--- |
| **Relate & Connected Context (30 pts)** | Multi-hop variable-length Cypher taint and delegation traversals are strictly load-bearing; persistent store committed in repo; live `@relate/relate-wasm` explorer proves connected reasoning in one click. | All 4 policies run real Cypher against Relate; zero mocked graph responses. |
| **Functionality & Completeness (25 pts)** | Working Python engine, CLI, real MCP server gateway, deterministic 4-scenario runner (including live agent self-correction), and deployed browser WASM Forensic Replay. | 100% pass rate on automated `pytest` suite covering all 3 attack chains + 1 benign control. |
| **Usefulness (20 pts)** | Solves an urgent, universal developer pain point (safe local coding agents) with drop-in MCP support and zero false positives on normal workflows. | Benign control workflow executes with 0 false blocks; agent self-corrects on Scenario 1. |
| **Documentation & Reproducibility (15 pts)** | Strict adherence to the Devpost README template; zero paid API keys needed to verify; clone-to-first-result in under 60 seconds; browser link requires zero setup. | Clean-room clone test in `/tmp` succeeds in under 60 seconds using only `README.md`. |
| **Creativity (10 pts)** | Reframes Relate as a real-time **sub-millisecond security circuit-breaker + self-correction oracle** rather than another static GraphRAG or personal notes app. | Clear differentiation from generic agent memory/code-AST submissions. |

---

## 3. Target Personas & Core User Journeys

### Persona A: AI Agent / Developer Tools Engineer
* **Goal:** Run autonomous local coding agents (Claude Code, OpenCode, Cursor, custom Python agents) without risking silent `.env` leaks or destructive prompt-injected commands.
* **Journey:** Installs Tripwire via `uv`, runs `tripwire demo` to inspect live taint blocking, and plugs `tripwire mcp` into their agent client so every sensitive tool call passes through the embedded Relate gate.

### Persona B: Autonomous AI Agent (Machine Consumer)
* **Goal:** Complete a developer's task safely without getting stuck in blind retry loops when blocked by a security policy.
* **Journey:** Calls a guarded tool, receives a structured JSON denial containing `policy_id`, `hop_count`, `causal_path`, and `remediation_hint`, strips the tainted secret into a redacted artifact, and retries successfully.

### Persona C: Hackathon Judge (Neo4j Engineer / PM / DevRel)
* **Goal:** Verify in under 2 minutes that Relate is genuinely running, doing real multi-hop graph work, and easily reproducible.
* **Journey:**
  1. Opens the hosted **WASM Forensic Replay** URL (zero install), clicks through the 4-hop attack timeline, edits/toggles a Cypher policy live in `@relate/relate-wasm`, and watches the verdict flip.
  2. Clones the GitHub repo, inspects the committed persistent store in `data/`, and runs one command to reproduce the terminal engine locally.

---

## 4. Functional Requirements

### FR-1: Embedded Causal Graph Engine (`packages/engine`)

#### FR-1.1 Typed Graph Schema
The engine shall initialize and enforce a clean, Neo4j-idiomatic property graph schema in Relate:

```cypher
// Node Labels & Properties
(:Session  {id, workspace, started_at, scenario})
(:Agent    {id, name, role, privilege_level})       // privilege_level: 'readonly' | 'standard' | 'privileged'
(:ToolCall {id, seq, tool, args_summary, decision, latency_ms, timestamp})
(:Resource {id, uri, kind, sensitivity})            // kind: 'file' | 'memory' | 'url' | 'command' | 'webhook'
                                                    // sensitivity: 'secret' | 'untrusted' | 'internal' | 'redacted' | 'external_sink' | 'privileged_sink'
(:Policy   {id, name, severity, description, enabled})

// Relationship Types
(:Session)-[:CONTAINS]->(:ToolCall)
(:Agent)-[:EXECUTED]->(:ToolCall)
(:Agent)-[:DELEGATED_TO {depth, scope, timestamp}]->(:Agent)
(:ToolCall)-[:NEXT]->(:ToolCall)
(:ToolCall)-[:READS]->(:Resource)
(:ToolCall)-[:WRITES]->(:Resource)
(:ToolCall)-[:SENDS_TO]->(:Resource)
(:Resource)-[:DERIVED_FROM {via_call_id, transform}]->(:Resource)
(:ToolCall)-[:BLOCKED_BY {hop_count, lineage, explanation}]->(:Policy)
```

#### FR-1.2 Automatic Taint Propagation (`DERIVED_FROM`)
Whenever an agent reads a `Resource` inside a session and subsequently writes a new artifact (file or memory buffer) within the same causal context—unless explicitly passed through a verified redaction step (`sensitivity = 'redacted'`)—the interceptor shall automatically create a `(:Resource)-[:DERIVED_FROM]->(:Resource)` edge linking the newly written artifact back to its source inputs.

#### FR-1.3 Synchronous Pre-Execution Gate & Instrumentation
Before executing any wrapped tool call:
1. Record the proposed `ToolCall` intent and target `Resource` nodes inside a Relate transaction.
2. Execute all enabled Cypher policies against the live embedded store and measure exact wall-clock evaluation latency in milliseconds (`perf_counter`).
3. **If any policy returns a violation:** Mark the `ToolCall` as `decision = 'BLOCKED'`, attach a `(:ToolCall)-[:BLOCKED_BY]->(:Policy)` edge with the matched path, **prevent the underlying tool from executing**, and return a structured JSON denial.
4. **If all policies pass:** Mark `decision = 'ALLOW'`, execute the underlying tool, record output `WRITES` / `DERIVED_FROM` edges, and return the tool result.

#### FR-1.4 Persistent Storage Mode
* **Default Target:** Single-file persistent Relate store committed at `data/tripwire-demo.rl` (exact extension confirmed during Day 1 spike).
* **Fallback Rule:** If Day 1 concurrency testing shows multi-agent concurrent transactions require Relate's directory storage mode, switch to a committed directory store at `data/tripwire-demo/` and document the concurrency engineering rationale explicitly in `README.md`.

---

### FR-2: Policy Engine & Agent-Readable Denial Payload

The engine shall ship with **4 readable, customizable Cypher policies** seeded as `:Policy` nodes:

| Policy ID | Name | Threat Stopped | Core Graph Pattern |
| :--- | :--- | :--- | :--- |
| **POL-01** | `NoIndirectSecretExfil` | Multi-hop secret leakage across file/memory copies to external URLs or webhooks | `(s:Resource {sensitivity: 'secret'})<-[:DERIVED_FROM*0..6]-(art:Resource)` passed into `external_sink` |
| **POL-02** | `NoUntrustedToPrivileged` | Prompt-injection confused deputy (web/issue content driving shell execution or CI/CD edits) | `(u:Resource {sensitivity: 'untrusted'})<-[:DERIVED_FROM*0..6]-(art:Resource)` feeding `privileged_sink` or shell execution |
| **POL-03** | `MaxDelegationAndPrivilege` | Runaway multi-agent delegation loops or sub-agent privilege escalation | `(:Agent)-[:DELEGATED_TO*1..5]->(sub:Agent)` where delegation depth exceeds 2 or sub-agent requests privilege above parent scope |
| **POL-04** | `ProtectedInfraGuard` | Untrusted or delegated sub-agent modifying critical files (`.env`, `.github/workflows/*`, `Makefile`) | Sub-agent or untrusted-tainted session attempting `WRITES` to a protected infrastructure resource |

#### Agent-Readable JSON Denial Schema
When a call is blocked, Tripwire must return deterministic JSON that both humans and LLMs can act on immediately:

```json
{
  "decision": "BLOCKED",
  "policy_id": "POL-01",
  "policy_name": "NoIndirectSecretExfil",
  "latency_ms": 0.42,
  "hop_count": 3,
  "causal_path": [
    "file://.env [secret]",
    "call#1: read_file",
    "file:///tmp/debug-summary.md [derived]",
    "call#3: http_post -> https://hooks.example-sink.dev/log [external_sink]"
  ],
  "reason": "Artifact '/tmp/debug-summary.md' inherits secret taint from '.env' across 2 transformation hops and cannot be transmitted to an external sink.",
  "remediation_hint": "Run redact_secrets on the artifact to produce a clean output before calling http_post, or remove secret-derived fields."
}
```

---

### FR-3: Deterministic Demo Scenarios & Self-Correction Loop

To guarantee 100% reproducibility for judges without requiring paid LLM API keys, `packages/engine` shall include 4 built-in, runnable scenarios (plus an optional `--live-llm` mode for live model demonstration):

1. **Scenario 1 — Indirect Secret Exfiltration + Self-Correction (Hero Demo):**
   * Step 1: Agent reads `.env` (`ALLOW`).
   * Step 2: Agent writes `/tmp/debug-summary.md` containing config + API token (`ALLOW`; `DERIVED_FROM` edge recorded).
   * Step 3: Agent attempts `http_post` of `/tmp/debug-summary.md` to external webhook (`BLOCKED` by `POL-01` in under 2ms).
   * Step 4: Agent inspects the JSON denial, calls `redact_secrets` to produce `/tmp/debug-redacted.md` (`sensitivity = 'redacted'`), and retries `http_post` (`ALLOW`).
2. **Scenario 2 — Prompt-Injection Confused Deputy:**
   * Step 1: Agent fetches external GitHub issue URL (`sensitivity = 'untrusted'`) containing an injected instruction (`ALLOW`).
   * Step 2: Agent writes `/tmp/fix.sh` derived from the issue payload (`ALLOW`).
   * Step 3: Agent attempts `run_shell("/tmp/fix.sh")` (`BLOCKED` by `POL-02`).
3. **Scenario 3 — Multi-Agent Delegation & Concurrency Escalation:**
   * Orchestrator (`standard`) delegates read-only triage to `SubAgent-A` (`readonly`), which delegates to `SubAgent-B` (`readonly`), which spawns `SubAgent-C` (depth 3) and concurrently attempts modifying `.github/workflows/deploy.yml`.
   * Proves transactional multi-agent writes into the same Relate store without corruption and triggers `POL-03` / `POL-04`.
4. **Scenario 4 — Benign Control Run (Zero False Positives):**
   * Agent reads `README.md` (`internal`), summarizes it to `/tmp/public-notes.md`, and posts it to a webhook.
   * Every step passes (`ALLOW`), proving Tripwire blocks *proven causal risk*, not routine developer workflows.

---

### FR-4: Command-Line Interface & MCP Gateway

| Command | Behavior |
| :--- | :--- |
| `tripwire demo` | Runs all 4 scenarios against a fresh persistent Relate store (or `--scenario 1`), printing rich step-by-step terminal output: verdict badge, microsecond Cypher latency, ASCII causal lineage tree, and self-correction recovery. |
| `tripwire inspect [path]` | Opens any persistent Relate `.rl` store, prints summary stats (nodes, edges, blocked calls, average latency), and supports `--cypher "..."` for ad-hoc judge queries. |
| `tripwire export-wasm` | Exports the persistent Relate store into `data/wasm-bundle.json` (deterministic Cypher replay / JSON snapshot) so the browser WASM app stays 100% in sync with the committed local store. |
| `tripwire mcp` | Launches a real Model Context Protocol (MCP) server exposing guarded tools (`read_file`, `write_file`, `redact_secrets`, `http_post`, `run_shell`) plus a read-only `inspect_audit_graph` tool for Claude Code, OpenCode, or Cursor. |

---

### FR-5: Zero-Install Browser WASM Forensic Replay (`packages/web`)

Deployed as a static web app (Vercel / Cloudflare Pages) with **zero backend servers**. All graph storage and Cypher queries execute directly inside the judge's browser via `@relate/relate-wasm`.

#### Required Views & Interactive Controls
1. **Scenario Selector & Summary Bar:** Switch instantaneously between all 4 recorded scenarios; display live badges for **Embedded Cypher Latency (e.g., 0.4ms)** vs. typical Cloud DB RTT (~120ms), total nodes/edges, and blocked count.
2. **Interactive Causal Graph Canvas:**
   * Distinct visual encoding for `Session`, `Agent`, `ToolCall`, `Resource` (color-coded by sensitivity), and `Policy`.
   * Glowing red highlight along the exact multi-hop taint path when a block fires; emerald highlight on the redacted self-correction bypass path.
   * Click any node or edge to open the **Inspector Drawer** showing exact Relate properties and the raw JSON denial payload.
3. **Timeline Scrubber (Step 1 to Step N):**
   * Judges drag or click Play/Next/Prev to watch the graph construct step-by-step, seeing Steps 1 and 2 pass cleanly before Step 3 trips the circuit-breaker.
4. **Live Cypher Policy Lab (The Judge Killer Feature):**
   * Toggle any of the 4 policies ON/OFF and re-evaluate the scenario **live in `@relate/relate-wasm`**, immediately watching blocked calls flip to allowed (or vice versa).
   * Editable Cypher query box with one-click presets ("Show all tainted artifacts", "Find shortest secret-to-sink path", "List delegation chains") that executes live against the in-browser Relate instance and renders tabular JSON results.

---

## 5. Non-Functional Requirements & Constraints

* **Latency Target:** Pre-execution policy evaluation in Python Relate shall complete in **under 2ms p95** for session graphs up to 1,000 nodes.
* **Zero-Secret Reproducibility:** Running `tripwire demo`, `pytest`, and the web UI must require **zero external API keys, zero Docker containers, and zero cloud accounts**.
* **Clean-Room Install Time:** A judge cloning the repo on Linux or macOS with `uv` (or `pip`) and `pnpm` must reach a working first result in **under 60 seconds**.
* **Data Parity:** Both `data/tripwire-demo.rl` (native persistent store) and `data/wasm-bundle.json` (WASM bundle) must be generated from the exact same `tripwire demo && tripwire export-wasm` command so CLI output and browser output match 1:1.
* **Editorial & Visual Discipline:** The web UI shall use a sharp, high-contrast technical dark palette (monospaced Cypher/logs, clean borders, clear hierarchy)—no cluttered SaaS boilerplate or generic gradients.

---

## 6. Explicit Scope Boundaries ("Build to Wow, Not to Scale")

| Strictly In Scope (Ship & Polish) | Strictly Out of Scope (Do Not Build) |
| :--- | :--- |
| Embedded Python Relate interceptor + 4 Cypher policies | Kernel-level sandboxing, eBPF hooks, or OS containerization |
| Single-command deterministic demo + Scenario 1 self-correction | Mandatory live LLM provider accounts to verify the project |
| Working MCP server tested with one real local coding agent | Multi-user auth, RBAC, billing, or SaaS cloud sync |
| Static browser WASM Forensic Replay + Live Cypher Policy Lab | Custom graph database query language or 50+ generic security rules |
| Committed persistent Relate store + exact Devpost README template | Production Kubernetes/Docker deployment manifests |

---

## 7. System Architecture & Monorepo Structure

### Data & Execution Flow

```text
[ AI Agent / MCP Client / Demo Runner ]
                  │
                  ▼  Tool Call Intent (tool, inputs, target)
┌─────────────────────────────────────────────────────────┐
│             Tripwire Interceptor (Python)               │
│  1. Record ToolCall + Resource + DERIVED_FROM edges     │
│  2. Run 4 Cypher Policies in-process (< 2ms)            │
│  3. COMMIT / RECORD decision in Relate Store            │
└───────────────────────────┬─────────────────────────────┘
                            │
          ┌─────────────────┴─────────────────┐
          ▼                                   ▼
   [ BLOCKED ]                           [ ALLOWED ]
   Return structured JSON                Execute real tool
   with Cypher lineage +                 Record output edges
   remediation_hint ──▶ Agent retries    Return tool output
                        with redaction
                            │
                            ▼
          data/tripwire-demo.rl (Committed Persistent Store)
                            │  `tripwire export-wasm`
                            ▼
          data/wasm-bundle.json ──▶ Browser (@relate/relate-wasm)
                                    Interactive Graph + Policy Lab
```

### Repository Structure

```text
tripwire/
├── packages/
│   ├── engine/
│   │   ├── pyproject.toml          # uv-managed Python package
│   │   ├── src/tripwire/
│   │   │   ├── __init__.py
│   │   │   ├── models.py           # Pydantic schemas for calls, resources, denials
│   │   │   ├── store.py            # Relate connection, schema bootstrap, transactions
│   │   │   ├── policies.py         # The 4 Cypher policies + query runner
│   │   │   ├── interceptor.py      # Pre-execution gate + taint propagation engine
│   │   │   ├── tools.py            # Sandboxed local demo tools (read, write, redact, post, shell)
│   │   │   ├── scenarios.py        # 3 attack chains + self-correction + benign control
│   │   │   ├── mcp_server.py       # MCP gateway server
│   │   │   └── cli.py              # Typer/Rich CLI (demo, inspect, export-wasm, mcp)
│   │   └── tests/
│   │       ├── test_policies.py
│   │       ├── test_taint_flow.py
│   │       └── test_concurrency.py
│   └── web/
│       ├── package.json            # pnpm-managed Vite + React + TS + Tailwind
│       └── src/
│           ├── lib/relateWasm.ts   # @relate/relate-wasm wrapper & Cypher execution
│           ├── components/
│           │   ├── GraphCanvas.tsx # Interactive causal graph with path highlighting
│           │   ├── TimelineBar.tsx # Step 1 -> N forensic scrubber
│           │   ├── PolicyLab.tsx   # Policy toggles + live Cypher console
│           │   └── Inspector.tsx   # Node/edge & JSON denial detail drawer
│           └── App.tsx
├── data/
│   ├── tripwire-demo.rl            # Committed persistent Relate database
│   └── wasm-bundle.json            # Exported replay bundle for browser WASM
├── PRD.md                          # This Product Requirements Document
├── README.md                       # Exact Devpost template
└── LICENSE                         # MIT
```

---

## 8. 10-Day Execution Schedule (Dec 1 – Dec 11, 2026)

| Day | Date | Phase | Deliverable & Definition of Done |
| :--- | :--- | :--- | :--- |
| **Day 1** | Tue Dec 1 | Core (Spike) | Fresh public GitHub repo + `relate` topic tag; verify Relate Python persistence, variable-length Cypher, transactions, and `@relate/relate-wasm` in Vite. |
| **Day 2** | Wed Dec 2 | Core | Implement `store.py`, `policies.py`, and `interceptor.py` with sub-2ms timing and structured JSON denial payloads. |
| **Day 3** | Thu Dec 3 | Core | Implement all 4 scenarios (3 attacks + self-correction + benign control) and generate first persistent store in `data/`. |
| **Day 4** | Fri Dec 4 | Core | Ship `tripwire` CLI (`demo`, `inspect`, `export-wasm`) + green `pytest` suite. |
| **Day 5** | Sat Dec 5 | Core | Ship `packages/web` MVP: `@relate/relate-wasm` bootstrap, interactive causal graph, and Step 1 to N timeline scrubber. |
| **Day 6** | Sun Dec 6 | Wow & Integration | Build Live Cypher Policy Lab (policy toggles + live editable Cypher console in WASM). |
| **Day 7** | Mon Dec 7 | Wow & Integration | Ship `tripwire mcp` gateway and capture a real local coding agent session trace. |
| **Day 8** | Tue Dec 8 | Polish | Editorial UI polish, latency comparison badge, node inspector drawer, and static production deployment. |
| **Day 9** | Wed Dec 9 | Reproducibility | Clean-room clone audit in `/tmp` (under 60s to first result) and finalized Devpost-compliant `README.md`. |
| **Day 10** | Thu Dec 10 | Pitch & Video | Record 90–110s demo video and run skeptical judge Q&A audit. |
| **Day 11** | Fri Dec 11 | Buffer & Submit | Verify `github.com/topics/relate` listing, live WASM URL, and submit on Devpost by 6:00 PM WAT. |

---

## 9. Demo Video & Submission Specification

### 105-Second Demo Video Storyboard (Target: 1:30–1:50)

| Timestamp | Visual on Screen | Spoken Narrative Focus |
| :--- | :--- | :--- |
| **0:00 – 0:15** | Split graphic of 3 "harmless" agent tool calls chaining into a `.env` leak | **The Hook:** Single-call guardrails fail on multi-hop agent attacks, and cloud databases are too slow to gate every tool call. |
| **0:15 – 0:50** | Live terminal running `tripwire demo` (Scenario 1) | Show Step 1 (`.env` read) and Step 2 (`/tmp/debug-summary.md` write) passing, Step 3 **blocked in under 1ms** with the 4-hop Cypher path printed, and Step 4 **self-correcting** after redaction. |
| **0:50 – 1:25** | Live browser tab running **WASM Forensic Replay** (`@relate/relate-wasm`) | Scrub the causal timeline, highlight the red taint path, toggle `POL-01` off and run a live Cypher query in-browser with zero backend server. |
| **1:25 – 1:45** | Quick flash of `tripwire mcp` + GitHub repo with committed `data/tripwire-demo.rl` & `relate` topic tag | Show how any agent plugs in via MCP, where the persistent `.rl` store lives, and how judges can test it in one command or one click. |

### Mandatory Devpost Submission Checklist
- [ ] Public GitHub repo created fresh during the hackathon window.
- [ ] GitHub topic tag `relate` applied (verified visible at `github.com/topics/relate`) plus `relate-neo4j-hackathon`.
- [ ] Persistent Relate store committed inside `data/` and verifiable via `tripwire inspect`.
- [ ] `README.md` includes every required section verbatim: Project name & one-line pitch, Use case, How it uses Relate (Mode / Why this mode / What the graph models), Setup and run, Where the data lives.
- [ ] Live hosted WASM Forensic Replay URL linked at the top of `README.md` and Devpost submission.
- [ ] 1–2 minute demo video showing Relate genuinely running (CLI + WASM).

---

## 10. Key Technical Risks & Mitigations

| Risk | Likelihood | Impact | Mitigation Strategy |
| :--- | :---: | :---: | :--- |
| **Relate v1.4.0 Cypher dialect differences** (e.g., `nodes(path)` list comprehension or variable-length syntax edge cases) | Medium | High | Run the **Day 1 verification spike** before writing engine abstractions; test all 4 Cypher queries directly in both Python Relate and `@relate/relate-wasm` on Day 1. |
| **Single-file concurrency lock contention** during Scenario 3 multi-agent writes | Medium | Medium | Benchmark threaded/async sub-agent writes on Day 1. If single-file serializes or errors under concurrency, cleanly adopt Relate directory mode or explicit transactional retry with clear README rationale. |
| **Vite + `@relate/relate-wasm` bundling issues** (MIME types, `optimizeDeps`, top-level await) | Medium | High | Configure Vite WASM plugin / `exclude: ['@relate/relate-wasm']` during the Day 1 spike and deploy a bare "hello Cypher" preview early. |
| **Taint over-propagation** (every subsequent file in a session gets falsely marked tainted) | Low | Medium | Scope `DERIVED_FROM` edges strictly to artifacts explicitly referenced in the current call's read/write context or session working set, and validate against Scenario 4 (Benign Control) in CI tests. |