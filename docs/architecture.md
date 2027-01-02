# System Architecture

IMTREX is an **autonomous penetration testing system driven by multiple LLM agents**: a single Go
backend binary with the Next.js frontend and an embedded PocketBase runtime (pure-Go SQLite) built
in, with the agent runtime and LLM wire transport internalized under
[`internal/agentkit`](../internal/agentkit) (Apache-2.0 provenance in
[`internal/agentkit/LICENSE`](../internal/agentkit/LICENSE) and
[`internal/agentkit/NOTICE`](../internal/agentkit/NOTICE)).

At its core is a **dual-graph architecture**, plus the two autonomy mechanisms built around it:
**process-level information exchange between workers** and a **multi-round shared todolist that
keeps the planner's attack chain stable**.

## Layers

```mermaid
flowchart TB
  subgraph FE["Frontend Next.js (embedded in the single binary via go:embed)"]
    UI["Dashboard - Tasks - Assets - Coverage graph - Traffic - Workspace - System settings"]
  end
  subgraph SRV["server (Go + Gin + embedded PocketBase)"]
    API["/pb/api/* allowlisted PocketBase + /api/* Gin control-plane + SSE"]
    ADMIN["Opt-in loopback Admin UI 127.0.0.1:8090/_/"]
    ENG["engine scheduling loop"]
    MGR["Manager task / engine / store lifecycle"]
  end
  subgraph AG["agent (internal/agentkit)"]
    GO["goals goal decomposition + scope extraction"]
    PL["planner the only producer of intents"]
    WK["worker executors xN"]
    MA["mainagent human-in-the-loop"]
  end
  subgraph DB["Embedded PocketBase (SQLite WAL in ./pb_data)"]
    AGRAPH["asset graph assets / companies / task_scope"]
    EGRAPH["exploration graph exploration_nodes / anchors / activity"]
  end
  subgraph SUB["Supporting subsystems"]
    PROXY["traffic recording proxy MITM + CA trail"]
    GUARD["guard / intercept tool approval gate"]
    ENR["enrich async DNS / HTTP completion"]
    EXT["MCP - skills - memory - report"]
  end

  UI -->|HTTP| API
  ADMIN --> DB
  API --> MGR --> ENG
  ENG --> PL
  ENG --> WK
  API --> MA
  API --> GO
  PL --> DB
  WK --> DB
  MA --> DB
  GO --> DB
  WK -->|"Bash / HTTP fully recorded"| PROXY
  WK --> GUARD
  WK --> ENR
  PL -.-> EXT
  WK -.-> EXT
  MA -.-> EXT
```

| Layer | Responsibility |
| --- | --- |
| **Frontend** | Next.js static export, embedded into the single binary with `go:embed`; visualizes tasks / assets / exploration chains / coverage graphs, plus human-in-the-loop chat |
| **server** | PocketBase `/pb/api/*` perimeter + retained Gin `/api/*` routing ([`server/api/router.go`](../server/api/router.go)), PocketBase JWT auth, SSE, and opt-in loopback Admin UI; `Manager` owns the lifecycle of tasks, engines and stores |
| **engine** | One `plannerLoop` plus N worker goroutines per task; intent claiming, timeout / pause / drain |
| **agent** | goals / planner / worker / mainagent built on `internal/agentkit`; `ToolSet` exposes both graphs as LLM tools |
| **db** | Embedded PocketBase (`core.App`) persistence for both graphs across 68 collections in pure-Go SQLite WAL (`./pb_data`); compiled Go migrations and secret/validation hooks run on startup |
| **Supporting** | Recording MITM proxy, approval gate, async enrichment, MCP / skills / memory / reports |

## Embedded PocketBase & Storage Isolation

- **Single binary:** PocketBase (`ganigeorgiev.com/pocketbase/pocketbase`) runs in-process inside
  `cmd/imtrex`; `:8787` serves `/pb/api/*` (allowlisted collections + Realtime), retained Gin
  `/api/*` control-plane endpoints, and the embedded Next.js UI.
- **Isolated `pb_data`:** The PocketBase database (`data.db`, `auxiliary.db`, WAL files, and the
  owner-only `.imtrex-admin.sock`) lives in a sibling `pb_data/` directory (default
  `<BaseDir>/pb_data`, `IMTREX_PB_DATA_DIR` / `-pb-data`, `./pb_data:/app/pb_data` in Docker
  Compose). `traffic/` FTS5, `evidence/` blobs, and `archivestore/` payloads remain in `./data`.
- **Workspace and runner confinement:** `pb_data` and `keys` are outside `./data`, blocked by
  `protectedWorkspaceRoots`, and never mounted into `imtrex-runner`.
- **Secrets:** `keys/secret.key` holds the AES-256-GCM SecretBox key; all sealed fields are
  `Hidden: true` and masked by hooks. Live CLI operations (`backup`, `reset-password`, `superuser`,
  `user`) delegate over the local admin socket; `-rotate-secrets` runs offline under `.imtrex.lock`.
- **Admin UI:** Disabled by default (`IMTREX_PB_ADMIN_UI=false`); when enabled it listens only on
  loopback `127.0.0.1:8090/_/` unless `IMTREX_PB_ADMIN_ALLOW_NON_LOOPBACK=true` is explicitly set.
- **v3.0.0 clean-slate cutover:** PostgreSQL (`IMTREX_PG_DSN`, `db/schema.sql`, `pgx`) is removed
  with no data migrator; legacy v1–v3 task archives fail closed.

## Dual-Graph Architecture: Exploration Graph + Asset Graph

The system splits "**what the target is**" and "**how far it has been tested**" into two graphs
that are independent of each other but linked through anchors:

- **Asset graph (globally shared)**: the single source of truth for assets, shared across tasks.
  Nodes are `root_domain / subdomain / ip / service / app / endpoint` and belong to a company; the
  `domain -> subdomain -> service -> endpoint` parent/child relationships and dedupe keys are
  computed by the program, with agents submitting only raw information.
- **Exploration graph (one per task)**: the "thinking and progress" trace of a single task. Nodes
  are `goal / intent / fact / finding / hint`, connected into a **lineage chain** by edges such as
  `spawns / derived_from / yields / proves`, answering "which facts this direction derived from,
  and what it produced".
- **Linked by anchors**: `exploration_anchors(node_id, asset_id)` anchors intents, facts, and
  findings onto concrete assets. That lets you see which assets an exploration direction is hitting,
  and conversely look up which intents have tested a given asset in this task and which facts they
  produced. It also powers **asset test coverage** and the **asset coverage graph** (in-scope assets
  with tested ones highlighted).

```mermaid
flowchart LR
  subgraph EG["Exploration graph (per task - progress chain)"]
    direction TB
    G["goal"]
    I1["intent A"]
    F1["fact"]
    I2["intent B"]
    FD["finding"]
    G -->|spawns| I1
    I1 -->|yields| F1
    F1 -->|derived_from| I2
    I2 -->|proves| FD
  end
  subgraph AG["Asset graph (globally shared - source of truth)"]
    direction TB
    RD["root_domain"]
    SD["subdomain"]
    SV["service"]
    EP["endpoint"]
    RD --> SD --> SV --> EP
  end
  I1 -. anchor .-> SD
  F1 -. anchor .-> SV
  I2 -. anchor .-> EP
  FD -. anchor .-> EP
```

> Division of labour: the **planner** reads the state of the exploration graph, judges the goal, and
> dispatches **intents** into the frontier only when there is a genuinely uncovered direction; a
> **worker** claims **one intent**, executes it with real tools, writes new assets / facts /
> findings back into both graphs, and stops. The asset graph holds shared facts; the exploration
> graph is the per-task progress chain.

## Engine and the Intent Lifecycle

The engine is an **event-driven** loop: any change to the graph wakes the planner, the planner
dispatches intents, a worker claims one, executes it and writes back, and that write-back triggers
the next round — until the goal is proved (`prove_goal`).

```mermaid
sequenceDiagram
  autonumber
  participant EV as graph-change debounce
  participant P as planner
  participant FR as frontier intent queue
  participant W as worker
  participant PX as recording proxy
  participant DB as both graphs + activity

  EV-->>P: wake
  P->>DB: read state (graph_overview prefetch + coverage/scope)
  P->>FR: dispatch 0..N intents (with asset_ids)
  Note over P,FR: most wake-ups dispatch 0 - no new direction means done
  W->>FR: claimNext claims one intent
  W->>DB: fetch the raw assets for the intent's asset_ids as starting information
  W->>PX: execute with real tools (Kali / Bash / HTTP)
  PX-->>W: response (fully recorded + CA verified)
  W->>DB: write back fact / asset / finding + per-step activity
  DB-->>EV: graph changed
  EV-->>P: wake again (loop closed)
```

## Process-Level Information Exchange Between Workers

In a deep exploration, many valuable observations (an error message, a snippet of a response, a
hidden parameter) show up **during one worker's execution** without necessarily being written up as
a formal fact. To avoid duplicated effort and let workers along a chain stand on each other's
shoulders, workers can **search across other workers' execution traces**:

- `search_all_worker_traces(q)`: keyword search across **the execution traces of other work in this
  task** (automatically excluding the steps of your own intent); hits carry an `intent_id`;
- `list_worker_traces` / `get_worker_trace(intent_id, step_ids=[...])`: first see which work has
  run, then pull the full content of specific steps of a particular work to exchange details.

Even when no corresponding fact exists in the exploration graph yet, later workers can reuse
observations made during someone else's run — **information flows between workers at the granularity
of execution traces** while boundaries stay intact (each worker still only works on the single
intent it claimed).

```mermaid
flowchart LR
  WA["worker A (intent #12)"] -->|"per-step activity"| ACT[("exploration graph - activity trace store")]
  WB["worker B (intent #34)"] -->|"per-step activity"| ACT
  WC["worker C (intent #56)"] ==>|"1) search_all_worker_traces(q)"| ACT
  ACT ==>|"2) hits from A/B's steps (own excluded)"| WC
  WC ==>|"3) get_worker_trace(id, step_ids)"| ACT
  ACT ==>|"4) return full trace content"| WC
```

## The Planner's Multi-Round Shared Todolist

A real attack chain is usually a **multi-step sequence with ordering dependencies** (e.g. find an
injection point -> obtain credentials -> move laterally -> escalate privileges), and dispatching all
of it in parallel at once only causes chaos. The planner therefore keeps a **planning todolist that
is retained per task and shared across wake-ups**:

- The planner is event-driven — any graph change wakes it, but **every wake-up is a fresh session**;
  the shared todolist lets it **record a serial exploitation chain once** and then **dispatch
  intents step by step across later rounds**, instead of expanding the whole chain up front in a
  single round.
- Each round only dispatches an intent for the next step whose prerequisite steps are complete and
  whose required facts already exist, and updates the list as things progress (marking steps
  complete once a fact satisfies them).

```mermaid
flowchart TB
  subgraph TODO["Shared todolist (retained per task - persists across wake-ups)"]
    direction LR
    T1["1 injection point [done]"]
    T2["2 obtain credentials [in progress]"]
    T3["3 lateral movement [blocked on prerequisite]"]
    T4["4 privilege escalation [blocked on prerequisite]"]
    T1 -.prerequisite met.-> T2 -.-> T3 -.-> T4
  end
  R1["round 1 wake-up dispatch intent (1)"] --> T1
  R2["round 2 ((1) produced a fact) dispatch intent (2)"] --> T2
  R3["round 3 ((2) produced a fact) dispatch intent (3)"] --> T3
```

The attack chain keeps progressing steadily without repetition or out-of-order execution, even in an
event-driven, stateless-session environment.

## Further Reading

- [API Endpoints](api-endpoints.md) — PocketBase `/pb/api/*` allowlist, retained Gin `/api/*` routes, and SSE reference
- [Side Questions (`/btw`)](../sidequestion/README.md) — Context-snapshot Q&A architecture
- [Vulnerability Traffic Evidence](vulnerability-traffic-evidence.md) — Traffic capture & finding evidence binding
- Reference inspiration: [oritera/Cairn](https://github.com/oritera/Cairn)
