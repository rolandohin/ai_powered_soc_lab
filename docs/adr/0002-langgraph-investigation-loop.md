# ADR 0002 — LangGraph for the investigation loop

- **Status:** accepted
- **Date:** 2026-12-02
- **Scope:** `investigation/` (roadmap L1–L2)

## Context

An alert often arrives with missing evidence (`missing_evidence`): no parent process event, no PowerShell script block. The triage engine reports these gaps but does not try to close them. The next step is an investigation loop that collects more evidence, stops on its own, and lets an analyst approve sensitive actions.

Requirements:

1. Bounded: the loop must stop when nothing useful remains or a budget is spent, and say what it did not run.
2. Controlled: only allow-listed actions; never SQL/SPL or commands written by a model.
3. Human approval before sensitive actions, possibly hours later.
4. Resumable after a process restart, without losing a paused investigation.
5. Auditable: the full path and every intermediate state can be inspected.
6. The verdict stays deterministic; a language model (planned in L4) may propose, never decide.

## Decision

Use LangGraph (`StateGraph`) with:

- a typed state (`investigation/state.py`) where history fields use the `operator.add` reducer so they accumulate instead of being overwritten;
- nodes `triage → analyze → (approval) → collect → analyze … → verdict`, routed by conditional edges;
- two independent stop criteria: no pending useful action, or `max_iterations` reached; unexecuted actions are recorded;
- an action catalog (`ActionSpec`) where the operator, not a model, flags `requires_approval`;
- `interrupt()` in an `approval` node, resumed with `Command(resume={"approved": [...]})`; default is deny, and only actions actually asked can be approved;
- an injected checkpointer: `InMemorySaver` for tests and demos, `SqliteSaver` to survive restarts; one `thread_id` per alert.

## Alternatives considered

- **Plain Python `while` loop.** Sufficient for L1 alone. Rejected because pausing for hours, resuming after a crash and inspecting every intermediate state would have to be rebuilt by hand (state serialization, resume points, history).
- **Celery or a job queue.** Handles retries and background work, but not graph routing, typed state or human-in-the-loop interrupts.
- **Agent framework where the LLM chooses the next step freely.** Rejected: incompatible with requirements 2 and 6, and exposed to prompt injection carried by attacker-controlled log fields.

## Consequences

- Positive: explicit, testable control flow; restart and approval come from the framework; the graph is drawn from code (`python -m investigation --mermaid`).
- Negative: a new dependency (`langgraph`, `langgraph-checkpoint-sqlite`) and its learning curve. `langsmith`, pulled in by LangGraph, emits deprecation warnings on Python 3.14 (outside this project's code).
- Constraint: on resume, a node restarts from its beginning. Code placed before `interrupt()` runs twice and must have no side effects. Actions must be safe to rerun (read-only searches are).
- The executor is offline for now (`OfflineExecutor`); a read-only Splunk executor will replace it without changing the graph.
