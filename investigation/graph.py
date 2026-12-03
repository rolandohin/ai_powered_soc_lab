"""Investigation graph: triage -> hypothesize -> analyze -> (collect -> analyze)* -> verdict.

LangGraph concepts used here:
- State: a TypedDict every node reads; each node returns only the keys it changes.
- Nodes: plain Python functions (state -> partial update).
- Edges: fixed transitions; conditional edges: a router function picks the next node.
- Loop: collect -> analyze repeats until no useful action remains or the budget ends.
- Checkpointer (L2.1): the state is saved after every step, per thread_id (one case).
- Interrupt (L2.2): the graph pauses before sensitive actions until an analyst answers.
- Model node (L4.3): a local model proposes hypotheses and an action order. Its output
  is checked against the evidence ids and the action allow-list; the policy decides.
- Knowledge (L5.2): passages from the local knowledge base are added to the model
  context with K-ids; citing a passage as evidence is rejected.
"""

from langgraph.graph import END, START, StateGraph
from langgraph.types import interrupt

from investigation.actions import ACTION_CATALOG, ActionExecutor
from investigation.context import build_context, to_toon
from investigation.llm import ModelClient, ModelError

MAX_KNOWLEDGE_PASSAGES = 3
MAX_PASSAGES_PER_DOCUMENT = 1   # measured in L5.2: without it, one runbook filled all three slots
from investigation.state import InvestigationState
from triage import build_triage_result

DEFAULT_MAX_ITERATIONS = 3


def triage_node(state: InvestigationState) -> dict:
    """Reuse the existing deterministic engine. No LLM involved."""
    triage = build_triage_result(state["alert"])
    signals = sorted({s for ev in triage["evidence"] for s in ev["signals"]})
    return {
        "triage": triage,
        "data_gaps": list(state["alert"]["missing_evidence"]),
        "iterations": 0,
        "log": [f"triage: signals={signals or 'none'}"],
    }


def _has_signal(state: InvestigationState) -> bool:
    return any(ev["signals"] for ev in state["triage"]["evidence"])


def validate_proposal(
    proposal, evidence_ids: set[str], open_gaps: list[str], knowledge_ids: set[str] = frozenset()
) -> tuple[list[dict], list[str], list[str]]:
    """Keep only what the policy allows. Returns (hypotheses, actions, rejected).

    Pydantic already checked the SHAPE of the answer. This checks its CONTENT:
    - an evidence id must exist in this case (no invented references);
    - a hypothesis must keep at least one real evidence id;
    - a knowledge passage is never evidence, and a cited K-id must have been provided;
    - an action must be in the catalog AND close a gap that is still open.
    """
    rejected = []
    hypotheses = []
    for hypothesis in proposal.hypotheses:
        for eid in hypothesis.evidence_ids:
            if eid in knowledge_ids:
                rejected.append(f"knowledge cited as evidence: {eid}")
            elif eid not in evidence_ids:
                rejected.append(f"unknown evidence id: {eid}")
        rejected += [f"unknown knowledge id: {kid}" for kid in hypothesis.knowledge_ids if kid not in knowledge_ids]
        cited = [eid for eid in hypothesis.evidence_ids if eid in evidence_ids]
        if not cited:
            rejected.append(f"hypothesis without valid evidence: {hypothesis.label}")
            continue
        references = [kid for kid in hypothesis.knowledge_ids if kid in knowledge_ids]
        hypotheses.append({**hypothesis.model_dump(), "evidence_ids": cited, "knowledge_ids": references})

    actions = []
    for action in dict.fromkeys(proposal.proposed_actions):   # dedupe, keep order
        if action not in ACTION_CATALOG:
            rejected.append(f"action not allow-listed: {action}")
        elif ACTION_CATALOG[action].closes_gap not in open_gaps:
            rejected.append(f"action closes no open gap: {action}")
        else:
            actions.append(action)
    return hypotheses, actions, rejected


def knowledge_query(state: InvestigationState) -> str:
    """Build the search question from facts the engine produced, not from raw log text."""
    signals = sorted({s for ev in state["triage"]["evidence"] for s in ev["signals"]})
    statuses = sorted({ev["decode_status"] for ev in state["triage"]["evidence"]})
    rule = state["alert"]["alert"]["rule_id"]
    gaps = ", ".join(state["data_gaps"]) or "none"
    return f"alert {rule}; signals {', '.join(signals)}; decode {', '.join(statuses)}; missing evidence {gaps}"


def retrieve_knowledge(knowledge_base, state: InvestigationState) -> tuple[list[dict], str]:
    """Return (passages with K-ids, log line). A failure only means no knowledge."""
    if knowledge_base is None:
        return [], "knowledge: none configured"
    try:
        hits = knowledge_base.search(
            knowledge_query(state), k=MAX_KNOWLEDGE_PASSAGES, max_per_document=MAX_PASSAGES_PER_DOCUMENT
        )
    except ModelError as error:
        return [], f"knowledge: unavailable ({error})"
    passages = [
        {"id": f"K{i}", "chunk_id": hit.chunk_id, "title": hit.title, "source": hit.source,
         "text": hit.text, "distance": hit.distance}
        for i, hit in enumerate(hits, start=1)
    ]
    return passages, f"knowledge: {[p['chunk_id'] for p in passages]}"


def make_hypothesize_node(model: ModelClient | None, knowledge_base=None):
    """One model call per investigation: on a CPU server it costs about a minute."""

    def hypothesize_node(state: InvestigationState) -> dict:
        if model is None or not _has_signal(state):
            status = "skipped"
            reason = "no model configured" if model is None else "no detection signal"
            return {"model_status": status, "hypotheses": [], "model_actions": [], "knowledge": [],
                    "log": [f"hypothesize: skipped ({reason})"]}

        passages, knowledge_log = retrieve_knowledge(knowledge_base, state)
        allowed = [a for a, spec in ACTION_CATALOG.items() if spec.closes_gap in state["data_gaps"]]
        try:
            answer = model.propose(to_toon(build_context({**state, "knowledge": passages})), allowed)
        except ModelError as error:
            # Degraded mode: the investigation goes on with the deterministic plan.
            return {"model_status": "unavailable", "hypotheses": [], "model_actions": [], "knowledge": passages,
                    "log": [knowledge_log, f"hypothesize: model unavailable, deterministic plan ({error})"]}

        evidence_ids = {ev["id"] for ev in state["triage"]["evidence"]}
        knowledge_ids = {p["id"] for p in passages}
        hypotheses, actions, rejected = validate_proposal(
            answer.proposal, evidence_ids, state["data_gaps"], knowledge_ids
        )
        labels = [h["label"] for h in hypotheses]
        return {
            "model_status": "ok",
            "hypotheses": hypotheses,
            "model_actions": actions,
            "knowledge": passages,
            "rejected_model_output": rejected,
            "log": [knowledge_log,
                    f"hypothesize: {labels or 'none'} actions={actions or 'none'} "
                    f"rejected={len(rejected)} ({answer.output_tokens} tok, {answer.seconds:.0f}s)"],
        }

    return hypothesize_node


def analyze_node(state: InvestigationState) -> dict:
    """Decide which gaps are still open and which allowed actions could close them."""
    closed = {
        ACTION_CATALOG[result["action"]].closes_gap
        for result in state.get("query_results", [])
        if result["status"] == "success"
    }
    gaps = [gap for gap in state["data_gaps"] if gap not in closed]

    already_decided = set(state.get("attempted_actions", [])) | set(state.get("denied_actions", []))
    proposed = []
    if _has_signal(state):
        useful = [
            action for action, spec in ACTION_CATALOG.items()
            if spec.closes_gap in gaps and action not in already_decided
        ]
        # The model may choose WHICH useful actions go first; it can never add one.
        preferred = [a for a in state.get("model_actions", []) if a in useful]
        proposed = preferred or useful
    return {
        "data_gaps": gaps,
        "pending_actions": proposed,
        "log": [f"analyze: open_gaps={gaps or 'none'} proposed={proposed or 'none'}"],
    }


def route_after_analyze(state: InvestigationState) -> str:
    """Conditional edge: ask an analyst, collect more evidence, or stop and decide."""
    budget = state.get("max_iterations", DEFAULT_MAX_ITERATIONS)
    if not state["pending_actions"] or state["iterations"] >= budget:
        return "verdict"
    if any(ACTION_CATALOG[a].requires_approval for a in state["pending_actions"]):
        return "approval"
    return "collect"


def approval_node(state: InvestigationState) -> dict:
    """Pause the graph and wait for an analyst decision on sensitive actions.

    interrupt() saves the state through the checkpointer and stops the run.
    The run resumes with Command(resume={"approved": [...]}): this node then
    starts again from the top and interrupt() returns the analyst's answer.
    Keep code before interrupt() free of side effects: it runs twice.
    """
    sensitive = [a for a in state["pending_actions"] if ACTION_CATALOG[a].requires_approval]
    answer = interrupt({
        "question": "Approve these sensitive actions?",
        "alert_id": state["alert"]["alert"]["alert_id"],
        "actions": sensitive,
    })
    approved = set(answer.get("approved", [])) & set(sensitive)
    denied = [a for a in sensitive if a not in approved]
    kept = [a for a in state["pending_actions"] if a not in denied]
    return {
        "pending_actions": kept,
        "denied_actions": denied,
        "log": [f"approval: approved={sorted(approved) or 'none'} denied={denied or 'none'}"],
    }


def route_after_approval(state: InvestigationState) -> str:
    return "collect" if state["pending_actions"] else "verdict"


def make_collect_node(executor: ActionExecutor):
    """Inject the executor so tests, replay and Splunk use the same graph."""

    def collect_node(state: InvestigationState) -> dict:
        actions = state["pending_actions"]
        results = [executor.run(action, state["alert"]).model_dump() for action in actions]
        return {
            "attempted_actions": actions,
            "query_results": results,
            "pending_actions": [],
            "iterations": state["iterations"] + 1,
            "log": [f"collect: {a} -> {r['status']}" for a, r in zip(actions, results)],
        }

    return collect_node


def verdict_node(state: InvestigationState) -> dict:
    """Explicit policy. The verdict is never produced by a language model."""
    unexecuted = state.get("pending_actions", [])
    if not _has_signal(state):
        verdict, reason = "false_positive", "no detection signal in the evidence"
    elif state["data_gaps"]:
        verdict, reason = "inconclusive", "data gaps remain: " + ", ".join(state["data_gaps"])
    else:
        verdict, reason = "inconclusive", "evidence complete; content assessment requires an analyst"
    return {
        "verdict": {
            "verdict": verdict,
            "reason": reason,
            "data_gaps": state["data_gaps"],
            "unexecuted_actions": unexecuted,
            "denied_actions": state.get("denied_actions", []),
            "requires_human_review": verdict != "false_positive",
            "model_status": state.get("model_status", "skipped"),
            "model_hypotheses": state.get("hypotheses", []),   # proposals for the analyst, not findings
            "knowledge_used": [                                 # documentation shown to the model, with sources
                {"id": p["id"], "chunk_id": p["chunk_id"], "source": p["source"]} for p in state.get("knowledge", [])
            ],
        },
        "log": [f"verdict: {verdict}" + (f" (budget exhausted, not run: {unexecuted})" if unexecuted else "")],
    }


def build_graph(executor: ActionExecutor, checkpointer=None, model: ModelClient | None = None, knowledge=None):
    """Compile the graph. With a checkpointer, every step is saved under a thread_id.
    Without a model, the hypothesize step is skipped and the plan is fully deterministic."""
    graph = StateGraph(InvestigationState)
    graph.add_node("triage", triage_node)
    graph.add_node("hypothesize", make_hypothesize_node(model, knowledge))
    graph.add_node("analyze", analyze_node)
    graph.add_node("approval", approval_node)
    graph.add_node("collect", make_collect_node(executor))
    graph.add_node("verdict", verdict_node)

    graph.add_edge(START, "triage")
    graph.add_edge("triage", "hypothesize")
    graph.add_edge("hypothesize", "analyze")
    graph.add_conditional_edges(
        "analyze", route_after_analyze, {"approval": "approval", "collect": "collect", "verdict": "verdict"}
    )
    graph.add_conditional_edges("approval", route_after_approval, {"collect": "collect", "verdict": "verdict"})
    graph.add_edge("collect", "analyze")
    graph.add_edge("verdict", END)
    return graph.compile(checkpointer=checkpointer)
