"""Investigation graph: triage -> analyze -> (collect -> analyze)* -> verdict.

LangGraph concepts used here:
- State: a TypedDict every node reads; each node returns only the keys it changes.
- Nodes: plain Python functions (state -> partial update).
- Edges: fixed transitions; conditional edges: a router function picks the next node.
- Loop: collect -> analyze repeats until no useful action remains or the budget ends.
- Checkpointer (L2): the state is saved after every step, per thread_id (one case).
"""

from langgraph.graph import END, START, StateGraph

from investigation.actions import ACTION_CATALOG, ActionExecutor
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


def analyze_node(state: InvestigationState) -> dict:
    """Decide which gaps are still open and which allowed actions could close them."""
    closed = {
        ACTION_CATALOG[result["action"]]
        for result in state.get("query_results", [])
        if result["status"] == "success"
    }
    gaps = [gap for gap in state["data_gaps"] if gap not in closed]

    attempted = set(state.get("attempted_actions", []))
    proposed = []
    if _has_signal(state):
        proposed = [
            action for action, gap in ACTION_CATALOG.items()
            if gap in gaps and action not in attempted
        ]
    return {
        "data_gaps": gaps,
        "pending_actions": proposed,
        "log": [f"analyze: open_gaps={gaps or 'none'} proposed={proposed or 'none'}"],
    }


def route_after_analyze(state: InvestigationState) -> str:
    """Conditional edge: collect more evidence, or stop and decide."""
    budget = state.get("max_iterations", DEFAULT_MAX_ITERATIONS)
    if state["pending_actions"] and state["iterations"] < budget:
        return "collect"
    return "verdict"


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
            "requires_human_review": verdict != "false_positive",
        },
        "log": [f"verdict: {verdict}" + (f" (budget exhausted, not run: {unexecuted})" if unexecuted else "")],
    }


def build_graph(executor: ActionExecutor, checkpointer=None):
    """Compile the graph. With a checkpointer, every step is saved under a thread_id."""
    graph = StateGraph(InvestigationState)
    graph.add_node("triage", triage_node)
    graph.add_node("analyze", analyze_node)
    graph.add_node("collect", make_collect_node(executor))
    graph.add_node("verdict", verdict_node)

    graph.add_edge(START, "triage")
    graph.add_edge("triage", "analyze")
    graph.add_conditional_edges("analyze", route_after_analyze, {"collect": "collect", "verdict": "verdict"})
    graph.add_edge("collect", "analyze")
    graph.add_edge("verdict", END)
    return graph.compile(checkpointer=checkpointer)
