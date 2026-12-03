import copy
import json
from pathlib import Path

import pytest

from investigation.actions import OfflineExecutor, QueryResult
from investigation.graph import build_graph
from soc_models import AlertEnvelope

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "alert.json"
ALERT = AlertEnvelope.model_validate_json(FIXTURE.read_text(encoding="utf-8-sig")).model_dump(mode="json")


def investigate(alert=ALERT, executor=None, **inputs):
    executor = executor or OfflineExecutor()
    final = build_graph(executor).invoke({"alert": alert, **inputs})
    return final, executor


def test_graph_has_expected_nodes():
    nodes = set(build_graph(OfflineExecutor()).get_graph().nodes)
    assert {"triage", "analyze", "collect", "verdict"} <= nodes


def test_empty_results_keep_gaps_open_and_stay_inconclusive():
    final, executor = investigate()
    assert executor.calls == ["get_parent_process", "get_script_blocks"]
    assert final["iterations"] == 1
    assert final["verdict"]["verdict"] == "inconclusive"
    assert final["verdict"]["data_gaps"] == ["parent_process_event", "powershell_script_block"]


def test_successful_action_closes_its_gap():
    executor = OfflineExecutor({
        "get_parent_process": QueryResult(action="get_parent_process", status="success", events=[{"id": "p1"}]),
    })
    final, _ = investigate(executor=executor)
    assert final["verdict"]["data_gaps"] == ["powershell_script_block"]


def test_failed_actions_are_not_retried_forever():
    executor = OfflineExecutor({a: QueryResult(action=a, status="error") for a in ("get_parent_process", "get_script_blocks")})
    final, _ = investigate(executor=executor)
    assert executor.calls == ["get_parent_process", "get_script_blocks"]
    assert final["attempted_actions"] == ["get_parent_process", "get_script_blocks"]


def test_zero_budget_records_unexecuted_actions():
    final, executor = investigate(max_iterations=0)
    assert executor.calls == []
    assert final["verdict"]["unexecuted_actions"] == ["get_parent_process", "get_script_blocks"]


def test_benign_alert_collects_nothing():
    alert = copy.deepcopy(ALERT)
    alert["evidence"][0]["command_line"] = "powershell.exe Get-Date"
    final, executor = investigate(alert=alert)
    assert executor.calls == []
    assert final["verdict"]["verdict"] == "false_positive"
    assert final["verdict"]["requires_human_review"] is False


def test_log_tells_the_story_in_order():
    final, _ = investigate()
    steps = [line.split(":")[0] for line in final["log"]]
    assert steps == ["triage", "hypothesize", "analyze", "collect", "collect", "analyze", "verdict"]


# --- L2: checkpointer --------------------------------------------------------

from langgraph.checkpoint.memory import InMemorySaver


def run_with_checkpointer(thread_id="case-001"):
    graph = build_graph(OfflineExecutor(), checkpointer=InMemorySaver())
    config = {"configurable": {"thread_id": thread_id}}
    graph.invoke({"alert": ALERT}, config)
    return graph, config


def test_final_state_is_saved_under_its_thread_id():
    graph, config = run_with_checkpointer()
    snapshot = graph.get_state(config)
    assert snapshot.next == ()
    assert snapshot.values["verdict"]["verdict"] == "inconclusive"


def test_threads_are_isolated():
    graph, _ = run_with_checkpointer("case-001")
    assert graph.get_state({"configurable": {"thread_id": "case-002"}}).values == {}


def test_one_checkpoint_per_step_in_execution_order():
    graph, config = run_with_checkpointer()
    history = list(reversed(list(graph.get_state_history(config))))
    next_nodes = [snapshot.next for snapshot in history]
    assert next_nodes == [
        ("__start__",), ("triage",), ("hypothesize",), ("analyze",), ("collect",), ("analyze",), ("verdict",), (),
    ]


def test_checkpoint_keeps_the_state_of_that_moment():
    graph, config = run_with_checkpointer()
    before_collect = next(s for s in graph.get_state_history(config) if s.next == ("collect",))
    assert before_collect.values["pending_actions"] == ["get_parent_process", "get_script_blocks"]
    assert "verdict" not in before_collect.values


# --- L2.2: human approval with interrupt -------------------------------------

from langgraph.types import Command


def alert_needing_memory():
    alert = copy.deepcopy(ALERT)
    alert["missing_evidence"] = ["process_memory"]
    return alert


def start_case(executor, thread_id="case-mem"):
    graph = build_graph(executor, checkpointer=InMemorySaver())
    config = {"configurable": {"thread_id": thread_id}}
    first = graph.invoke({"alert": alert_needing_memory()}, config)
    return graph, config, first


def test_sensitive_action_pauses_the_graph_before_running():
    executor = OfflineExecutor()
    graph, config, first = start_case(executor)
    assert executor.calls == []                       # nothing ran yet
    assert first["__interrupt__"][0].value["actions"] == ["acquire_process_memory"]
    assert graph.get_state(config).next == ("approval",)


def test_approved_action_runs_after_resume():
    executor = OfflineExecutor()
    graph, config, _ = start_case(executor)
    final = graph.invoke(Command(resume={"approved": ["acquire_process_memory"]}), config)
    assert executor.calls == ["acquire_process_memory"]
    assert final["denied_actions"] == []


def test_denied_action_never_runs_and_is_reported():
    executor = OfflineExecutor()
    graph, config, _ = start_case(executor)
    final = graph.invoke(Command(resume={"approved": []}), config)
    assert executor.calls == []
    assert final["verdict"]["denied_actions"] == ["acquire_process_memory"]
    assert final["verdict"]["data_gaps"] == ["process_memory"]


def test_analyst_cannot_approve_an_action_that_was_not_asked():
    executor = OfflineExecutor()
    graph, config, _ = start_case(executor)
    graph.invoke(Command(resume={"approved": ["delete_everything"]}), config)
    assert executor.calls == []


def test_read_only_actions_do_not_ask_for_approval():
    graph = build_graph(OfflineExecutor(), checkpointer=InMemorySaver())
    final = graph.invoke({"alert": ALERT}, {"configurable": {"thread_id": "ro"}})
    assert "__interrupt__" not in final
    assert final["verdict"]["verdict"] == "inconclusive"


# --- L2.3: persistent checkpoints (SQLite) ------------------------------------

import sqlite3

from langgraph.checkpoint.sqlite import SqliteSaver


def test_paused_investigation_survives_a_restart(tmp_path):
    db = tmp_path / "cases.sqlite"
    config = {"configurable": {"thread_id": "case-restart"}}

    # Process 1: the investigation pauses for approval, then the process "dies".
    first_connection = sqlite3.connect(db, check_same_thread=False)
    graph_1 = build_graph(OfflineExecutor(), checkpointer=SqliteSaver(first_connection))
    graph_1.invoke({"alert": alert_needing_memory()}, config)
    first_connection.close()

    # Process 2: a brand-new graph and connection read the same file and resume.
    executor = OfflineExecutor()
    second_connection = sqlite3.connect(db, check_same_thread=False)
    graph_2 = build_graph(executor, checkpointer=SqliteSaver(second_connection))
    assert graph_2.get_state(config).next == ("approval",)

    final = graph_2.invoke(Command(resume={"approved": ["acquire_process_memory"]}), config)
    second_connection.close()

    assert executor.calls == ["acquire_process_memory"]
    assert final["verdict"]["verdict"] == "inconclusive"
    assert [line.split(":")[0] for line in final["log"]][:4] == ["triage", "hypothesize", "analyze", "approval"]


def test_resume_without_checkpointer_is_impossible():
    graph = build_graph(OfflineExecutor())
    graph.invoke({"alert": alert_needing_memory()})
    with pytest.raises(RuntimeError):
        graph.invoke(Command(resume={"approved": []}))
