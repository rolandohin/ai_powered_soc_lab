import copy
import json
from pathlib import Path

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
    assert steps == ["triage", "analyze", "collect", "collect", "analyze", "verdict"]
