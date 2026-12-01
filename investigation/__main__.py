"""Offline demo: python -m investigation [--mermaid | --history | --approval]"""

import argparse
import json
from pathlib import Path

from langgraph.checkpoint.memory import InMemorySaver
from langgraph.types import Command

from investigation.actions import OfflineExecutor
from investigation.graph import build_graph
from soc_models import AlertEnvelope

FIXTURE = Path(__file__).resolve().parent.parent / "fixtures" / "alert.json"


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the investigation graph on the offline fixture")
    parser.add_argument("--mermaid", action="store_true", help="print the graph as a Mermaid diagram")
    parser.add_argument("--history", action="store_true", help="print the checkpoint saved after each step")
    parser.add_argument("--approval", action="store_true",
                        help="add a 'process_memory' gap so a sensitive action needs your approval")
    args = parser.parse_args()

    graph = build_graph(OfflineExecutor(), checkpointer=InMemorySaver())
    if args.mermaid:
        print(graph.get_graph().draw_mermaid())
        return

    alert = AlertEnvelope.model_validate_json(FIXTURE.read_text(encoding="utf-8-sig")).model_dump(mode="json")
    if args.approval:
        alert["missing_evidence"].append("process_memory")
    config = {"configurable": {"thread_id": alert["alert"]["alert_id"]}}
    final = graph.invoke({"alert": alert}, config)

    while "__interrupt__" in final:
        request = final["__interrupt__"][0].value
        print(f"\n[PAUSED] {request['question']} alert={request['alert_id']}")
        approved = [
            action for action in request["actions"]
            if input(f"  approve {action}? [y/N] ").strip().lower() == "y"
        ]
        final = graph.invoke(Command(resume={"approved": approved}), config)
        print()

    if args.history:
        # get_state_history returns the newest checkpoint first; reverse for reading order.
        for snapshot in reversed(list(graph.get_state_history(config))):
            step = snapshot.metadata.get("step")
            next_nodes = ", ".join(snapshot.next) or "(end)"
            print(f"step {step:>2} | next: {next_nodes:<10} | log lines: {len(snapshot.values.get('log', []))}")
        return

    for line in final["log"]:
        print(line)
    print(json.dumps(final["verdict"], indent=2))


if __name__ == "__main__":
    main()
