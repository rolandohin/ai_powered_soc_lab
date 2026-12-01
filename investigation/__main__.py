"""Offline demo: python -m investigation [--mermaid | --history]"""

import argparse
import json
from pathlib import Path

from langgraph.checkpoint.memory import InMemorySaver

from investigation.actions import OfflineExecutor
from investigation.graph import build_graph
from soc_models import AlertEnvelope

FIXTURE = Path(__file__).resolve().parent.parent / "fixtures" / "alert.json"


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the investigation graph on the offline fixture")
    parser.add_argument("--mermaid", action="store_true", help="print the graph as a Mermaid diagram")
    parser.add_argument("--history", action="store_true", help="print the checkpoint saved after each step")
    args = parser.parse_args()

    graph = build_graph(OfflineExecutor(), checkpointer=InMemorySaver())
    if args.mermaid:
        print(graph.get_graph().draw_mermaid())
        return

    alert = AlertEnvelope.model_validate_json(FIXTURE.read_text(encoding="utf-8-sig")).model_dump(mode="json")
    config = {"configurable": {"thread_id": alert["alert"]["alert_id"]}}
    final = graph.invoke({"alert": alert}, config)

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
