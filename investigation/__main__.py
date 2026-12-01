"""Offline demo: python -m investigation [--mermaid]"""

import argparse
import json
from pathlib import Path

from investigation.actions import OfflineExecutor
from investigation.graph import build_graph
from soc_models import AlertEnvelope

FIXTURE = Path(__file__).resolve().parent.parent / "fixtures" / "alert.json"


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the investigation graph on the offline fixture")
    parser.add_argument("--mermaid", action="store_true", help="print the graph as a Mermaid diagram")
    args = parser.parse_args()

    graph = build_graph(OfflineExecutor())
    if args.mermaid:
        print(graph.get_graph().draw_mermaid())
        return

    alert = AlertEnvelope.model_validate_json(FIXTURE.read_text(encoding="utf-8-sig")).model_dump(mode="json")
    final = graph.invoke({"alert": alert})
    for line in final["log"]:
        print(line)
    print(json.dumps(final["verdict"], indent=2))


if __name__ == "__main__":
    main()
