"""Offline demo of the investigation graph.

    python -m investigation                       run on the fixture alert
    python -m investigation --mermaid             print the graph as Mermaid
    python -m investigation --history             print one line per checkpoint
    python -m investigation --approval            ask you to approve a sensitive action
    python -m investigation --context             show the model context and compare formats (L3)
    python -m investigation --ask-model           send the context to the model and validate its answer (L4.2)
    python -m investigation --with-model          run the whole graph with the model node (L4.3)
    python -m investigation --with-model --with-knowledge   add passages from the knowledge base (L5.2)

Persistence (L2.3): with --db the checkpoints go to a SQLite file, so a paused
investigation survives the end of the process and can be resumed later:

    python -m investigation --approval --db cases.sqlite --detach
    python -m investigation --db cases.sqlite --status lab-001
    python -m investigation --db cases.sqlite --resume lab-001 --approve acquire_process_memory
"""

import argparse
import json
import sqlite3
from pathlib import Path

from langgraph.checkpoint.memory import InMemorySaver
from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.types import Command

from investigation.actions import OfflineExecutor
from investigation.context import build_context, compare_formats, is_lossless, to_toon
from investigation.graph import build_graph
from investigation.knowledge import open_knowledge_base
from investigation.llm import ModelError, OllamaClient
from investigation.tokens import DEFAULT_TOKENIZER, load_token_counter
from soc_models import AlertEnvelope

FIXTURE = Path(__file__).resolve().parent.parent / "fixtures" / "alert.json"


def print_result(final: dict) -> None:
    for line in final["log"]:
        print(line)
    for rejected in final.get("rejected_model_output", []):
        print(f"  rejected model output: {rejected}")
    print(json.dumps(final["verdict"], indent=2))


def print_status(graph, config: dict) -> None:
    snapshot = graph.get_state(config)
    if not snapshot.values:
        print(f"No investigation saved under thread_id={config['configurable']['thread_id']}")
        return
    print(f"thread_id={config['configurable']['thread_id']} next={snapshot.next or '(finished)'}")
    for line in snapshot.values.get("log", []):
        print(f"  {line}")


def print_size_table(sizes: dict, unit: str) -> None:
    base = sizes["pretty_json"]
    print(f"\n{'format':<13}{unit:>11}{'vs pretty JSON':>16}")
    for name, size in sizes.items():
        print(f"{name:<13}{size:>11}{size / base - 1:>+15.0%}")


def print_context(final: dict, rows: int, tokenizer_path: Path | None) -> None:
    context = build_context(final)
    if rows > 1:
        template = context["evidence"][0]
        context["evidence"] = [{**template, "id": f"ev-{i:03d}"} for i in range(1, rows + 1)]
    print(to_toon(context))
    print(f"\nlossless TOON round trip: {is_lossless(context)}")
    print_size_table(compare_formats(context), "characters")
    if tokenizer_path is None:
        print("\nCharacters, not tokens: add --tokens to count with the model's tokenizer.")
        return
    try:
        count_tokens = load_token_counter(tokenizer_path)
    except FileNotFoundError as error:
        print(f"\n{error}")
        return
    print_size_table(compare_formats(context, count=count_tokens), "tokens")
    print(f"\nTokens counted with {tokenizer_path}.")


def ask_model(final: dict) -> None:
    from investigation.actions import ACTION_CATALOG

    client = OllamaClient()
    print(f"Asking {client.settings.model} at {client.settings.url} (timeout {client.settings.timeout:.0f}s)...")
    try:
        answer = client.propose(to_toon(build_context(final)), list(ACTION_CATALOG))
    except ModelError as error:
        print(f"Model unavailable, investigation continues without it: {error}")
        return
    print(answer.proposal.model_dump_json(indent=2))
    print(f"\n{answer.output_tokens} output tokens in {answer.seconds:.1f}s")


def ask_analyst(graph, config: dict, final: dict) -> dict:
    """Answer interrupts at the keyboard until the investigation finishes."""
    while "__interrupt__" in final:
        request = final["__interrupt__"][0].value
        print(f"\n[PAUSED] {request['question']} alert={request['alert_id']}")
        approved = [
            action for action in request["actions"]
            if input(f"  approve {action}? [y/N] ").strip().lower() == "y"
        ]
        final = graph.invoke(Command(resume={"approved": approved}), config)
        print()
    return final


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the investigation graph on the offline fixture")
    parser.add_argument("--mermaid", action="store_true", help="print the graph as a Mermaid diagram")
    parser.add_argument("--history", action="store_true", help="print the checkpoint saved after each step")
    parser.add_argument("--approval", action="store_true",
                        help="add a 'process_memory' gap so a sensitive action needs your approval")
    parser.add_argument("--context", action="store_true",
                        help="print the context in TOON and compare JSON/TOON sizes")
    parser.add_argument("--rows", type=int, default=1,
                        help="with --context: repeat the evidence to N rows to see how sizes scale")
    parser.add_argument("--tokens", nargs="?", const=DEFAULT_TOKENIZER, type=Path, metavar="TOKENIZER_JSON",
                        help=f"with --context: count real tokens (default file: {DEFAULT_TOKENIZER})")
    parser.add_argument("--ask-model", action="store_true",
                        help="send the TOON context to the model (needs the SSH tunnel, see README)")
    parser.add_argument("--with-model", action="store_true",
                        help="add the model node to the graph (needs the SSH tunnel; falls back if absent)")
    parser.add_argument("--with-knowledge", action="store_true",
                        help="with --with-model: add passages from the local knowledge base (kb_index/)")
    parser.add_argument("--db", type=Path, help="SQLite file for checkpoints (default: in memory)")
    parser.add_argument("--detach", action="store_true", help="stop at the first pause instead of asking")
    parser.add_argument("--status", metavar="THREAD_ID", help="show a saved investigation")
    parser.add_argument("--resume", metavar="THREAD_ID", help="resume a paused investigation")
    parser.add_argument("--approve", action="append", default=[], metavar="ACTION",
                        help="with --resume: action to approve (repeatable); anything else is denied")
    args = parser.parse_args()

    connection = sqlite3.connect(args.db, check_same_thread=False) if args.db else None
    checkpointer = SqliteSaver(connection) if connection else InMemorySaver()
    model = OllamaClient() if args.with_model else None
    knowledge = open_knowledge_base() if args.with_knowledge else None
    graph = build_graph(OfflineExecutor(), checkpointer=checkpointer, model=model, knowledge=knowledge)

    try:
        if args.mermaid:
            print(graph.get_graph().draw_mermaid())
            return

        if args.status or args.resume:
            config = {"configurable": {"thread_id": args.status or args.resume}}
            if args.status:
                print_status(graph, config)
                return
            if graph.get_state(config).next != ("approval",):
                print("This investigation is not waiting for an approval.")
                print_status(graph, config)
                return
            final = graph.invoke(Command(resume={"approved": args.approve}), config)
            print_result(ask_analyst(graph, config, final))
            return

        alert = AlertEnvelope.model_validate_json(FIXTURE.read_text(encoding="utf-8-sig")).model_dump(mode="json")
        if args.approval:
            alert["missing_evidence"].append("process_memory")
        config = {"configurable": {"thread_id": alert["alert"]["alert_id"]}}
        if args.db and graph.get_state(config).values:
            print(f"{args.db} already holds an investigation for {alert['alert']['alert_id']}; "
                  "use --status/--resume or another --db file.")
            return
        final = graph.invoke({"alert": alert}, config)

        if args.detach and "__interrupt__" in final:
            request = final["__interrupt__"][0].value
            print(f"[PAUSED] waiting for approval of {request['actions']}; state saved in {args.db or 'memory'}")
            if not args.db:
                print("Warning: without --db this pause is lost when the process ends.")
            return

        if args.ask_model:
            ask_model(final)
            return

        if args.context:
            print_context(final, args.rows, args.tokens)
            return

        if args.history:
            for snapshot in reversed(list(graph.get_state_history(config))):
                step = snapshot.metadata.get("step")
                next_nodes = ", ".join(snapshot.next) or "(end)"
                print(f"step {step:>2} | next: {next_nodes:<10} | log lines: {len(snapshot.values.get('log', []))}")
            return

        print_result(ask_analyst(graph, config, final))
    finally:
        if connection:
            connection.close()


if __name__ == "__main__":
    main()
