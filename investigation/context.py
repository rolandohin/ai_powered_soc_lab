"""Context Builder (L3): turn an investigation state into the facts sent to a model.

The same context is serialized three ways so formats can be compared on the
same facts: pretty JSON, compact JSON and TOON (Token-Oriented Object Notation).
TOON writes field names once for a list of same-shaped objects, which is why
evidence rows are kept flat and uniform here.

Nothing here calls a model. Text fields such as command lines come from logs,
so they are attacker-controlled data, never instructions (see L4).
"""

import json

import toon_format

# Same keys, same order, for every evidence row: required for a TOON table.
EVIDENCE_FIELDS = (
    "id", "type", "timestamp", "image", "parent_image",
    "signals", "decode_status", "decoded_command", "command_line",
)

# A raw command line can be huge. Cut it, but never silently.
MAX_RAW_COMMAND_CHARS = 1000


def _raw_command_line(evidence: dict) -> str | None:
    """Keep the raw line only when it carries information the decoded field lacks.

    decoded     -> None: the decoded command says it; the Base64 blob only costs tokens.
    failed      -> raw line: without it the model would know nothing about the payload.
    not_present -> raw line: there is nothing decoded, the raw line is the evidence.
    """
    if evidence.get("decode_status") == "decoded":
        return None
    raw = evidence.get("command_line")
    if raw is None or len(raw) <= MAX_RAW_COMMAND_CHARS:
        return raw
    cut = len(raw) - MAX_RAW_COMMAND_CHARS
    return f"{raw[:MAX_RAW_COMMAND_CHARS]}...[truncated {cut} chars; full line in evidence {evidence['id']}]"


def _evidence_row(evidence: dict) -> dict:
    row = {field: evidence.get(field) for field in EVIDENCE_FIELDS}
    row["signals"] = ";".join(evidence.get("signals", []))   # a table cell holds one value
    row["command_line"] = _raw_command_line(evidence)
    return row


def build_context(state: dict) -> dict:
    """Select and flatten the facts a model needs; drop everything else.

    Retrieved knowledge (L5) goes in its own block with K-ids, never mixed with
    evidence: a documentation passage can explain, it cannot prove.
    """
    alert = state["alert"]["alert"]
    context = {
        "case": {
            "alert_id": alert["alert_id"],
            "rule_id": alert["rule_id"],
            "host_id": alert["host_id"],
            "synthetic": state["alert"]["synthetic"],
        },
        "evidence": [_evidence_row(ev) for ev in state["triage"]["evidence"]],
        "open_gaps": list(state.get("data_gaps", [])),
        "actions": [
            {"action": result["action"], "status": result["status"]}
            for result in state.get("query_results", [])
        ],
    }
    if state.get("knowledge"):
        context["knowledge"] = [
            {"id": item["id"], "title": item["title"], "source": item["source"], "text": item["text"]}
            for item in state["knowledge"]
        ]
    return context


def to_pretty_json(context: dict) -> str:
    return json.dumps(context, indent=2, ensure_ascii=False)


def to_compact_json(context: dict) -> str:
    return json.dumps(context, separators=(",", ":"), ensure_ascii=False)


def to_toon(context: dict) -> str:
    return toon_format.encode(context)


FORMATS = {"pretty_json": to_pretty_json, "compact_json": to_compact_json, "toon": to_toon}


def is_lossless(context: dict) -> bool:
    """True when TOON decodes back to exactly the same data."""
    return toon_format.decode(to_toon(context)) == context


def compare_formats(context: dict, count=len) -> dict[str, int]:
    """Size of the same context in each format. `count` defaults to characters;
    pass a real tokenizer's counting function to measure tokens (L3.2)."""
    return {name: count(serialize(context)) for name, serialize in FORMATS.items()}
