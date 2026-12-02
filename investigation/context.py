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
    "signals", "decode_status", "decoded_command",
)


def _evidence_row(evidence: dict) -> dict:
    row = {field: evidence.get(field) for field in EVIDENCE_FIELDS}
    row["signals"] = ";".join(evidence.get("signals", []))   # a table cell holds one value
    return row


def build_context(state: dict) -> dict:
    """Select and flatten the facts a model needs; drop everything else."""
    alert = state["alert"]["alert"]
    return {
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
