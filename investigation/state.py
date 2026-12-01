"""The investigation state shared by every node of the graph."""

import operator
from typing import Annotated, TypedDict


class InvestigationState(TypedDict, total=False):
    # Inputs
    alert: dict              # validated AlertEnvelope, JSON mode
    max_iterations: int      # budget: how many collection rounds are allowed

    # Written by nodes. Plain fields are overwritten by each update...
    triage: dict
    pending_actions: list[str]
    data_gaps: list[str]
    iterations: int
    verdict: dict

    # ...fields with a reducer are appended to instead of overwritten.
    attempted_actions: Annotated[list[str], operator.add]
    denied_actions: Annotated[list[str], operator.add]     # refused by the analyst (L2.2)
    query_results: Annotated[list[dict], operator.add]
    log: Annotated[list[str], operator.add]
