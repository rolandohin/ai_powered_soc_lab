"""Allow-listed investigation actions.

The graph may only request actions from ACTION_CATALOG. Each action exists to
close one known data gap. Sensitive actions need a human approval before they
run (L2.2). Executors are swappable: an offline executor for tests and replay,
a read-only Splunk executor later.
"""

from typing import Literal, Protocol

from pydantic import BaseModel


class ActionSpec(BaseModel):
    closes_gap: str               # the data gap this action tries to close
    requires_approval: bool = False


ACTION_CATALOG: dict[str, ActionSpec] = {
    # Read-only SIEM searches: run automatically.
    "get_parent_process": ActionSpec(closes_gap="parent_process_event"),
    "get_script_blocks": ActionSpec(closes_gap="powershell_script_block"),
    # Touches the endpoint itself (heavy, visible to the user, may hold secrets):
    # an analyst must approve it first.
    "acquire_process_memory": ActionSpec(closes_gap="process_memory", requires_approval=True),
}


class QueryResult(BaseModel):
    """Outcome of one action. An empty result is NOT proof of absence."""

    action: str
    status: Literal["success", "empty", "error", "timeout"]
    events: list[dict] = []
    note: str = ""


class ActionExecutor(Protocol):
    def run(self, action: str, alert: dict) -> QueryResult: ...


class OfflineExecutor:
    """Returns pre-recorded results; any other action returns 'empty'."""

    def __init__(self, results: dict[str, QueryResult] | None = None):
        self.results = results or {}
        self.calls: list[str] = []

    def run(self, action: str, alert: dict) -> QueryResult:
        self.calls.append(action)
        return self.results.get(action, QueryResult(action=action, status="empty", note="no recorded data"))
