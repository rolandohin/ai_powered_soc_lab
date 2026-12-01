"""Allow-listed investigation actions.

The graph may only request actions from ACTION_CATALOG. Each action exists to
close one known data gap. Executors are swappable: an offline executor for
tests and replay, a read-only Splunk executor later.
"""

from typing import Literal, Protocol

from pydantic import BaseModel

ACTION_CATALOG: dict[str, str] = {
    # action name          -> data gap it tries to close
    "get_parent_process": "parent_process_event",
    "get_script_blocks": "powershell_script_block",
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
