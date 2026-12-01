"""HTTP contracts of the API.

The request reuses the engine's AlertEnvelope, so the API and the CLI accept
exactly the same alerts. Only API-specific limits are added here.
"""

from typing import Literal

from pydantic import Field

from soc_models import Alert, AlertEnvelope, Evidence, SocModel

# A real alert carries a handful of events. The cap stops a single request
# from making the server decode thousands of payloads (denial of service).
MAX_EVIDENCE_PER_ALERT = 50


class TriageRequest(AlertEnvelope):
    """An AlertEnvelope with a bounded number of evidence items."""

    evidence: list[Evidence] = Field(max_length=MAX_EVIDENCE_PER_ALERT)


class TriagedEvidence(Evidence):
    """Evidence plus the engine's verdict. Payloads are decoded, never executed."""

    signals: list[str]
    decode_status: Literal["decoded", "failed", "not_present"]
    decoded_command: str | None


class TriageResponse(SocModel):
    alert: Alert
    evidence: list[TriagedEvidence]
    missing_evidence: list[str]
