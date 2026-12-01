"""FastAPI entry point for the AI-Powered SOC Lab.

Step 10: liveness check. Step 11: the triage engine exposed over HTTP.
Nothing here talks to Splunk yet.

Run locally (binds to the loopback interface only):
    python -m uvicorn api.main:app --host 127.0.0.1 --port 8001 --reload
"""

from typing import Literal

from fastapi import FastAPI
from pydantic import BaseModel

from api.schemas import TriageRequest, TriageResponse
from triage import build_triage_result

API_VERSION = "0.1.0"
SERVICE_NAME = "ai-powered-soc-lab"

app = FastAPI(
    title="AI-Powered SOC Lab API",
    version=API_VERSION,
    description="Detection, triage and evidence correlation for a Windows SOC lab.",
)


class HealthResponse(BaseModel):
    """Liveness answer: the process is up and able to serve requests."""

    status: Literal["ok"]
    service: str
    version: str


@app.get("/health", response_model=HealthResponse, tags=["system"])
def health() -> HealthResponse:
    """Liveness probe. Deliberately checks no dependency (Splunk, database)."""
    return HealthResponse(status="ok", service=SERVICE_NAME, version=API_VERSION)


@app.post("/triage", response_model=TriageResponse, tags=["triage"])
def triage(request: TriageRequest) -> TriageResponse:
    """Run the existing triage engine on one validated AlertEnvelope.

    FastAPI has already rejected malformed input with 422 before this runs.
    The engine is called exactly as the CLI calls it: on JSON-mode data.
    """
    result = build_triage_result(request.model_dump(mode="json"))
    return TriageResponse.model_validate(result)