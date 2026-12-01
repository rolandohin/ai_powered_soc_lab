import base64
import copy
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from api.main import app
from api.schemas import MAX_EVIDENCE_PER_ALERT
from soc_models import AlertEnvelope
from triage import build_triage_result

client = TestClient(app)

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "alert.json"
ALERT = json.loads(FIXTURE.read_text(encoding="utf-8-sig"))
PAYLOAD = base64.b64encode("Write-Output 'SOC-LAB'".encode("utf-16-le")).decode("ascii")


def alert_with(**evidence_changes) -> dict:
    """Copy of the fixture alert with fields of its first evidence changed."""
    data = copy.deepcopy(ALERT)
    data["evidence"][0].update(evidence_changes)
    return data


def post(data: dict):
    return client.post("/triage", json=data)


# --- Same answer as the CLI engine ------------------------------------------

def test_api_matches_cli_engine_on_fixture():
    response = post(ALERT)
    expected = build_triage_result(AlertEnvelope.model_validate(ALERT).model_dump(mode="json"))
    assert response.status_code == 200
    assert response.json() == expected


def test_detects_and_decodes_abbreviated_option():
    response = post(alert_with(command_line=f"powershell.exe -NoProfile -enc {PAYLOAD}"))
    evidence = response.json()["evidence"][0]
    assert evidence["signals"] == ["powershell_encoded_command"]
    assert evidence["decode_status"] == "decoded"
    assert evidence["decoded_command"] == "Write-Output 'SOC-LAB'"


def test_renamed_powershell_through_extra_field():
    response = post(alert_with(image=r"C:\Temp\notepad.exe", original_file_name="PowerShell.EXE",
                               command_line=f"notepad.exe -enc {PAYLOAD}"))
    evidence = response.json()["evidence"][0]
    assert evidence["original_file_name"] == "PowerShell.EXE"
    assert evidence["signals"] == ["powershell_encoded_command"]


def test_invalid_payload_is_a_result_not_an_http_error():
    response = post(alert_with(command_line="powershell.exe -enc not-base64!!"))
    assert response.status_code == 200
    evidence = response.json()["evidence"][0]
    assert evidence["signals"] == ["powershell_encoded_command"]
    assert evidence["decode_status"] == "failed"
    assert evidence["decoded_command"] is None


def test_benign_command_has_no_signal():
    evidence = post(alert_with(command_line="powershell.exe Get-Date")).json()["evidence"][0]
    assert evidence["signals"] == []
    assert evidence["decode_status"] == "not_present"


def test_missing_evidence_is_returned_unchanged():
    assert post(ALERT).json()["missing_evidence"] == ALERT["missing_evidence"]


# --- Rejected before reaching the engine (422) -------------------------------

def broken(change):
    data = copy.deepcopy(ALERT)
    change(data)
    return data


INVALID_REQUESTS = {
    "unsupported schema version": broken(lambda d: d.update(schema_version="9.9")),
    "missing alert": broken(lambda d: d.pop("alert")),
    "timestamp without timezone": broken(lambda d: d["alert"].update(timestamp="2026-11-06T15:00:00")),
    "empty alert id": broken(lambda d: d["alert"].update(alert_id="")),
    "synthetic is not a boolean": broken(lambda d: d.update(synthetic="yes")),
    "duplicate evidence ids": broken(lambda d: d["evidence"].append(copy.deepcopy(d["evidence"][0]))),
    "too many evidence items": broken(
        lambda d: d.update(evidence=[{**d["evidence"][0], "id": f"ev-{i}"} for i in range(MAX_EVIDENCE_PER_ALERT + 1)])
    ),
}


@pytest.mark.parametrize("data", INVALID_REQUESTS.values(), ids=INVALID_REQUESTS.keys())
def test_invalid_envelope_is_rejected_with_422(data):
    assert post(data).status_code == 422


def test_body_that_is_not_json_is_rejected():
    response = client.post("/triage", content="not json", headers={"Content-Type": "application/json"})
    assert response.status_code == 422


def test_limit_is_inclusive():
    data = copy.deepcopy(ALERT)
    data["evidence"] = [{**data["evidence"][0], "id": f"ev-{i}"} for i in range(MAX_EVIDENCE_PER_ALERT)]
    assert post(data).status_code == 200


def test_get_is_not_allowed():
    assert client.get("/triage").status_code == 405
