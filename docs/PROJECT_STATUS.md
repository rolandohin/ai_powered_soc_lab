# AI-Powered SOC Lab — Status

Last reviewed: 2026-11-22. Source of truth: GitHub `main` and its latest GitHub Actions run.

## Confirmed in the actual local lab (user-run)

- Proxmox VE with Ubuntu Splunk server and Windows 11 WIN-LAB installed.
- Sysmon and PowerShell Operational events forwarded to Splunk `winlab` index. Resolved initial Sysmon read-access failure by adding the actual Forwarder service identity `NT SERVICE\SplunkForwarder` to Event Log Readers (SID `S-1-5-32-573`) and restarting the service; this was not `NT AUTHORITY\SYSTEM`.
- XML event fields extracted at search time with explicit `EXTRACT-` rules in Splunk `props.conf` (see the field report); a field without its own rule, such as `OriginalFileName` before 2026-11-22, is not available in searches.
- Benign encoded PowerShell execution observed: Sysmon EID 1 and PowerShell EID 4104.
- SPL detection of encoded PowerShell executed, and search results rendered as JSON.
- Splunk management REST API (8089) reachable and successfully authenticated (HTTP 200).
- Search export returned real records to Windows PowerShell; Python connector retrieved real data.
- Real records passed into `AlertEnvelope` and triage; correlation executed against Splunk.
- Some alerts showed `missing_evidence: []`; at least one older detection retained `parent_process_event`. The reason was **not conclusively established**; older parent creation before Sysmon collection is a plausible explanation.

## Verified by offline/local tests

- GitHub Actions on PR #2 (windows-latest, Python 3.14): 96 tests passed, 73% total coverage.
- Includes the evasion corpus, SPL/Python parity tests, fixture leak checks, Splunk triage and correlation tests.
- Step 10 adds 4 API tests (`test_api_health.py`); the updated CI count will be recorded after its pull request.

## Not yet implemented / not validated

- Persisted alert store; API endpoints beyond `GET /health` (triage, Splunk), API authentication and WebSocket updates.
- Fully autonomous AI agent, RAG, frontend dashboard, automated remediation.
- Production-grade Splunk TLS and least-privilege API service account.
- Complete correlation in every case; current Sysmon/Powershell 4104 PID/time approach is heuristic, with bounded query and fragment limits.

## Next

1. Evaluation (L6): a versioned set of cases (malicious, legitimate, ambiguous, missing telemetry, prompt injection); deterministic engine vs engine + Qwen vs engine + Qwen + RAG; JSON vs TOON; hallucinated references, rejections, knowledge citations, latency.
2. Read-only Splunk executor replacing `OfflineExecutor`, then the investigation endpoint in the API.
3. Step 12: Splunk-backed endpoint reusing `splunk_triage`, read-only and bounded.
4. Remove the private Splunk IP used as `--host` default in the scripts; read it from configuration instead.

## Detection hardening — EncodedCommand evasion (2026-11-22)

| Item | Status |
|---|---|
| EncodedCommand prefixes, `/` and en dash detected | Lab-validated |
| Renamed PowerShell detected via `OriginalFileName` | Lab-validated at source (Sysmon); requires `EXTRACT-sysmon_originalfilename` in Splunk `props.conf` |
| SPL generated from Python rule constants | In place, tested offline |
| Evasion corpus in CI | In place |
| Sanitized Sysmon EID 1 fixture + leak check in CI | In place |
| Em dash / horizontal bar, PowerShell 7 | Not validated |

Merged into `main` via pull request. GitHub Actions (windows-latest, Python 3.14): 96 tests passed, total coverage 73%. Lowest coverage is in network-facing code (`splunk_connector` 35%, `splunk_triage` 46%), whose live Splunk paths are validated in the lab, not in CI.

## Step 10 — FastAPI foundation (2026-11-22)

| Item | Status |
|---|---|
| Runtime dependencies pinned (`pydantic`, `fastapi`, `uvicorn`); `httpx` for tests | Done |
| `api/main.py` with `GET /health` liveness probe | Done, tested offline with `TestClient` |
| Server started on `127.0.0.1:8001`; `/health` and `/docs` checked in a browser | Lab-validated |
| API coverage tracked in CI (`--cov=api`) | In place |


## Step 11 — Triage endpoint (2026-12-01)

| Item | Status |
|---|---|
| `POST /triage` reusing `AlertEnvelope` and `build_triage_result` | Done |
| Request limits: 50 evidence items per alert; invalid envelopes rejected with 422 | Done, tested |
| API result identical to the CLI engine on `fixtures/alert.json` | Tested offline |
| `POST /triage` called with `Invoke-RestMethod` on `127.0.0.1:8001` | Lab-validated |
| Authentication, body size limit, Splunk endpoint | Not started |

## LangGraph investigation loop — L1 and L2 (2026-12-02)

| Item | Status |
|---|---|
| Bounded graph `triage → analyze → collect → verdict`, two stop criteria, unexecuted actions recorded | Done, tested offline |
| Reducers for history fields (`attempted_actions`, `query_results`, `log`) | Done; removing the `log` reducer was shown to break the audit trail |
| Checkpointer, one `thread_id` per alert, step-by-step history | Done, tested |
| Human approval with `interrupt()`: default deny, only requested actions can be approved | Done, tested |
| Pause and resume across separate processes with `SqliteSaver` | Lab-validated (three-command demo) and tested |
| Real evidence collection (read-only Splunk executor) | Not started; `OfflineExecutor` only |
| Language model | Not used yet (planned L4) |

Design rationale: `docs/adr/0002-langgraph-investigation-loop.md`.

## TOON context builder — L3 (2026-12-02)

| Item | Status |
|---|---|
| Context Builder: same facts as pretty JSON, compact JSON and TOON | Done, tested |
| Lossless TOON round trip, including attacker-controlled strings | Tested |
| Raw command line kept when decoding failed or nothing was encoded; explicit truncation marker | Done, tested |
| Token counts with the official Qwen3-8B tokenizer | Measured on the developer machine |
| TOON vs compact JSON: +1 % tokens with 1 evidence row, −26 % with 50 rows | Measured; below the 30 % target |
| Model accuracy on JSON vs TOON | Not measured yet (L6) |

Design rationale: `docs/adr/0003-toon-context-format.md`.

## Local model node — L4 (2026-12-03)

| Item | Status |
|---|---|
| Qwen3 8B `Q4_K_M` on a CPU-only server, reached through an SSH tunnel; Ollama bound to 127.0.0.1; `ufw` allows only SSH from the lab subnet | Lab-validated |
| Measured speed: ~4 tok/s; `think=true` took 118 s vs 12 s for the same answer | Measured |
| Ollama client: settings from environment, JSON schema output, Pydantic validation, timeout | Done, tested without a model |
| `hypothesize` node: content validation (evidence ids, allow-list, open gaps), model only reorders useful actions | Done, tested with fake models |
| Prompt injection with a fully compromised fake model: no unauthorized action, verdict unchanged | Tested |
| Degraded mode when the model is unavailable | Tested and lab-validated |
| First real run on the fixture: 2 hypotheses, 0 rejections, 173 tokens in 58 s; one speculative hypothesis | Lab-validated |
| Quality of hypotheses | Not measured yet (L6) |

Design rationale: `docs/adr/0004-local-llm-qwen-ollama.md`.

## Knowledge base (RAG) — L5 (2026-12-03)

| Item | Status |
|---|---|
| `nomic-embed-text` (137M, 768 dimensions) on the model server, same SSH tunnel; one embedding in 0.28 s | Lab-validated |
| ChromaDB, cosine distance, no built-in embedding model, embedding model recorded and mismatches refused, telemetry off | Done, tested |
| 4 knowledge files (3 ATT&CK summaries, 1 runbook), 16 passages with sources | Done |
| Retrieval on 3 hand-written questions: expected passage ranked first 3/3 | Lab-validated |
| Knowledge in its own context block with K-ids; knowledge cited as evidence is rejected | Done, tested |
| Retrieval query built from engine facts, never from raw log text | Done, tested |
| At most one passage per document (one runbook filled all three slots before) | Done, lab-validated |
| Model citing knowledge (`knowledge_ids`) | Not observed: 0 citations in 2 runs |
| Effect on hypotheses and latency (single fixture, see ADR 0005) | Measured once; not conclusive |

Design rationale: `docs/adr/0005-chromadb-knowledge-base.md`.
