# ADR 0004 — Local LLM (Qwen3 8B via Ollama) as a bounded proposer

- **Status:** accepted
- **Date:** 2026-12-03
- **Scope:** `investigation/llm.py`, `hypothesize` node in `investigation/graph.py` (roadmap L4)

## Context

The investigation graph can collect evidence and reach a deterministic verdict without any model. A language model can add value by proposing contradictory hypotheses and choosing which evidence to collect first. SOC data must not leave the lab, and the only model server available has no GPU.

Measured on the model server (`qwen3:8b`, `Q4_K_M`, 12 CPU cores, 10 GiB RAM, no GPU):

| Request | Output tokens | Speed | Total |
|---|---|---|---|
| Short answer, `think=false` | 49 | 4.1 tok/s | 12 s |
| Same question, `think=true` | 463 | 3.9 tok/s | 118 s |
| `hypothesize` on the fixture alert | 173 | — | 58 s |

## Decision

- Run Qwen3 8B locally with Ollama. No cloud API: evidence never leaves the lab.
- Ollama listens on `127.0.0.1` only (no authentication in Ollama). The client reaches it through an SSH tunnel; the server firewall (`ufw`) denies all inbound traffic except SSH from the lab subnet.
- Server address, model and timeout come from environment variables (`OLLAMA_URL`, `OLLAMA_MODEL`, `OLLAMA_TIMEOUT`); no lab address in the code.
- `think=false`, `temperature=0`, `num_predict=400`: thinking multiplied the time by ten for the same answer.
- Output constrained by a JSON schema sent to Ollama (`format`), then validated again with Pydantic (`ModelProposal`, every list and text bounded).
- Content validated by code: evidence ids must exist in the case; actions must be in the catalog and close an open gap. Rejections are recorded in `rejected_model_output`.
- One model call per investigation, skipped when there is no detection signal.
- The model may only reorder the useful actions chosen by the policy; it cannot add an action, approve a sensitive one or change the verdict.
- Any failure (unreachable, timeout, invalid output) raises `ModelError`; the graph continues with the deterministic plan.

## Alternatives considered

- **Cloud model API.** Faster and stronger, but evidence would leave the lab, with a cost per request and a network dependency. Rejected for this project's offline goal.
- **Smaller model (Qwen3 4B).** Faster on CPU; kept as a fallback if latency becomes the bottleneck (change `OLLAMA_MODEL`).
- **Ollama exposed on the network (`OLLAMA_HOST=0.0.0.0`).** Simpler, but unauthenticated and unencrypted. Rejected in favour of the SSH tunnel.
- **Letting the model write SPL or pick any action.** Rejected: exposed to prompt injection carried by attacker-controlled log fields.

## Consequences

- About one minute per assisted investigation on this server; the tests use fake models, so CI never needs Ollama.
- Prompt delimiters and a system instruction reduce prompt injection but do not prevent it. Safety comes from the allow-list, content validation, deterministic verdict and human approval; a test runs the graph with a fully compromised fake model.
- Hypotheses are proposals, shown to the analyst as `model_hypotheses`; they can be speculative (the first real run suggested data exfiltration from a `Write-Output` command).
- Hypotheses are produced once, before collection; re-evaluating them after new evidence is left for later.
- Quality of the hypotheses is not measured yet (L6).
