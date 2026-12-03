# ADR 0005 — ChromaDB knowledge base with local embeddings

- **Status:** accepted, provisional (benefit to be confirmed in L6)
- **Date:** 2026-12-03
- **Scope:** `investigation/knowledge.py`, `knowledge/`, knowledge block in `investigation/context.py` and `investigation/graph.py` (roadmap L5)

## Context

The local model (ADR 0004) knows ATT&CK only approximately and knows nothing about this lab's runbooks. Retrieval-augmented generation (RAG) adds relevant, sourced passages to its context at question time. Data must stay in the lab, and knowledge must never be confused with evidence from the logs.

## Decision

- Knowledge lives as versioned markdown files in `knowledge/`, each with `id`, `title`, `kind` and `source`. ATT&CK passages are short summaries written for the lab, linking to the official pages.
- One passage per `## ` section, prefixed with the document and section titles so it stands alone; long sections are split without loss (16 passages from 4 files).
- Embeddings: `nomic-embed-text` (137M parameters, 768 dimensions) on the existing Ollama server, through the same SSH tunnel. Task prefixes `search_document:` and `search_query:` are always added.
- ChromaDB `PersistentClient` in `kb_index/` (out of Git), cosine distance, `embedding_function=None` so Chroma never downloads or runs its own model, the embedding model recorded in the collection and a mismatch refused, anonymized telemetry off.
- The retrieval query is built from engine facts (rule, signals, decode status, missing evidence), never from attacker-controlled log text.
- At most 3 passages, at most 1 per document.
- Passages go to the model in a separate `knowledge` block with ids `K1..K3`. The model may cite them in `knowledge_ids`; a K-id in `evidence_ids` or an unknown K-id is rejected, and a hypothesis needs at least one real evidence id. The verdict lists `knowledge_used` with sources.
- If embeddings are unavailable, the model runs without knowledge.

## Measurements (fixture alert, Qwen3 8B on CPU)

| Run | Passages given | `knowledge_ids` cited | Malicious hypothesis | Model call |
|---|---|---|---|---|
| L4, no knowledge | — | — | data exfiltration, unsupported | 173 tok, 58 s |
| L5.2, top 3 passages | 3 sections of the runbook | 0 | exfiltration or C2, unsupported | 180 tok, 70 s |
| L5.3, 1 passage per document | runbook, T1059.001, T1027.010 | 0 | obfuscation through encoded PowerShell | 204 tok, 107 s |

Retrieval check on 3 hand-written questions: the expected passage ranked first in 3 of 3.

## Alternatives considered

- **ChromaDB's default embedding model** (`all-MiniLM-L6-v2`, run on the client). Simpler, but a second model to download and manage outside the model server.
- **Keyword search only.** Enough for 16 passages, but does not match paraphrases; kept as a baseline for L6.
- **Hosted vector database or embedding API.** Rejected: data would leave the lab.
- **Passages mixed into the evidence list.** Rejected: documentation would become citable as proof.

## Consequences

- With diverse passages, the unsupported exfiltration claim disappeared and the malicious hypothesis matched the obfuscation passage, but the model still cited no K-id: the effect is plausible, not demonstrated.
- The model call grew from 58 s to 107 s on this CPU server, mostly from the longer context.
- One fixture and one run per configuration are not an evaluation; L6 will measure on a versioned case set, against a keyword-search baseline.
- Distances rank passages within one query; they are not confidence scores.
- New dependency: `chromadb` (pulls `onnxruntime`, unused here). It emits a Python 3.14 deprecation warning outside this project's code.
