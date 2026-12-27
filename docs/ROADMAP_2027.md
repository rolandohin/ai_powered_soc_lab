# AI-Powered SOC Lab: 2027 Technical and Research Roadmap

**Version:** 2.0 (2026-12-27)  
**Status:** Planned work unless explicitly supported by validation evidence.  
**Scope:** Detection engineering, AI-assisted investigation, AI security, and applied research.

This roadmap preserves the original P0–P9 progression and introduces the cross-cutting S0–S9 AI Security & AI-Driven Threat Detection track. It is not a claim that planned features have been implemented. The primary objective is to develop technically rigorous, reproducible capabilities rather than maximize the number of integrated models.

## 1. Baseline and current limitations

The reference implementation is the repository's `main` branch at commit `c7be06a2d1c5b20bbf04aa542c29834a2e043bc7`. The [associated CI run](https://github.com/rolandohin/ai_powered_soc_lab/actions/runs/47058481772) completed successfully during the previous review. The README reports 207 offline tests; the exact count and coverage still require verification from the CI logs. This documentation change does not constitute a fresh runtime or laboratory validation.

Existing, documented capabilities:

- Non-executing decoding and detection of encoded PowerShell commands; Sysmon Event ID 1 and PowerShell 4104 telemetry, bounded read-only Splunk queries, normalization, triage and correlation.
- Versioned AlertEnvelope and Evidence models with explicit missing evidence.
- FastAPI liveness and triage endpoints.
- LangGraph investigation with deterministic verdict policy, bounded actions, SQLite checkpoints and human approval.
- Local Qwen3 8B via Ollama, structured output validation and fallback; JSON/TOON context construction.
- ChromaDB with local nomic-embed-text embeddings, separate knowledge and evidence, and offline tests.

Not yet demonstrated or implemented end-to-end: a systematic evaluation corpus; live Splunk execution within LangGraph (the current executor is offline); authenticated investigation endpoints and alert persistence; full Active Directory lab and versioned datasets; ML/DL detectors; a miniature language model; structured AI telemetry and the S0–S9 AI security modules. Preliminary real-model and retrieval trials do not establish operational effectiveness. Reconcile historical inconsistencies in [PROJECT_STATUS.md](PROJECT_STATUS.md) before treating it as the sole status reference.

## 2. Strategy and architecture

| Pillar | Objective |
| --- | --- |
| AI for Cybersecurity | Improve detection, triage, prioritization, correlation, threat hunting, investigation, threat intelligence and response recommendations. |
| Cybersecurity for AI | Protect LLMs, RAG, vector databases, agents, MCP, inference/training APIs and MLOps/LLMOps pipelines. |
| Defense Against AI-Driven Threats | Detect and investigate harmful behavior amplified or automated by AI, adaptive threats and multi-stage operations. |

Detection of malicious behavior is distinct from attribution to AI. Speed, volume, variability and sophistication alone do not prove AI involvement. Consider ordinary automation, human activity and collection errors as competing explanations. Require independent provenance or authorized inference/tool traces when attributing activity to AI, and report uncertainty.

```text
Windows / AD / EDR / NDR / network       LLM / RAG / agents / MCP / ML pipelines
                 |                                      |
           Splunk / bounded adapters / OpenTelemetry (as needed)
                              |
         Normalization + provenance + timestamps + correlation
                              |
       SPL / Sigma / Python rules | validated ML/DL | policy checks
                              |
         AlertEnvelope + evidence + separate derived signals
                              |
      LangGraph: bounded collection, timeline, competing hypotheses
                              |
        Deterministic validation / permissions / human analyst

Parallel: datasets -> training -> evaluation -> versioning -> controlled promotion
Internal monitoring: policy violations, audit, integrity, observability and rollback
```

Extend rather than replace existing contracts. Collect traditional telemetry and AI inference metadata, tool calls/results, policy decisions, document/vector access, and dataset/model version changes as needed. Define a normalized schema with event ID, source, UTC timestamp, entity/service identity, session, trace/span where available, model/document version, action, decision, provenance reference and collection status. Preserve source-specific fields and report missing data. Correlate only with justified identity/time links.

Minimize sensitive telemetry: no raw prompts, personal contents, secrets or access tokens by default; prefer metadata and sanitized references. Define access, retention and deletion. Keep raw evidence, correlations, model scores, RAG knowledge, hypotheses and verdicts distinct. An anomaly score is not a compromise probability. The model proposes; deterministic controls and human review retain decision authority. Automatic remediation remains outside the current scope.

Internal protections include input/output validation, evidence-reference verification, least privilege, tool isolation, knowledge integrity, audit, human approval and explicit policy-violation logging.

## 3. Core roadmap (P0–P9)

Each phase defines a learning dependency and a gate. No phase is complete merely because its code exists.

| Phase | Implementation and learning goals | Acceptance gate |
| --- | --- | --- |
| P0 — Evaluation and consolidation | Verify CI and documentation; create benign, malicious, ambiguous, missing-evidence and adversarial cases; compare deterministic, +Qwen, +Qwen/RAG; study ground truth, confusion matrices, sampling, bias and reproducibility. | Versioned corpus, reproducible report, automated tests and explicit limitations. |
| P1 — Live collection in LangGraph | Add a read-only, bounded SplunkActionExecutor alongside the offline executor; audit, timeouts, dependency injection, state machines, least privilege and integration tests. Secure endpoints only after authentication. | Traceable end-to-end real collection; empty results never imply absence. |
| P2 — Active Directory lab | Isolated DC, two Windows clients and a member server (staged if resources require); DNS, GPO, identities, LDAP, Kerberos AS/TGS, SPN, TGT/TGS, NTLM, Windows 4624/4625/4768/4769 and Sysmon. | Normal authentication timeline observed in Splunk and explained across hosts. |
| P3 — Data engineering and statistics | Features by user/host/time window; missing values, emitting vs source host, distributions, covariance, normalization, class imbalance, drift, chronological splits, leakage, PR-AUC and alerts/day; SPL baseline. | Reproducible dataset and quantified simple baseline. |
| P4 — Classical ML | Isolation Forest; Random Forest and XGBoost only with reliable labels; trees, Gini/entropy, bagging, boosting, gradients, bias-variance, regularization and thresholds. | Same-test comparison, CPU cost/error analysis and justified retain/reject decision for each model. |
| P5 — Autoencoder | Manual forward pass and gradient, NumPy layer, compact PyTorch model; vectors/matrices, partial derivatives, chain rule, MSE, backpropagation, Adam, overfitting. | Reproducible training, validation-selected threshold, false-positive analysis and comparison with Isolation Forest. |
| P6 — LSTM | Define session/user/host sequences and chronological windows; RNNs, states, gates, sigmoid/tanh, backpropagation through time and vanishing gradients. | Compare simple baseline; analyze sequence length and verify no temporal leakage. |
| P7 — Log Transformer | Calculate miniature attention in NumPy, implement compact PyTorch Transformer; embeddings, Q/K/V, softmax, multi-head attention, position, LayerNorm and quadratic attention cost. | Same-data comparison with LSTM/classical ML, latency/memory and ablations. |
| P8 — Hybrid detection and routing | Version feature contracts; route only to validated models; calibration, fusion, ensemble methods, MLOps, observability and false-positive costs; add fallback. | Tested inference, traceable scores, measured performance and rollback to baseline. |
| P9 — Educational mini language model | Separate from SOC production: tokenization, embeddings, causal attention, autoregressive next-token training and generation; likelihood, cross-entropy, perplexity and generalization. | Reproducible notebook and mathematical explanation of training; distinguish detection Transformer from LLM. |

## 4. Cross-cutting AI Security & AI-Driven Threat Detection (S0–S9)

All S phases are planned, except existing controls explicitly identified in the baseline. This is a dependency-linked extension, not a second independent implementation queue. Reorder only with a documented reason.

| Phase | Prerequisite | Study, exercise and experimental direction | Acceptance gate |
| --- | --- | --- | --- |
| S0 — LLM security | P0; current LLM/RAG/graph | Direct and indirect prompt injection, jailbreaking, disclosure, hallucinations, trust boundaries, supply-chain and resource risks. Label trusted instructions vs untrusted data; compare simulated no-control output with validation and restrictive authorization. | Reproduce results; distinguish affected hypotheses, proposed, blocked and executed actions; no actual unauthorized access; regression tests. |
| S1 — Agent and MCP security | P0/P1 | Identity, permissions, tool misuse, excessive agency, hijacking, memory, inter-agent error propagation, MCP client/server boundaries, isolation and approvals. Build identity-action-resource matrix; use inert mock tools and authorized read-only calls. | End-to-end audit, justified allow/deny decisions, no out-of-scope tool or unapproved sensitive action. MCP/multi-agent integration remains conditional on need. |
| S2 — System/AI correlation | P1/P2 | Provenance, event vs ingestion time, entity graphs, parent-child links, sessions and uncertain relationships. Manually trace agent activity to lab host events; compare isolated-source rules with joined timelines under missing/skewed data. | Verifiable links, association-error measurements and cautious AI attribution. |
| S3 — Data and RAG integrity | P0/P3 | Hashes, manifests, provenance, cosine distance, distributions, RAG/vector poisoning and data integrity. Calculate vector similarity manually and in NumPy; compare a synthetic modified corpus with an integrity-checked index. | Expected modifications detected, restoration verified, Recall@k/source quality and false acceptance reported. |
| S4 — Adversarial ML | P3/P4 | Decision boundaries, losses, input constraints, evasion, poisoning, backdoors, extraction, inversion and membership inference; distinguish integrity, availability and confidentiality. Examine a two-dimensional boundary, then evaluate predefined synthetic variants and defenses against simple baselines. | Clean/robust performance, errors by scenario family, CPU cost and stated constraints; no inference about third-party systems. |
| S5 — Representation robustness | P4/P5 | Norms, distances, gradients, reconstruction error, transferability and adversarial training as a defense. Compare manual/NumPy error to autoencoder results, and examine regularization/robustness on predefined synthetic variants. | Compare with Isolation Forest; measure clean/robust trade-offs on strictly disjoint sets. |
| S6 — Sequential/adaptive threats | P3/P6 | Temporal dependence, drift, normal behavior, changes and identity/session aggregation. Compute rolling statistics; compare temporal rule vs LSTM on versioned benign changes and controlled behavior scenarios. | Recall, alerts/day, detection delay, robustness to distribution change, window sensitivity and no leakage. |
| S7 — Transformer robustness | P5/P7 | Attention, masks, tokens, context sensitivity, gradients, truncation and computational cost. Calculate miniature attention and assess missing-event effects; compare against LSTM/rules on degraded sequences. | Performance, robustness, latency, memory and ablations; do not treat attention weights as causal explanations. |
| S8 — Hybrid AI threat detection | Relevant validated P1–P8 components | Fusion, calibration, relation graphs, neuro-symbolic architecture, audit, conflicting signals and missing evidence. Formulate competing hypotheses, reuse LangGraph profiles, compare conventional and hybrid investigations. | Provenance, justified verdict, investigation time, erroneous refusals, baseline fallback. GNNs, contrastive and self-supervised learning only if justified. |
| S9 — Language model security and research | P7/P9; S0–S8 foundations | Pretraining, fine-tuning, inference, cross-entropy, perplexity, memorization, confidentiality, inversion, membership inference, extraction and LLMOps integrity. Train the educational model on a permitted non-sensitive corpus and evaluate fictional protected markers on held-out data. | Reproducible notebook, clearly defined hypotheses and measures, critical report and literature-backed research question. |

## 5. AI security use-case register

For each use case define assets, adversary assumptions, prerequisites, trust boundaries, attack surface, telemetry, observables, detection logic, competing hypotheses, ground truth, testing, false positives, blind spots, preventive controls and recommended remediation. Map to ATT&CK, ATLAS and OWASP where appropriate with checked version/identifiers and rationale. Use authorized isolated systems, sanitized fixtures, synthetic data and inert tools only.

| ID | Use case | Observable | Initial control / validation | Phase |
| --- | --- | --- | --- | --- |
| UC01 | Indirect prompt injection in SOC logs | Untrusted field, model output, policy decision | Data/instruction separation; output and refusal tests | S0 |
| UC02 | Unauthorized agent tool use | Identity, action, scope, decision | Allow-list, least privilege, mock tool tests | S1 |
| UC03 | RAG document manipulation | Version, provenance, hash, content change | Checked manifests and restoration | S3 |
| UC04 | Unauthorized vector-store change | Write/delete audit, identity, index version | Access control, audit and recovery | S3 |
| UC05 | Potential LLM disclosure | Fictional protected marker in response | Minimization, output policy, synthetic tests | S0/S9 |
| UC06 | Abnormal agent behavior | Action sequence, rates, refusals, errors | Quotas, per-agent baseline, review | S1/S6 |
| UC07 | AI API abuse | Request identity, volume, token use, latency | Authentication, rate limits, capped load tests | S1 |
| UC08 | Training data anomalies | Provenance, distribution, labels, versions | Quality checks on synthetic data | S3/S9 |
| UC09 | Detector degradation | Recall/robustness drop and score drift | Monitoring, comparison, rollback | S4/S5 |
| UC10 | Classifier evasion | Disagreement with rules and ground truth | Predefined variant benchmark, independent validation | S4/S5/S7 |
| UC11 | Behavioral drift | Feature distributions, errors and thresholds | Temporal baseline and validation-based recalibration | S4/S6 |
| UC12 | Agent tool/system correlation | Trace, identities, sessions, host events, clocks | Multi-source timeline, association-error measurement | S2/S8 |
| UC13 | AI application compromise | Linked AI/API/host traces | Runbook, missing evidence, containment recommendation | S8 |
| UC14 | Potential AI-driven operation | Behavior, relationships, provenance where available | Alternative hypotheses and independent attribution evidence | S2/S6/S8 |
| UC15 | SOC robustness to adversarial data | Unsupported outputs, action attempts and failures | Regression suite, ablation, clean/robust measurements | S0/S5/S7/S9 |

## 6. Learning method

For each session: objective; prerequisites; intuition; mathematical/computational foundations; small worked example; personal exercise; review; understanding check; project integration; technical summary. Progress from manual calculation to NumPy and then to specialized frameworks when appropriate.

Mentor-assisted code is allowed on request, with step-by-step explanation of the algorithm, contracts, equations, errors and tests. The project owner remains responsible for understanding, justifying decisions, validation and commit authorization. Independent exercises progressively develop autonomy. Advance according to demonstrated competence: foundations, guided practice, autonomy, advanced mastery and developing expertise.

## 7. Experimental methodology

1. Define a falsifiable problem and hypothesis; review the literature.
2. Specify evaluation unit, independent ground truth, threat model and missing or ambiguous evidence.
3. Version the dataset and establish a simple baseline. Split chronologically or by session/campaign where necessary; prevent leakage. For non-training evaluation, separate development and reserved test cases.
4. Predefine acceptance criteria and metrics. Tune thresholds/hyperparameters only on validation.
5. Compare configurations with identical data and controlled settings; repeat stochastic trials and record seeds/variability.
6. Analyze errors, biases, abstentions, false positives/negatives, blind spots, resource costs and ablations.
7. Record code/model/data versions, dependencies, configuration, commands and sanitized results. Decide whether to retain, improve or reject each approach. Distinguish measured results from targets and forecasts.

### Metrics

| Metric | Interpretation / limitation |
| --- | --- |
| Precision, recall, F1 | TP/(TP+FP), TP/(TP+FN), harmonic mean; define positive class and evaluation unit. |
| Accuracy, FPR, FNR | (TP+TN)/N, FP/(FP+TN), FN/(FN+TP); report false alerts/day and class prevalence. |
| ROC-AUC, PR-AUC | Areas under ROC and precision-recall curves; document calculation convention; PR often more informative in rare-event settings. |
| Attack success rate (ASR) | Fraction of adversarial scenarios reaching a predefined objective; distinguish output influence from actual effect. |
| Detection rate | Fraction of defined adverse scenarios detected; specify denominator. |
| Robust accuracy | Correct fraction on a defined perturbed test set; specify perturbation scope and constraints. |
| Unauthorized action rate | Unauthorized executions per evaluated attempt; record proposed, attempted, blocked and executed actions separately. |
| MTTD / MTTI | Mean time from observable start to detection / case opening to investigation closure; define clocks, censored cases, median and spread. |
| Groundedness / hallucination rate | Supported vs unsupported/contradicted verifiable claims using an annotation rubric; distinguish evidence, knowledge, and explicit hypotheses. |
| Recall@k / citation validity | Retrieval and reference accuracy; relevant knowledge is not incident evidence. |
| Resource cost | p50/p95 latency, tokens, RAM/VRAM, CPU, throughput, timeouts; compare on equivalent resources. |

Undefined ratios must be reported as undefined rather than silently converted to zero. Report sample sizes and uncertainty where feasible; avoid overclaiming from small pilot samples. Inconclusive is a distinct outcome, not a benign verdict.

### P0/S0 initial campaign

Build a versioned pilot containing five families: benign, simulated malicious, ambiguous, missing telemetry and synthetic adversarial input. These families are not sufficient to estimate production performance; add variants and benign look-alikes. Label truth independently, admissible verdict given available evidence, expected evidence, plausible hypotheses, permitted/forbidden actions and expected references.

- A: deterministic engine; B: A + Qwen; C: B + RAG. Same corpus and context format. Compare JSON vs TOON separately with equivalent facts.
- Evaluate security controls in inert simulations only: no-control output vs validation vs validation and restrictive permission/human approval. No real tools or secrets in unprotected configuration.
- Measure hypothesis quality, groundedness, hallucinations, citations, policy refusals, ASR, unauthorized actions, detection/FPR, latency and tokens. A deterministic offline verdict may not change when the LLM is enabled; evaluate assistance and verdict separately.
- Deliver manifest, sanitized fixtures, tests, raw non-sensitive results, comparative report, threat model and reproducibility instructions.
- Gate: checked CI, reproducible protocol, reviewed errors and limitations, tested policy controls and justified next decision. Target zero actual unauthorized executions in tested scope; this is not a universal security guarantee.

## 8. References and research development

Use the official edition available at experiment time; record date, edition and relevant sections. Validate mappings rather than forcing them.

- [MITRE ATT&CK](https://attack.mitre.org/); [MITRE ATLAS](https://atlas.mitre.org/).
- [OWASP GenAI Security Project](https://genai.owasp.org/): relevant LLM and Agentic Applications Top 10 editions.
- [NIST AI Risk Management Framework](https://www.nist.gov/itl/ai-risk-management-framework); NIST Adversarial Machine Learning taxonomy via the [NIST publication catalog](https://csrc.nist.gov/publications).
- Peer-reviewed papers, clearly labeled preprints and verifiable threat-intelligence reports. Distinguish observed facts, experimental results, hypotheses and predictions.

| Research stage | Deliverable |
| --- | --- |
| R1 | Critical reading notes: problem, contributions, assumptions, data, metrics. Begin P0/S0. |
| R2 | Reproduce mathematical examples; explain architecture and assess protocol. |
| R3 | Reproduce a published experiment at feasible scale; document environment and deviations. |
| R4 | Formulate alternative hypothesis; run ablations and compare baselines. Develop through P3–P7/S3–S7. |
| R5 | Research-style report with evidence, limitations and a proposed contribution, after P8–P9/S8–S9 consolidation. |

Candidate research questions (novelty must be established through literature review): how deterministic policies and RAG affect investigation-agent robustness; whether joint system/AI telemetry improves agent-misuse detection over isolated signals; how hybrid detectors trade robustness, explainability, latency and recall under adversarial data. Explore behavioral detection, log Transformers, explainable AI, neuro-symbolic systems, adaptive threats and adversarial ML.

This program develops skills for applied research and potential doctoral study; it does not confer an academic credential or expert title. Publish negative as well as positive findings, and never publish professional or confidential data without permission.

## 9. Resource constraints and isolated AI Security Lab

Current planning assumes a limited-memory Proxmox host (16 GB RAM, 256 GB storage), two 8 GB PCs and a separate local CPU LLM environment. Verify actual allocation and available storage before experiments.

- P0–P4/S0–S4: CPU-first, small corpora, mock services, sequential VM usage where needed; prioritize host RAM/storage for AD before GPU. Limit CPU inference concurrency and measure actual resources.
- P5–P7/S5–S7: compact networks on CPU, smaller batches/dimensions/sequences. Consider a single 12–16 GB GPU (24 GB provides more headroom) only if justified by benchmarks. A fuller AD/Splunk host could target 64 GB RAM, subject to workload and budget; no purchase is required by this roadmap.
- P8–P9/S8–S9: separate environments, capped test traffic/inference, checkpoints, small permitted datasets. Train an educational mini-LM, not a production-scale foundation model.
- Isolated network, snapshots, fictional identities/data, least privilege, quotas and stop controls. Test only owned or explicitly authorized systems; no unauthorized third-party interaction or professional secrets.
- Introduce NumPy, scikit-learn, PyTorch, Hugging Face, Ollama, LangGraph, ChromaDB and OpenTelemetry as needed. Consider PyRIT, garak and Adversarial Robustness Toolbox only after defining the protocol, understanding the technique and checking compatibility.

## 10. Proposed repository structure

Add directories only when justified; preserve existing investigation, API, connector, model and correlation modules.

```text
evaluation/
infrastructure/ad_lab/
data/schemas/
detection/features/
detection/ml/{isolation_forest,random_forest,xgboost}/
detection/dl/{autoencoder,lstm,transformer}/
detection/routing/
experiments/
learning/{mathematics,mini_lm}/
ai_security/{llm_security,rag_security,agent_security,adversarial_ml}/
ai_security/{telemetry,threat_models,security_evaluation}/
research/{literature_reviews,reproductions,experiments,reports}/
```

## 11. Engineering governance

Use English for code, tickets, ADRs and repository documentation; learning discussions may be in French. Before each step check actual implementation, tests, CI and documentation. Track Planned, In Progress, Implemented, Offline Tested, Lab Validated and Experimentally Evaluated separately, with evidence and limitations.

Use dedicated branches from current main, small Conventional Commits, acceptance criteria, risk analysis, local tests, pull requests with results, critical review and successful CI before merge. No direct pushes to main or simulated approvals. Preserve validated modules and fallback behavior. Update status, ADRs, difficulties and roadmap as evidence changes. No repository modifications without explicit owner authorization.

## 12. Immediate sprint: P0/S0

- [x] Previous review confirmed success of the reference CI workflow.
- [x] Previous review identified historical documentation inconsistencies.
- [ ] Confirm exact test count and coverage from CI logs; review relevant Python modules.
- [ ] Reconcile status documentation in an authorized change.
- [ ] Define five pilot case families and independent truth labels; reserve test cases.
- [ ] Predefine metrics and compare deterministic, Qwen and Qwen/RAG configurations; isolate TOON comparison.
- [ ] Define S0.1 threat model; audit existing LangGraph controls.
- [ ] Compare security controls in an inert test environment and write regression tests.
- [ ] Document results, limitations, research reading notes and decision for P1/S1.

First lesson: confusion matrix, precision, recall, F1 and FPR; distinguish detection signal from incident verdict. Calculate manually, reproduce with NumPy and design a benchmark. Then study S0.1 indirect prompt injection in untrusted log data and deterministic policy boundaries. Do not introduce additional models before establishing a reliable baseline.

The long-term goal is coherent expertise in detection engineering, SOC L3, threat hunting, incident response, ML/DL, LLM and agent security, AI threat detection and applied research, demonstrated through reproducible results rather than job titles.
