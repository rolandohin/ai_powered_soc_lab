---
id: RB-PS-001
title: Runbook: encoded PowerShell alert triage
kind: runbook
source: docs/adr/0002-langgraph-investigation-loop.md
---
Lab runbook for alerts from the powershell_encoded_command rule.

## Collect first
Get the parent process (get_parent_process) and the PowerShell script blocks (get_script_blocks) around the alert time. These are read-only SIEM searches and run without approval.

## Decide
Never execute a decoded payload. Compare the decoded command with the parent process, the user and the host. An empty search result is not proof that nothing happened: record it as a data gap and keep the verdict inconclusive.

## Escalate
Memory acquisition (acquire_process_memory) touches the endpoint and may capture secrets: it requires analyst approval. Escalate to a human when evidence gaps remain or the decoded command downloads or launches code.
