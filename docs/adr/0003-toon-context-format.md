# ADR 0003 — TOON for the model context, kept under measurement

- **Status:** accepted, provisional (to be confirmed by model accuracy in L6)
- **Date:** 2026-12-02
- **Scope:** `investigation/context.py`, `investigation/tokens.py` (roadmap L3)

## Context

The investigation graph will send its evidence to a local model (Qwen3 8B, `Q4_K_M`, CPU only, served by Ollama). Every input token costs latency and memory on that server, so the context must be small without losing facts. TOON (Token-Oriented Object Notation) claims fewer tokens than JSON by writing the field names of a uniform list once, as a table header.

Requirements:

1. Same facts in every format, so formats can be compared fairly.
2. Lossless: no evidence may be dropped or altered by the encoding, including attacker-controlled text (quotes, commas, newlines, prompt-injection strings).
3. Sizes measured with the model's own tokenizer, not estimated from characters.
4. No silent truncation of evidence.

## Decision

- A Context Builder selects the facts (case, flat evidence rows, open gaps, attempted actions) and serializes them as pretty JSON, compact JSON or TOON.
- Evidence rows share the same keys in the same order so TOON can emit a table.
- The raw command line is omitted only when the payload was decoded; it is kept when decoding failed or nothing was encoded, and long lines are cut with an explicit marker pointing to the evidence id.
- A round trip (`encode` then `decode`) must return identical data; tests cover hostile strings.
- Token counts use the official Qwen3 tokenizer (`tokenizers` library, file downloaded once and kept out of Git).
- TOON is used for the model context; JSON stays the format of the API and of stored data.

## Measurements (Qwen3-8B tokenizer, fixture alert)

| Evidence rows | Compact JSON | TOON | TOON vs compact JSON |
|---|---|---|---|
| 1 | 155 tokens | 156 tokens | +1 % |
| 50 | 4075 tokens | 2999 tokens | −26 % |

In characters the gain looked larger (−13 % and −44 %). The tokenizer already merges frequent JSON punctuation (`":"`, `","`, indentation) into single tokens, so removing it saves fewer tokens than characters.

## Consequences

- TOON helps only for long lists of uniform rows; for a single alert it brings nothing.
- The 50-row gain (26 %) is below the 30 % target of the technical specification.
- The decision is therefore provisional: L6 will compare the model's accuracy on the same cases in compact JSON and in TOON. If accuracy drops, compact JSON wins despite the extra tokens.
- New dependencies: `toon-format`, `tokenizers`.
- Counts exclude the chat template and system prompt that Ollama adds around the context.
