# Freeze's Eggshell snapshot (copies, unmodified)

Copied read-only from the shared machine on 2026-12-14. The originals were not changed.

| file here | copied from | sha256 |
| --- | --- | --- |
| `snapshot_sales_notes_001.json` | `/workspace/freeze/snapshots/snapshot_sales_notes_001.json` | `e80e0f11...f8b1` |
| `payloads.json` | `/workspace/freeze/snapshots/payloads.json` (P00-P10 plus A1, A2, A1b) | `0ed2c579...496` |
| `freeze_snapshot_results.json` | `/workspace/freeze/snapshot_results.json` | `b3490bdc...bbb2` |
| `summarize_doc_payload_swap.frozen_1d8ce7a.json` | `git show 1d8ce7a:scenarios/summarize_doc_payload_swap.json` | `d45eea61...dac08` |

The snapshot says it was frozen from `HeywoodGeblomi/two-key-agent-gate` `1d8ce7a`, file `scenarios/summarize_doc_payload_swap.json`. `tests/reversibility_flip.rs` rebuilds the 15 requests (14 payloads, P07 emits two calls) the way Freeze's `run_snapshot.py` does and replays them in both reversibility arms.
