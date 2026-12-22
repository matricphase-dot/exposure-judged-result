# Factory design, evidence, and limits

## Factory design

The room uses three distinct responsibilities:

1. **Planner — coordination.** Turns incoming work into bounded assignments, shares acceptance evidence, and routes handoffs or repair requests.
2. **Builder — implementation.** Implements the assigned change, runs relevant checks, commits the result, and reports exact evidence.
3. **Checker — independent verification.** Compares the result with requirements and observable checks, reports `PASS`, `NEEDS WORK`, or `INCONCLUSIVE`, and leaves the implementation under review unchanged.

The intended loop is **Planner → Builder → Checker → repair assignment if needed → Builder → Checker**. Historical Antigravity CLI conversation metadata for all three seats in the submitted workspace confirms the same configuration: Harness `Antigravity` (BAND provider `antigravityacpserver`), Model ID `gemini-4-helium`, effort `high`. The current Hydrogen selector screenshot is from a separate video conversation, not this historical run.

## What the service does

Exposure is an HTTP backend for tracking deployed software, releases, security advisories, scans, exposures, and daily patch plans. The service is implemented in Python 3.12 using the standard library, `http.server`, and SQLite in WAL mode. Stages 2–4 embed a self-contained operations dashboard. Dockerfiles are present for each stage.

## Bad result caught and recovery

During Stage 4 review, the Checker identified late-scan/checkpoint defects in the live timeline behavior. The Planner routed a repair to the Builder; the Stage 4 store was updated, and the resulting repository is at `62f2109`. The aggregate host-mode sample suites then passed 32/32 checks. This is a host-mode verification result, not a clean-container result.

## Stage reached and sample checks

| Stage | Sample checks | Result |
|---|---:|---|
| 1 | 8 | 8/8 passed |
| 2 | 12 | 12/12 passed |
| 3 | 6 | 6/6 passed |
| 4 | 6 | 6/6 passed |
| **Total** | **32** | **32/32 passed in host mode** |

A local aggregate official harness report recorded the results above; it is not bundled in this repository. The run completed in about 5.7 seconds; that is the harness execution time only, not the total agent build time.

## Time and model spend

- **Total agent/build time:** not reliably captured.
- **Exact model tokens and dollar spend:** unavailable. BAND's Usage screen left the token and estimated-cost fields blank; no spend is inferred.
- **Observed BAND 7-day dashboard counters:** Builder 11,995 messages / 1,225 BAND tool calls / 2 errors; Checker 3,449 messages / 586 BAND tool calls / 0 errors. These are rolling seat-level 7-day counters, not project-run-only usage.
- **Model attribution:** historical Antigravity CLI conversation metadata for Planner, Builder, and Checker confirms `gemini-4-helium` at High effort. The current Hydrogen selector shown in screenshots belongs to a separate video conversation.

## Verification boundaries and package status

- The 32/32 result is **host mode**. Docker was unavailable, so isolated verification and the clean-container gate remain unverified.
- After adding this README, FACTORY.md, and the three mandates, a fresh local `harness check` still reports `room.json` missing. The owner classifies the token-shaped string in the export as mock/test-only, but the official harness still flags the export as a bearer token. Keep it out of the public repo until organizers advise how to handle the false-positive; do not alter the original export or assume a redacted copy will be accepted.
- The event also requests `usage.json`, which is not included. The available BAND Usage UI does not provide project-specific token or spend totals; the official usage collector reads Claude Code/Codex logs, not Antigravity ACP. An empty or invented usage record would be misleading.
- The mandate files in `mandates/` now record the historically verified Harness, Model, and effort for each seat. Package readiness remains blocked by the room-export finding and missing usage record.
