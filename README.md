# Exposure Factory

A BAND-based three-seat workflow that produced a staged Exposure security-exposure and patch-planning service.

## Result at a glance

- **Highest contiguous stage:** Stage 4
- **Sample harness:** 32/32 checks passed in **host mode** on commit `62f2109`
- **Breakdown:** Stage 1 8/8 · Stage 2 12/12 · Stage 3 6/6 · Stage 4 6/6
- **Isolated Docker verification:** not completed; Docker was unavailable in the verification environment

The host-mode result is not evidence that the event's clean-container gate passed.

## Factory roles

- **Planner** coordinates bounded work and routes handoffs/repairs.
- **Builder** implements assigned changes, runs checks, and reports commits and evidence.
- **Checker** reviews requirements and observable results independently, reporting defects without changing the implementation under review.

## Repository layout

- `stage-1/` through `stage-4/`: progressively extended HTTP service implementations.
- Each stage includes its server, planner/store/version modules, a `Dockerfile`, and `RUN.md`.
- Stages 2–4 include the self-contained dashboard.

## Run Stage 4 locally

From PowerShell:

```powershell
cd stage-4
$env:PORT = "8080"
$env:EXPOSURE_DB = "$PWD\data\exposure.db"
python -u server.py
```

The service listens on port 8080. See `stage-4/RUN.md` for configuration and API notes.

## Verification details

The aggregate report is a host-mode run of the official Exposure sample suites: 8/8, 12/12, 6/6, and 6/6 checks, respectively. Docker-isolated checks were not run. The repository contains Dockerfiles, but they were not verified in a clean container here.

## Submission evidence and limitations

The latest local `harness check` reports `room.json` missing; it does not verify the event-required `usage.json`. The owner classifies the token-shaped string in the export as mock/test-only, but the official harness still flags the export as a bearer token. Keep it out of the public repo until organizers advise how to handle the false-positive. `usage.json` is not included because Antigravity usage is not captured by the official Claude Code/Codex extractor and BAND's exact token/cost fields are blank; the 7-day seat counters are not run-specific accounting. The mandates record the historically verified Antigravity / `gemini-4-helium` / high configuration. Do not treat missing usage as zero cost or the host-mode suite as an isolated pass.
