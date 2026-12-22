# Exposure — Stage 4

HTTP service implementing Stage 4 (`spec/stage-4.md`) on top of Stages 1–3 (`spec/stage-1.md`, `spec/stage-2.md`, `spec/stage-3.md`) using Python 3.12 standard library only (`http.server.ThreadingHTTPServer` + `sqlite3` in WAL mode). Zero outbound network access is used at runtime, including by the operations dashboard.

## New in Stage 4

- **Amendments & Withdrawals (`feed`, idempotent per §12)**:
  - `POST /advisories/{advisory_id}/amendments` accepts `day` and at least one of `ranges` and `severity`, returning `200 {"advisory": {...}}`.
  - `POST /advisories/{advisory_id}/withdrawal` accepts `day` only, returning `200 {"advisory": {...}}`.
  - Amending, withdrawing, or flagging a withdrawn advisory returns `409 withdrawn`.
  - Advisory records always emit `amended_day` and `withdrawn_day` (`null` when unset).
- **Exploits Found Late**: `POST /advisories/{advisory_id}/exploited` accepts optional `since` (integer in `[0, day]`, else `422 validation_failed`). `since < published_day` returns `409 before_publication`. Sets `exploited_day = since` (or `day` if omitted).
- **Moment-Ordered Timeline & Late Scans**: All accepted state-changing requests receive a strictly increasing `seq` in an append-only SQLite event log. Exposures, `via`, `fix_by` (Rule 5 using severity on day read), and `last_scan_day` follow `(day, seq)` moment order. Scans dated up to 14 days before `highest_day` (and `>= min_scan_day` after a Stage 1–3 import) are accepted and rebuild only the affected deployment's timeline.
- **Reading What Was Known**: `GET /exposures` and `GET /summary` accept `known` together with `as_of` (integer in `[max(as_of, min_known), highest_day]`, checked after `as_of`). Uses recorded `day_watermarks` to show day `as_of` strictly from requests accepted before the first request with `day > known`.
- **Accepted Risk (`POST /acceptances`, `team` own / `ops`, idempotent per §12)**: Accepts `{"deployment_id", "advisory_id", "until", "day"}` (`until >= day`) returning `201 {"acceptance": {"deployment_id", "advisory_id", "from", "until"}}`. Every exposure emits `accepted_until` (highest `until` covering day read, or `null`). While accepted, `overdue` is `false`, risk weight is `0`, and Rule 4 excludes it.
- **Upgrades that Fail & Planner**: Gracefully handles unchanged scans when planned upgrades fail; excludes withdrawn advisories and exposures accepted on the plan's day from planning and Rule 4.
- **Upgrade Import (`POST /_test/import`)**: Accepts Stage 4 (`exposure-stage4-export`, v4), Stage 3 (`exposure-stage3-export`, v3), Stage 2 (v2), and Stage 1 (v1) exports. Stage 1–3 imports default `amended_day`/`withdrawn_day` to `null`, have no acceptances, enforce `min_scan_day = highest_day` and `min_known = highest_day`, and preserve prior idempotency responses verbatim.

## Build and Run (Docker)

```bash
docker build -t exposure-stage-4 ./stage-4
docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage-4
```

## Run Locally (Host Mode)

```powershell
cd stage-4
$env:PORT = "8080"
$env:EXPOSURE_DB = "$PWD\data\exposure.db"
python -u server.py
```

## Configuration

- `PORT`: TCP port to bind on `0.0.0.0` (default: `8080`).
- `EXPOSURE_DB`: SQLite database file path (default: `/app/data/exposure.db` in Docker, `./data/exposure.db` if set locally). WAL journaling (`wal_autocheckpoint=1000`, `journal_size_limit=67108864`) commits before sending any HTTP response so state survives abrupt restarts (`SIGKILL`).
- `EXPOSURE_SQLITE_SYNC`: SQLite `synchronous` pragma (`NORMAL` default for fast commits durable across process/`SIGKILL` restarts, or `FULL` for power-loss `fsync`).

## Health Check & Dashboard

- `GET /health` returns HTTP `200` with `{"status": "ok"}`.
- `GET /dashboard` returns HTTP `200` (`text/html; charset=utf-8`) with no authentication required and zero outbound network access; displays fleet summary and first 50 open exposures including Stage 4 `accepted until` indicators.
