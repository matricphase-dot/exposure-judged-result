# Exposure — Stage 3

HTTP service implementing Stage 3 (`spec/stage-3.md`) on top of Stages 1 and 2 (`spec/stage-1.md`, `spec/stage-2.md`) using Python 3.12 standard library only (`http.server.ThreadingHTTPServer` + `sqlite3` in WAL mode). Zero outbound network access is used at runtime, including by the operations dashboard.

## New in Stage 3

- **Requirements (`POST /releases`)**: Releases accept an optional `requires` list (up to 10 entries, exact keys `{"package", "range"}`, same ecosystem, no self-reference, no duplicate packages, valid ecosystem-ordered range; target package need not exist yet). Release records always emit `requires` (`[]` when omitted). Raw-body idempotency hashing runs before defaulting `ecosystem` and `requires`.
- **Top-level Packages & `via`**: Every exposure returned by `GET /exposures` includes `via`: sorted unique package names of top-level (in-degree 0) running packages that can reach the exposed package via requirements between running packages (including itself when top-level; `[]` when unreachable, e.g., pure cycles).
- **Bundle Plans (Rules 3 & 4)**: A deployment's upgrades on a day are carried out simultaneously; after upgrading, every requirement of or on an upgraded package must hold (pre-existing broken requirements between untouched packages are permitted). Rule 4 is enforced with an exact MRV/unit-propagation bundle solver so `< slots` is emitted only when no valid single-deployment upgrade set fits in the remaining slots. Candidate selection aggregates shared multi-package bundle slot signatures across deployments to minimize expected quarter loss.
- **Reading the Past (`as_of`)**: `GET /exposures`, `GET /summary`, and `GET /deployments/{deployment_id}` accept `?as_of=<day>` (integer in `[min_as_of, highest_day]`, checked after `limit` and `after` on `GET /exposures`). Returns end-of-day fleet/exposure/deployment snapshots including `via`, `exploited` (`exploited_day <= as_of`), `overdue` (`as_of > fix_by`), historical criticality/windows, latest scan up to `as_of`, and `last_scan_day`.
- **Upgrade Import (`POST /_test/import`)**: Accepts Stage 3 exports (`exposure-stage3-export`, v3) as well as Stage 2 exports (`exposure-stage2-export`, v2) and Stage 1 exports (`exposure-stage1-export`, v1). Older exports default release `requires` to `[]`, set `min_as_of = highest_day` (`as_of < highest_day` returns `422`), and preserve prior idempotency responses verbatim.

## Build and Run (Docker)

```bash
docker build -t exposure-stage-3 ./stage-3
docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage-3
```

## Run Locally (Host Mode)

```bash
cd stage-3
PORT=8080 EXPOSURE_DB=./data/exposure.db python -u server.py
```

On Windows PowerShell:

```powershell
cd stage-3
$env:PORT = "8080"
$env:EXPOSURE_DB = "$PWD\data\exposure.db"
python -u server.py
```

## Configuration

- `PORT`: TCP port to bind on `0.0.0.0` (default: `8080`).
- `EXPOSURE_DB`: SQLite database file path (default: `/app/data/exposure.db` in Docker, `./data/exposure.db` if set locally). Data is stored in the writable filesystem layer with WAL journaling (`wal_autocheckpoint=1000`, `journal_size_limit=67108864`) and committed before sending any HTTP response so state survives abrupt container restarts (`SIGKILL`).
- `EXPOSURE_SQLITE_SYNC`: SQLite `synchronous` pragma (`NORMAL` default for fast commits durable across process/`SIGKILL` restarts, or `FULL` for power-loss `fsync`).

## Health Check & Dashboard

- `GET /health` returns HTTP `200` with `{"status": "ok"}`.
- `GET /dashboard` returns HTTP `200` (`text/html; charset=utf-8`) with no authentication required; enter the ops token to view the fleet summary and first 50 open exposures.
