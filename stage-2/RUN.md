# Exposure — Stage 2

HTTP service implementing Stage 2 (`spec/stage-2.md`) on top of Stage 1 (`spec/stage-1.md`) using Python 3.12 standard library only (`http.server.ThreadingHTTPServer` + `sqlite3` in WAL mode). Zero outbound network access is used at runtime, including by the operations dashboard.

## New in Stage 2

- **Ecosystems**: `plain`, `wren`, `heron`, and `crane` (defaulting to `plain` when omitted on `POST /releases`, `POST /advisories`, `POST /yanks`, scan `packages[]`). Packages are keyed by `(ecosystem, package)` everywhere and `GET /exposures` accepts `?ecosystem=<name>`.
- **Version Equivalence & Ordering**: Ecosystem-specific parsing and comparison with original spelling preserved per spec.
- **Slot Sharing**: Non-`plain` upgrades sharing `(ecosystem, package, version_key)` take one slot together across deployments; `plain` upgrades take one slot each.
- **Yanks**: `POST /yanks` (`feed`, `Idempotency-Key`) marks a release as yanked so plans never upgrade to it (returning the original released spelling). Scans may still report yanked versions.
- **Freezes**: `POST /freezes` (`team` own / `ops`, `Idempotency-Key`) freezes a deployment for `from <= day <= until` so plans exclude it during that window.
- **Stage 1 -> Stage 2 Upgrade Import**: `POST /_test/import` accepts both Stage 2 exports and unmodified Stage 1 exports, treating Stage 1 packages as `plain` and preserving prior idempotency responses verbatim.
- **Operations Dashboard**: `GET /dashboard` serves a self-contained HTML page (no external assets, `textContent` rendering only, CSP locked to `'self'`) exposing all required `data-testid` controls and views.

## Build and Run (Docker)

```bash
docker build -t exposure-stage-2 ./stage-2
docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage-2
```

## Run Locally (Host Mode)

```bash
cd stage-2
PORT=8080 EXPOSURE_DB=./data/exposure.db python -u server.py
```

On Windows PowerShell:

```powershell
cd stage-2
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
