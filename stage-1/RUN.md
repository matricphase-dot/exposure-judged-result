# Exposure — Stage 1

HTTP service implementing Stage 1 (`spec/stage-1.md`) with Python 3.12 standard library only (`http.server.ThreadingHTTPServer` + `sqlite3` in WAL mode).

## Build and Run (Docker)

```bash
docker build -t exposure-stage-1 ./stage-1
docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage-1
```

## Run Locally (Host Mode)

```bash
cd stage-1
PORT=8080 EXPOSURE_DB=./data/exposure.db python -u server.py
```

On Windows PowerShell:

```powershell
cd stage-1
$env:PORT = "8080"
$env:EXPOSURE_DB = "$PWD\data\exposure.db"
python -u server.py
```

## Configuration

- `PORT`: TCP port to bind on `0.0.0.0` (default: `8080`).
- `EXPOSURE_DB`: SQLite database file path (default: `/app/data/exposure.db` in Docker, `./data/exposure.db` if set locally). Data is stored in the writable filesystem layer with WAL journaling (`wal_autocheckpoint=1000`, `journal_size_limit=67108864`) and committed before sending any HTTP response so state survives abrupt container restarts (`SIGKILL`).
- `EXPOSURE_SQLITE_SYNC`: SQLite `synchronous` pragma (`NORMAL` default for fast sub-ms commits durable across process/`SIGKILL` restarts, or `FULL` for power-loss `fsync`).

## Health Check

`GET /health` returns HTTP `200` with:

```json
{"status": "ok"}
```
