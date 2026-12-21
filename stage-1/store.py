"""Durable SQLite-backed state store with an in-memory read mirror for Stage 1.

Every state-changing request commits atomically to SQLite (WAL mode,
synchronous=NORMAL by default for SIGKILL/process-restart safety; set
EXPOSURE_SQLITE_SYNC=FULL for power-loss fsync) before updating the in-memory
mirror and before returning an HTTP response, with bounded WAL growth
(wal_autocheckpoint=1000, journal_size_limit=67108864).
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
from typing import Any

from planner import build_plan
from versions import (
    ValidationError,
    canonical_json,
    compute_fix_by,
    exposure_weight,
    parse_version,
    require_exact_keys,
    require_id,
    require_int_range,
    require_package,
    require_ranges,
    require_token,
    require_version,
    require_windows,
    version_in_ranges,
)

EXPORT_FORMAT = "exposure-stage1-export"
EXPORT_VERSION = 1


class ApiError(Exception):
    """Structured HTTP error matching spec §4 envelope."""

    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message

    def to_json(self) -> str:
        return canonical_json({"error": {"code": self.code, "message": self.message}})


def _body_hash(canonical_body: str) -> str:
    return hashlib.sha256(canonical_body.encode("utf-8")).hexdigest()


def _hash_request_body(body: dict[str, Any], raw_body: str | None) -> str:
    return _body_hash(raw_body if raw_body is not None else canonical_json(body))


def _error_response(status: int, code: str, message: str) -> tuple[int, str]:
    return (
        status,
        canonical_json({"error": {"code": code, "message": message}}),
    )


def _format_advisory(adv: dict[str, Any]) -> dict[str, Any]:
    return {
        "advisory_id": adv["advisory_id"],
        "package": adv["package"],
        "ranges": [dict(r) for r in adv["ranges"]],
        "severity": adv["severity"],
        "likelihood": adv["likelihood"],
        "published_day": adv["published_day"],
        "exploited_day": adv["exploited_day"],
    }


def _format_deployment(dep: dict[str, Any]) -> dict[str, Any]:
    return {
        "deployment_id": dep["deployment_id"],
        "team_id": dep["team_id"],
        "criticality": dep["criticality"],
        "windows": list(dep["windows"]),
        "packages": [
            {"package": pkg, "version": dep["packages"][pkg]}
            for pkg in sorted(dep["packages"].keys())
        ],
        "last_scan_day": dep["last_scan_day"],
    }


def _format_exposure(
    exp: dict[str, Any], adv: dict[str, Any], highest_day: int
) -> dict[str, Any]:
    return {
        "deployment_id": exp["deployment_id"],
        "advisory_id": exp["advisory_id"],
        "package": exp["package"],
        "version": exp["version"],
        "opened_day": exp["opened_day"],
        "fix_by": exp["fix_by"],
        "exploited": adv["exploited_day"] is not None,
        "overdue": highest_day > exp["fix_by"],
    }


class ExposureStore:
    """Thread-safe durable store for Exposure Stage 1."""

    def __init__(self, db_path: str):
        self.db_path = db_path
        parent = os.path.dirname(os.path.abspath(db_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            db_path, isolation_level=None, check_same_thread=False
        )
        self._conn.execute("PRAGMA journal_mode = WAL;")
        sync_mode = os.environ.get("EXPOSURE_SQLITE_SYNC", "NORMAL").upper()
        if sync_mode not in ("NORMAL", "FULL", "EXTRA"):
            sync_mode = "NORMAL"
        self._conn.execute(f"PRAGMA synchronous = {sync_mode};")
        self._conn.execute("PRAGMA wal_autocheckpoint = 1000;")
        self._conn.execute("PRAGMA journal_size_limit = 67108864;")
        self._conn.execute("PRAGMA foreign_keys = OFF;")
        self._init_schema()
        self._load_mirror()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS teams (
                team_id TEXT PRIMARY KEY,
                token TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS role_tokens (
                role TEXT PRIMARY KEY,
                token TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS historical_tokens (
                token TEXT PRIMARY KEY
            );
            CREATE TABLE IF NOT EXISTS deployments (
                deployment_id TEXT PRIMARY KEY,
                team_id TEXT NOT NULL,
                criticality INTEGER NOT NULL,
                windows_json TEXT NOT NULL,
                packages_json TEXT NOT NULL,
                last_scan_day INTEGER
            );
            CREATE TABLE IF NOT EXISTS releases (
                package TEXT NOT NULL,
                version TEXT NOT NULL,
                day INTEGER NOT NULL,
                PRIMARY KEY (package, version)
            );
            CREATE TABLE IF NOT EXISTS advisories (
                advisory_id TEXT PRIMARY KEY,
                package TEXT NOT NULL,
                ranges_json TEXT NOT NULL,
                severity INTEGER NOT NULL,
                likelihood INTEGER NOT NULL,
                published_day INTEGER NOT NULL,
                exploited_day INTEGER
            );
            CREATE TABLE IF NOT EXISTS exposures (
                deployment_id TEXT NOT NULL,
                advisory_id TEXT NOT NULL,
                package TEXT NOT NULL,
                version TEXT NOT NULL,
                opened_day INTEGER NOT NULL,
                fix_by INTEGER NOT NULL,
                PRIMARY KEY (deployment_id, advisory_id)
            );
            CREATE TABLE IF NOT EXISTS plans (
                day INTEGER PRIMARY KEY,
                slots INTEGER NOT NULL,
                upgrades_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS idempotency (
                caller_id TEXT NOT NULL,
                key TEXT NOT NULL,
                path TEXT NOT NULL,
                body_hash TEXT NOT NULL,
                status INTEGER NOT NULL,
                response_json TEXT NOT NULL,
                PRIMARY KEY (caller_id, key)
            );
            """
        )

    def _load_mirror(self) -> None:
        cur = self._conn.cursor()

        row = cur.execute(
            "SELECT value FROM meta WHERE key = 'highest_day'"
        ).fetchone()
        highest_day = int(row[0]) if row is not None else 0

        teams: dict[str, str] = {}
        role_tokens: dict[str, str] = {}
        token_to_caller: dict[str, tuple[str, str, str | None]] = {}

        for team_id, token in cur.execute("SELECT team_id, token FROM teams"):
            teams[team_id] = token
            token_to_caller[token] = (f"team:{team_id}", "team", team_id)

        for role, token in cur.execute("SELECT role, token FROM role_tokens"):
            role_tokens[role] = token
            token_to_caller[token] = (role, role, None)

        historical_tokens = {
            r[0] for r in cur.execute("SELECT token FROM historical_tokens")
        }

        deployments: dict[str, dict[str, Any]] = {}
        deployments_by_package: dict[str, dict[str, str]] = {}
        for dep_id, team_id, crit, w_json, p_json, last_scan_day in cur.execute(
            "SELECT deployment_id, team_id, criticality, windows_json, packages_json, last_scan_day FROM deployments"
        ):
            pkgs = json.loads(p_json)
            deployments[dep_id] = {
                "deployment_id": dep_id,
                "team_id": team_id,
                "criticality": crit,
                "windows": json.loads(w_json),
                "packages": pkgs,
                "last_scan_day": last_scan_day,
            }
            for pkg, ver in pkgs.items():
                deployments_by_package.setdefault(pkg, {})[dep_id] = ver

        releases: dict[str, set[str]] = {}
        release_days: dict[tuple[str, str], int] = {}
        for pkg, ver, day in cur.execute("SELECT package, version, day FROM releases"):
            releases.setdefault(pkg, set()).add(ver)
            release_days[(pkg, ver)] = day

        advisories: dict[str, dict[str, Any]] = {}
        advisories_by_package: dict[str, list[str]] = {}
        for adv_id, pkg, r_json, sev, lik, pub_day, exp_day in cur.execute(
            "SELECT advisory_id, package, ranges_json, severity, likelihood, published_day, exploited_day FROM advisories"
        ):
            advisories[adv_id] = {
                "advisory_id": adv_id,
                "package": pkg,
                "ranges": json.loads(r_json),
                "severity": sev,
                "likelihood": lik,
                "published_day": pub_day,
                "exploited_day": exp_day,
            }
            advisories_by_package.setdefault(pkg, []).append(adv_id)

        exposures_by_deployment: dict[str, dict[str, dict[str, Any]]] = {}
        for dep_id, adv_id, pkg, ver, opened_day, fix_by in cur.execute(
            "SELECT deployment_id, advisory_id, package, version, opened_day, fix_by FROM exposures"
        ):
            exposures_by_deployment.setdefault(dep_id, {})[adv_id] = {
                "deployment_id": dep_id,
                "advisory_id": adv_id,
                "package": pkg,
                "version": ver,
                "opened_day": opened_day,
                "fix_by": fix_by,
            }

        plans: dict[int, dict[str, Any]] = {}
        for day, slots, u_json in cur.execute(
            "SELECT day, slots, upgrades_json FROM plans"
        ):
            plans[day] = {
                "day": day,
                "slots": slots,
                "upgrades": json.loads(u_json),
            }

        idempotency: dict[tuple[str, str], tuple[str, str, int, str]] = {}
        for caller_id, key, path, bhash, status, r_json in cur.execute(
            "SELECT caller_id, key, path, body_hash, status, response_json FROM idempotency"
        ):
            idempotency[(caller_id, key)] = (path, bhash, status, r_json)

        self.highest_day = highest_day
        self.teams = teams
        self.role_tokens = role_tokens
        self.token_to_caller = token_to_caller
        self.historical_tokens = historical_tokens
        self.deployments = deployments
        self.deployments_by_package = deployments_by_package
        self.releases = releases
        self.release_days = release_days
        self.advisories = advisories
        self.advisories_by_package = advisories_by_package
        self.exposures_by_deployment = exposures_by_deployment
        self.plans = plans
        self.idempotency = idempotency

    def _clear_all_tables(self) -> None:
        for table in (
            "meta",
            "teams",
            "role_tokens",
            "historical_tokens",
            "deployments",
            "releases",
            "advisories",
            "exposures",
            "plans",
            "idempotency",
        ):
            self._conn.execute(f"DELETE FROM {table}")

    def _save_idempotency_tx(
        self,
        caller_id: str,
        key: str,
        path: str,
        bhash: str,
        status: int,
        resp_json: str,
    ) -> None:
        self._conn.execute(
            "INSERT INTO idempotency (caller_id, key, path, body_hash, status, response_json) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (caller_id, key, path, bhash, status, resp_json),
        )

    def _check_idempotency(
        self, caller_id: str, key: str, path: str, bhash: str
    ) -> tuple[int, str] | None:
        existing = self.idempotency.get((caller_id, key))
        if existing is None:
            return None
        prev_path, prev_hash, prev_status, prev_resp = existing
        if prev_path != path or prev_hash != bhash:
            raise ApiError(
                409,
                "idempotency_key_reuse",
                "idempotency key already used for a different request",
            )
        return (prev_status, prev_resp)

    def _record_and_return_error(
        self,
        caller_id: str,
        key: str,
        path: str,
        bhash: str,
        status: int,
        code: str,
        message: str,
    ) -> tuple[int, str]:
        resp_status, resp_json = _error_response(status, code, message)
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            self._save_idempotency_tx(
                caller_id, key, path, bhash, resp_status, resp_json
            )
            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise
        self.idempotency[(caller_id, key)] = (path, bhash, resp_status, resp_json)
        return (resp_status, resp_json)

    # --- Auth & path lookup helpers ---------------------------------------------------

    def resolve_token(self, token: str) -> tuple[str, str, str | None] | None:
        with self._lock:
            return self.token_to_caller.get(token)

    def advisory_exists(self, advisory_id: str) -> bool:
        with self._lock:
            return advisory_id in self.advisories

    def deployment_exists(self, deployment_id: str) -> bool:
        with self._lock:
            return deployment_id in self.deployments

    # --- Test reset / export / import -------------------------------------------------

    def reset(self, body: Any) -> None:
        obj = require_exact_keys(
            body,
            {"teams", "deployments", "feed_token", "scanner_token", "ops_token"},
            "body",
        )
        raw_teams = obj["teams"]
        raw_deps = obj["deployments"]
        if not isinstance(raw_teams, list):
            raise ValidationError("teams must be a list")
        if not isinstance(raw_deps, list):
            raise ValidationError("deployments must be a list")

        feed_token = require_token(obj["feed_token"], "feed_token")
        scanner_token = require_token(obj["scanner_token"], "scanner_token")
        ops_token = require_token(obj["ops_token"], "ops_token")

        seen_tokens: set[str] = set()
        for label, tok in (
            ("feed_token", feed_token),
            ("scanner_token", scanner_token),
            ("ops_token", ops_token),
        ):
            if tok in seen_tokens:
                raise ValidationError(f"duplicate token in {label}")
            seen_tokens.add(tok)

        teams_list: list[tuple[str, str]] = []
        team_ids: set[str] = set()
        for idx, item in enumerate(raw_teams):
            t = require_exact_keys(item, {"team_id", "token"}, f"teams[{idx}]")
            tid = require_id(t["team_id"], f"teams[{idx}].team_id")
            tok = require_token(t["token"], f"teams[{idx}].token")
            if tid in team_ids:
                raise ValidationError(f"duplicate team_id: {tid}")
            if tok in seen_tokens:
                raise ValidationError(f"duplicate token for team {tid}")
            team_ids.add(tid)
            seen_tokens.add(tok)
            teams_list.append((tid, tok))

        deps_list: list[tuple[str, str, int, list[int]]] = []
        dep_ids: set[str] = set()
        for idx, item in enumerate(raw_deps):
            d = require_exact_keys(
                item,
                {"deployment_id", "team_id", "criticality", "windows"},
                f"deployments[{idx}]",
            )
            did = require_id(d["deployment_id"], f"deployments[{idx}].deployment_id")
            tid = require_id(d["team_id"], f"deployments[{idx}].team_id")
            crit = require_int_range(d["criticality"], f"deployments[{idx}].criticality", 1, 5)
            windows = require_windows(d["windows"], f"deployments[{idx}].windows")
            if did in dep_ids:
                raise ValidationError(f"duplicate deployment_id: {did}")
            if tid not in team_ids:
                raise ValidationError(f"deployment {did} references unknown team {tid}")
            dep_ids.add(did)
            deps_list.append((did, tid, crit, windows))

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._clear_all_tables()
                self._conn.execute(
                    "INSERT INTO meta (key, value) VALUES ('highest_day', '0')"
                )
                self._conn.executemany(
                    "INSERT INTO role_tokens (role, token) VALUES (?, ?)",
                    [
                        ("feed", feed_token),
                        ("scanner", scanner_token),
                        ("ops", ops_token),
                    ],
                )
                self._conn.executemany(
                    "INSERT INTO teams (team_id, token) VALUES (?, ?)", teams_list
                )
                self._conn.executemany(
                    "INSERT INTO historical_tokens (token) VALUES (?)",
                    [(tok,) for tok in sorted(seen_tokens)],
                )
                self._conn.executemany(
                    "INSERT INTO deployments "
                    "(deployment_id, team_id, criticality, windows_json, packages_json, last_scan_day) "
                    "VALUES (?, ?, ?, ?, ?, NULL)",
                    [
                        (did, tid, crit, canonical_json(windows), "{}")
                        for did, tid, crit, windows in deps_list
                    ],
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
            try:
                self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            except sqlite3.OperationalError:
                pass
            self._load_mirror()

    def export_state(self) -> str:
        with self._lock:
            payload = {
                "highest_day": self.highest_day,
                "role_tokens": {
                    role: self.role_tokens[role] for role in sorted(self.role_tokens.keys())
                },
                "teams": [
                    {"team_id": tid, "token": self.teams[tid]}
                    for tid in sorted(self.teams.keys())
                ],
                "historical_tokens": sorted(self.historical_tokens),
                "deployments": [
                    {
                        "deployment_id": dep_id,
                        "team_id": d["team_id"],
                        "criticality": d["criticality"],
                        "windows": list(d["windows"]),
                        "packages": {
                            p: d["packages"][p] for p in sorted(d["packages"].keys())
                        },
                        "last_scan_day": d["last_scan_day"],
                    }
                    for dep_id in sorted(self.deployments.keys())
                    for d in (self.deployments[dep_id],)
                ],
                "releases": [
                    {"package": pkg, "version": ver, "day": day}
                    for (pkg, ver), day in sorted(self.release_days.items())
                ],
                "advisories": [
                    _format_advisory(self.advisories[aid])
                    for aid in sorted(self.advisories.keys())
                ],
                "exposures": [
                    {
                        "deployment_id": dep_id,
                        "advisory_id": aid,
                        "package": exp["package"],
                        "version": exp["version"],
                        "opened_day": exp["opened_day"],
                        "fix_by": exp["fix_by"],
                    }
                    for dep_id in sorted(self.exposures_by_deployment.keys())
                    for aid in sorted(self.exposures_by_deployment[dep_id].keys())
                    for exp in (self.exposures_by_deployment[dep_id][aid],)
                ],
                "plans": [
                    {
                        "day": day,
                        "slots": self.plans[day]["slots"],
                        "upgrades": [dict(u) for u in self.plans[day]["upgrades"]],
                    }
                    for day in sorted(self.plans.keys())
                ],
                "idempotency": [
                    {
                        "caller_id": caller_id,
                        "key": key,
                        "path": path,
                        "body_hash": bhash,
                        "status": status,
                        "response_json": r_json,
                    }
                    for (caller_id, key), (path, bhash, status, r_json) in sorted(
                        self.idempotency.items()
                    )
                ],
            }
            checksum = hashlib.sha256(
                canonical_json(payload).encode("utf-8")
            ).hexdigest()
            doc = {
                "format": EXPORT_FORMAT,
                "version": EXPORT_VERSION,
                "payload": payload,
                "checksum": checksum,
            }
            return canonical_json(doc)

    def import_state(self, body: Any) -> None:
        doc = require_exact_keys(
            body, {"format", "version", "payload", "checksum"}, "export"
        )
        if doc["format"] != EXPORT_FORMAT:
            raise ValidationError("unsupported export format")
        if not (isinstance(doc["version"], int) and not isinstance(doc["version"], bool)):
            raise ValidationError("export version must be an integer")
        if doc["version"] != EXPORT_VERSION:
            raise ValidationError("unsupported export version")
        payload = doc["payload"]
        checksum = doc["checksum"]
        if not isinstance(checksum, str) or len(checksum) != 64:
            raise ValidationError("invalid export checksum")
        if not isinstance(payload, dict):
            raise ValidationError("export payload must be an object")
        expected_checksum = hashlib.sha256(
            canonical_json(payload).encode("utf-8")
        ).hexdigest()
        if checksum != expected_checksum:
            raise ValidationError("export checksum mismatch")

        p = require_exact_keys(
            payload,
            {
                "highest_day",
                "role_tokens",
                "teams",
                "historical_tokens",
                "deployments",
                "releases",
                "advisories",
                "exposures",
                "plans",
                "idempotency",
            },
            "payload",
        )

        highest_day = require_int_range(p["highest_day"], "highest_day", 0)
        role_tokens_raw = require_exact_keys(
            p["role_tokens"], {"feed", "scanner", "ops"}, "role_tokens"
        )
        role_tokens = {
            r: require_token(role_tokens_raw[r], f"role_tokens.{r}")
            for r in ("feed", "scanner", "ops")
        }
        active_tokens: set[str] = set()
        for r, tok in role_tokens.items():
            if tok in active_tokens:
                raise ValidationError("duplicate active role token")
            active_tokens.add(tok)

        if not isinstance(p["historical_tokens"], list):
            raise ValidationError("historical_tokens must be a list")
        hist_tokens: set[str] = set()
        for idx, tok in enumerate(p["historical_tokens"]):
            t = require_token(tok, f"historical_tokens[{idx}]")
            if t in hist_tokens:
                raise ValidationError("duplicate historical token")
            hist_tokens.add(t)

        if not isinstance(p["teams"], list):
            raise ValidationError("teams must be a list")
        teams_list: list[tuple[str, str]] = []
        team_ids: set[str] = set()
        for idx, item in enumerate(p["teams"]):
            t = require_exact_keys(item, {"team_id", "token"}, f"teams[{idx}]")
            tid = require_id(t["team_id"], f"teams[{idx}].team_id")
            tok = require_token(t["token"], f"teams[{idx}].token")
            if tid in team_ids or tok in active_tokens:
                raise ValidationError("duplicate team_id or token")
            team_ids.add(tid)
            active_tokens.add(tok)
            teams_list.append((tid, tok))

        if not active_tokens.issubset(hist_tokens):
            raise ValidationError("active tokens missing from historical_tokens")

        if not isinstance(p["releases"], list):
            raise ValidationError("releases must be a list")
        releases_list: list[tuple[str, str, int]] = []
        release_set: set[tuple[str, str]] = set()
        for idx, item in enumerate(p["releases"]):
            r = require_exact_keys(item, {"package", "version", "day"}, f"releases[{idx}]")
            pkg = require_package(r["package"], f"releases[{idx}].package")
            ver = require_version(r["version"], f"releases[{idx}].version")
            day = require_int_range(r["day"], f"releases[{idx}].day", 0, highest_day)
            if (pkg, ver) in release_set:
                raise ValidationError("duplicate release")
            release_set.add((pkg, ver))
            releases_list.append((pkg, ver, day))

        if not isinstance(p["deployments"], list):
            raise ValidationError("deployments must be a list")
        deps_list: list[tuple[str, str, int, list[int], dict[str, str], int | None]] = []
        dep_map: dict[str, dict[str, str]] = {}
        deps_by_pkg: dict[str, list[str]] = {}
        for idx, item in enumerate(p["deployments"]):
            d = require_exact_keys(
                item,
                {
                    "deployment_id",
                    "team_id",
                    "criticality",
                    "windows",
                    "packages",
                    "last_scan_day",
                },
                f"deployments[{idx}]",
            )
            did = require_id(d["deployment_id"], f"deployments[{idx}].deployment_id")
            tid = require_id(d["team_id"], f"deployments[{idx}].team_id")
            crit = require_int_range(d["criticality"], f"deployments[{idx}].criticality", 1, 5)
            windows = require_windows(d["windows"], f"deployments[{idx}].windows")
            if did in dep_map or tid not in team_ids:
                raise ValidationError("invalid deployment id or team_id")
            pkgs = d["packages"]
            if not isinstance(pkgs, dict):
                raise ValidationError("deployment packages must be an object")
            validated_pkgs: dict[str, str] = {}
            for k, v in pkgs.items():
                pkg = require_package(k, "deployment package")
                ver = require_version(v, "deployment package version")
                if (pkg, ver) not in release_set:
                    raise ValidationError("deployment runs unreleased package version")
                validated_pkgs[pkg] = ver
            lsd = d["last_scan_day"]
            if lsd is not None:
                lsd = require_int_range(lsd, "last_scan_day", 0, highest_day)
            dep_map[did] = validated_pkgs
            for pkg, ver in validated_pkgs.items():
                deps_by_pkg.setdefault(pkg, []).append(ver)
            deps_list.append((did, tid, crit, windows, validated_pkgs, lsd))

        if not isinstance(p["advisories"], list):
            raise ValidationError("advisories must be a list")
        advs_list: list[tuple[str, str, list[dict[str, str | None]], int, int, int, int | None]] = []
        adv_map: dict[str, tuple[str, list[dict[str, str | None]], int]] = {}
        for idx, item in enumerate(p["advisories"]):
            a = require_exact_keys(
                item,
                {
                    "advisory_id",
                    "package",
                    "ranges",
                    "severity",
                    "likelihood",
                    "published_day",
                    "exploited_day",
                },
                f"advisories[{idx}]",
            )
            aid = require_id(a["advisory_id"], f"advisories[{idx}].advisory_id")
            pkg = require_package(a["package"], f"advisories[{idx}].package")
            ranges = require_ranges(a["ranges"], f"advisories[{idx}].ranges")
            sev = require_int_range(a["severity"], f"advisories[{idx}].severity", 0, 100)
            lik = require_int_range(a["likelihood"], f"advisories[{idx}].likelihood", 0, 1000)
            pub_day = require_int_range(a["published_day"], "published_day", 0, highest_day)
            exp_day = a["exploited_day"]
            if exp_day is not None:
                exp_day = require_int_range(exp_day, "exploited_day", 0, highest_day)
            if aid in adv_map:
                raise ValidationError("duplicate advisory_id")
            adv_map[aid] = (pkg, ranges, sev)
            advs_list.append((aid, pkg, ranges, sev, lik, pub_day, exp_day))

        if not isinstance(p["exposures"], list):
            raise ValidationError("exposures must be a list")
        exps_list: list[tuple[str, str, str, str, int, int]] = []
        exp_keys: set[tuple[str, str]] = set()
        for idx, item in enumerate(p["exposures"]):
            e = require_exact_keys(
                item,
                {"deployment_id", "advisory_id", "package", "version", "opened_day", "fix_by"},
                f"exposures[{idx}]",
            )
            did = require_id(e["deployment_id"], "exposure.deployment_id")
            aid = require_id(e["advisory_id"], "exposure.advisory_id")
            pkg = require_package(e["package"], "exposure.package")
            ver = require_version(e["version"], "exposure.version")
            opened = require_int_range(e["opened_day"], "exposure.opened_day", 0, highest_day)
            due = require_int_range(e["fix_by"], "exposure.fix_by", 0)
            if (did, aid) in exp_keys:
                raise ValidationError("duplicate exposure")
            if did not in dep_map or aid not in adv_map:
                raise ValidationError("exposure references missing deployment or advisory")
            adv_pkg, adv_ranges, adv_sev = adv_map[aid]
            if pkg != adv_pkg or dep_map[did].get(pkg) != ver:
                raise ValidationError("exposure does not match running package/version")
            if not version_in_ranges(parse_version(ver), adv_ranges):
                raise ValidationError("exposure version is not inside advisory range")
            if due != compute_fix_by(opened, adv_sev):
                raise ValidationError("exposure fix_by does not match opened_day/severity")
            exp_keys.add((did, aid))
            exps_list.append((did, aid, pkg, ver, opened, due))

        expected_exp_count = 0
        for adv_pkg, adv_ranges, _adv_sev in adv_map.values():
            for ver in deps_by_pkg.get(adv_pkg, ()):
                if version_in_ranges(parse_version(ver), adv_ranges):
                    expected_exp_count += 1
        if len(exp_keys) != expected_exp_count:
            raise ValidationError("exposures set is incomplete")

        if not isinstance(p["plans"], list):
            raise ValidationError("plans must be a list")
        plans_list: list[tuple[int, int, list[dict[str, str]]]] = []
        plan_days: set[int] = set()
        for idx, item in enumerate(p["plans"]):
            pl = require_exact_keys(item, {"day", "slots", "upgrades"}, f"plans[{idx}]")
            day = require_int_range(pl["day"], "plan.day", 0, highest_day)
            slots = require_int_range(pl["slots"], "plan.slots", 0, 1000)
            upgrades = pl["upgrades"]
            if not isinstance(upgrades, list) or len(upgrades) > slots:
                raise ValidationError("invalid plan upgrades")
            val_upgrades: list[dict[str, str]] = []
            for u in upgrades:
                uo = require_exact_keys(u, {"deployment_id", "package", "version"}, "upgrade")
                val_upgrades.append(
                    {
                        "deployment_id": require_id(uo["deployment_id"], "upgrade.deployment_id"),
                        "package": require_package(uo["package"], "upgrade.package"),
                        "version": require_version(uo["version"], "upgrade.version"),
                    }
                )
            if day in plan_days:
                raise ValidationError("duplicate plan day")
            plan_days.add(day)
            plans_list.append((day, slots, val_upgrades))

        if not isinstance(p["idempotency"], list):
            raise ValidationError("idempotency must be a list")
        idem_list: list[tuple[str, str, str, str, int, str]] = []
        idem_keys: set[tuple[str, str]] = set()
        for idx, item in enumerate(p["idempotency"]):
            im = require_exact_keys(
                item,
                {"caller_id", "key", "path", "body_hash", "status", "response_json"},
                f"idempotency[{idx}]",
            )
            cid = im["caller_id"]
            key = im["key"]
            path = im["path"]
            bhash = im["body_hash"]
            status = require_int_range(im["status"], "idempotency.status", 200, 599)
            rjson = im["response_json"]
            if not all(isinstance(x, str) and x for x in (cid, key, path, bhash, rjson)):
                raise ValidationError("invalid idempotency entry")
            if (cid, key) in idem_keys:
                raise ValidationError("duplicate idempotency key")
            idem_keys.add((cid, key))
            idem_list.append((cid, key, path, bhash, status, rjson))

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._clear_all_tables()
                self._conn.execute(
                    "INSERT INTO meta (key, value) VALUES ('highest_day', ?)",
                    (str(highest_day),),
                )
                self._conn.executemany(
                    "INSERT INTO role_tokens (role, token) VALUES (?, ?)",
                    list(role_tokens.items()),
                )
                self._conn.executemany(
                    "INSERT INTO teams (team_id, token) VALUES (?, ?)", teams_list
                )
                self._conn.executemany(
                    "INSERT INTO historical_tokens (token) VALUES (?)",
                    [(t,) for t in sorted(hist_tokens)],
                )
                self._conn.executemany(
                    "INSERT INTO releases (package, version, day) VALUES (?, ?, ?)",
                    releases_list,
                )
                self._conn.executemany(
                    "INSERT INTO deployments "
                    "(deployment_id, team_id, criticality, windows_json, packages_json, last_scan_day) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    [
                        (did, tid, crit, canonical_json(w), canonical_json(pkgs), lsd)
                        for did, tid, crit, w, pkgs, lsd in deps_list
                    ],
                )
                self._conn.executemany(
                    "INSERT INTO advisories "
                    "(advisory_id, package, ranges_json, severity, likelihood, published_day, exploited_day) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    [
                        (aid, pkg, canonical_json(rngs), sev, lik, pub, exp)
                        for aid, pkg, rngs, sev, lik, pub, exp in advs_list
                    ],
                )
                self._conn.executemany(
                    "INSERT INTO exposures "
                    "(deployment_id, advisory_id, package, version, opened_day, fix_by) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    exps_list,
                )
                self._conn.executemany(
                    "INSERT INTO plans (day, slots, upgrades_json) VALUES (?, ?, ?)",
                    [(d, s, canonical_json(u)) for d, s, u in plans_list],
                )
                self._conn.executemany(
                    "INSERT INTO idempotency "
                    "(caller_id, key, path, body_hash, status, response_json) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    idem_list,
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
            try:
                self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            except sqlite3.OperationalError:
                pass
            self._load_mirror()

    # --- Write operations (all idempotent, strictly ordered per spec §4) --------------

    def rotate_token(
        self,
        caller_id: str,
        key: str,
        path: str,
        body: dict[str, Any],
        *,
        raw_body: str | None = None,
    ) -> tuple[int, str]:
        bhash = _hash_request_body(body, raw_body)
        day = body["day"]
        new_token = body["token"]
        has_role = "role" in body
        target_role = body.get("role")
        target_team = body.get("team_id")

        with self._lock:
            replay = self._check_idempotency(caller_id, key, path, bhash)
            if replay is not None:
                return replay
            if day < self.highest_day:
                return self._record_and_return_error(
                    caller_id, key, path, bhash, 409, "stale_time", "day is older than highest accepted day"
                )
            if not has_role and target_team not in self.teams:
                return self._record_and_return_error(
                    caller_id, key, path, bhash, 404, "not_found", "unknown team_id"
                )
            if new_token in self.historical_tokens:
                return self._record_and_return_error(
                    caller_id, key, path, bhash, 409, "token_taken", "token has already been used"
                )

            if has_role:
                old_token = self.role_tokens[target_role]
                resp_obj = {"token": {"role": target_role, "day": day}}
            else:
                old_token = self.teams[target_team]
                resp_obj = {"token": {"team_id": target_team, "day": day}}
            resp_json = canonical_json(resp_obj)
            new_highest = max(self.highest_day, day)

            self._conn.execute("BEGIN IMMEDIATE")
            try:
                if has_role:
                    self._conn.execute(
                        "UPDATE role_tokens SET token = ? WHERE role = ?",
                        (new_token, target_role),
                    )
                else:
                    self._conn.execute(
                        "UPDATE teams SET token = ? WHERE team_id = ?",
                        (new_token, target_team),
                    )
                self._conn.execute(
                    "INSERT INTO historical_tokens (token) VALUES (?)",
                    (new_token,),
                )
                if new_highest > self.highest_day:
                    self._conn.execute(
                        "INSERT OR REPLACE INTO meta (key, value) VALUES ('highest_day', ?)",
                        (str(new_highest),),
                    )
                self._save_idempotency_tx(
                    caller_id, key, path, bhash, 200, resp_json
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

            del self.token_to_caller[old_token]
            if has_role:
                self.role_tokens[target_role] = new_token
                self.token_to_caller[new_token] = (target_role, target_role, None)
            else:
                self.teams[target_team] = new_token
                self.token_to_caller[new_token] = (
                    f"team:{target_team}",
                    "team",
                    target_team,
                )
            self.historical_tokens.add(new_token)
            self.highest_day = new_highest
            self.idempotency[(caller_id, key)] = (path, bhash, 200, resp_json)
            return (200, resp_json)

    def create_release(
        self,
        caller_id: str,
        key: str,
        path: str,
        body: dict[str, Any],
        *,
        raw_body: str | None = None,
    ) -> tuple[int, str]:
        bhash = _hash_request_body(body, raw_body)
        pkg = body["package"]
        ver = body["version"]
        day = body["day"]

        with self._lock:
            replay = self._check_idempotency(caller_id, key, path, bhash)
            if replay is not None:
                return replay
            if day < self.highest_day:
                return self._record_and_return_error(
                    caller_id, key, path, bhash, 409, "stale_time", "day is older than highest accepted day"
                )
            if ver in self.releases.get(pkg, ()):
                return self._record_and_return_error(
                    caller_id, key, path, bhash, 409, "already_released", "package version already released"
                )

            resp_json = canonical_json(
                {"release": {"package": pkg, "version": ver, "day": day}}
            )
            new_highest = max(self.highest_day, day)

            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    "INSERT INTO releases (package, version, day) VALUES (?, ?, ?)",
                    (pkg, ver, day),
                )
                if new_highest > self.highest_day:
                    self._conn.execute(
                        "INSERT OR REPLACE INTO meta (key, value) VALUES ('highest_day', ?)",
                        (str(new_highest),),
                    )
                self._save_idempotency_tx(
                    caller_id, key, path, bhash, 201, resp_json
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

            self.releases.setdefault(pkg, set()).add(ver)
            self.release_days[(pkg, ver)] = day
            self.highest_day = new_highest
            self.idempotency[(caller_id, key)] = (path, bhash, 201, resp_json)
            return (201, resp_json)

    def create_advisory(
        self,
        caller_id: str,
        key: str,
        path: str,
        body: dict[str, Any],
        *,
        raw_body: str | None = None,
    ) -> tuple[int, str]:
        bhash = _hash_request_body(body, raw_body)
        adv_id = body["advisory_id"]
        pkg = body["package"]
        ranges = body["ranges"]
        severity = body["severity"]
        likelihood = body["likelihood"]
        day = body["day"]

        with self._lock:
            replay = self._check_idempotency(caller_id, key, path, bhash)
            if replay is not None:
                return replay
            if day < self.highest_day:
                return self._record_and_return_error(
                    caller_id, key, path, bhash, 409, "stale_time", "day is older than highest accepted day"
                )
            if adv_id in self.advisories:
                return self._record_and_return_error(
                    caller_id, key, path, bhash, 409, "already_exists", "advisory_id already exists"
                )

            due = compute_fix_by(day, severity)
            new_exposures: list[dict[str, Any]] = []
            for dep_id, running_ver in self.deployments_by_package.get(pkg, {}).items():
                if version_in_ranges(parse_version(running_ver), ranges):
                    new_exposures.append(
                        {
                            "deployment_id": dep_id,
                            "advisory_id": adv_id,
                            "package": pkg,
                            "version": running_ver,
                            "opened_day": day,
                            "fix_by": due,
                        }
                    )

            adv_record = {
                "advisory_id": adv_id,
                "package": pkg,
                "ranges": [dict(r) for r in ranges],
                "severity": severity,
                "likelihood": likelihood,
                "published_day": day,
                "exploited_day": None,
            }
            resp_json = canonical_json({"advisory": adv_record})
            new_highest = max(self.highest_day, day)

            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    "INSERT INTO advisories "
                    "(advisory_id, package, ranges_json, severity, likelihood, published_day, exploited_day) "
                    "VALUES (?, ?, ?, ?, ?, ?, NULL)",
                    (adv_id, pkg, canonical_json(ranges), severity, likelihood, day),
                )
                if new_exposures:
                    self._conn.executemany(
                        "INSERT INTO exposures "
                        "(deployment_id, advisory_id, package, version, opened_day, fix_by) "
                        "VALUES (?, ?, ?, ?, ?, ?)",
                        [
                            (
                                e["deployment_id"],
                                e["advisory_id"],
                                e["package"],
                                e["version"],
                                e["opened_day"],
                                e["fix_by"],
                            )
                            for e in new_exposures
                        ],
                    )
                if new_highest > self.highest_day:
                    self._conn.execute(
                        "INSERT OR REPLACE INTO meta (key, value) VALUES ('highest_day', ?)",
                        (str(new_highest),),
                    )
                self._save_idempotency_tx(
                    caller_id, key, path, bhash, 201, resp_json
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

            self.advisories[adv_id] = adv_record
            self.advisories_by_package.setdefault(pkg, []).append(adv_id)
            for exp in new_exposures:
                self.exposures_by_deployment.setdefault(exp["deployment_id"], {})[
                    adv_id
                ] = exp
            self.highest_day = new_highest
            self.idempotency[(caller_id, key)] = (path, bhash, 201, resp_json)
            return (201, resp_json)

    def flag_exploited(
        self,
        caller_id: str,
        key: str,
        path: str,
        advisory_id: str,
        body: dict[str, Any],
        *,
        raw_body: str | None = None,
    ) -> tuple[int, str]:
        bhash = _hash_request_body(body, raw_body)
        day = body["day"]

        with self._lock:
            replay = self._check_idempotency(caller_id, key, path, bhash)
            if replay is not None:
                return replay
            if day < self.highest_day:
                return self._record_and_return_error(
                    caller_id, key, path, bhash, 409, "stale_time", "day is older than highest accepted day"
                )
            adv = self.advisories[advisory_id]
            if adv["exploited_day"] is not None:
                return self._record_and_return_error(
                    caller_id, key, path, bhash, 409, "already_exploited", "advisory already flagged exploited"
                )

            updated = _format_advisory(adv)
            updated["exploited_day"] = day
            resp_json = canonical_json({"advisory": updated})
            new_highest = max(self.highest_day, day)

            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    "UPDATE advisories SET exploited_day = ? WHERE advisory_id = ?",
                    (day, advisory_id),
                )
                if new_highest > self.highest_day:
                    self._conn.execute(
                        "INSERT OR REPLACE INTO meta (key, value) VALUES ('highest_day', ?)",
                        (str(new_highest),),
                    )
                self._save_idempotency_tx(
                    caller_id, key, path, bhash, 200, resp_json
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

            adv["exploited_day"] = day
            self.highest_day = new_highest
            self.idempotency[(caller_id, key)] = (path, bhash, 200, resp_json)
            return (200, resp_json)

    def record_scan(
        self,
        caller_id: str,
        key: str,
        path: str,
        deployment_id: str,
        body: dict[str, Any],
        *,
        raw_body: str | None = None,
    ) -> tuple[int, str]:
        bhash = _hash_request_body(body, raw_body)
        day = body["day"]
        pkg_list = body["packages"]

        with self._lock:
            replay = self._check_idempotency(caller_id, key, path, bhash)
            if replay is not None:
                return replay
            if day < self.highest_day:
                return self._record_and_return_error(
                    caller_id, key, path, bhash, 409, "stale_time", "day is older than highest accepted day"
                )
            for item in pkg_list:
                pkg, ver = item["package"], item["version"]
                if ver not in self.releases.get(pkg, ()):
                    return self._record_and_return_error(
                        caller_id,
                        key,
                        path,
                        bhash,
                        409,
                        "unknown_release",
                        f"unknown release {pkg}@{ver}",
                    )

            new_pkgs = {item["package"]: item["version"] for item in pkg_list}
            dep = self.deployments[deployment_id]
            old_pkgs = dep["packages"]
            old_exps = self.exposures_by_deployment.get(deployment_id, {})

            # Recompute matching advisories for this deployment.
            new_exps: dict[str, dict[str, Any]] = {}
            to_delete: list[str] = []
            to_update: list[tuple[str, str, str]] = []
            to_insert: list[dict[str, Any]] = []

            for pkg, ver in new_pkgs.items():
                pver = parse_version(ver)
                for adv_id in self.advisories_by_package.get(pkg, ()):
                    adv = self.advisories[adv_id]
                    if version_in_ranges(pver, adv["ranges"]):
                        if adv_id in old_exps:
                            prev = old_exps[adv_id]
                            updated_exp = {
                                "deployment_id": deployment_id,
                                "advisory_id": adv_id,
                                "package": pkg,
                                "version": ver,
                                "opened_day": prev["opened_day"],
                                "fix_by": prev["fix_by"],
                            }
                            new_exps[adv_id] = updated_exp
                            if prev["version"] != ver:
                                to_update.append((ver, deployment_id, adv_id))
                        else:
                            opened_exp = {
                                "deployment_id": deployment_id,
                                "advisory_id": adv_id,
                                "package": pkg,
                                "version": ver,
                                "opened_day": day,
                                "fix_by": compute_fix_by(day, adv["severity"]),
                            }
                            new_exps[adv_id] = opened_exp
                            to_insert.append(opened_exp)

            for adv_id in old_exps:
                if adv_id not in new_exps:
                    to_delete.append(adv_id)

            new_dep_view = {
                "deployment_id": deployment_id,
                "team_id": dep["team_id"],
                "criticality": dep["criticality"],
                "windows": list(dep["windows"]),
                "packages": [
                    {"package": p, "version": new_pkgs[p]}
                    for p in sorted(new_pkgs.keys())
                ],
                "last_scan_day": day,
            }
            resp_json = canonical_json({"deployment": new_dep_view})
            new_highest = max(self.highest_day, day)

            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    "UPDATE deployments SET packages_json = ?, last_scan_day = ? "
                    "WHERE deployment_id = ?",
                    (canonical_json(new_pkgs), day, deployment_id),
                )
                if to_delete:
                    self._conn.executemany(
                        "DELETE FROM exposures WHERE deployment_id = ? AND advisory_id = ?",
                        [(deployment_id, aid) for aid in to_delete],
                    )
                if to_update:
                    self._conn.executemany(
                        "UPDATE exposures SET version = ? WHERE deployment_id = ? AND advisory_id = ?",
                        to_update,
                    )
                if to_insert:
                    self._conn.executemany(
                        "INSERT INTO exposures "
                        "(deployment_id, advisory_id, package, version, opened_day, fix_by) "
                        "VALUES (?, ?, ?, ?, ?, ?)",
                        [
                            (
                                e["deployment_id"],
                                e["advisory_id"],
                                e["package"],
                                e["version"],
                                e["opened_day"],
                                e["fix_by"],
                            )
                            for e in to_insert
                        ],
                    )
                if new_highest > self.highest_day:
                    self._conn.execute(
                        "INSERT OR REPLACE INTO meta (key, value) VALUES ('highest_day', ?)",
                        (str(new_highest),),
                    )
                self._save_idempotency_tx(
                    caller_id, key, path, bhash, 200, resp_json
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

            # Update mirror only after commit.
            for pkg in old_pkgs:
                bucket = self.deployments_by_package.get(pkg)
                if bucket is not None:
                    bucket.pop(deployment_id, None)
                    if not bucket:
                        del self.deployments_by_package[pkg]
            for pkg, ver in new_pkgs.items():
                self.deployments_by_package.setdefault(pkg, {})[deployment_id] = ver
            dep["packages"] = new_pkgs
            dep["last_scan_day"] = day
            if new_exps:
                self.exposures_by_deployment[deployment_id] = new_exps
            else:
                self.exposures_by_deployment.pop(deployment_id, None)
            self.highest_day = new_highest
            self.idempotency[(caller_id, key)] = (path, bhash, 200, resp_json)
            return (200, resp_json)

    def change_deployment(
        self,
        caller_id: str,
        key: str,
        path: str,
        deployment_id: str,
        body: dict[str, Any],
        *,
        raw_body: str | None = None,
    ) -> tuple[int, str]:
        bhash = _hash_request_body(body, raw_body)
        day = body["day"]

        with self._lock:
            replay = self._check_idempotency(caller_id, key, path, bhash)
            if replay is not None:
                return replay
            if day < self.highest_day:
                return self._record_and_return_error(
                    caller_id, key, path, bhash, 409, "stale_time", "day is older than highest accepted day"
                )
            dep = self.deployments[deployment_id]
            new_crit = body.get("criticality", dep["criticality"])
            new_windows = (
                sorted(body["windows"]) if "windows" in body else list(dep["windows"])
            )

            new_dep_view = {
                "deployment_id": deployment_id,
                "team_id": dep["team_id"],
                "criticality": new_crit,
                "windows": list(new_windows),
                "packages": [
                    {"package": p, "version": dep["packages"][p]}
                    for p in sorted(dep["packages"].keys())
                ],
                "last_scan_day": dep["last_scan_day"],
            }
            resp_json = canonical_json({"deployment": new_dep_view})
            new_highest = max(self.highest_day, day)

            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    "UPDATE deployments SET criticality = ?, windows_json = ? "
                    "WHERE deployment_id = ?",
                    (new_crit, canonical_json(new_windows), deployment_id),
                )
                if new_highest > self.highest_day:
                    self._conn.execute(
                        "INSERT OR REPLACE INTO meta (key, value) VALUES ('highest_day', ?)",
                        (str(new_highest),),
                    )
                self._save_idempotency_tx(
                    caller_id, key, path, bhash, 200, resp_json
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

            dep["criticality"] = new_crit
            dep["windows"] = new_windows
            self.highest_day = new_highest
            self.idempotency[(caller_id, key)] = (path, bhash, 200, resp_json)
            return (200, resp_json)

    def create_plan(
        self,
        caller_id: str,
        key: str,
        path: str,
        body: dict[str, Any],
        *,
        raw_body: str | None = None,
    ) -> tuple[int, str]:
        bhash = _hash_request_body(body, raw_body)
        day = body["day"]
        slots = body["slots"]

        with self._lock:
            replay = self._check_idempotency(caller_id, key, path, bhash)
            if replay is not None:
                return replay
            if day < self.highest_day:
                return self._record_and_return_error(
                    caller_id, key, path, bhash, 409, "stale_time", "day is older than highest accepted day"
                )
            if day in self.plans:
                return self._record_and_return_error(
                    caller_id, key, path, bhash, 409, "already_planned", "plan already exists for day"
                )

            upgrades = build_plan(
                day=day,
                slots=slots,
                deployments=self.deployments,
                advisories=self.advisories,
                advisories_by_package=self.advisories_by_package,
                releases_by_package=self.releases,
                exposures_by_deployment=self.exposures_by_deployment,
            )
            plan_obj = {"day": day, "slots": slots, "upgrades": upgrades}
            resp_json = canonical_json({"plan": plan_obj})
            new_highest = max(self.highest_day, day)

            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    "INSERT INTO plans (day, slots, upgrades_json) VALUES (?, ?, ?)",
                    (day, slots, canonical_json(upgrades)),
                )
                if new_highest > self.highest_day:
                    self._conn.execute(
                        "INSERT OR REPLACE INTO meta (key, value) VALUES ('highest_day', ?)",
                        (str(new_highest),),
                    )
                self._save_idempotency_tx(
                    caller_id, key, path, bhash, 201, resp_json
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

            self.plans[day] = plan_obj
            self.highest_day = new_highest
            self.idempotency[(caller_id, key)] = (path, bhash, 201, resp_json)
            return (201, resp_json)

    # --- Read operations (mirror under RLock) -----------------------------------------

    def get_advisory(self, advisory_id: str) -> str | None:
        with self._lock:
            adv = self.advisories.get(advisory_id)
            if adv is None:
                return None
            return canonical_json({"advisory": _format_advisory(adv)})

    def get_deployment(
        self, deployment_id: str, role: str, team_id: str | None
    ) -> str | None:
        with self._lock:
            dep = self.deployments.get(deployment_id)
            if dep is None:
                return None
            if role == "team" and dep["team_id"] != team_id:
                return None
            return canonical_json({"deployment": _format_deployment(dep)})

    def list_exposures(
        self,
        *,
        role: str,
        team_id: str | None,
        deployment_id: str | None,
        limit: int,
        after: tuple[str, str] | None,
    ) -> str | None:
        with self._lock:
            if deployment_id is not None:
                dep = self.deployments.get(deployment_id)
                if dep is None:
                    return None
                if role == "team" and dep["team_id"] != team_id:
                    return None
                dep_ids = [deployment_id]
            else:
                if role == "team":
                    dep_ids = sorted(
                        did
                        for did, d in self.deployments.items()
                        if d["team_id"] == team_id and did in self.exposures_by_deployment
                    )
                else:
                    dep_ids = sorted(self.exposures_by_deployment.keys())

            rows: list[dict[str, Any]] = []
            has_more = False
            for did in dep_ids:
                if after is not None and did < after[0]:
                    continue
                exps = self.exposures_by_deployment.get(did)
                if not exps:
                    continue
                for aid in sorted(exps.keys()):
                    if after is not None and (did, aid) <= after:
                        continue
                    if len(rows) >= limit:
                        has_more = True
                        break
                    exp = exps[aid]
                    adv = self.advisories[aid]
                    rows.append(_format_exposure(exp, adv, self.highest_day))
                if has_more:
                    break

            return canonical_json({"exposures": rows, "has_more": has_more})

    def get_summary(self) -> str:
        with self._lock:
            d = self.highest_day
            open_count = 0
            overdue_count = 0
            exploited_count = 0
            risk = 0
            for dep_id, exps in self.exposures_by_deployment.items():
                crit = self.deployments[dep_id]["criticality"]
                for aid, exp in exps.items():
                    adv = self.advisories[aid]
                    open_count += 1
                    if d > exp["fix_by"]:
                        overdue_count += 1
                    if adv["exploited_day"] is not None:
                        exploited_count += 1
                    risk += exposure_weight(
                        crit, adv["severity"], adv["exploited_day"], d, exp["fix_by"]
                    )
            return canonical_json(
                {
                    "day": d,
                    "open_exposures": open_count,
                    "overdue": overdue_count,
                    "exploited_open": exploited_count,
                    "risk": risk,
                }
            )
