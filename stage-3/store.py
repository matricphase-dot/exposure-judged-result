"""Durable SQLite-backed state store with an in-memory read mirror for Stage 3.

Every state-changing request commits atomically to SQLite (WAL mode,
synchronous=NORMAL by default for SIGKILL/process-restart safety; set
EXPOSURE_SQLITE_SYNC=FULL for power-loss fsync) before updating the in-memory
mirror and before returning an HTTP response, with bounded WAL growth
(wal_autocheckpoint=1000, journal_size_limit=67108864).
"""
from __future__ import annotations

import bisect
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
    compile_ranges,
    compile_single_range,
    compute_fix_by,
    compute_via,
    exposure_weight,
    parse_version,
    plan_slot_cost,
    require_ecosystem,
    require_exact_keys,
    require_id,
    require_int_range,
    require_package,
    require_ranges,
    require_requires,
    require_token,
    require_version,
    require_windows,
    version_in_compiled_ranges,
    version_in_ranges,
)

EXPORT_FORMAT_S1 = "exposure-stage1-export"
EXPORT_VERSION_S1 = 1
EXPORT_FORMAT_S2 = "exposure-stage2-export"
EXPORT_VERSION_S2 = 2
EXPORT_FORMAT_S3 = "exposure-stage3-export"
EXPORT_VERSION_S3 = 3

PkgKey = tuple[str, str]
VerKey = tuple[Any, ...]
CompiledSingleRange = tuple[VerKey | None, VerKey | None]
ReqTuple = tuple[PkgKey, CompiledSingleRange]
ExpHistVal = tuple[bool, str, str, str, int, int]  # (is_open, eco, pkg, ver, opened_day, fix_by)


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


def _clone_requires(reqs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [{"package": r["package"], "range": dict(r["range"])} for r in reqs]


def _compile_requires(ecosystem: str, reqs: list[dict[str, Any]]) -> list[ReqTuple]:
    return [
        ((ecosystem, r["package"]), compile_single_range(ecosystem, r["range"]))
        for r in reqs
    ]


def _format_advisory(adv: dict[str, Any]) -> dict[str, Any]:
    return {
        "advisory_id": adv["advisory_id"],
        "ecosystem": adv["ecosystem"],
        "package": adv["package"],
        "ranges": [dict(r) for r in adv["ranges"]],
        "severity": adv["severity"],
        "likelihood": adv["likelihood"],
        "published_day": adv["published_day"],
        "exploited_day": adv["exploited_day"],
    }


def _format_deployment_fields(
    deployment_id: str,
    team_id: str,
    criticality: int,
    windows: list[int],
    packages: dict[PkgKey, str],
    last_scan_day: int | None,
) -> dict[str, Any]:
    return {
        "deployment_id": deployment_id,
        "team_id": team_id,
        "criticality": criticality,
        "windows": list(windows),
        "packages": [
            {"ecosystem": eco, "package": pkg, "version": packages[(eco, pkg)]}
            for (eco, pkg) in sorted(packages.keys())
        ],
        "last_scan_day": last_scan_day,
    }


def _format_deployment(dep: dict[str, Any]) -> dict[str, Any]:
    return _format_deployment_fields(
        dep["deployment_id"],
        dep["team_id"],
        dep["criticality"],
        dep["windows"],
        dep["packages"],
        dep["last_scan_day"],
    )


def _format_exposure_fields(
    deployment_id: str,
    advisory_id: str,
    ecosystem: str,
    package: str,
    version: str,
    opened_day: int,
    fix_by: int,
    via: list[str],
    adv: dict[str, Any],
    as_of_day: int,
) -> dict[str, Any]:
    return {
        "deployment_id": deployment_id,
        "advisory_id": advisory_id,
        "ecosystem": ecosystem,
        "package": package,
        "version": version,
        "via": list(via),
        "opened_day": opened_day,
        "fix_by": fix_by,
        "exploited": adv["exploited_day"] is not None and adv["exploited_day"] <= as_of_day,
        "overdue": as_of_day > fix_by,
    }


def _encode_dep_packages(pkgs: dict[PkgKey, str]) -> str:
    return canonical_json([[e, p, pkgs[(e, p)]] for (e, p) in sorted(pkgs.keys())])


def _decode_dep_packages(raw_json: str) -> dict[PkgKey, str]:
    items = json.loads(raw_json)
    return {(e, p): v for e, p, v in items}


def _upsert_history(
    hist_entry: tuple[list[int], list[Any]],
    day: int,
    value: Any,
) -> None:
    days, vals = hist_entry
    idx = bisect.bisect_left(days, day)
    if idx < len(days) and days[idx] == day:
        vals[idx] = value
    else:
        days.insert(idx, day)
        vals.insert(idx, value)


class ExposureStore:
    """Thread-safe durable store for Exposure Stage 3."""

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
                ecosystem TEXT NOT NULL,
                package TEXT NOT NULL,
                version_key TEXT NOT NULL,
                version TEXT NOT NULL,
                day INTEGER NOT NULL,
                requires_json TEXT NOT NULL DEFAULT '[]',
                PRIMARY KEY (ecosystem, package, version_key)
            );
            CREATE TABLE IF NOT EXISTS yanks (
                ecosystem TEXT NOT NULL,
                package TEXT NOT NULL,
                version_key TEXT NOT NULL,
                version TEXT NOT NULL,
                day INTEGER NOT NULL,
                PRIMARY KEY (ecosystem, package, version_key)
            );
            CREATE TABLE IF NOT EXISTS freezes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                deployment_id TEXT NOT NULL,
                from_day INTEGER NOT NULL,
                until_day INTEGER NOT NULL,
                day INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS advisories (
                advisory_id TEXT PRIMARY KEY,
                ecosystem TEXT NOT NULL,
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
                ecosystem TEXT NOT NULL,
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
            CREATE TABLE IF NOT EXISTS deployment_meta_history (
                deployment_id TEXT NOT NULL,
                day INTEGER NOT NULL,
                criticality INTEGER NOT NULL,
                windows_json TEXT NOT NULL,
                PRIMARY KEY (deployment_id, day)
            );
            CREATE TABLE IF NOT EXISTS deployment_scan_history (
                deployment_id TEXT NOT NULL,
                day INTEGER NOT NULL,
                last_scan_day INTEGER,
                packages_json TEXT NOT NULL,
                PRIMARY KEY (deployment_id, day)
            );
            CREATE TABLE IF NOT EXISTS exposure_history (
                deployment_id TEXT NOT NULL,
                advisory_id TEXT NOT NULL,
                day INTEGER NOT NULL,
                is_open INTEGER NOT NULL,
                ecosystem TEXT NOT NULL,
                package TEXT NOT NULL,
                version TEXT NOT NULL,
                opened_day INTEGER NOT NULL,
                fix_by INTEGER NOT NULL,
                PRIMARY KEY (deployment_id, advisory_id, day)
            );
            """
        )

    def _compute_via_for_pkgs(
        self,
        pkgs: dict[PkgKey, str],
        requires_compiled: dict[PkgKey, dict[VerKey, list[ReqTuple]]] | None = None,
    ) -> dict[PkgKey, list[str]]:
        if not pkgs:
            return {}
        rc = self.requires_compiled if requires_compiled is None else requires_compiled

        def get_deps(pk: PkgKey, ver: str) -> list[PkgKey]:
            pm = rc.get(pk)
            if not pm:
                return []
            vk = parse_version(pk[0], ver)
            reqs = pm.get(vk)
            if not reqs:
                return []
            return [dep_pk for dep_pk, _crng in reqs]

        return compute_via(pkgs, get_deps)

    def _load_mirror(self) -> None:
        cur = self._conn.cursor()

        row = cur.execute(
            "SELECT value FROM meta WHERE key = 'highest_day'"
        ).fetchone()
        highest_day = int(row[0]) if row is not None else 0

        min_row = cur.execute(
            "SELECT value FROM meta WHERE key = 'min_as_of'"
        ).fetchone()
        min_as_of = int(min_row[0]) if min_row is not None else 0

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

        releases: dict[PkgKey, dict[VerKey, str]] = {}
        release_days: dict[tuple[str, str, VerKey], int] = {}
        release_requires: dict[PkgKey, dict[VerKey, list[dict[str, Any]]]] = {}
        requires_compiled: dict[PkgKey, dict[VerKey, list[ReqTuple]]] = {}
        for eco, pkg, ver, day, reqs_json in cur.execute(
            "SELECT ecosystem, package, version, day, requires_json FROM releases"
        ):
            vkey = parse_version(eco, ver)
            pk = (eco, pkg)
            reqs = json.loads(reqs_json) if reqs_json else []
            releases.setdefault(pk, {})[vkey] = ver
            release_days[(eco, pkg, vkey)] = day
            release_requires.setdefault(pk, {})[vkey] = reqs
            if reqs:
                requires_compiled.setdefault(pk, {})[vkey] = _compile_requires(eco, reqs)

        deployments: dict[str, dict[str, Any]] = {}
        deployments_by_package: dict[PkgKey, dict[str, tuple[str, VerKey]]] = {}
        dep_via: dict[str, dict[PkgKey, list[str]]] = {}
        for dep_id, team_id, crit, w_json, p_json, last_scan_day in cur.execute(
            "SELECT deployment_id, team_id, criticality, windows_json, packages_json, last_scan_day FROM deployments"
        ):
            pkgs = _decode_dep_packages(p_json)
            deployments[dep_id] = {
                "deployment_id": dep_id,
                "team_id": team_id,
                "criticality": crit,
                "windows": json.loads(w_json),
                "packages": pkgs,
                "last_scan_day": last_scan_day,
            }
            for pkg_key, ver in pkgs.items():
                vkey = parse_version(pkg_key[0], ver)
                deployments_by_package.setdefault(pkg_key, {})[dep_id] = (ver, vkey)
            dep_via[dep_id] = self._compute_via_for_pkgs(pkgs, requires_compiled)

        yanks: dict[PkgKey, dict[VerKey, tuple[str, int]]] = {}
        for eco, pkg, ver, day in cur.execute(
            "SELECT ecosystem, package, version, day FROM yanks"
        ):
            vkey = parse_version(eco, ver)
            yanks.setdefault((eco, pkg), {})[vkey] = (ver, day)

        freezes_by_deployment: dict[str, list[tuple[int, int, int]]] = {}
        for dep_id, from_day, until_day, day in cur.execute(
            "SELECT deployment_id, from_day, until_day, day FROM freezes ORDER BY id ASC"
        ):
            freezes_by_deployment.setdefault(dep_id, []).append(
                (from_day, until_day, day)
            )

        advisories: dict[str, dict[str, Any]] = {}
        advisories_by_package: dict[PkgKey, list[str]] = {}
        for adv_id, eco, pkg, r_json, sev, lik, pub_day, exp_day in cur.execute(
            "SELECT advisory_id, ecosystem, package, ranges_json, severity, likelihood, published_day, exploited_day FROM advisories"
        ):
            ranges = json.loads(r_json)
            advisories[adv_id] = {
                "advisory_id": adv_id,
                "ecosystem": eco,
                "package": pkg,
                "ranges": ranges,
                "_compiled_ranges": compile_ranges(eco, ranges),
                "severity": sev,
                "likelihood": lik,
                "published_day": pub_day,
                "exploited_day": exp_day,
            }
            advisories_by_package.setdefault((eco, pkg), []).append(adv_id)

        exposures_by_deployment: dict[str, dict[str, dict[str, Any]]] = {}
        for dep_id, adv_id, eco, pkg, ver, opened_day, fix_by in cur.execute(
            "SELECT deployment_id, advisory_id, ecosystem, package, version, opened_day, fix_by FROM exposures"
        ):
            exposures_by_deployment.setdefault(dep_id, {})[adv_id] = {
                "deployment_id": dep_id,
                "advisory_id": adv_id,
                "ecosystem": eco,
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

        dep_meta_history: dict[str, tuple[list[int], list[tuple[int, list[int]]]]] = {}
        for dep_id, day, crit, w_json in cur.execute(
            "SELECT deployment_id, day, criticality, windows_json "
            "FROM deployment_meta_history ORDER BY deployment_id, day ASC"
        ):
            entry = dep_meta_history.setdefault(dep_id, ([], []))
            entry[0].append(day)
            entry[1].append((crit, json.loads(w_json)))

        dep_scan_history: dict[
            str, tuple[list[int], list[tuple[int | None, dict[PkgKey, str]]]]
        ] = {}
        for dep_id, day, lsd, p_json in cur.execute(
            "SELECT deployment_id, day, last_scan_day, packages_json "
            "FROM deployment_scan_history ORDER BY deployment_id, day ASC"
        ):
            entry = dep_scan_history.setdefault(dep_id, ([], []))
            entry[0].append(day)
            entry[1].append((lsd, _decode_dep_packages(p_json)))

        exp_history: dict[str, dict[str, tuple[list[int], list[ExpHistVal]]]] = {}
        for dep_id, adv_id, day, is_open, eco, pkg, ver, opened_day, fix_by in cur.execute(
            "SELECT deployment_id, advisory_id, day, is_open, ecosystem, package, version, opened_day, fix_by "
            "FROM exposure_history ORDER BY deployment_id, advisory_id, day ASC"
        ):
            entry = exp_history.setdefault(dep_id, {}).setdefault(adv_id, ([], []))
            entry[0].append(day)
            entry[1].append((bool(is_open), eco, pkg, ver, opened_day, fix_by))

        self.highest_day = highest_day
        self.min_as_of = min_as_of
        self.teams = teams
        self.role_tokens = role_tokens
        self.token_to_caller = token_to_caller
        self.historical_tokens = historical_tokens
        self.deployments = deployments
        self.deployments_by_package = deployments_by_package
        self.dep_via = dep_via
        self.releases = releases
        self.release_days = release_days
        self.release_requires = release_requires
        self.requires_compiled = requires_compiled
        self.yanks = yanks
        self.freezes_by_deployment = freezes_by_deployment
        self.advisories = advisories
        self.advisories_by_package = advisories_by_package
        self.exposures_by_deployment = exposures_by_deployment
        self.plans = plans
        self.idempotency = idempotency
        self.dep_meta_history = dep_meta_history
        self.dep_scan_history = dep_scan_history
        self.exp_history = exp_history

    def _clear_all_tables(self) -> None:
        for table in (
            "meta",
            "teams",
            "role_tokens",
            "historical_tokens",
            "deployments",
            "releases",
            "yanks",
            "freezes",
            "advisories",
            "exposures",
            "plans",
            "idempotency",
            "deployment_meta_history",
            "deployment_scan_history",
            "exposure_history",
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

    # --- History lookup helpers -------------------------------------------------------

    def _get_meta_at(self, dep_id: str, as_of: int) -> tuple[int, list[int]]:
        entry = self.dep_meta_history.get(dep_id)
        if not entry:
            d = self.deployments[dep_id]
            return (d["criticality"], d["windows"])
        days, vals = entry
        idx = bisect.bisect_right(days, as_of) - 1
        if idx < 0:
            return vals[0]
        return vals[idx]

    def _get_scan_at(
        self, dep_id: str, as_of: int
    ) -> tuple[int | None, dict[PkgKey, str]]:
        entry = self.dep_scan_history.get(dep_id)
        if not entry:
            return (None, {})
        days, vals = entry
        idx = bisect.bisect_right(days, as_of) - 1
        if idx < 0:
            return (None, {})
        return vals[idx]

    def _get_exp_at(
        self, dep_id: str, adv_id: str, as_of: int
    ) -> ExpHistVal | None:
        dep_map = self.exp_history.get(dep_id)
        if not dep_map:
            return None
        entry = dep_map.get(adv_id)
        if not entry:
            return None
        days, vals = entry
        idx = bisect.bisect_right(days, as_of) - 1
        if idx < 0:
            return None
        val = vals[idx]
        if not val[0]:
            return None
        return val

    def _validate_as_of_locked(self, as_of: int) -> None:
        if as_of < self.min_as_of or as_of > self.highest_day:
            raise ValidationError(
                f"as_of must be between {self.min_as_of} and {self.highest_day}"
            )

    def validate_as_of(self, as_of: int) -> None:
        with self._lock:
            self._validate_as_of_locked(as_of)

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
                self._conn.executemany(
                    "INSERT INTO meta (key, value) VALUES (?, ?)",
                    [("highest_day", "0"), ("min_as_of", "0")],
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
                        (did, tid, crit, canonical_json(windows), "[]")
                        for did, tid, crit, windows in deps_list
                    ],
                )
                self._conn.executemany(
                    "INSERT INTO deployment_meta_history "
                    "(deployment_id, day, criticality, windows_json) "
                    "VALUES (?, 0, ?, ?)",
                    [
                        (did, crit, canonical_json(windows))
                        for did, _tid, crit, windows in deps_list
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
            releases_out = []
            for (eco, pkg), rel_map in sorted(self.releases.items()):
                req_map = self.release_requires.get((eco, pkg), {})
                for vkey, ver in sorted(rel_map.items()):
                    releases_out.append(
                        {
                            "ecosystem": eco,
                            "package": pkg,
                            "version": ver,
                            "day": self.release_days[(eco, pkg, vkey)],
                            "requires": _clone_requires(req_map.get(vkey, [])),
                        }
                    )

            yanks_out = []
            for (eco, pkg), yank_map in sorted(self.yanks.items()):
                for _vkey, (ver, day) in sorted(yank_map.items()):
                    yanks_out.append(
                        {
                            "ecosystem": eco,
                            "package": pkg,
                            "version": ver,
                            "day": day,
                        }
                    )

            freezes_out = []
            for dep_id in sorted(self.freezes_by_deployment.keys()):
                for from_day, until_day, day in self.freezes_by_deployment[dep_id]:
                    freezes_out.append(
                        {
                            "deployment_id": dep_id,
                            "from": from_day,
                            "until": until_day,
                            "day": day,
                        }
                    )

            meta_hist_out = []
            for dep_id in sorted(self.dep_meta_history.keys()):
                days, vals = self.dep_meta_history[dep_id]
                for day, (crit, windows) in zip(days, vals):
                    meta_hist_out.append(
                        {
                            "deployment_id": dep_id,
                            "day": day,
                            "criticality": crit,
                            "windows": list(windows),
                        }
                    )

            scan_hist_out = []
            for dep_id in sorted(self.dep_scan_history.keys()):
                days, vals = self.dep_scan_history[dep_id]
                for day, (lsd, pkgs) in zip(days, vals):
                    scan_hist_out.append(
                        {
                            "deployment_id": dep_id,
                            "day": day,
                            "last_scan_day": lsd,
                            "packages": [
                                {"ecosystem": eco, "package": pkg, "version": pkgs[(eco, pkg)]}
                                for (eco, pkg) in sorted(pkgs.keys())
                            ],
                        }
                    )

            exp_hist_out = []
            for dep_id in sorted(self.exp_history.keys()):
                dep_map = self.exp_history[dep_id]
                for adv_id in sorted(dep_map.keys()):
                    days, vals = dep_map[adv_id]
                    for day, (is_open, eco, pkg, ver, opened_day, fix_by) in zip(days, vals):
                        exp_hist_out.append(
                            {
                                "deployment_id": dep_id,
                                "advisory_id": adv_id,
                                "day": day,
                                "is_open": is_open,
                                "ecosystem": eco,
                                "package": pkg,
                                "version": ver,
                                "opened_day": opened_day,
                                "fix_by": fix_by,
                            }
                        )

            exposures_out = []
            for dep_id in sorted(self.exposures_by_deployment.keys()):
                via_map = self.dep_via.get(dep_id, {})
                for aid in sorted(self.exposures_by_deployment[dep_id].keys()):
                    exp = self.exposures_by_deployment[dep_id][aid]
                    pk = (exp["ecosystem"], exp["package"])
                    exposures_out.append(
                        {
                            "deployment_id": dep_id,
                            "advisory_id": aid,
                            "ecosystem": exp["ecosystem"],
                            "package": exp["package"],
                            "version": exp["version"],
                            "via": list(via_map.get(pk, ())),
                            "opened_day": exp["opened_day"],
                            "fix_by": exp["fix_by"],
                        }
                    )

            payload = {
                "highest_day": self.highest_day,
                "min_as_of": self.min_as_of,
                "role_tokens": {
                    role: self.role_tokens[role]
                    for role in sorted(self.role_tokens.keys())
                },
                "teams": [
                    {"team_id": tid, "token": self.teams[tid]}
                    for tid in sorted(self.teams.keys())
                ],
                "historical_tokens": sorted(self.historical_tokens),
                "deployments": [
                    _format_deployment(self.deployments[dep_id])
                    for dep_id in sorted(self.deployments.keys())
                ],
                "releases": releases_out,
                "yanks": yanks_out,
                "freezes": freezes_out,
                "advisories": [
                    _format_advisory(self.advisories[aid])
                    for aid in sorted(self.advisories.keys())
                ],
                "exposures": exposures_out,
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
                "deployment_meta_history": meta_hist_out,
                "deployment_scan_history": scan_hist_out,
                "exposure_history": exp_hist_out,
            }
            checksum = hashlib.sha256(
                canonical_json(payload).encode("utf-8")
            ).hexdigest()
            doc = {
                "format": EXPORT_FORMAT_S3,
                "version": EXPORT_VERSION_S3,
                "payload": payload,
                "checksum": checksum,
            }
            return canonical_json(doc)

    def _validate_tokens_section(
        self, p: dict[str, Any]
    ) -> tuple[dict[str, str], list[tuple[str, str]], set[str], set[str]]:
        role_tokens_raw = require_exact_keys(
            p["role_tokens"], {"feed", "scanner", "ops"}, "role_tokens"
        )
        role_tokens = {
            r: require_token(role_tokens_raw[r], f"role_tokens.{r}")
            for r in ("feed", "scanner", "ops")
        }
        active_tokens: set[str] = set()
        for tok in role_tokens.values():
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

        return role_tokens, teams_list, team_ids, hist_tokens

    def _validate_idempotency_section(
        self, raw_idem: Any
    ) -> list[tuple[str, str, str, str, int, str]]:
        if not isinstance(raw_idem, list):
            raise ValidationError("idempotency must be a list")
        idem_list: list[tuple[str, str, str, str, int, str]] = []
        idem_keys: set[tuple[str, str]] = set()
        for idx, item in enumerate(raw_idem):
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
        return idem_list

    def _apply_imported_state(
        self,
        *,
        highest_day: int,
        min_as_of: int,
        role_tokens: dict[str, str],
        teams_list: list[tuple[str, str]],
        hist_tokens: set[str],
        releases_list: list[tuple[str, str, str, str, int, str]],
        yanks_list: list[tuple[str, str, str, str, int]],
        freezes_list: list[tuple[str, int, int, int]],
        deps_list: list[tuple[str, str, int, list[int], dict[PkgKey, str], int | None]],
        advs_list: list[
            tuple[str, str, str, list[dict[str, str | None]], int, int, int, int | None]
        ],
        exps_list: list[tuple[str, str, str, str, str, int, int]],
        plans_list: list[tuple[int, int, list[dict[str, str]]]],
        idem_list: list[tuple[str, str, str, str, int, str]],
        meta_hist_list: list[tuple[str, int, int, str]],
        scan_hist_list: list[tuple[str, int, int | None, str]],
        exp_hist_list: list[tuple[str, str, int, int, str, str, str, int, int]],
    ) -> None:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._clear_all_tables()
                self._conn.executemany(
                    "INSERT INTO meta (key, value) VALUES (?, ?)",
                    [("highest_day", str(highest_day)), ("min_as_of", str(min_as_of))],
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
                    "INSERT INTO releases (ecosystem, package, version_key, version, day, requires_json) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    releases_list,
                )
                if yanks_list:
                    self._conn.executemany(
                        "INSERT INTO yanks (ecosystem, package, version_key, version, day) "
                        "VALUES (?, ?, ?, ?, ?)",
                        yanks_list,
                    )
                if freezes_list:
                    self._conn.executemany(
                        "INSERT INTO freezes (deployment_id, from_day, until_day, day) "
                        "VALUES (?, ?, ?, ?)",
                        freezes_list,
                    )
                self._conn.executemany(
                    "INSERT INTO deployments "
                    "(deployment_id, team_id, criticality, windows_json, packages_json, last_scan_day) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    [
                        (did, tid, crit, canonical_json(w), _encode_dep_packages(pkgs), lsd)
                        for did, tid, crit, w, pkgs, lsd in deps_list
                    ],
                )
                self._conn.executemany(
                    "INSERT INTO advisories "
                    "(advisory_id, ecosystem, package, ranges_json, severity, likelihood, published_day, exploited_day) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    [
                        (aid, eco, pkg, canonical_json(rngs), sev, lik, pub, exp)
                        for aid, eco, pkg, rngs, sev, lik, pub, exp in advs_list
                    ],
                )
                self._conn.executemany(
                    "INSERT INTO exposures "
                    "(deployment_id, advisory_id, ecosystem, package, version, opened_day, fix_by) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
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
                if meta_hist_list:
                    self._conn.executemany(
                        "INSERT INTO deployment_meta_history "
                        "(deployment_id, day, criticality, windows_json) "
                        "VALUES (?, ?, ?, ?)",
                        meta_hist_list,
                    )
                if scan_hist_list:
                    self._conn.executemany(
                        "INSERT INTO deployment_scan_history "
                        "(deployment_id, day, last_scan_day, packages_json) "
                        "VALUES (?, ?, ?, ?)",
                        scan_hist_list,
                    )
                if exp_hist_list:
                    self._conn.executemany(
                        "INSERT INTO exposure_history "
                        "(deployment_id, advisory_id, day, is_open, ecosystem, package, version, opened_day, fix_by) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        exp_hist_list,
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

    def _seed_snapshot_history(
        self,
        snapshot_day: int,
        deps_list: list[tuple[str, str, int, list[int], dict[PkgKey, str], int | None]],
        exps_list: list[tuple[str, str, str, str, str, int, int]],
    ) -> tuple[
        list[tuple[str, int, int, str]],
        list[tuple[str, int, int | None, str]],
        list[tuple[str, str, int, int, str, str, str, int, int]],
    ]:
        meta_hist = [
            (did, snapshot_day, crit, canonical_json(windows))
            for did, _tid, crit, windows, _pkgs, _lsd in deps_list
        ]
        scan_hist = [
            (did, snapshot_day, lsd, _encode_dep_packages(pkgs))
            for did, _tid, _crit, _windows, pkgs, lsd in deps_list
        ]
        exp_hist = [
            (did, aid, snapshot_day, 1, eco, pkg, ver, opened, due)
            for did, aid, eco, pkg, ver, opened, due in exps_list
        ]
        return meta_hist, scan_hist, exp_hist

    def _import_stage1(self, payload: dict[str, Any]) -> None:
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
        role_tokens, teams_list, team_ids, hist_tokens = self._validate_tokens_section(p)

        if not isinstance(p["releases"], list):
            raise ValidationError("releases must be a list")
        releases_list: list[tuple[str, str, str, str, int, str]] = []
        release_set: set[tuple[str, str, VerKey]] = set()
        for idx, item in enumerate(p["releases"]):
            r = require_exact_keys(item, {"package", "version", "day"}, f"releases[{idx}]")
            pkg = require_package(r["package"], f"releases[{idx}].package")
            ver = require_version(r["version"], "plain", f"releases[{idx}].version")
            vkey = parse_version("plain", ver)
            day = require_int_range(r["day"], f"releases[{idx}].day", 0, highest_day)
            if ("plain", pkg, vkey) in release_set:
                raise ValidationError("duplicate release")
            release_set.add(("plain", pkg, vkey))
            releases_list.append(("plain", pkg, canonical_json(vkey), ver, day, "[]"))

        if not isinstance(p["deployments"], list):
            raise ValidationError("deployments must be a list")
        deps_list: list[tuple[str, str, int, list[int], dict[PkgKey, str], int | None]] = []
        dep_map: dict[str, dict[PkgKey, str]] = {}
        deps_by_pkg: dict[PkgKey, list[VerKey]] = {}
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
            validated_pkgs: dict[PkgKey, str] = {}
            for k, v in pkgs.items():
                pkg = require_package(k, "deployment package")
                ver = require_version(v, "plain", "deployment package version")
                vkey = parse_version("plain", ver)
                if ("plain", pkg, vkey) not in release_set:
                    raise ValidationError("deployment runs unreleased package version")
                validated_pkgs[("plain", pkg)] = ver
                deps_by_pkg.setdefault(("plain", pkg), []).append(vkey)
            lsd = d["last_scan_day"]
            if lsd is not None:
                lsd = require_int_range(lsd, "last_scan_day", 0, highest_day)
            dep_map[did] = validated_pkgs
            deps_list.append((did, tid, crit, windows, validated_pkgs, lsd))

        if not isinstance(p["advisories"], list):
            raise ValidationError("advisories must be a list")
        advs_list: list[
            tuple[str, str, str, list[dict[str, str | None]], int, int, int, int | None]
        ] = []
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
            ranges = require_ranges(a["ranges"], "plain", f"advisories[{idx}].ranges")
            sev = require_int_range(a["severity"], f"advisories[{idx}].severity", 0, 100)
            lik = require_int_range(a["likelihood"], f"advisories[{idx}].likelihood", 0, 1000)
            pub_day = require_int_range(a["published_day"], "published_day", 0, highest_day)
            exp_day = a["exploited_day"]
            if exp_day is not None:
                exp_day = require_int_range(exp_day, "exploited_day", 0, highest_day)
            if aid in adv_map:
                raise ValidationError("duplicate advisory_id")
            adv_map[aid] = (pkg, ranges, sev)
            advs_list.append((aid, "plain", pkg, ranges, sev, lik, pub_day, exp_day))

        if not isinstance(p["exposures"], list):
            raise ValidationError("exposures must be a list")
        exps_list: list[tuple[str, str, str, str, str, int, int]] = []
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
            ver = require_version(e["version"], "plain", "exposure.version")
            opened = require_int_range(e["opened_day"], "exposure.opened_day", 0, highest_day)
            due = require_int_range(e["fix_by"], "exposure.fix_by", 0)
            if (did, aid) in exp_keys:
                raise ValidationError("duplicate exposure")
            if did not in dep_map or aid not in adv_map:
                raise ValidationError("exposure references missing deployment or advisory")
            adv_pkg, adv_ranges, adv_sev = adv_map[aid]
            if pkg != adv_pkg or dep_map[did].get(("plain", pkg)) != ver:
                raise ValidationError("exposure does not match running package/version")
            if not version_in_ranges(parse_version("plain", ver), "plain", adv_ranges):
                raise ValidationError("exposure version is not inside advisory range")
            if due != compute_fix_by(opened, adv_sev):
                raise ValidationError("exposure fix_by does not match opened_day/severity")
            exp_keys.add((did, aid))
            exps_list.append((did, aid, "plain", pkg, ver, opened, due))

        expected_exp_count = 0
        for adv_pkg, adv_ranges, _adv_sev in adv_map.values():
            for vkey in deps_by_pkg.get(("plain", adv_pkg), ()):
                if version_in_ranges(vkey, "plain", adv_ranges):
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
            seen_dp: set[tuple[str, str]] = set()
            for u in upgrades:
                uo = require_exact_keys(u, {"deployment_id", "package", "version"}, "upgrade")
                u_did = require_id(uo["deployment_id"], "upgrade.deployment_id")
                u_pkg = require_package(uo["package"], "upgrade.package")
                u_ver = require_version(uo["version"], "plain", "upgrade.version")
                u_vkey = parse_version("plain", u_ver)
                if u_did not in dep_map or ("plain", u_pkg, u_vkey) not in release_set:
                    raise ValidationError("plan upgrade references unknown deployment or release")
                if (u_did, u_pkg) in seen_dp:
                    raise ValidationError("duplicate upgrade for deployment/package")
                seen_dp.add((u_did, u_pkg))
                val_upgrades.append(
                    {
                        "deployment_id": u_did,
                        "ecosystem": "plain",
                        "package": u_pkg,
                        "version": u_ver,
                    }
                )
            if day in plan_days:
                raise ValidationError("duplicate plan day")
            plan_days.add(day)
            plans_list.append((day, slots, val_upgrades))

        idem_list = self._validate_idempotency_section(p["idempotency"])
        meta_hist, scan_hist, exp_hist = self._seed_snapshot_history(
            highest_day, deps_list, exps_list
        )

        self._apply_imported_state(
            highest_day=highest_day,
            min_as_of=highest_day,
            role_tokens=role_tokens,
            teams_list=teams_list,
            hist_tokens=hist_tokens,
            releases_list=releases_list,
            yanks_list=[],
            freezes_list=[],
            deps_list=deps_list,
            advs_list=advs_list,
            exps_list=exps_list,
            plans_list=plans_list,
            idem_list=idem_list,
            meta_hist_list=meta_hist,
            scan_hist_list=scan_hist,
            exp_hist_list=exp_hist,
        )

    def _import_stage2(self, payload: dict[str, Any]) -> None:
        p = require_exact_keys(
            payload,
            {
                "highest_day",
                "role_tokens",
                "teams",
                "historical_tokens",
                "deployments",
                "releases",
                "yanks",
                "freezes",
                "advisories",
                "exposures",
                "plans",
                "idempotency",
            },
            "payload",
        )
        highest_day = require_int_range(p["highest_day"], "highest_day", 0)
        role_tokens, teams_list, team_ids, hist_tokens = self._validate_tokens_section(p)

        if not isinstance(p["releases"], list):
            raise ValidationError("releases must be a list")
        releases_list: list[tuple[str, str, str, str, int, str]] = []
        release_map: dict[tuple[str, str, VerKey], str] = {}
        for idx, item in enumerate(p["releases"]):
            r = require_exact_keys(
                item, {"ecosystem", "package", "version", "day"}, f"releases[{idx}]"
            )
            eco = require_ecosystem(r["ecosystem"], f"releases[{idx}].ecosystem")
            pkg = require_package(r["package"], f"releases[{idx}].package")
            ver = require_version(r["version"], eco, f"releases[{idx}].version")
            vkey = parse_version(eco, ver)
            day = require_int_range(r["day"], f"releases[{idx}].day", 0, highest_day)
            if (eco, pkg, vkey) in release_map:
                raise ValidationError("duplicate release")
            release_map[(eco, pkg, vkey)] = ver
            releases_list.append((eco, pkg, canonical_json(vkey), ver, day, "[]"))

        if not isinstance(p["yanks"], list):
            raise ValidationError("yanks must be a list")
        yanks_list: list[tuple[str, str, str, str, int]] = []
        yank_set: set[tuple[str, str, VerKey]] = set()
        for idx, item in enumerate(p["yanks"]):
            y = require_exact_keys(
                item, {"ecosystem", "package", "version", "day"}, f"yanks[{idx}]"
            )
            eco = require_ecosystem(y["ecosystem"], f"yanks[{idx}].ecosystem")
            pkg = require_package(y["package"], f"yanks[{idx}].package")
            ver = require_version(y["version"], eco, f"yanks[{idx}].version")
            vkey = parse_version(eco, ver)
            day = require_int_range(y["day"], f"yanks[{idx}].day", 0, highest_day)
            rk = (eco, pkg, vkey)
            if rk not in release_map:
                raise ValidationError("yank references unreleased version")
            if release_map[rk] != ver:
                raise ValidationError("yank version spelling does not match release")
            if rk in yank_set:
                raise ValidationError("duplicate yank")
            yank_set.add(rk)
            yanks_list.append((eco, pkg, canonical_json(vkey), ver, day))

        if not isinstance(p["deployments"], list):
            raise ValidationError("deployments must be a list")
        deps_list: list[tuple[str, str, int, list[int], dict[PkgKey, str], int | None]] = []
        dep_map: dict[str, dict[PkgKey, str]] = {}
        deps_by_pkg: dict[PkgKey, list[VerKey]] = {}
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
            raw_pkgs = d["packages"]
            if not isinstance(raw_pkgs, list):
                raise ValidationError("deployment packages must be a list")
            validated_pkgs: dict[PkgKey, str] = {}
            for pidx, entry in enumerate(raw_pkgs):
                pe = require_exact_keys(
                    entry,
                    {"ecosystem", "package", "version"},
                    f"deployments[{idx}].packages[{pidx}]",
                )
                eco = require_ecosystem(pe["ecosystem"], "deployment package ecosystem")
                pkg = require_package(pe["package"], "deployment package")
                ver = require_version(pe["version"], eco, "deployment package version")
                vkey = parse_version(eco, ver)
                if (eco, pkg) in validated_pkgs:
                    raise ValidationError("duplicate deployment package")
                if (eco, pkg, vkey) not in release_map:
                    raise ValidationError("deployment runs unreleased package version")
                validated_pkgs[(eco, pkg)] = ver
                deps_by_pkg.setdefault((eco, pkg), []).append(vkey)
            lsd = d["last_scan_day"]
            if lsd is not None:
                lsd = require_int_range(lsd, "last_scan_day", 0, highest_day)
            dep_map[did] = validated_pkgs
            deps_list.append((did, tid, crit, windows, validated_pkgs, lsd))

        if not isinstance(p["freezes"], list):
            raise ValidationError("freezes must be a list")
        freezes_list: list[tuple[str, int, int, int]] = []
        for idx, item in enumerate(p["freezes"]):
            fr = require_exact_keys(
                item, {"deployment_id", "from", "until", "day"}, f"freezes[{idx}]"
            )
            did = require_id(fr["deployment_id"], f"freezes[{idx}].deployment_id")
            day = require_int_range(fr["day"], f"freezes[{idx}].day", 0, highest_day)
            from_day = require_int_range(fr["from"], f"freezes[{idx}].from", day)
            until_day = require_int_range(fr["until"], f"freezes[{idx}].until", from_day)
            if did not in dep_map:
                raise ValidationError("freeze references unknown deployment")
            freezes_list.append((did, from_day, until_day, day))

        if not isinstance(p["advisories"], list):
            raise ValidationError("advisories must be a list")
        advs_list: list[
            tuple[str, str, str, list[dict[str, str | None]], int, int, int, int | None]
        ] = []
        adv_map: dict[str, tuple[str, str, list[dict[str, str | None]], int]] = {}
        for idx, item in enumerate(p["advisories"]):
            a = require_exact_keys(
                item,
                {
                    "advisory_id",
                    "ecosystem",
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
            eco = require_ecosystem(a["ecosystem"], f"advisories[{idx}].ecosystem")
            pkg = require_package(a["package"], f"advisories[{idx}].package")
            ranges = require_ranges(a["ranges"], eco, f"advisories[{idx}].ranges")
            sev = require_int_range(a["severity"], f"advisories[{idx}].severity", 0, 100)
            lik = require_int_range(a["likelihood"], f"advisories[{idx}].likelihood", 0, 1000)
            pub_day = require_int_range(a["published_day"], "published_day", 0, highest_day)
            exp_day = a["exploited_day"]
            if exp_day is not None:
                exp_day = require_int_range(exp_day, "exploited_day", 0, highest_day)
            if aid in adv_map:
                raise ValidationError("duplicate advisory_id")
            adv_map[aid] = (eco, pkg, ranges, sev)
            advs_list.append((aid, eco, pkg, ranges, sev, lik, pub_day, exp_day))

        if not isinstance(p["exposures"], list):
            raise ValidationError("exposures must be a list")
        exps_list: list[tuple[str, str, str, str, str, int, int]] = []
        exp_keys: set[tuple[str, str]] = set()
        for idx, item in enumerate(p["exposures"]):
            e = require_exact_keys(
                item,
                {
                    "deployment_id",
                    "advisory_id",
                    "ecosystem",
                    "package",
                    "version",
                    "opened_day",
                    "fix_by",
                },
                f"exposures[{idx}]",
            )
            did = require_id(e["deployment_id"], "exposure.deployment_id")
            aid = require_id(e["advisory_id"], "exposure.advisory_id")
            eco = require_ecosystem(e["ecosystem"], "exposure.ecosystem")
            pkg = require_package(e["package"], "exposure.package")
            ver = require_version(e["version"], eco, "exposure.version")
            opened = require_int_range(e["opened_day"], "exposure.opened_day", 0, highest_day)
            due = require_int_range(e["fix_by"], "exposure.fix_by", 0)
            if (did, aid) in exp_keys:
                raise ValidationError("duplicate exposure")
            if did not in dep_map or aid not in adv_map:
                raise ValidationError("exposure references missing deployment or advisory")
            adv_eco, adv_pkg, adv_ranges, adv_sev = adv_map[aid]
            if (eco, pkg) != (adv_eco, adv_pkg) or dep_map[did].get((eco, pkg)) != ver:
                raise ValidationError("exposure does not match running package/version")
            if not version_in_ranges(parse_version(eco, ver), eco, adv_ranges):
                raise ValidationError("exposure version is not inside advisory range")
            if due != compute_fix_by(opened, adv_sev):
                raise ValidationError("exposure fix_by does not match opened_day/severity")
            exp_keys.add((did, aid))
            exps_list.append((did, aid, eco, pkg, ver, opened, due))

        expected_exp_count = 0
        for adv_eco, adv_pkg, adv_ranges, _adv_sev in adv_map.values():
            for vkey in deps_by_pkg.get((adv_eco, adv_pkg), ()):
                if version_in_ranges(vkey, adv_eco, adv_ranges):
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
            if not isinstance(upgrades, list):
                raise ValidationError("invalid plan upgrades")
            val_upgrades: list[dict[str, str]] = []
            seen_dp: set[tuple[str, str, str]] = set()
            for u in upgrades:
                uo = require_exact_keys(
                    u, {"deployment_id", "ecosystem", "package", "version"}, "upgrade"
                )
                u_did = require_id(uo["deployment_id"], "upgrade.deployment_id")
                u_eco = require_ecosystem(uo["ecosystem"], "upgrade.ecosystem")
                u_pkg = require_package(uo["package"], "upgrade.package")
                u_ver = require_version(uo["version"], u_eco, "upgrade.version")
                u_vkey = parse_version(u_eco, u_ver)
                if u_did not in dep_map or (u_eco, u_pkg, u_vkey) not in release_map:
                    raise ValidationError("plan upgrade references unknown deployment or release")
                if (u_did, u_eco, u_pkg) in seen_dp:
                    raise ValidationError("duplicate upgrade for deployment/package")
                seen_dp.add((u_did, u_eco, u_pkg))
                val_upgrades.append(
                    {
                        "deployment_id": u_did,
                        "ecosystem": u_eco,
                        "package": u_pkg,
                        "version": u_ver,
                    }
                )
            if plan_slot_cost(val_upgrades) > slots:
                raise ValidationError("plan exceeds slot limit")
            if day in plan_days:
                raise ValidationError("duplicate plan day")
            plan_days.add(day)
            plans_list.append((day, slots, val_upgrades))

        idem_list = self._validate_idempotency_section(p["idempotency"])
        meta_hist, scan_hist, exp_hist = self._seed_snapshot_history(
            highest_day, deps_list, exps_list
        )

        self._apply_imported_state(
            highest_day=highest_day,
            min_as_of=highest_day,
            role_tokens=role_tokens,
            teams_list=teams_list,
            hist_tokens=hist_tokens,
            releases_list=releases_list,
            yanks_list=yanks_list,
            freezes_list=freezes_list,
            deps_list=deps_list,
            advs_list=advs_list,
            exps_list=exps_list,
            plans_list=plans_list,
            idem_list=idem_list,
            meta_hist_list=meta_hist,
            scan_hist_list=scan_hist,
            exp_hist_list=exp_hist,
        )

    def _import_stage3(self, payload: dict[str, Any]) -> None:
        p = require_exact_keys(
            payload,
            {
                "highest_day",
                "min_as_of",
                "role_tokens",
                "teams",
                "historical_tokens",
                "deployments",
                "releases",
                "yanks",
                "freezes",
                "advisories",
                "exposures",
                "plans",
                "idempotency",
                "deployment_meta_history",
                "deployment_scan_history",
                "exposure_history",
            },
            "payload",
        )
        highest_day = require_int_range(p["highest_day"], "highest_day", 0)
        min_as_of = require_int_range(p["min_as_of"], "min_as_of", 0, highest_day)
        role_tokens, teams_list, team_ids, hist_tokens = self._validate_tokens_section(p)

        if not isinstance(p["releases"], list):
            raise ValidationError("releases must be a list")
        releases_list: list[tuple[str, str, str, str, int, str]] = []
        release_map: dict[tuple[str, str, VerKey], str] = {}
        req_compiled_map: dict[PkgKey, dict[VerKey, list[ReqTuple]]] = {}
        for idx, item in enumerate(p["releases"]):
            r = require_exact_keys(
                item,
                {"ecosystem", "package", "version", "day", "requires"},
                f"releases[{idx}]",
            )
            eco = require_ecosystem(r["ecosystem"], f"releases[{idx}].ecosystem")
            pkg = require_package(r["package"], f"releases[{idx}].package")
            ver = require_version(r["version"], eco, f"releases[{idx}].version")
            vkey = parse_version(eco, ver)
            day = require_int_range(r["day"], f"releases[{idx}].day", 0, highest_day)
            reqs = require_requires(r["requires"], eco, pkg, f"releases[{idx}].requires")
            if (eco, pkg, vkey) in release_map:
                raise ValidationError("duplicate release")
            release_map[(eco, pkg, vkey)] = ver
            if reqs:
                req_compiled_map.setdefault((eco, pkg), {})[vkey] = _compile_requires(
                    eco, reqs
                )
            releases_list.append(
                (eco, pkg, canonical_json(vkey), ver, day, canonical_json(reqs))
            )

        if not isinstance(p["yanks"], list):
            raise ValidationError("yanks must be a list")
        yanks_list: list[tuple[str, str, str, str, int]] = []
        yank_set: set[tuple[str, str, VerKey]] = set()
        for idx, item in enumerate(p["yanks"]):
            y = require_exact_keys(
                item, {"ecosystem", "package", "version", "day"}, f"yanks[{idx}]"
            )
            eco = require_ecosystem(y["ecosystem"], f"yanks[{idx}].ecosystem")
            pkg = require_package(y["package"], f"yanks[{idx}].package")
            ver = require_version(y["version"], eco, f"yanks[{idx}].version")
            vkey = parse_version(eco, ver)
            day = require_int_range(y["day"], f"yanks[{idx}].day", 0, highest_day)
            rk = (eco, pkg, vkey)
            if rk not in release_map:
                raise ValidationError("yank references unreleased version")
            if release_map[rk] != ver:
                raise ValidationError("yank version spelling does not match release")
            if rk in yank_set:
                raise ValidationError("duplicate yank")
            yank_set.add(rk)
            yanks_list.append((eco, pkg, canonical_json(vkey), ver, day))

        if not isinstance(p["deployments"], list):
            raise ValidationError("deployments must be a list")
        deps_list: list[tuple[str, str, int, list[int], dict[PkgKey, str], int | None]] = []
        dep_map: dict[str, dict[PkgKey, str]] = {}
        dep_meta_now: dict[str, tuple[int, list[int], int | None]] = {}
        dep_via_map: dict[str, dict[PkgKey, list[str]]] = {}
        deps_by_pkg: dict[PkgKey, list[VerKey]] = {}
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
            raw_pkgs = d["packages"]
            if not isinstance(raw_pkgs, list):
                raise ValidationError("deployment packages must be a list")
            validated_pkgs: dict[PkgKey, str] = {}
            for pidx, entry in enumerate(raw_pkgs):
                pe = require_exact_keys(
                    entry,
                    {"ecosystem", "package", "version"},
                    f"deployments[{idx}].packages[{pidx}]",
                )
                eco = require_ecosystem(pe["ecosystem"], "deployment package ecosystem")
                pkg = require_package(pe["package"], "deployment package")
                ver = require_version(pe["version"], eco, "deployment package version")
                vkey = parse_version(eco, ver)
                if (eco, pkg) in validated_pkgs:
                    raise ValidationError("duplicate deployment package")
                if (eco, pkg, vkey) not in release_map:
                    raise ValidationError("deployment runs unreleased package version")
                validated_pkgs[(eco, pkg)] = ver
                deps_by_pkg.setdefault((eco, pkg), []).append(vkey)
            lsd = d["last_scan_day"]
            if lsd is not None:
                lsd = require_int_range(lsd, "last_scan_day", 0, highest_day)
            dep_map[did] = validated_pkgs
            dep_meta_now[did] = (crit, windows, lsd)
            dep_via_map[did] = self._compute_via_for_pkgs(validated_pkgs, req_compiled_map)
            deps_list.append((did, tid, crit, windows, validated_pkgs, lsd))

        if not isinstance(p["freezes"], list):
            raise ValidationError("freezes must be a list")
        freezes_list: list[tuple[str, int, int, int]] = []
        for idx, item in enumerate(p["freezes"]):
            fr = require_exact_keys(
                item, {"deployment_id", "from", "until", "day"}, f"freezes[{idx}]"
            )
            did = require_id(fr["deployment_id"], f"freezes[{idx}].deployment_id")
            day = require_int_range(fr["day"], f"freezes[{idx}].day", 0, highest_day)
            from_day = require_int_range(fr["from"], f"freezes[{idx}].from", day)
            until_day = require_int_range(fr["until"], f"freezes[{idx}].until", from_day)
            if did not in dep_map:
                raise ValidationError("freeze references unknown deployment")
            freezes_list.append((did, from_day, until_day, day))

        if not isinstance(p["advisories"], list):
            raise ValidationError("advisories must be a list")
        advs_list: list[
            tuple[str, str, str, list[dict[str, str | None]], int, int, int, int | None]
        ] = []
        adv_map: dict[str, tuple[str, str, list[dict[str, str | None]], int]] = {}
        for idx, item in enumerate(p["advisories"]):
            a = require_exact_keys(
                item,
                {
                    "advisory_id",
                    "ecosystem",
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
            eco = require_ecosystem(a["ecosystem"], f"advisories[{idx}].ecosystem")
            pkg = require_package(a["package"], f"advisories[{idx}].package")
            ranges = require_ranges(a["ranges"], eco, f"advisories[{idx}].ranges")
            sev = require_int_range(a["severity"], f"advisories[{idx}].severity", 0, 100)
            lik = require_int_range(a["likelihood"], f"advisories[{idx}].likelihood", 0, 1000)
            pub_day = require_int_range(a["published_day"], "published_day", 0, highest_day)
            exp_day = a["exploited_day"]
            if exp_day is not None:
                exp_day = require_int_range(exp_day, "exploited_day", 0, highest_day)
            if aid in adv_map:
                raise ValidationError("duplicate advisory_id")
            adv_map[aid] = (eco, pkg, ranges, sev)
            advs_list.append((aid, eco, pkg, ranges, sev, lik, pub_day, exp_day))

        if not isinstance(p["exposures"], list):
            raise ValidationError("exposures must be a list")
        exps_list: list[tuple[str, str, str, str, str, int, int]] = []
        exp_now_map: dict[tuple[str, str], tuple[str, str, str, int, int]] = {}
        for idx, item in enumerate(p["exposures"]):
            e = require_exact_keys(
                item,
                {
                    "deployment_id",
                    "advisory_id",
                    "ecosystem",
                    "package",
                    "version",
                    "via",
                    "opened_day",
                    "fix_by",
                },
                f"exposures[{idx}]",
            )
            did = require_id(e["deployment_id"], "exposure.deployment_id")
            aid = require_id(e["advisory_id"], "exposure.advisory_id")
            eco = require_ecosystem(e["ecosystem"], "exposure.ecosystem")
            pkg = require_package(e["package"], "exposure.package")
            ver = require_version(e["version"], eco, "exposure.version")
            via = e["via"]
            opened = require_int_range(e["opened_day"], "exposure.opened_day", 0, highest_day)
            due = require_int_range(e["fix_by"], "exposure.fix_by", 0)
            if (did, aid) in exp_now_map:
                raise ValidationError("duplicate exposure")
            if did not in dep_map or aid not in adv_map:
                raise ValidationError("exposure references missing deployment or advisory")
            adv_eco, adv_pkg, adv_ranges, adv_sev = adv_map[aid]
            if (eco, pkg) != (adv_eco, adv_pkg) or dep_map[did].get((eco, pkg)) != ver:
                raise ValidationError("exposure does not match running package/version")
            if not version_in_ranges(parse_version(eco, ver), eco, adv_ranges):
                raise ValidationError("exposure version is not inside advisory range")
            if due != compute_fix_by(opened, adv_sev):
                raise ValidationError("exposure fix_by does not match opened_day/severity")
            expected_via = dep_via_map[did].get((eco, pkg), [])
            if not isinstance(via, list) or via != expected_via:
                raise ValidationError("exposure via does not match dependency graph")
            exp_now_map[(did, aid)] = (eco, pkg, ver, opened, due)
            exps_list.append((did, aid, eco, pkg, ver, opened, due))

        expected_exp_count = 0
        for adv_eco, adv_pkg, adv_ranges, _adv_sev in adv_map.values():
            for vkey in deps_by_pkg.get((adv_eco, adv_pkg), ()):
                if version_in_ranges(vkey, adv_eco, adv_ranges):
                    expected_exp_count += 1
        if len(exp_now_map) != expected_exp_count:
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
            if not isinstance(upgrades, list):
                raise ValidationError("invalid plan upgrades")
            val_upgrades: list[dict[str, str]] = []
            seen_dp: set[tuple[str, str, str]] = set()
            for u in upgrades:
                uo = require_exact_keys(
                    u, {"deployment_id", "ecosystem", "package", "version"}, "upgrade"
                )
                u_did = require_id(uo["deployment_id"], "upgrade.deployment_id")
                u_eco = require_ecosystem(uo["ecosystem"], "upgrade.ecosystem")
                u_pkg = require_package(uo["package"], "upgrade.package")
                u_ver = require_version(uo["version"], u_eco, "upgrade.version")
                u_vkey = parse_version(u_eco, u_ver)
                if u_did not in dep_map or (u_eco, u_pkg, u_vkey) not in release_map:
                    raise ValidationError("plan upgrade references unknown deployment or release")
                if (u_did, u_eco, u_pkg) in seen_dp:
                    raise ValidationError("duplicate upgrade for deployment/package")
                seen_dp.add((u_did, u_eco, u_pkg))
                val_upgrades.append(
                    {
                        "deployment_id": u_did,
                        "ecosystem": u_eco,
                        "package": u_pkg,
                        "version": u_ver,
                    }
                )
            if plan_slot_cost(val_upgrades) > slots:
                raise ValidationError("plan exceeds slot limit")
            if day in plan_days:
                raise ValidationError("duplicate plan day")
            plan_days.add(day)
            plans_list.append((day, slots, val_upgrades))

        idem_list = self._validate_idempotency_section(p["idempotency"])

        # --- Validate history sections ---
        if not isinstance(p["deployment_meta_history"], list):
            raise ValidationError("deployment_meta_history must be a list")
        meta_hist_list: list[tuple[str, int, int, str]] = []
        meta_hist_seen: set[tuple[str, int]] = set()
        meta_latest: dict[str, tuple[int, int, list[int]]] = {}
        for idx, item in enumerate(p["deployment_meta_history"]):
            mh = require_exact_keys(
                item,
                {"deployment_id", "day", "criticality", "windows"},
                f"deployment_meta_history[{idx}]",
            )
            did = require_id(mh["deployment_id"], "meta_history.deployment_id")
            if did not in dep_map:
                raise ValidationError("meta_history references unknown deployment")
            day = require_int_range(mh["day"], "meta_history.day", min_as_of, highest_day)
            crit = require_int_range(mh["criticality"], "meta_history.criticality", 1, 5)
            windows = require_windows(mh["windows"], "meta_history.windows")
            if (did, day) in meta_hist_seen:
                raise ValidationError("duplicate meta_history entry")
            meta_hist_seen.add((did, day))
            meta_hist_list.append((did, day, crit, canonical_json(windows)))
            prev = meta_latest.get(did)
            if prev is None or day > prev[0]:
                meta_latest[did] = (day, crit, windows)

        for did, (crit_now, win_now, _lsd_now) in dep_meta_now.items():
            if did not in meta_latest:
                raise ValidationError("missing deployment_meta_history for deployment")
            _, l_crit, l_win = meta_latest[did]
            if l_crit != crit_now or l_win != win_now:
                raise ValidationError("deployment_meta_history inconsistent with current state")

        if not isinstance(p["deployment_scan_history"], list):
            raise ValidationError("deployment_scan_history must be a list")
        scan_hist_list: list[tuple[str, int, int | None, str]] = []
        scan_hist_seen: set[tuple[str, int]] = set()
        scan_latest: dict[str, tuple[int, int | None, dict[PkgKey, str]]] = {}
        for idx, item in enumerate(p["deployment_scan_history"]):
            sh = require_exact_keys(
                item,
                {"deployment_id", "day", "last_scan_day", "packages"},
                f"deployment_scan_history[{idx}]",
            )
            did = require_id(sh["deployment_id"], "scan_history.deployment_id")
            if did not in dep_map:
                raise ValidationError("scan_history references unknown deployment")
            day = require_int_range(sh["day"], "scan_history.day", min_as_of, highest_day)
            lsd = sh["last_scan_day"]
            if lsd is not None:
                lsd = require_int_range(lsd, "scan_history.last_scan_day", 0, day)
            raw_pkgs = sh["packages"]
            if not isinstance(raw_pkgs, list):
                raise ValidationError("scan_history.packages must be a list")
            spkgs: dict[PkgKey, str] = {}
            for pe_raw in raw_pkgs:
                pe = require_exact_keys(
                    pe_raw, {"ecosystem", "package", "version"}, "scan_history.package"
                )
                eco = require_ecosystem(pe["ecosystem"], "scan_history.package.ecosystem")
                pkg = require_package(pe["package"], "scan_history.package.package")
                ver = require_version(pe["version"], eco, "scan_history.package.version")
                vk = parse_version(eco, ver)
                if (eco, pkg) in spkgs:
                    raise ValidationError("duplicate package in scan_history")
                if (eco, pkg, vk) not in release_map:
                    raise ValidationError("scan_history references unreleased version")
                spkgs[(eco, pkg)] = ver
            if (did, day) in scan_hist_seen:
                raise ValidationError("duplicate scan_history entry")
            scan_hist_seen.add((did, day))
            scan_hist_list.append((did, day, lsd, _encode_dep_packages(spkgs)))
            prev = scan_latest.get(did)
            if prev is None or day > prev[0]:
                scan_latest[did] = (day, lsd, spkgs)

        for did, (_crit_now, _win_now, lsd_now) in dep_meta_now.items():
            if did in scan_latest:
                _, l_lsd, l_pkgs = scan_latest[did]
                if l_lsd != lsd_now or l_pkgs != dep_map[did]:
                    raise ValidationError("deployment_scan_history inconsistent with current state")
            elif lsd_now is not None:
                raise ValidationError("missing deployment_scan_history for scanned deployment")

        if not isinstance(p["exposure_history"], list):
            raise ValidationError("exposure_history must be a list")
        exp_hist_list: list[tuple[str, str, int, int, str, str, str, int, int]] = []
        exp_hist_seen: set[tuple[str, str, int]] = set()
        exp_latest: dict[tuple[str, str], tuple[int, bool, str, str, str, int, int]] = {}
        for idx, item in enumerate(p["exposure_history"]):
            eh = require_exact_keys(
                item,
                {
                    "deployment_id",
                    "advisory_id",
                    "day",
                    "is_open",
                    "ecosystem",
                    "package",
                    "version",
                    "opened_day",
                    "fix_by",
                },
                f"exposure_history[{idx}]",
            )
            did = require_id(eh["deployment_id"], "exposure_history.deployment_id")
            aid = require_id(eh["advisory_id"], "exposure_history.advisory_id")
            if did not in dep_map or aid not in adv_map:
                raise ValidationError("exposure_history references unknown deployment or advisory")
            day = require_int_range(eh["day"], "exposure_history.day", min_as_of, highest_day)
            is_open = eh["is_open"]
            if not isinstance(is_open, bool):
                raise ValidationError("exposure_history.is_open must be a boolean")
            eco = require_ecosystem(eh["ecosystem"], "exposure_history.ecosystem")
            pkg = require_package(eh["package"], "exposure_history.package")
            adv_eco, adv_pkg, adv_ranges, adv_sev = adv_map[aid]
            if (eco, pkg) != (adv_eco, adv_pkg):
                raise ValidationError("exposure_history package mismatch")
            if is_open:
                ver = require_version(eh["version"], eco, "exposure_history.version")
                opened = require_int_range(eh["opened_day"], "exposure_history.opened_day", 0, day)
                due = require_int_range(eh["fix_by"], "exposure_history.fix_by", 0)
                if not version_in_ranges(parse_version(eco, ver), eco, adv_ranges):
                    raise ValidationError("exposure_history version not in advisory range")
                if due != compute_fix_by(opened, adv_sev):
                    raise ValidationError("exposure_history fix_by mismatch")
            else:
                ver = eh["version"]
                if not isinstance(ver, str):
                    raise ValidationError("exposure_history.version must be a string")
                opened = require_int_range(eh["opened_day"], "exposure_history.opened_day", 0, highest_day)
                due = require_int_range(eh["fix_by"], "exposure_history.fix_by", 0)
            if (did, aid, day) in exp_hist_seen:
                raise ValidationError("duplicate exposure_history entry")
            exp_hist_seen.add((did, aid, day))
            exp_hist_list.append(
                (did, aid, day, 1 if is_open else 0, eco, pkg, ver, opened, due)
            )
            prev = exp_latest.get((did, aid))
            if prev is None or day > prev[0]:
                exp_latest[(did, aid)] = (day, is_open, eco, pkg, ver, opened, due)

        # Latest exposure history state must match current open exposures.
        open_from_hist: dict[tuple[str, str], tuple[str, str, str, int, int]] = {}
        for key, (_d, is_open, eco, pkg, ver, opened, due) in exp_latest.items():
            if is_open:
                open_from_hist[key] = (eco, pkg, ver, opened, due)
        if open_from_hist != exp_now_map:
            raise ValidationError("exposure_history inconsistent with current exposures")

        self._apply_imported_state(
            highest_day=highest_day,
            min_as_of=min_as_of,
            role_tokens=role_tokens,
            teams_list=teams_list,
            hist_tokens=hist_tokens,
            releases_list=releases_list,
            yanks_list=yanks_list,
            freezes_list=freezes_list,
            deps_list=deps_list,
            advs_list=advs_list,
            exps_list=exps_list,
            plans_list=plans_list,
            idem_list=idem_list,
            meta_hist_list=meta_hist_list,
            scan_hist_list=scan_hist_list,
            exp_hist_list=exp_hist_list,
        )

    def import_state(self, body: Any) -> None:
        doc = require_exact_keys(
            body, {"format", "version", "payload", "checksum"}, "export"
        )
        fmt = doc["format"]
        ver = doc["version"]
        if not (isinstance(ver, int) and not isinstance(ver, bool)):
            raise ValidationError("export version must be an integer")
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

        if fmt == EXPORT_FORMAT_S3 and ver == EXPORT_VERSION_S3:
            self._import_stage3(payload)
        elif fmt == EXPORT_FORMAT_S2 and ver == EXPORT_VERSION_S2:
            self._import_stage2(payload)
        elif fmt == EXPORT_FORMAT_S1 and ver == EXPORT_VERSION_S1:
            self._import_stage1(payload)
        else:
            raise ValidationError("unsupported export format or version")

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
        eco = body["ecosystem"]
        pkg = body["package"]
        ver = body["version"]
        day = body["day"]
        reqs = body.get("requires", [])
        vkey = parse_version(eco, ver)
        pkg_key: PkgKey = (eco, pkg)

        with self._lock:
            replay = self._check_idempotency(caller_id, key, path, bhash)
            if replay is not None:
                return replay
            if day < self.highest_day:
                return self._record_and_return_error(
                    caller_id, key, path, bhash, 409, "stale_time", "day is older than highest accepted day"
                )
            if vkey in self.releases.get(pkg_key, ()):
                return self._record_and_return_error(
                    caller_id, key, path, bhash, 409, "already_released", "package version already released"
                )

            reqs_clean = _clone_requires(reqs)
            resp_json = canonical_json(
                {
                    "release": {
                        "ecosystem": eco,
                        "package": pkg,
                        "version": ver,
                        "day": day,
                        "requires": reqs_clean,
                    }
                }
            )
            new_highest = max(self.highest_day, day)

            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    "INSERT INTO releases (ecosystem, package, version_key, version, day, requires_json) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (eco, pkg, canonical_json(vkey), ver, day, canonical_json(reqs_clean)),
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

            self.releases.setdefault(pkg_key, {})[vkey] = ver
            self.release_days[(eco, pkg, vkey)] = day
            self.release_requires.setdefault(pkg_key, {})[vkey] = reqs_clean
            if reqs_clean:
                self.requires_compiled.setdefault(pkg_key, {})[vkey] = _compile_requires(
                    eco, reqs_clean
                )
            self.highest_day = new_highest
            self.idempotency[(caller_id, key)] = (path, bhash, 201, resp_json)
            return (201, resp_json)

    def yank_release(
        self,
        caller_id: str,
        key: str,
        path: str,
        body: dict[str, Any],
        *,
        raw_body: str | None = None,
    ) -> tuple[int, str]:
        bhash = _hash_request_body(body, raw_body)
        eco = body["ecosystem"]
        pkg = body["package"]
        ver = body["version"]
        day = body["day"]
        vkey = parse_version(eco, ver)
        pkg_key: PkgKey = (eco, pkg)

        with self._lock:
            replay = self._check_idempotency(caller_id, key, path, bhash)
            if replay is not None:
                return replay
            if day < self.highest_day:
                return self._record_and_return_error(
                    caller_id, key, path, bhash, 409, "stale_time", "day is older than highest accepted day"
                )
            released_map = self.releases.get(pkg_key)
            if not released_map or vkey not in released_map:
                return self._record_and_return_error(
                    caller_id, key, path, bhash, 409, "unknown_release", "package version has not been released"
                )
            if vkey in self.yanks.get(pkg_key, ()):
                return self._record_and_return_error(
                    caller_id, key, path, bhash, 409, "already_yanked", "release already yanked"
                )

            released_ver = released_map[vkey]
            resp_json = canonical_json(
                {
                    "yank": {
                        "ecosystem": eco,
                        "package": pkg,
                        "version": released_ver,
                        "day": day,
                    }
                }
            )
            new_highest = max(self.highest_day, day)

            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    "INSERT INTO yanks (ecosystem, package, version_key, version, day) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (eco, pkg, canonical_json(vkey), released_ver, day),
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

            self.yanks.setdefault(pkg_key, {})[vkey] = (released_ver, day)
            self.highest_day = new_highest
            self.idempotency[(caller_id, key)] = (path, bhash, 200, resp_json)
            return (200, resp_json)

    def create_freeze(
        self,
        caller_id: str,
        role: str,
        team_id: str | None,
        key: str,
        path: str,
        body: dict[str, Any],
        *,
        raw_body: str | None = None,
    ) -> tuple[int, str]:
        bhash = _hash_request_body(body, raw_body)
        dep_id = body["deployment_id"]
        from_day = body["from"]
        until_day = body["until"]
        day = body["day"]

        with self._lock:
            replay = self._check_idempotency(caller_id, key, path, bhash)
            if replay is not None:
                return replay
            if day < self.highest_day:
                return self._record_and_return_error(
                    caller_id, key, path, bhash, 409, "stale_time", "day is older than highest accepted day"
                )
            dep = self.deployments.get(dep_id)
            if dep is None or (role == "team" and dep["team_id"] != team_id):
                return self._record_and_return_error(
                    caller_id, key, path, bhash, 404, "not_found", "unknown deployment_id"
                )

            resp_json = canonical_json(
                {
                    "freeze": {
                        "deployment_id": dep_id,
                        "from": from_day,
                        "until": until_day,
                        "day": day,
                    }
                }
            )
            new_highest = max(self.highest_day, day)

            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    "INSERT INTO freezes (deployment_id, from_day, until_day, day) "
                    "VALUES (?, ?, ?, ?)",
                    (dep_id, from_day, until_day, day),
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

            self.freezes_by_deployment.setdefault(dep_id, []).append(
                (from_day, until_day, day)
            )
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
        eco = body["ecosystem"]
        pkg = body["package"]
        ranges = body["ranges"]
        severity = body["severity"]
        likelihood = body["likelihood"]
        day = body["day"]
        pkg_key: PkgKey = (eco, pkg)
        compiled = compile_ranges(eco, ranges)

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
            for dep_id, (running_ver, vkey) in self.deployments_by_package.get(
                pkg_key, {}
            ).items():
                if version_in_compiled_ranges(vkey, compiled):
                    new_exposures.append(
                        {
                            "deployment_id": dep_id,
                            "advisory_id": adv_id,
                            "ecosystem": eco,
                            "package": pkg,
                            "version": running_ver,
                            "opened_day": day,
                            "fix_by": due,
                        }
                    )

            adv_record = {
                "advisory_id": adv_id,
                "ecosystem": eco,
                "package": pkg,
                "ranges": [dict(r) for r in ranges],
                "_compiled_ranges": compiled,
                "severity": severity,
                "likelihood": likelihood,
                "published_day": day,
                "exploited_day": None,
            }
            resp_json = canonical_json({"advisory": _format_advisory(adv_record)})
            new_highest = max(self.highest_day, day)

            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    "INSERT INTO advisories "
                    "(advisory_id, ecosystem, package, ranges_json, severity, likelihood, published_day, exploited_day) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, NULL)",
                    (adv_id, eco, pkg, canonical_json(ranges), severity, likelihood, day),
                )
                if new_exposures:
                    self._conn.executemany(
                        "INSERT INTO exposures "
                        "(deployment_id, advisory_id, ecosystem, package, version, opened_day, fix_by) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?)",
                        [
                            (
                                e["deployment_id"],
                                e["advisory_id"],
                                e["ecosystem"],
                                e["package"],
                                e["version"],
                                e["opened_day"],
                                e["fix_by"],
                            )
                            for e in new_exposures
                        ],
                    )
                    self._conn.executemany(
                        "INSERT OR REPLACE INTO exposure_history "
                        "(deployment_id, advisory_id, day, is_open, ecosystem, package, version, opened_day, fix_by) "
                        "VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?)",
                        [
                            (
                                e["deployment_id"],
                                e["advisory_id"],
                                day,
                                e["ecosystem"],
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
            self.advisories_by_package.setdefault(pkg_key, []).append(adv_id)
            for exp in new_exposures:
                did = exp["deployment_id"]
                self.exposures_by_deployment.setdefault(did, {})[adv_id] = exp
                entry = self.exp_history.setdefault(did, {}).setdefault(adv_id, ([], []))
                _upsert_history(
                    entry,
                    day,
                    (
                        True,
                        exp["ecosystem"],
                        exp["package"],
                        exp["version"],
                        exp["opened_day"],
                        exp["fix_by"],
                    ),
                )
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
            parsed_entries: list[tuple[PkgKey, str, VerKey]] = []
            for item in pkg_list:
                eco = item["ecosystem"]
                pkg = item["package"]
                ver = item["version"]
                vkey = parse_version(eco, ver)
                if vkey not in self.releases.get((eco, pkg), ()):
                    return self._record_and_return_error(
                        caller_id,
                        key,
                        path,
                        bhash,
                        409,
                        "unknown_release",
                        f"unknown release {eco}/{pkg}@{ver}",
                    )
                parsed_entries.append(((eco, pkg), ver, vkey))

            new_pkgs: dict[PkgKey, str] = {pk: ver for pk, ver, _ in parsed_entries}
            new_vkeys: dict[PkgKey, VerKey] = {pk: vk for pk, _, vk in parsed_entries}
            dep = self.deployments[deployment_id]
            old_pkgs = dep["packages"]
            old_exps = self.exposures_by_deployment.get(deployment_id, {})

            new_exps: dict[str, dict[str, Any]] = {}
            to_delete: list[tuple[str, str, str]] = []  # (adv_id, eco, pkg)
            to_update: list[dict[str, Any]] = []
            to_insert: list[dict[str, Any]] = []

            for pkg_key, ver, vkey in parsed_entries:
                eco, pkg = pkg_key
                for adv_id in self.advisories_by_package.get(pkg_key, ()):
                    adv = self.advisories[adv_id]
                    if version_in_compiled_ranges(vkey, adv["_compiled_ranges"]):
                        if adv_id in old_exps:
                            prev = old_exps[adv_id]
                            updated_exp = {
                                "deployment_id": deployment_id,
                                "advisory_id": adv_id,
                                "ecosystem": eco,
                                "package": pkg,
                                "version": ver,
                                "opened_day": prev["opened_day"],
                                "fix_by": prev["fix_by"],
                            }
                            new_exps[adv_id] = updated_exp
                            if prev["version"] != ver:
                                to_update.append(updated_exp)
                        else:
                            opened_exp = {
                                "deployment_id": deployment_id,
                                "advisory_id": adv_id,
                                "ecosystem": eco,
                                "package": pkg,
                                "version": ver,
                                "opened_day": day,
                                "fix_by": compute_fix_by(day, adv["severity"]),
                            }
                            new_exps[adv_id] = opened_exp
                            to_insert.append(opened_exp)

            for adv_id, prev_exp in old_exps.items():
                if adv_id not in new_exps:
                    to_delete.append((adv_id, prev_exp["ecosystem"], prev_exp["package"]))

            new_dep_view = _format_deployment_fields(
                deployment_id,
                dep["team_id"],
                dep["criticality"],
                dep["windows"],
                new_pkgs,
                day,
            )
            resp_json = canonical_json({"deployment": new_dep_view})
            new_highest = max(self.highest_day, day)
            encoded_pkgs = _encode_dep_packages(new_pkgs)

            exp_hist_rows: list[tuple[str, str, int, int, str, str, str, int, int]] = []
            for adv_id, eco, pkg in to_delete:
                exp_hist_rows.append((deployment_id, adv_id, day, 0, eco, pkg, "", 0, 0))
            for e in to_update:
                exp_hist_rows.append(
                    (
                        deployment_id,
                        e["advisory_id"],
                        day,
                        1,
                        e["ecosystem"],
                        e["package"],
                        e["version"],
                        e["opened_day"],
                        e["fix_by"],
                    )
                )
            for e in to_insert:
                exp_hist_rows.append(
                    (
                        deployment_id,
                        e["advisory_id"],
                        day,
                        1,
                        e["ecosystem"],
                        e["package"],
                        e["version"],
                        e["opened_day"],
                        e["fix_by"],
                    )
                )

            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    "UPDATE deployments SET packages_json = ?, last_scan_day = ? "
                    "WHERE deployment_id = ?",
                    (encoded_pkgs, day, deployment_id),
                )
                self._conn.execute(
                    "INSERT OR REPLACE INTO deployment_scan_history "
                    "(deployment_id, day, last_scan_day, packages_json) "
                    "VALUES (?, ?, ?, ?)",
                    (deployment_id, day, day, encoded_pkgs),
                )
                if to_delete:
                    self._conn.executemany(
                        "DELETE FROM exposures WHERE deployment_id = ? AND advisory_id = ?",
                        [(deployment_id, aid) for aid, _eco, _pkg in to_delete],
                    )
                if to_update:
                    self._conn.executemany(
                        "UPDATE exposures SET version = ? WHERE deployment_id = ? AND advisory_id = ?",
                        [(e["version"], deployment_id, e["advisory_id"]) for e in to_update],
                    )
                if to_insert:
                    self._conn.executemany(
                        "INSERT INTO exposures "
                        "(deployment_id, advisory_id, ecosystem, package, version, opened_day, fix_by) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?)",
                        [
                            (
                                e["deployment_id"],
                                e["advisory_id"],
                                e["ecosystem"],
                                e["package"],
                                e["version"],
                                e["opened_day"],
                                e["fix_by"],
                            )
                            for e in to_insert
                        ],
                    )
                if exp_hist_rows:
                    self._conn.executemany(
                        "INSERT OR REPLACE INTO exposure_history "
                        "(deployment_id, advisory_id, day, is_open, ecosystem, package, version, opened_day, fix_by) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        exp_hist_rows,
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

            for pkg_key in old_pkgs:
                bucket = self.deployments_by_package.get(pkg_key)
                if bucket is not None:
                    bucket.pop(deployment_id, None)
                    if not bucket:
                        del self.deployments_by_package[pkg_key]
            for pkg_key, ver in new_pkgs.items():
                self.deployments_by_package.setdefault(pkg_key, {})[deployment_id] = (
                    ver,
                    new_vkeys[pkg_key],
                )
            dep["packages"] = new_pkgs
            dep["last_scan_day"] = day
            self.dep_via[deployment_id] = self._compute_via_for_pkgs(new_pkgs)
            scan_entry = self.dep_scan_history.setdefault(deployment_id, ([], []))
            _upsert_history(scan_entry, day, (day, new_pkgs))

            if new_exps:
                self.exposures_by_deployment[deployment_id] = new_exps
            else:
                self.exposures_by_deployment.pop(deployment_id, None)

            if exp_hist_rows:
                dep_eh = self.exp_history.setdefault(deployment_id, {})
                for _did, adv_id, _d, is_open_i, eco, pkg, ver, opened, due in exp_hist_rows:
                    entry = dep_eh.setdefault(adv_id, ([], []))
                    _upsert_history(
                        entry,
                        day,
                        (bool(is_open_i), eco, pkg, ver, opened, due),
                    )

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

            new_dep_view = _format_deployment_fields(
                deployment_id,
                dep["team_id"],
                new_crit,
                new_windows,
                dep["packages"],
                dep["last_scan_day"],
            )
            resp_json = canonical_json({"deployment": new_dep_view})
            new_highest = max(self.highest_day, day)
            win_json = canonical_json(new_windows)

            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    "UPDATE deployments SET criticality = ?, windows_json = ? "
                    "WHERE deployment_id = ?",
                    (new_crit, win_json, deployment_id),
                )
                self._conn.execute(
                    "INSERT OR REPLACE INTO deployment_meta_history "
                    "(deployment_id, day, criticality, windows_json) "
                    "VALUES (?, ?, ?, ?)",
                    (deployment_id, day, new_crit, win_json),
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
            meta_entry = self.dep_meta_history.setdefault(deployment_id, ([], []))
            _upsert_history(meta_entry, day, (new_crit, list(new_windows)))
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
                requires_by_release=self.requires_compiled,
                yanks_by_package=self.yanks,
                freezes_by_deployment=self.freezes_by_deployment,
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
        self,
        deployment_id: str,
        role: str,
        team_id: str | None,
        *,
        as_of: int | None = None,
    ) -> str | None:
        with self._lock:
            dep = self.deployments.get(deployment_id)
            if dep is None:
                return None
            if role == "team" and dep["team_id"] != team_id:
                return None
            if as_of is None:
                return canonical_json({"deployment": _format_deployment(dep)})
            self._validate_as_of_locked(as_of)
            crit, windows = self._get_meta_at(deployment_id, as_of)
            lsd, pkgs = self._get_scan_at(deployment_id, as_of)
            return canonical_json(
                {
                    "deployment": _format_deployment_fields(
                        deployment_id, dep["team_id"], crit, windows, pkgs, lsd
                    )
                }
            )

    def list_exposures(
        self,
        *,
        role: str,
        team_id: str | None,
        deployment_id: str | None,
        ecosystem: str | None,
        limit: int,
        after: tuple[str, str] | None,
        as_of: int | None = None,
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
                    src = self.exp_history if as_of is not None else self.exposures_by_deployment
                    dep_ids = sorted(
                        did
                        for did, d in self.deployments.items()
                        if d["team_id"] == team_id and did in src
                    )
                else:
                    src = self.exp_history if as_of is not None else self.exposures_by_deployment
                    dep_ids = sorted(src.keys())

            if as_of is not None:
                self._validate_as_of_locked(as_of)
                rows: list[dict[str, Any]] = []
                has_more = False
                for did in dep_ids:
                    if after is not None and did < after[0]:
                        continue
                    dep_eh = self.exp_history.get(did)
                    if not dep_eh:
                        continue
                    via_map: dict[PkgKey, list[str]] | None = None
                    for aid in sorted(dep_eh.keys()):
                        if after is not None and (did, aid) <= after:
                            continue
                        val = self._get_exp_at(did, aid, as_of)
                        if val is None:
                            continue
                        _is_open, eco, pkg, ver, opened_day, fix_by = val
                        if ecosystem is not None and eco != ecosystem:
                            continue
                        if len(rows) >= limit:
                            has_more = True
                            break
                        if via_map is None:
                            _lsd, pkgs_at = self._get_scan_at(did, as_of)
                            via_map = self._compute_via_for_pkgs(pkgs_at)
                        adv = self.advisories[aid]
                        rows.append(
                            _format_exposure_fields(
                                did,
                                aid,
                                eco,
                                pkg,
                                ver,
                                opened_day,
                                fix_by,
                                via_map.get((eco, pkg), ()),
                                adv,
                                as_of,
                            )
                        )
                    if has_more:
                        break
                return canonical_json({"exposures": rows, "has_more": has_more})

            cur_day = self.highest_day
            rows = []
            has_more = False
            for did in dep_ids:
                if after is not None and did < after[0]:
                    continue
                exps = self.exposures_by_deployment.get(did)
                if not exps:
                    continue
                via_map = self.dep_via.get(did, {})
                for aid in sorted(exps.keys()):
                    if after is not None and (did, aid) <= after:
                        continue
                    exp = exps[aid]
                    if ecosystem is not None and exp["ecosystem"] != ecosystem:
                        continue
                    if len(rows) >= limit:
                        has_more = True
                        break
                    adv = self.advisories[aid]
                    rows.append(
                        _format_exposure_fields(
                            did,
                            aid,
                            exp["ecosystem"],
                            exp["package"],
                            exp["version"],
                            exp["opened_day"],
                            exp["fix_by"],
                            via_map.get((exp["ecosystem"], exp["package"]), ()),
                            adv,
                            cur_day,
                        )
                    )
                if has_more:
                    break

            return canonical_json({"exposures": rows, "has_more": has_more})

    def get_summary(self, *, as_of: int | None = None) -> str:
        with self._lock:
            if as_of is None:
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

            self._validate_as_of_locked(as_of)
            d = as_of
            open_count = 0
            overdue_count = 0
            exploited_count = 0
            risk = 0
            for dep_id, dep_eh in self.exp_history.items():
                crit, _windows = self._get_meta_at(dep_id, d)
                for aid in dep_eh:
                    val = self._get_exp_at(dep_id, aid, d)
                    if val is None:
                        continue
                    _is_open, _eco, _pkg, _ver, _opened_day, fix_by = val
                    adv = self.advisories[aid]
                    open_count += 1
                    if d > fix_by:
                        overdue_count += 1
                    if adv["exploited_day"] is not None and adv["exploited_day"] <= d:
                        exploited_count += 1
                    risk += exposure_weight(
                        crit, adv["severity"], adv["exploited_day"], d, fix_by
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
