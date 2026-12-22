"""Durable SQLite-backed state store with an append-only event log for Exposure Stage 4.

Every state-changing request commits atomically to SQLite (WAL mode,
synchronous=NORMAL by default for SIGKILL/process-restart safety; set
EXPOSURE_SQLITE_SYNC=FULL for power-loss fsync) before updating the in-memory
mirror and before returning an HTTP response, with bounded WAL growth
(wal_autocheckpoint=1000, journal_size_limit=67108864).

Stage 4 semantics:
- Append-only accepted event log keyed by strictly increasing `seq` (`1, 2, ...`).
- Moment ordering is `(day, seq)`.
- `day_watermarks` tracks `(day, first_seq)` whenever an accepted request advances
  `highest_day` to a strictly higher day, making `known` prefix cuts exact.
- Live (`known is None`) exposure timelines are maintained incrementally for
  in-order events and rebuilt per-deployment on late scans (`day >= max(min_scan_day, highest_day - 14)`).
- Stage 3 exports (and Stage 1/2 exports) upgrade cleanly via `s3_baseline_*` tables
  with `min_scan_day = highest_day` and `min_known = highest_day`.
"""
from __future__ import annotations

import bisect
import collections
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
EXPORT_FORMAT_S4 = "exposure-stage4-export"
EXPORT_VERSION_S4 = 4

LATE_SCAN_WINDOW = 14

PkgKey = tuple[str, str]
VerKey = tuple[Any, ...]
CompiledSingleRange = tuple[VerKey | None, VerKey | None]
CompiledRanges = list[CompiledSingleRange]
ReqTuple = tuple[PkgKey, CompiledSingleRange]
# (day, seq, compiled_ranges, severity)
AdvRev = tuple[int, int, CompiledRanges, int]
# (day, seq, exploited_day)
AdvExp = tuple[int, int, int]
# (is_open, eco, pkg, ver, opened_day, fix_by)
ExpHistVal = tuple[bool, str, str, str, int, int]
# (seq, day, pkgs)
ScanRec = tuple[int, int, dict[PkgKey, str]]
# (seq, day, criticality, windows)
MetaRec = tuple[int, int, int, list[int]]
# (seq, day, from_day, until_day)
AccRec = tuple[int, int, int, int]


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
        "amended_day": adv.get("amended_day"),
        "withdrawn_day": adv.get("withdrawn_day"),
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


def _format_exposure_record(
    deployment_id: str,
    advisory_id: str,
    ecosystem: str,
    package: str,
    version: str,
    opened_day: int,
    fix_by: int,
    via: list[str],
    exploited: bool,
    accepted_until: int | None,
    day_read: int,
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
        "exploited": exploited,
        "overdue": day_read > fix_by and accepted_until is None,
        "accepted_until": accepted_until,
    }


def _encode_dep_packages(pkgs: dict[PkgKey, str]) -> str:
    return canonical_json([[e, p, pkgs[(e, p)]] for (e, p) in sorted(pkgs.keys())])


def _decode_dep_packages(raw_json: str) -> dict[PkgKey, str]:
    items = json.loads(raw_json)
    return {(e, p): v for e, p, v in items}


def _get_s3_hist_at(
    entry: tuple[list[int], list[Any]] | None,
    as_of: int,
    default: Any,
    *,
    fallback_first: bool = False,
) -> Any:
    if not entry:
        return default
    days, vals = entry
    idx = bisect.bisect_right(days, as_of) - 1
    if idx < 0:
        return vals[0] if fallback_first else default
    return vals[idx]


class ExposureStore:
    """Thread-safe durable store for Exposure Stage 4."""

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
                exploited_day INTEGER,
                amended_day INTEGER,
                withdrawn_day INTEGER,
                withdrawn_seq INTEGER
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
            CREATE TABLE IF NOT EXISTS day_watermarks (
                day INTEGER PRIMARY KEY,
                first_seq INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS scans (
                seq INTEGER PRIMARY KEY,
                day INTEGER NOT NULL,
                deployment_id TEXT NOT NULL,
                packages_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS advisory_revisions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                seq INTEGER NOT NULL,
                day INTEGER NOT NULL,
                advisory_id TEXT NOT NULL,
                ranges_json TEXT,
                severity INTEGER,
                is_withdrawal INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS advisory_exploits (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                seq INTEGER NOT NULL,
                day INTEGER NOT NULL,
                advisory_id TEXT NOT NULL,
                exploited_day INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS meta_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                seq INTEGER NOT NULL,
                day INTEGER NOT NULL,
                deployment_id TEXT NOT NULL,
                criticality INTEGER NOT NULL,
                windows_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS acceptances (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                seq INTEGER NOT NULL,
                day INTEGER NOT NULL,
                deployment_id TEXT NOT NULL,
                advisory_id TEXT NOT NULL,
                from_day INTEGER NOT NULL,
                until_day INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS s3_baseline_meta (
                deployment_id TEXT NOT NULL,
                day INTEGER NOT NULL,
                criticality INTEGER NOT NULL,
                windows_json TEXT NOT NULL,
                PRIMARY KEY (deployment_id, day)
            );
            CREATE TABLE IF NOT EXISTS s3_baseline_scans (
                deployment_id TEXT NOT NULL,
                day INTEGER NOT NULL,
                last_scan_day INTEGER,
                packages_json TEXT NOT NULL,
                PRIMARY KEY (deployment_id, day)
            );
            CREATE TABLE IF NOT EXISTS s3_baseline_exposures (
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
            CREATE TABLE IF NOT EXISTS s3_baseline_current (
                deployment_id TEXT PRIMARY KEY,
                last_scan_day INTEGER,
                packages_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS s3_baseline_open_exp (
                deployment_id TEXT NOT NULL,
                advisory_id TEXT NOT NULL,
                ecosystem TEXT NOT NULL,
                package TEXT NOT NULL,
                version TEXT NOT NULL,
                opened_day INTEGER NOT NULL,
                fix_by INTEGER NOT NULL,
                PRIMARY KEY (deployment_id, advisory_id)
            );
            """
        )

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
            "plans",
            "idempotency",
            "day_watermarks",
            "scans",
            "advisory_revisions",
            "advisory_exploits",
            "meta_history",
            "acceptances",
            "s3_baseline_meta",
            "s3_baseline_scans",
            "s3_baseline_exposures",
            "s3_baseline_current",
            "s3_baseline_open_exp",
        ):
            self._conn.execute(f"DELETE FROM {table}")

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

    def _clear_known_caches(self) -> None:
        self._known_state_cache: collections.OrderedDict[int, dict[str, Any]] = (
            collections.OrderedDict()
        )
        self._known_rows_cache: collections.OrderedDict[
            tuple[int, int], tuple[list[dict[str, Any]], dict[str, int]]
        ] = collections.OrderedDict()
        self._live_rows_cache: collections.OrderedDict[
            int, tuple[list[dict[str, Any]], dict[str, int]]
        ] = collections.OrderedDict()
        self._cp_seqs: list[int] = []
        self._checkpoints: dict[int, dict[str, Any]] = {}

    def _load_mirror(self) -> None:
        cur = self._conn.cursor()

        meta_map = {k: v for k, v in cur.execute("SELECT key, value FROM meta")}
        highest_day = int(meta_map.get("highest_day", "0"))
        min_as_of = int(meta_map.get("min_as_of", "0"))
        min_scan_day = int(meta_map.get("min_scan_day", "0"))
        min_known = int(meta_map.get("min_known", "0"))
        next_seq = int(meta_map.get("next_seq", "1"))
        raw_s3b = meta_map.get("s3_baseline_day", "")
        s3_baseline_day = int(raw_s3b) if raw_s3b != "" else None

        wm_days: list[int] = []
        wm_seqs: list[int] = []
        for d, s in cur.execute(
            "SELECT day, first_seq FROM day_watermarks ORDER BY day ASC"
        ):
            wm_days.append(d)
            wm_seqs.append(s)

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
        for dep_id, team_id, crit, w_json, p_json, last_scan_day in cur.execute(
            "SELECT deployment_id, team_id, criticality, windows_json, packages_json, last_scan_day FROM deployments"
        ):
            deployments[dep_id] = {
                "deployment_id": dep_id,
                "team_id": team_id,
                "criticality": crit,
                "windows": json.loads(w_json),
                "packages": _decode_dep_packages(p_json),
                "last_scan_day": last_scan_day,
            }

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
        for (
            adv_id,
            eco,
            pkg,
            r_json,
            sev,
            lik,
            pub_day,
            exp_day,
            amend_day,
            wd_day,
            wd_seq,
        ) in cur.execute(
            "SELECT advisory_id, ecosystem, package, ranges_json, severity, likelihood, "
            "published_day, exploited_day, amended_day, withdrawn_day, withdrawn_seq FROM advisories"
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
                "amended_day": amend_day,
                "withdrawn_day": wd_day,
                "_withdrawn_seq": wd_seq,
            }
            advisories_by_package.setdefault((eco, pkg), []).append(adv_id)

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

        scans_by_dep: dict[str, list[ScanRec]] = {}
        scan_vkeys: dict[int, dict[PkgKey, VerKey]] = {}
        scan_via: dict[int, dict[PkgKey, list[str]]] = {}
        ran_by_dep: dict[str, set[PkgKey]] = {}
        for seq, day, dep_id, p_json in cur.execute(
            "SELECT seq, day, deployment_id, packages_json FROM scans ORDER BY day ASC, seq ASC"
        ):
            pkgs = _decode_dep_packages(p_json)
            scans_by_dep.setdefault(dep_id, []).append((seq, day, pkgs))
            ran_by_dep.setdefault(dep_id, set()).update(pkgs.keys())
            scan_vkeys[seq] = {pk: parse_version(pk[0], v) for pk, v in pkgs.items()}
            scan_via[seq] = self._compute_via_for_pkgs(pkgs, requires_compiled)

        adv_revs: dict[str, list[AdvRev]] = {}
        adv_revs_raw: dict[str, list[tuple[int, int, str | None, int | None, bool]]] = {}
        adv_gone: dict[str, tuple[int, int]] = {}
        for seq, day, adv_id, r_json, sev, is_wd in cur.execute(
            "SELECT seq, day, advisory_id, ranges_json, severity, is_withdrawal "
            "FROM advisory_revisions ORDER BY day ASC, seq ASC"
        ):
            wd = bool(is_wd)
            adv_revs_raw.setdefault(adv_id, []).append((day, seq, r_json, sev, wd))
            if wd:
                adv_gone[adv_id] = (day, seq)
            else:
                eco = advisories[adv_id]["ecosystem"]
                rngs = json.loads(r_json) if r_json is not None else []
                crngs = compile_ranges(eco, rngs)
                adv_revs.setdefault(adv_id, []).append((day, seq, crngs, int(sev)))

        adv_exploits: dict[str, list[AdvExp]] = {}
        for seq, day, adv_id, exp_day in cur.execute(
            "SELECT seq, day, advisory_id, exploited_day FROM advisory_exploits ORDER BY seq ASC"
        ):
            adv_exploits.setdefault(adv_id, []).append((day, seq, exp_day))

        meta_history: dict[str, list[MetaRec]] = {}
        for seq, day, dep_id, crit, w_json in cur.execute(
            "SELECT seq, day, deployment_id, criticality, windows_json "
            "FROM meta_history ORDER BY day ASC, seq ASC"
        ):
            meta_history.setdefault(dep_id, []).append(
                (seq, day, crit, json.loads(w_json))
            )

        acceptances_by_pair: dict[tuple[str, str], list[AccRec]] = {}
        acceptances_list: list[tuple[int, int, str, str, int, int]] = []
        for seq, day, dep_id, adv_id, from_day, until_day in cur.execute(
            "SELECT seq, day, deployment_id, advisory_id, from_day, until_day "
            "FROM acceptances ORDER BY seq ASC"
        ):
            acceptances_by_pair.setdefault((dep_id, adv_id), []).append(
                (seq, day, from_day, until_day)
            )
            acceptances_list.append((seq, day, dep_id, adv_id, from_day, until_day))

        s3_base_meta: dict[str, tuple[list[int], list[tuple[int, list[int]]]]] = {}
        for dep_id, day, crit, w_json in cur.execute(
            "SELECT deployment_id, day, criticality, windows_json "
            "FROM s3_baseline_meta ORDER BY deployment_id, day ASC"
        ):
            entry = s3_base_meta.setdefault(dep_id, ([], []))
            entry[0].append(day)
            entry[1].append((crit, json.loads(w_json)))

        s3_base_scans: dict[
            str, tuple[list[int], list[tuple[int | None, dict[PkgKey, str]]]]
        ] = {}
        for dep_id, day, lsd, p_json in cur.execute(
            "SELECT deployment_id, day, last_scan_day, packages_json "
            "FROM s3_baseline_scans ORDER BY deployment_id, day ASC"
        ):
            entry = s3_base_scans.setdefault(dep_id, ([], []))
            entry[0].append(day)
            entry[1].append((lsd, _decode_dep_packages(p_json)))

        s3_base_exp: dict[str, dict[str, tuple[list[int], list[ExpHistVal]]]] = {}
        for dep_id, adv_id, day, is_open, eco, pkg, ver, opened_day, fix_by in cur.execute(
            "SELECT deployment_id, advisory_id, day, is_open, ecosystem, package, version, opened_day, fix_by "
            "FROM s3_baseline_exposures ORDER BY deployment_id, advisory_id, day ASC"
        ):
            entry = s3_base_exp.setdefault(dep_id, {}).setdefault(adv_id, ([], []))
            entry[0].append(day)
            entry[1].append((bool(is_open), eco, pkg, ver, opened_day, fix_by))

        s3_base_current: dict[str, tuple[int | None, dict[PkgKey, str]]] = {}
        for dep_id, lsd, p_json in cur.execute(
            "SELECT deployment_id, last_scan_day, packages_json FROM s3_baseline_current"
        ):
            pkgs = _decode_dep_packages(p_json)
            s3_base_current[dep_id] = (lsd, pkgs)
            ran_by_dep.setdefault(dep_id, set()).update(pkgs.keys())

        s3_base_open_exp: dict[str, dict[str, dict[str, Any]]] = {}
        for dep_id, adv_id, eco, pkg, ver, opened_day, fix_by in cur.execute(
            "SELECT deployment_id, advisory_id, ecosystem, package, version, opened_day, fix_by "
            "FROM s3_baseline_open_exp"
        ):
            s3_base_open_exp.setdefault(dep_id, {})[adv_id] = {
                "deployment_id": dep_id,
                "advisory_id": adv_id,
                "ecosystem": eco,
                "package": pkg,
                "version": ver,
                "opened_day": opened_day,
                "fix_by": fix_by,
            }

        self.highest_day = highest_day
        self.min_as_of = min_as_of
        self.min_scan_day = min_scan_day
        self.min_known = min_known
        self.next_seq = next_seq
        self.s3_baseline_day = s3_baseline_day
        self.wm_days = wm_days
        self.wm_seqs = wm_seqs
        self.teams = teams
        self.role_tokens = role_tokens
        self.token_to_caller = token_to_caller
        self.historical_tokens = historical_tokens
        self.deployments = deployments
        self.releases = releases
        self.release_days = release_days
        self.release_requires = release_requires
        self.requires_compiled = requires_compiled
        self.yanks = yanks
        self.freezes_by_deployment = freezes_by_deployment
        self.advisories = advisories
        self.advisories_by_package = advisories_by_package
        self.plans = plans
        self.idempotency = idempotency
        self.scans_by_dep = scans_by_dep
        self.scan_vkeys = scan_vkeys
        self.scan_via = scan_via
        self.ran_by_dep = ran_by_dep
        self.adv_pkg_key: dict[str, PkgKey] = {
            aid: (adv["ecosystem"], adv["package"]) for aid, adv in advisories.items()
        }
        self.adv_revs = adv_revs
        self.adv_revs_raw = adv_revs_raw
        self.adv_gone = adv_gone
        self.adv_exploits = adv_exploits
        self.meta_history = meta_history
        self.acceptances_by_pair = acceptances_by_pair
        self.acceptances_list = acceptances_list
        self.s3_base_meta = s3_base_meta
        self.s3_base_scans = s3_base_scans
        self.s3_base_exp = s3_base_exp
        self.s3_base_current = s3_base_current
        self.s3_base_open_exp = s3_base_open_exp

        self.live: dict[str, dict[str, Any]] = {}
        self.exposures_by_deployment: dict[str, dict[str, dict[str, Any]]] = {}
        self.dep_via: dict[str, dict[PkgKey, list[str]]] = {}
        self.dep_max_moment: dict[str, tuple[int, int]] = {}
        self._clear_known_caches()

        # Rebuild current live timeline from the durable event log.
        self._build_live_global()
        self._sync_dep_current_mirrors()

    # --- Watermark & timeline helpers -------------------------------------------------

    def _cutoff_seq(self, known: int) -> int | None:
        """Exclusive upper bound on `seq` for end-of-day `known`, or None if all events count."""
        idx = bisect.bisect_right(self.wm_days, known)
        if idx >= len(self.wm_seqs):
            return None
        return self.wm_seqs[idx]

    def _record_watermark_tx(self, day: int, seq: int) -> bool:
        if day > self.highest_day:
            self._conn.execute(
                "INSERT OR REPLACE INTO day_watermarks (day, first_seq) VALUES (?, ?)",
                (day, seq),
            )
            self._conn.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('highest_day', ?)",
                (str(day),),
            )
            return True
        return False

    def _apply_watermark_mirror(self, day: int, seq: int, advanced: bool) -> None:
        self._live_rows_cache.clear()
        if advanced:
            self.wm_days.append(day)
            self.wm_seqs.append(seq)
            self.highest_day = day

    def _covering_from(
        self,
        adv_id: str,
        day: int,
        seq: int,
        revs_map: dict[str, list[AdvRev]],
        gone_map: dict[str, tuple[int, int]],
    ) -> tuple[CompiledRanges, int] | None:
        g = gone_map.get(adv_id)
        if g is not None and g <= (day, seq):
            return None
        revs = revs_map.get(adv_id)
        if not revs:
            return None
        at = (day, seq)
        found: AdvRev | None = None
        for r in revs:
            if (r[0], r[1]) <= at:
                found = r
            else:
                break
        if found is None:
            return None
        return (found[2], found[3])

    def _severity_on(
        self,
        adv_id: str,
        day: int,
        revs_map: dict[str, list[AdvRev]],
    ) -> int:
        revs = revs_map.get(adv_id)
        if not revs:
            return self.advisories[adv_id]["severity"]
        sev = revs[0][3]
        for r in revs:
            if r[0] <= day:
                sev = r[3]
            else:
                break
        return sev

    def _exploited_day_from(
        self,
        adv_id: str,
        exploits_map: dict[str, list[AdvExp]],
    ) -> int | None:
        elist = exploits_map.get(adv_id)
        if not elist:
            return None
        return elist[-1][2]

    def _accepted_until_from(
        self,
        dep_id: str,
        adv_id: str,
        day: int,
        acc_map: dict[tuple[str, str], list[AccRec]],
    ) -> int | None:
        alist = acc_map.get((dep_id, adv_id))
        if not alist:
            return None
        best: int | None = None
        for _seq, _d, from_d, until_d in alist:
            if from_d <= day <= until_d:
                if best is None or until_d > best:
                    best = until_d
        return best

    def _init_live_from_baseline(
        self,
        dep_id: str,
        *,
        for_cutoff: bool = False,
    ) -> dict[str, Any] | None:
        if self.s3_baseline_day is None:
            return None
        base_cur = self.s3_base_current.get(dep_id)
        if base_cur is None or base_cur[0] is None:
            return None
        _lsd, pkgs = base_cur
        via_map = self._compute_via_for_pkgs(pkgs)
        held: dict[str, dict[str, Any]] = {}
        made: list[dict[str, Any]] = []
        base_open = self.s3_base_open_exp.get(dep_id, {})
        for aid in sorted(base_open.keys()):
            exp = base_open[aid]
            pk = (exp["ecosystem"], exp["package"])
            rec = {
                "advisory_id": aid,
                "key": pk,
                "opened_day": exp["opened_day"],
                "closed": None,
                "changes": [[exp["opened_day"], exp["version"], list(via_map.get(pk, ())) ]],
            }
            held[aid] = rec
            made.append(rec)
        return {
            "running": dict(pkgs),
            "vkeys": {pk: parse_version(pk[0], v) for pk, v in pkgs.items()},
            "via": via_map,
            "held": held,
            "made": made,
        }

    def _apply_moment_to(
        self,
        live_map: dict[str, dict[str, Any]],
        dep_id: str,
        day: int,
        seq: int,
        running: dict[PkgKey, str] | None,
        adv_id: str | None,
        revs_map: dict[str, list[AdvRev]],
        gone_map: dict[str, tuple[int, int]],
    ) -> None:
        live = live_map.get(dep_id)
        if live is None:
            live = {"running": {}, "vkeys": {}, "via": {}, "held": {}, "made": []}
            live_map[dep_id] = live
        if running is not None:
            live["running"] = running
            live_vkeys = self.scan_vkeys.get(seq)
            if live_vkeys is None:
                live_vkeys = {pk: parse_version(pk[0], v) for pk, v in running.items()}
            live["vkeys"] = live_vkeys
            live_via = self.scan_via.get(seq)
            if live_via is None:
                live_via = self._compute_via_for_pkgs(running)
            live["via"] = live_via
            check: set[str] = set()
            for pk in running:
                aids = self.advisories_by_package.get(pk)
                if aids:
                    check.update(aids)
            if live["held"]:
                check.update(live["held"].keys())
        else:
            assert adv_id is not None
            check = {adv_id}
        if not check:
            return
        cur_running = live["running"]
        cur_via = live["via"]
        held = live["held"]
        made = live["made"]
        for changed in sorted(check):
            adv = self.advisories[changed]
            pk = (adv["ecosystem"], adv["package"])
            ver = cur_running.get(pk)
            cov = self._covering_from(changed, day, seq, revs_map, gone_map)
            rec = held.get(changed)
            if (
                ver is None
                or cov is None
                or not version_in_compiled_ranges(parse_version(pk[0], ver), cov[0])
            ):
                if rec is not None:
                    rec["closed"] = day
                    del held[changed]
                continue
            if rec is None:
                rec = {
                    "advisory_id": changed,
                    "key": pk,
                    "opened_day": day,
                    "closed": None,
                    "changes": [],
                }
                held[changed] = rec
                made.append(rec)
            via_list = cur_via.get(pk, [])
            changes = rec["changes"]
            if changes and changes[-1][0] == day:
                changes.pop()
            if not changes or changes[-1][1] != ver or changes[-1][2] != via_list:
                changes.append([day, ver, list(via_list)])

    def _rebuild_dep_live(self, dep_id: str) -> None:
        self.live.pop(dep_id, None)
        dlive, max_m = self._rebuild_dep_fast(dep_id, None, self.adv_revs, self.adv_gone)
        if dlive is not None:
            self.live[dep_id] = dlive
        if max_m is not None:
            self.dep_max_moment[dep_id] = max_m
        else:
            self.dep_max_moment.pop(dep_id, None)
        self._sync_dep_exposure_mirror(dep_id)

    def _sync_dep_exposure_mirror(self, dep_id: str) -> None:
        live = self.live.get(dep_id)
        if live is None:
            self.dep_via[dep_id] = {}
            self.exposures_by_deployment.pop(dep_id, None)
            return
        self.dep_via[dep_id] = dict(live["via"])
        held = live["held"]
        if not held:
            self.exposures_by_deployment.pop(dep_id, None)
            return
        out: dict[str, dict[str, Any]] = {}
        for aid, rec in held.items():
            eco, pkg = rec["key"]
            ver = rec["changes"][-1][1]
            sev = self.advisories[aid]["severity"]
            out[aid] = {
                "deployment_id": dep_id,
                "advisory_id": aid,
                "ecosystem": eco,
                "package": pkg,
                "version": ver,
                "opened_day": rec["opened_day"],
                "fix_by": compute_fix_by(rec["opened_day"], sev),
            }
        self.exposures_by_deployment[dep_id] = out

    def _sync_dep_current_mirrors(self) -> None:
        for dep_id in sorted(self.deployments.keys()):
            self._sync_dep_exposure_mirror(dep_id)

    def _refresh_adv_fix_by_mirror(self, adv_id: str, new_severity: int) -> None:
        for dep_exps in self.exposures_by_deployment.values():
            exp = dep_exps.get(adv_id)
            if exp is not None:
                exp["fix_by"] = compute_fix_by(exp["opened_day"], new_severity)

    def _get_scan_meta(
        self, seq: int, pkgs: dict[PkgKey, str]
    ) -> tuple[dict[PkgKey, VerKey], dict[PkgKey, list[str]]]:
        vkeys = self.scan_vkeys.get(seq)
        if vkeys is None:
            vkeys = {pk: parse_version(pk[0], v) for pk, v in pkgs.items()}
            self.scan_vkeys[seq] = vkeys
        via_map = self.scan_via.get(seq)
        if via_map is None:
            via_map = self._compute_via_for_pkgs(pkgs)
            self.scan_via[seq] = via_map
        return vkeys, via_map

    def _build_live_global(self) -> None:
        state = self._run_global_sweep(None)
        self.live = state["live"]
        self.dep_max_moment = state["dep_max_moment"]

    def _clone_live_for_cp(self, live_map: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        for dep_id, live in live_map.items():
            held_copy: dict[str, dict[str, Any]] = {}
            made_copy: list[dict[str, Any]] = []
            for rec in live["made"]:
                if rec["closed"] is not None:
                    # Closed records are immutable; reuse directly without copying.
                    made_copy.append(rec)
                else:
                    rc = {
                        "advisory_id": rec["advisory_id"],
                        "key": rec["key"],
                        "opened_day": rec["opened_day"],
                        "closed": None,
                        "changes": [list(c) for c in rec["changes"]],
                    }
                    made_copy.append(rc)
                    held_copy[rc["advisory_id"]] = rc
            out[dep_id] = {
                "running": dict(live["running"]),
                "vkeys": dict(live["vkeys"]),
                "via": live["via"],
                "held": held_copy,
                "made": made_copy,
            }
        return out

    def _rebuild_dep_fast(
        self,
        dep_id: str,
        cutoff_seq: int | None,
        revs_map: dict[str, list[AdvRev]],
        gone_map: dict[str, tuple[int, int]],
    ) -> tuple[dict[str, Any] | None, tuple[int, int] | None]:
        """Exact fast single-deployment timeline rebuild using precomputed vkeys/via and O(1) cov_local."""
        base_live = self._init_live_from_baseline(dep_id)
        if cutoff_seq is None:
            scans = self.scans_by_dep.get(dep_id, ())
        else:
            scans = [s for s in self.scans_by_dep.get(dep_id, ()) if s[0] < cutoff_seq]
        if base_live is None and not scans:
            return (None, None)

        ran: set[PkgKey] = set()
        if base_live is not None:
            ran.update(base_live["running"].keys())
        for _s, _d, pkgs in scans:
            ran.update(pkgs.keys())

        min_adv_seq = 1 if self.s3_baseline_day is not None else 0
        adv_pkg_key = self.adv_pkg_key
        cov_local: dict[str, CompiledRanges] = {}
        active_local: dict[PkgKey, set[str]] = {}
        dmoments: list[tuple[int, int, int, str, Any]] = [
            (day, seq, 0, dep_id, pkgs) for seq, day, pkgs in scans
        ]
        for pk in ran:
            aids = self.advisories_by_package.get(pk)
            if not aids:
                continue
            for aid in aids:
                rlist = revs_map.get(aid)
                if rlist:
                    if self.s3_baseline_day is not None:
                        base_r = None
                        for r in rlist:
                            if r[1] == 0:
                                base_r = r
                            else:
                                break
                        if base_r is not None:
                            cov_local[aid] = base_r[2]
                            al = active_local.get(pk)
                            if al is None:
                                active_local[pk] = {aid}
                            else:
                                al.add(aid)
                    for day, seq, crngs, _sev in rlist:
                        if seq >= min_adv_seq:
                            dmoments.append((day, seq, 1, aid, crngs))
                g = gone_map.get(aid)
                if g is not None and g[1] >= min_adv_seq:
                    dmoments.append((g[0], g[1], 2, aid, None))

        dmoments.sort(key=lambda m: (m[0], m[1]))
        live = base_live
        max_m: tuple[int, int] | None = (
            (self.s3_baseline_day, 0)
            if (base_live is not None and self.s3_baseline_day is not None)
            else None
        )
        scan_vkeys_map = self.scan_vkeys
        scan_via_map = self.scan_via
        _vicr = version_in_compiled_ranges

        for day, seq, kind, target_id, payload in dmoments:
            if kind == 1:
                aid = target_id
                crngs = payload
                pk = adv_pkg_key[aid]
                cov_local[aid] = crngs
                al = active_local.get(pk)
                if al is None:
                    active_local[pk] = {aid}
                else:
                    al.add(aid)
                if live is None:
                    continue
                max_m = (day, seq)
                ver = live["running"].get(pk)
                if ver is None:
                    continue
                vk = live["vkeys"][pk]
                held = live["held"]
                rec = held.get(aid)
                if not _vicr(vk, crngs):
                    if rec is not None:
                        rec["closed"] = day
                        del held[aid]
                    continue
                if rec is None:
                    via_list = live["via"].get(pk, [])
                    rec = {
                        "advisory_id": aid,
                        "key": pk,
                        "opened_day": day,
                        "closed": None,
                        "changes": [[day, ver, list(via_list)]],
                    }
                    held[aid] = rec
                    live["made"].append(rec)
            elif kind == 2:
                aid = target_id
                pk = adv_pkg_key[aid]
                cov_local.pop(aid, None)
                al = active_local.get(pk)
                if al is not None:
                    al.discard(aid)
                if live is None:
                    continue
                max_m = (day, seq)
                rec = live["held"].pop(aid, None)
                if rec is not None:
                    rec["closed"] = day
            else:
                new_pkgs: dict[PkgKey, str] = payload
                new_vkeys = scan_vkeys_map.get(seq)
                new_via = scan_via_map.get(seq)
                if new_vkeys is None or new_via is None:
                    new_vkeys, new_via = self._get_scan_meta(seq, new_pkgs)
                max_m = (day, seq)
                if live is None:
                    held = {}
                    made = []
                    for pk, ver in new_pkgs.items():
                        aids = active_local.get(pk)
                        if not aids:
                            continue
                        vk = new_vkeys[pk]
                        via_list = new_via.get(pk, [])
                        for aid in aids:
                            if _vicr(vk, cov_local[aid]):
                                rec = {
                                    "advisory_id": aid,
                                    "key": pk,
                                    "opened_day": day,
                                    "closed": None,
                                    "changes": [[day, ver, list(via_list)]],
                                }
                                held[aid] = rec
                                made.append(rec)
                    live = {
                        "running": new_pkgs,
                        "vkeys": new_vkeys,
                        "via": new_via,
                        "held": held,
                        "made": made,
                    }
                    continue

                old_pkgs = live["running"]
                old_via = live["via"]
                held = live["held"]
                made = live["made"]

                if held:
                    to_close = [aid for aid, rec in held.items() if rec["key"] not in new_pkgs]
                    for aid in to_close:
                        held.pop(aid)["closed"] = day

                for pk, ver in new_pkgs.items():
                    old_ver = old_pkgs.get(pk)
                    if old_ver == ver:
                        continue
                    aids = active_local.get(pk)
                    if not aids:
                        continue
                    vk = new_vkeys[pk]
                    via_list = new_via.get(pk, [])
                    for aid in aids:
                        rec = held.get(aid)
                        if _vicr(vk, cov_local[aid]):
                            if rec is None:
                                rec = {
                                    "advisory_id": aid,
                                    "key": pk,
                                    "opened_day": day,
                                    "closed": None,
                                    "changes": [[day, ver, list(via_list)]],
                                }
                                held[aid] = rec
                                made.append(rec)
                            else:
                                changes = rec["changes"]
                                if changes and changes[-1][0] == day:
                                    changes.pop()
                                if not changes or changes[-1][1] != ver or changes[-1][2] != via_list:
                                    changes.append([day, ver, list(via_list)])
                        elif rec is not None:
                            rec["closed"] = day
                            del held[aid]

                if held:
                    for aid, rec in held.items():
                        pk = rec["key"]
                        ver = new_pkgs.get(pk)
                        if ver is not None and old_pkgs.get(pk) == ver:
                            nv = new_via.get(pk, [])
                            if nv != old_via.get(pk, ()):
                                changes = rec["changes"]
                                if changes and changes[-1][0] == day:
                                    changes.pop()
                                if not changes or changes[-1][1] != ver or changes[-1][2] != nv:
                                    changes.append([day, ver, list(nv)])

                live["running"] = new_pkgs
                live["vkeys"] = new_vkeys
                live["via"] = new_via

        return (live, max_m)

    def _run_global_sweep(
        self,
        cutoff_seq: int | None,
        *,
        base_cp: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Single-pass moment-ordered sweep for all deployments up to `cutoff_seq` (exclusive).

        When `base_cp` is provided (with `base_cp["cp_seq"] <= cutoff_seq`), only events in
        `[cp_seq, cutoff_seq)` are processed; any deployment that receives a scan dated before
        its max moment day in `base_cp` or before the max advisory event day in `base_cp` for
        any package in that scan is rebuilt individually from scratch for exactness.
        """
        revs_map: dict[str, list[AdvRev]] = {}
        gone_map: dict[str, tuple[int, int]] = {}
        exploits_map: dict[str, list[AdvExp]] = {}
        acc_map: dict[tuple[str, str], list[AccRec]] = {}
        meta_map: dict[str, list[MetaRec]] = {}

        if cutoff_seq is None:
            revs_map = self.adv_revs
            gone_map = self.adv_gone
            exploits_map = self.adv_exploits
            acc_map = self.acceptances_by_pair
            meta_map = self.meta_history
        else:
            for adv_id, rlist in self.adv_revs.items():
                filtered = [r for r in rlist if r[1] < cutoff_seq]
                if filtered:
                    revs_map[adv_id] = filtered
            for adv_id, g in self.adv_gone.items():
                if g[1] < cutoff_seq:
                    gone_map[adv_id] = g
            for adv_id, elist in self.adv_exploits.items():
                filtered_e = [e for e in elist if e[1] < cutoff_seq]
                if filtered_e:
                    exploits_map[adv_id] = filtered_e
            for pair, alist in self.acceptances_by_pair.items():
                filtered_a = [a for a in alist if a[0] < cutoff_seq]
                if filtered_a:
                    acc_map[pair] = filtered_a
            for dep_id, mlist in self.meta_history.items():
                filtered_m = [m for m in mlist if m[0] < cutoff_seq]
                if filtered_m:
                    meta_map[dep_id] = filtered_m

        min_adv_seq = 1 if self.s3_baseline_day is not None else 0
        adv_pkg_key = self.adv_pkg_key
        late_deps: set[str] = set()

        if base_cp is not None:
            cp_seq = base_cp["cp_seq"]
            cov_now = dict(base_cp["cov_now"])
            active_by_pkg = {pk: set(s) for pk, s in base_cp["active_by_pkg"].items()}
            deps_running_pkg = {pk: set(s) for pk, s in base_cp["deps_running_pkg"].items()}
            live_map = self._clone_live_for_cp(base_cp["live"])
            dep_max_moment = dict(base_cp["dep_max_moment"])
            cp_adv_max_day: dict[PkgKey, int] = dict(base_cp["cp_adv_max_day"])
        else:
            cp_seq = -1
            cov_now = {}
            active_by_pkg = {}
            deps_running_pkg = {}
            live_map = {}
            dep_max_moment = {}
            cp_adv_max_day = {}
            if self.s3_baseline_day is not None:
                for aid, rlist in revs_map.items():
                    base_r = None
                    for r in rlist:
                        if r[1] == 0:
                            base_r = r
                        else:
                            break
                    if base_r is not None:
                        cov_now[aid] = base_r[2]
                        pk = adv_pkg_key[aid]
                        abp = active_by_pkg.get(pk)
                        if abp is None:
                            active_by_pkg[pk] = {aid}
                        else:
                            abp.add(aid)
                        bday = max(base_r[0], self.s3_baseline_day)
                        if bday > cp_adv_max_day.get(pk, -1):
                            cp_adv_max_day[pk] = bday
                for dep_id in sorted(self.deployments.keys()):
                    base_live = self._init_live_from_baseline(dep_id)
                    if base_live is not None:
                        live_map[dep_id] = base_live
                        dep_max_moment[dep_id] = (self.s3_baseline_day, 0)
                        for pk in base_live["running"]:
                            s = deps_running_pkg.get(pk)
                            if s is None:
                                deps_running_pkg[pk] = {dep_id}
                            else:
                                s.add(dep_id)

        # Build compact flat moment tuples for [cp_seq, cutoff_seq):
        #   kind=0 scan:     (day, seq, 0, dep_id, pkgs)
        #   kind=1 adv_rev:  (day, seq, 1, adv_id, crngs)
        #   kind=2 withdraw: (day, seq, 2, adv_id, None)
        moments: list[tuple[int, int, int, str, Any]] = []
        if cutoff_seq is None:
            for dep_id, slist in self.scans_by_dep.items():
                for seq, day, pkgs in slist:
                    if seq >= cp_seq:
                        moments.append((day, seq, 0, dep_id, pkgs))
            for aid, rlist in revs_map.items():
                for day, seq, crngs, _sev in rlist:
                    if seq >= min_adv_seq and seq >= cp_seq:
                        moments.append((day, seq, 1, aid, crngs))
            for aid, (day, seq) in gone_map.items():
                if seq >= min_adv_seq and seq >= cp_seq:
                    moments.append((day, seq, 2, aid, None))
        else:
            for dep_id, slist in self.scans_by_dep.items():
                prev_m_day = dep_max_moment[dep_id][0] if dep_id in dep_max_moment else -1
                for seq, day, pkgs in slist:
                    if cp_seq <= seq < cutoff_seq:
                        if base_cp is not None and (
                            day < prev_m_day
                            or any(day < cp_adv_max_day.get(pk, -1) for pk in pkgs)
                        ):
                            late_deps.add(dep_id)
                            break
                        else:
                            moments.append((day, seq, 0, dep_id, pkgs))
            for aid, rlist in revs_map.items():
                for day, seq, crngs, _sev in rlist:
                    if seq >= min_adv_seq and cp_seq <= seq < cutoff_seq:
                        moments.append((day, seq, 1, aid, crngs))
            for aid, (day, seq) in gone_map.items():
                if seq >= min_adv_seq and cp_seq <= seq < cutoff_seq:
                    moments.append((day, seq, 2, aid, None))

        if late_deps:
            moments = [m for m in moments if not (m[2] == 0 and m[3] in late_deps)]
            for dep_id in late_deps:
                old_live = live_map.pop(dep_id, None)
                if old_live is not None:
                    for pk in old_live["running"]:
                        ds = deps_running_pkg.get(pk)
                        if ds is not None:
                            ds.discard(dep_id)
                dep_max_moment.pop(dep_id, None)

        moments.sort(key=lambda m: (m[0], m[1]))
        scan_vkeys_map = self.scan_vkeys
        scan_via_map = self.scan_via
        _vicr = version_in_compiled_ranges

        for day, seq, kind, target_id, payload in moments:
            if kind == 1:
                aid = target_id
                crngs = payload
                pk = adv_pkg_key[aid]
                cov_now[aid] = crngs
                abp = active_by_pkg.get(pk)
                if abp is None:
                    active_by_pkg[pk] = {aid}
                else:
                    abp.add(aid)
                if day > cp_adv_max_day.get(pk, -1):
                    cp_adv_max_day[pk] = day
                dep_set = deps_running_pkg.get(pk)
                if not dep_set:
                    continue
                for dep_id in dep_set:
                    live = live_map[dep_id]
                    dep_max_moment[dep_id] = (day, seq)
                    ver = live["running"][pk]
                    vkey = live["vkeys"][pk]
                    held = live["held"]
                    rec = held.get(aid)
                    if not _vicr(vkey, crngs):
                        if rec is not None:
                            rec["closed"] = day
                            del held[aid]
                        continue
                    if rec is None:
                        via_list = live["via"].get(pk, [])
                        rec = {
                            "advisory_id": aid,
                            "key": pk,
                            "opened_day": day,
                            "closed": None,
                            "changes": [[day, ver, list(via_list)]],
                        }
                        held[aid] = rec
                        live["made"].append(rec)
            elif kind == 2:
                aid = target_id
                pk = adv_pkg_key[aid]
                cov_now.pop(aid, None)
                abp = active_by_pkg.get(pk)
                if abp is not None:
                    abp.discard(aid)
                if day > cp_adv_max_day.get(pk, -1):
                    cp_adv_max_day[pk] = day
                dep_set = deps_running_pkg.get(pk)
                if not dep_set:
                    continue
                for dep_id in dep_set:
                    live = live_map[dep_id]
                    dep_max_moment[dep_id] = (day, seq)
                    rec = live["held"].pop(aid, None)
                    if rec is not None:
                        rec["closed"] = day
            else:
                dep_id = target_id
                new_pkgs: dict[PkgKey, str] = payload
                new_vkeys = scan_vkeys_map.get(seq)
                new_via = scan_via_map.get(seq)
                if new_vkeys is None or new_via is None:
                    new_vkeys, new_via = self._get_scan_meta(seq, new_pkgs)
                dep_max_moment[dep_id] = (day, seq)
                live = live_map.get(dep_id)
                if live is None:
                    held = {}
                    made = []
                    for pk, ver in new_pkgs.items():
                        ds = deps_running_pkg.get(pk)
                        if ds is None:
                            deps_running_pkg[pk] = {dep_id}
                        else:
                            ds.add(dep_id)
                        aids = active_by_pkg.get(pk)
                        if not aids:
                            continue
                        vk = new_vkeys[pk]
                        via_list = new_via.get(pk, [])
                        for aid in aids:
                            if _vicr(vk, cov_now[aid]):
                                rec = {
                                    "advisory_id": aid,
                                    "key": pk,
                                    "opened_day": day,
                                    "closed": None,
                                    "changes": [[day, ver, list(via_list)]],
                                }
                                held[aid] = rec
                                made.append(rec)
                    live_map[dep_id] = {
                        "running": new_pkgs,
                        "vkeys": new_vkeys,
                        "via": new_via,
                        "held": held,
                        "made": made,
                    }
                    continue

                old_pkgs = live["running"]
                old_via = live["via"]
                held = live["held"]
                made = live["made"]

                removed_pks: set[PkgKey] | None = None
                for pk in old_pkgs:
                    if pk not in new_pkgs:
                        deps_running_pkg[pk].discard(dep_id)
                        if removed_pks is None:
                            removed_pks = {pk}
                        else:
                            removed_pks.add(pk)
                if removed_pks and held:
                    to_close = [aid for aid, rec in held.items() if rec["key"] in removed_pks]
                    for aid in to_close:
                        held.pop(aid)["closed"] = day

                for pk, ver in new_pkgs.items():
                    old_ver = old_pkgs.get(pk)
                    if old_ver is None:
                        ds = deps_running_pkg.get(pk)
                        if ds is None:
                            deps_running_pkg[pk] = {dep_id}
                        else:
                            ds.add(dep_id)
                    elif old_ver == ver:
                        continue
                    aids = active_by_pkg.get(pk)
                    if not aids:
                        continue
                    vk = new_vkeys[pk]
                    via_list = new_via.get(pk, [])
                    for aid in aids:
                        rec = held.get(aid)
                        if _vicr(vk, cov_now[aid]):
                            if rec is None:
                                rec = {
                                    "advisory_id": aid,
                                    "key": pk,
                                    "opened_day": day,
                                    "closed": None,
                                    "changes": [[day, ver, list(via_list)]],
                                }
                                held[aid] = rec
                                made.append(rec)
                            else:
                                changes = rec["changes"]
                                if changes and changes[-1][0] == day:
                                    changes.pop()
                                if not changes or changes[-1][1] != ver or changes[-1][2] != via_list:
                                    changes.append([day, ver, list(via_list)])
                        elif rec is not None:
                            rec["closed"] = day
                            del held[aid]

                if held:
                    for aid, rec in held.items():
                        pk = rec["key"]
                        ver = new_pkgs.get(pk)
                        if ver is not None and old_pkgs.get(pk) == ver:
                            nv = new_via.get(pk, [])
                            if nv != old_via.get(pk, ()):
                                changes = rec["changes"]
                                if changes and changes[-1][0] == day:
                                    changes.pop()
                                if not changes or changes[-1][1] != ver or changes[-1][2] != nv:
                                    changes.append([day, ver, list(nv)])

                live["running"] = new_pkgs
                live["vkeys"] = new_vkeys
                live["via"] = new_via

        # Rebuild any deployments that had a late scan in [cp_seq, cutoff_seq).
        if late_deps:
            assert cutoff_seq is not None
            for dep_id in late_deps:
                dlive, max_m = self._rebuild_dep_fast(dep_id, cutoff_seq, revs_map, gone_map)
                if max_m is not None:
                    dep_max_moment[dep_id] = max_m
                if dlive is not None:
                    live_map[dep_id] = dlive
                    for pk in dlive["running"]:
                        ds = deps_running_pkg.get(pk)
                        if ds is None:
                            deps_running_pkg[pk] = {dep_id}
                        else:
                            ds.add(dep_id)

        return {
            "cp_seq": cutoff_seq,
            "live": live_map,
            "cov_now": cov_now,
            "active_by_pkg": active_by_pkg,
            "deps_running_pkg": deps_running_pkg,
            "revs": revs_map,
            "gone": gone_map,
            "exploits": exploits_map,
            "acceptances": acc_map,
            "meta": meta_map,
            "dep_max_moment": dep_max_moment,
            "cp_adv_max_day": cp_adv_max_day,
        }

    def _build_state_at_cutoff(self, cutoff_seq: int) -> dict[str, Any]:
        cached = self._known_state_cache.get(cutoff_seq)
        if cached is not None:
            self._known_state_cache.move_to_end(cutoff_seq)
            return cached
        # Find nearest earlier checkpoint so sequential/nearby `known` queries are incremental.
        base_cp: dict[str, Any] | None = None
        if self._cp_seqs:
            idx = bisect.bisect_right(self._cp_seqs, cutoff_seq) - 1
            if idx >= 0:
                base_cp = self._checkpoints[self._cp_seqs[idx]]
        state = self._run_global_sweep(cutoff_seq, base_cp=base_cp)
        # Save as reusable checkpoint (bounded to 48 entries; evict oldest non-zero periodically).
        if cutoff_seq not in self._checkpoints:
            ins = bisect.bisect_left(self._cp_seqs, cutoff_seq)
            self._cp_seqs.insert(ins, cutoff_seq)
            self._checkpoints[cutoff_seq] = state
            if len(self._cp_seqs) > 48:
                drop_seq = self._cp_seqs.pop(len(self._cp_seqs) // 2)
                self._checkpoints.pop(drop_seq, None)
        self._known_state_cache[cutoff_seq] = state
        if len(self._known_state_cache) > 8:
            self._known_state_cache.popitem(last=False)
        return state

    def _get_crit_at_from(
        self,
        dep_id: str,
        day: int,
        meta_map: dict[str, list[MetaRec]],
    ) -> tuple[int, list[int]]:
        if self.s3_baseline_day is not None and day < self.s3_baseline_day:
            entry = self.s3_base_meta.get(dep_id)
            if entry:
                return _get_s3_hist_at(entry, day, None, fallback_first=True)
        mlist = meta_map.get(dep_id)
        if mlist:
            best: MetaRec | None = None
            for m in mlist:
                if m[1] <= day:
                    best = m
                else:
                    break
            if best is not None:
                return (best[2], list(best[3]))
            return (mlist[0][2], list(mlist[0][3]))
        if self.s3_baseline_day is not None:
            entry = self.s3_base_meta.get(dep_id)
            if entry:
                return _get_s3_hist_at(entry, day, None, fallback_first=True)
        d = self.deployments[dep_id]
        return (d["criticality"], list(d["windows"]))

    def _compute_rows_at(
        self,
        day: int,
        live_map: dict[str, dict[str, Any]],
        revs_map: dict[str, list[AdvRev]],
        exploits_map: dict[str, list[AdvExp]],
        acc_map: dict[tuple[str, str], list[AccRec]],
        meta_map: dict[str, list[MetaRec]],
    ) -> tuple[list[dict[str, Any]], dict[str, int]]:
        rows: list[dict[str, Any]] = []
        open_count = 0
        overdue_count = 0
        exploited_count = 0
        risk = 0

        use_s3_base = self.s3_baseline_day is not None and day < self.s3_baseline_day
        for dep_id in sorted(self.deployments.keys()):
            crit, _windows = self._get_crit_at_from(dep_id, day, meta_map)
            if use_s3_base:
                dep_eh = self.s3_base_exp.get(dep_id)
                if not dep_eh:
                    continue
                via_map: dict[PkgKey, list[str]] | None = None
                for aid in sorted(dep_eh.keys()):
                    val = _get_s3_hist_at(dep_eh[aid], day, None)
                    if val is None or not val[0]:
                        continue
                    _is_open, eco, pkg, ver, opened_day, _old_due = val
                    if via_map is None:
                        _lsd, pkgs_at = _get_s3_hist_at(
                            self.s3_base_scans.get(dep_id), day, (None, {})
                        )
                        via_map = self._compute_via_for_pkgs(pkgs_at)
                    sev = self._severity_on(aid, day, revs_map)
                    due = compute_fix_by(opened_day, sev)
                    exp_day = self._exploited_day_from(aid, exploits_map)
                    is_exp = exp_day is not None and exp_day <= day
                    until = self._accepted_until_from(dep_id, aid, day, acc_map)
                    rec = _format_exposure_record(
                        dep_id,
                        aid,
                        eco,
                        pkg,
                        ver,
                        opened_day,
                        due,
                        via_map.get((eco, pkg), ()),
                        is_exp,
                        until,
                        day,
                    )
                    rows.append(rec)
                    open_count += 1
                    if rec["overdue"]:
                        overdue_count += 1
                    if is_exp:
                        exploited_count += 1
                    if until is None:
                        risk += exposure_weight(crit, sev, exp_day, day, due)
                continue

            live = live_map.get(dep_id)
            if live is None:
                continue
            dep_rows: list[dict[str, Any]] = []
            for record in live["made"]:
                opened_day = record["opened_day"]
                closed = record["closed"]
                if opened_day <= day and (closed is None or closed > day):
                    ver = ""
                    via_list: list[str] = []
                    for c in record["changes"]:
                        if c[0] <= day:
                            ver = c[1]
                            via_list = c[2]
                        else:
                            break
                    aid = record["advisory_id"]
                    eco, pkg = record["key"]
                    sev = self._severity_on(aid, day, revs_map)
                    due = compute_fix_by(opened_day, sev)
                    exp_day = self._exploited_day_from(aid, exploits_map)
                    is_exp = exp_day is not None and exp_day <= day
                    until = self._accepted_until_from(dep_id, aid, day, acc_map)
                    rec = _format_exposure_record(
                        dep_id,
                        aid,
                        eco,
                        pkg,
                        ver,
                        opened_day,
                        due,
                        via_list,
                        is_exp,
                        until,
                        day,
                    )
                    dep_rows.append(rec)
                    open_count += 1
                    if rec["overdue"]:
                        overdue_count += 1
                    if is_exp:
                        exploited_count += 1
                    if until is None:
                        risk += exposure_weight(crit, sev, exp_day, day, due)
            if dep_rows:
                dep_rows.sort(key=lambda r: r["advisory_id"])
                rows.extend(dep_rows)

        summary = {
            "day": day,
            "open_exposures": open_count,
            "overdue": overdue_count,
            "exploited_open": exploited_count,
            "risk": risk,
        }
        return rows, summary

    def _get_snapshot(
        self, as_of: int | None, known: int | None
    ) -> tuple[list[dict[str, Any]], dict[str, int]]:
        if as_of is None:
            d = self.highest_day
            cached_live = self._live_rows_cache.get(d)
            if cached_live is not None:
                self._live_rows_cache.move_to_end(d)
                return cached_live
            res = self._compute_rows_at(
                d,
                self.live,
                self.adv_revs,
                self.adv_exploits,
                self.acceptances_by_pair,
                self.meta_history,
            )
            self._live_rows_cache[d] = res
            if len(self._live_rows_cache) > 8:
                self._live_rows_cache.popitem(last=False)
            return res
        if known is None:
            cached_live = self._live_rows_cache.get(as_of)
            if cached_live is not None:
                self._live_rows_cache.move_to_end(as_of)
                return cached_live
            res = self._compute_rows_at(
                as_of,
                self.live,
                self.adv_revs,
                self.adv_exploits,
                self.acceptances_by_pair,
                self.meta_history,
            )
            self._live_rows_cache[as_of] = res
            if len(self._live_rows_cache) > 8:
                self._live_rows_cache.popitem(last=False)
            return res
        cutoff = self._cutoff_seq(known)
        if cutoff is None:
            cached_live = self._live_rows_cache.get(as_of)
            if cached_live is not None:
                self._live_rows_cache.move_to_end(as_of)
                return cached_live
            res = self._compute_rows_at(
                as_of,
                self.live,
                self.adv_revs,
                self.adv_exploits,
                self.acceptances_by_pair,
                self.meta_history,
            )
            self._live_rows_cache[as_of] = res
            if len(self._live_rows_cache) > 8:
                self._live_rows_cache.popitem(last=False)
            return res
        ck = (cutoff, as_of)
        cached_rows = self._known_rows_cache.get(ck)
        if cached_rows is not None:
            self._known_rows_cache.move_to_end(ck)
            return cached_rows
        state = self._build_state_at_cutoff(cutoff)
        res = self._compute_rows_at(
            as_of,
            state["live"],
            state["revs"],
            state["exploits"],
            state["acceptances"],
            state["meta"],
        )
        self._known_rows_cache[ck] = res
        if len(self._known_rows_cache) > 32:
            self._known_rows_cache.popitem(last=False)
        return res

    # --- Validation helpers -----------------------------------------------------------

    def _validate_as_of_locked(self, as_of: int) -> None:
        if as_of < self.min_as_of or as_of > self.highest_day:
            raise ValidationError(
                f"as_of must be between {self.min_as_of} and {self.highest_day}"
            )

    def _validate_known_locked(self, as_of: int, known: int) -> None:
        floor = max(as_of, self.min_known)
        if known < floor or known > self.highest_day:
            raise ValidationError(
                f"known must be between {floor} and {self.highest_day}"
            )

    def validate_as_of(self, as_of: int) -> None:
        with self._lock:
            self._validate_as_of_locked(as_of)

    def validate_known(self, as_of: int, known: int) -> None:
        with self._lock:
            self._validate_known_locked(as_of, known)

    # --- Idempotency helpers ----------------------------------------------------------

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

    def advisory_ecosystem(self, advisory_id: str) -> str | None:
        with self._lock:
            adv = self.advisories.get(advisory_id)
            return adv["ecosystem"] if adv is not None else None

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
                    [
                        ("highest_day", "0"),
                        ("min_as_of", "0"),
                        ("min_scan_day", "0"),
                        ("min_known", "0"),
                        ("next_seq", "1"),
                        ("s3_baseline_day", ""),
                    ],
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
                    "INSERT INTO meta_history "
                    "(seq, day, deployment_id, criticality, windows_json) "
                    "VALUES (0, 0, ?, ?, ?)",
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

            advisories_out = []
            for aid in sorted(self.advisories.keys()):
                adv = _format_advisory(self.advisories[aid])
                adv["withdrawn_seq"] = self.advisories[aid]["_withdrawn_seq"]
                advisories_out.append(adv)

            scans_out = []
            for dep_id in sorted(self.scans_by_dep.keys()):
                for seq, day, pkgs in self.scans_by_dep[dep_id]:
                    scans_out.append(
                        {
                            "seq": seq,
                            "day": day,
                            "deployment_id": dep_id,
                            "packages": [
                                {"ecosystem": eco, "package": pkg, "version": pkgs[(eco, pkg)]}
                                for (eco, pkg) in sorted(pkgs.keys())
                            ],
                        }
                    )
            scans_out.sort(key=lambda s: s["seq"])

            adv_revs_out = []
            for adv_id in sorted(self.adv_revs_raw.keys()):
                for day, seq, r_json, sev, wd in self.adv_revs_raw[adv_id]:
                    adv_revs_out.append(
                        {
                            "seq": seq,
                            "day": day,
                            "advisory_id": adv_id,
                            "ranges": json.loads(r_json) if r_json is not None else None,
                            "severity": sev,
                            "is_withdrawal": wd,
                        }
                    )
            adv_revs_out.sort(key=lambda r: (r["seq"], r["advisory_id"], r["day"]))

            adv_exp_out = []
            for adv_id in sorted(self.adv_exploits.keys()):
                for day, seq, exp_day in self.adv_exploits[adv_id]:
                    adv_exp_out.append(
                        {
                            "seq": seq,
                            "day": day,
                            "advisory_id": adv_id,
                            "exploited_day": exp_day,
                        }
                    )
            adv_exp_out.sort(key=lambda e: (e["seq"], e["advisory_id"], e["day"]))

            meta_hist_out = []
            for dep_id in sorted(self.meta_history.keys()):
                for seq, day, crit, windows in self.meta_history[dep_id]:
                    meta_hist_out.append(
                        {
                            "seq": seq,
                            "day": day,
                            "deployment_id": dep_id,
                            "criticality": crit,
                            "windows": list(windows),
                        }
                    )
            meta_hist_out.sort(key=lambda m: (m["seq"], m["deployment_id"], m["day"]))

            acc_out = [
                {
                    "seq": seq,
                    "day": day,
                    "deployment_id": dep_id,
                    "advisory_id": adv_id,
                    "from": from_day,
                    "until": until_day,
                }
                for seq, day, dep_id, adv_id, from_day, until_day in self.acceptances_list
            ]

            s3_baseline_obj: dict[str, Any] | None = None
            if self.s3_baseline_day is not None:
                bm = []
                for dep_id in sorted(self.s3_base_meta.keys()):
                    days, vals = self.s3_base_meta[dep_id]
                    for day, (crit, windows) in zip(days, vals):
                        bm.append(
                            {
                                "deployment_id": dep_id,
                                "day": day,
                                "criticality": crit,
                                "windows": list(windows),
                            }
                        )
                bs = []
                for dep_id in sorted(self.s3_base_scans.keys()):
                    days, vals = self.s3_base_scans[dep_id]
                    for day, (lsd, pkgs) in zip(days, vals):
                        bs.append(
                            {
                                "deployment_id": dep_id,
                                "day": day,
                                "last_scan_day": lsd,
                                "packages": [
                                    {"ecosystem": e, "package": p, "version": pkgs[(e, p)]}
                                    for (e, p) in sorted(pkgs.keys())
                                ],
                            }
                        )
                be = []
                for dep_id in sorted(self.s3_base_exp.keys()):
                    dep_map = self.s3_base_exp[dep_id]
                    for adv_id in sorted(dep_map.keys()):
                        days, vals = dep_map[adv_id]
                        for day, (is_open, eco, pkg, ver, opened, due) in zip(days, vals):
                            be.append(
                                {
                                    "deployment_id": dep_id,
                                    "advisory_id": adv_id,
                                    "day": day,
                                    "is_open": is_open,
                                    "ecosystem": eco,
                                    "package": pkg,
                                    "version": ver,
                                    "opened_day": opened,
                                    "fix_by": due,
                                }
                            )
                bc = []
                for dep_id in sorted(self.s3_base_current.keys()):
                    lsd, pkgs = self.s3_base_current[dep_id]
                    bc.append(
                        {
                            "deployment_id": dep_id,
                            "last_scan_day": lsd,
                            "packages": [
                                {"ecosystem": e, "package": p, "version": pkgs[(e, p)]}
                                for (e, p) in sorted(pkgs.keys())
                            ],
                        }
                    )
                bo = []
                for dep_id in sorted(self.s3_base_open_exp.keys()):
                    for adv_id in sorted(self.s3_base_open_exp[dep_id].keys()):
                        bo.append(dict(self.s3_base_open_exp[dep_id][adv_id]))
                s3_baseline_obj = {
                    "day": self.s3_baseline_day,
                    "meta_history": bm,
                    "scan_history": bs,
                    "exposure_history": be,
                    "current_scans": bc,
                    "open_exposures": bo,
                }

            payload = {
                "highest_day": self.highest_day,
                "min_as_of": self.min_as_of,
                "min_scan_day": self.min_scan_day,
                "min_known": self.min_known,
                "next_seq": self.next_seq,
                "day_watermarks": [
                    {"day": d, "first_seq": s}
                    for d, s in zip(self.wm_days, self.wm_seqs)
                ],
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
                "advisories": advisories_out,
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
                "scans": scans_out,
                "advisory_revisions": adv_revs_out,
                "advisory_exploits": adv_exp_out,
                "meta_history": meta_hist_out,
                "acceptances": acc_out,
                "s3_baseline": s3_baseline_obj,
            }
            checksum = hashlib.sha256(
                canonical_json(payload).encode("utf-8")
            ).hexdigest()
            doc = {
                "format": EXPORT_FORMAT_S4,
                "version": EXPORT_VERSION_S4,
                "payload": payload,
                "checksum": checksum,
            }
            return canonical_json(doc)

    # --- Import helpers ---------------------------------------------------------------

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
        min_scan_day: int,
        min_known: int,
        next_seq: int,
        s3_baseline_day: int | None,
        watermarks: list[tuple[int, int]],
        role_tokens: dict[str, str],
        teams_list: list[tuple[str, str]],
        hist_tokens: set[str],
        releases_list: list[tuple[str, str, str, str, int, str]],
        yanks_list: list[tuple[str, str, str, str, int]],
        freezes_list: list[tuple[str, int, int, int]],
        deps_list: list[tuple[str, str, int, list[int], dict[PkgKey, str], int | None]],
        advs_list: list[tuple[str, str, str, str, int, int, int, int | None, int | None, int | None, int | None]],
        plans_list: list[tuple[int, int, list[dict[str, str]]]],
        idem_list: list[tuple[str, str, str, str, int, str]],
        scans_list: list[tuple[int, int, str, str]],
        adv_revs_list: list[tuple[int, int, str, str | None, int | None, int]],
        adv_exp_list: list[tuple[int, int, str, int]],
        meta_hist_list: list[tuple[int, int, str, int, str]],
        acc_list: list[tuple[int, int, str, str, int, int]],
        s3_meta_list: list[tuple[str, int, int, str]],
        s3_scan_list: list[tuple[str, int, int | None, str]],
        s3_exp_list: list[tuple[str, str, int, int, str, str, str, int, int]],
        s3_cur_list: list[tuple[str, int | None, str]],
        s3_open_list: list[tuple[str, str, str, str, str, int, int]],
    ) -> None:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._clear_all_tables()
                self._conn.executemany(
                    "INSERT INTO meta (key, value) VALUES (?, ?)",
                    [
                        ("highest_day", str(highest_day)),
                        ("min_as_of", str(min_as_of)),
                        ("min_scan_day", str(min_scan_day)),
                        ("min_known", str(min_known)),
                        ("next_seq", str(next_seq)),
                        (
                            "s3_baseline_day",
                            "" if s3_baseline_day is None else str(s3_baseline_day),
                        ),
                    ],
                )
                if watermarks:
                    self._conn.executemany(
                        "INSERT INTO day_watermarks (day, first_seq) VALUES (?, ?)",
                        watermarks,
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
                if advs_list:
                    self._conn.executemany(
                        "INSERT INTO advisories "
                        "(advisory_id, ecosystem, package, ranges_json, severity, likelihood, "
                        "published_day, exploited_day, amended_day, withdrawn_day, withdrawn_seq) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        advs_list,
                    )
                if plans_list:
                    self._conn.executemany(
                        "INSERT INTO plans (day, slots, upgrades_json) VALUES (?, ?, ?)",
                        [(d, s, canonical_json(u)) for d, s, u in plans_list],
                    )
                if idem_list:
                    self._conn.executemany(
                        "INSERT INTO idempotency "
                        "(caller_id, key, path, body_hash, status, response_json) "
                        "VALUES (?, ?, ?, ?, ?, ?)",
                        idem_list,
                    )
                if scans_list:
                    self._conn.executemany(
                        "INSERT INTO scans (seq, day, deployment_id, packages_json) "
                        "VALUES (?, ?, ?, ?)",
                        scans_list,
                    )
                if adv_revs_list:
                    self._conn.executemany(
                        "INSERT INTO advisory_revisions "
                        "(seq, day, advisory_id, ranges_json, severity, is_withdrawal) "
                        "VALUES (?, ?, ?, ?, ?, ?)",
                        adv_revs_list,
                    )
                if adv_exp_list:
                    self._conn.executemany(
                        "INSERT INTO advisory_exploits "
                        "(seq, day, advisory_id, exploited_day) VALUES (?, ?, ?, ?)",
                        adv_exp_list,
                    )
                if meta_hist_list:
                    self._conn.executemany(
                        "INSERT INTO meta_history "
                        "(seq, day, deployment_id, criticality, windows_json) "
                        "VALUES (?, ?, ?, ?, ?)",
                        meta_hist_list,
                    )
                if acc_list:
                    self._conn.executemany(
                        "INSERT INTO acceptances "
                        "(seq, day, deployment_id, advisory_id, from_day, until_day) "
                        "VALUES (?, ?, ?, ?, ?, ?)",
                        acc_list,
                    )
                if s3_meta_list:
                    self._conn.executemany(
                        "INSERT INTO s3_baseline_meta "
                        "(deployment_id, day, criticality, windows_json) "
                        "VALUES (?, ?, ?, ?)",
                        s3_meta_list,
                    )
                if s3_scan_list:
                    self._conn.executemany(
                        "INSERT INTO s3_baseline_scans "
                        "(deployment_id, day, last_scan_day, packages_json) "
                        "VALUES (?, ?, ?, ?)",
                        s3_scan_list,
                    )
                if s3_exp_list:
                    self._conn.executemany(
                        "INSERT INTO s3_baseline_exposures "
                        "(deployment_id, advisory_id, day, is_open, ecosystem, package, version, opened_day, fix_by) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        s3_exp_list,
                    )
                if s3_cur_list:
                    self._conn.executemany(
                        "INSERT INTO s3_baseline_current "
                        "(deployment_id, last_scan_day, packages_json) "
                        "VALUES (?, ?, ?)",
                        s3_cur_list,
                    )
                if s3_open_list:
                    self._conn.executemany(
                        "INSERT INTO s3_baseline_open_exp "
                        "(deployment_id, advisory_id, ecosystem, package, version, opened_day, fix_by) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?)",
                        s3_open_list,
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
        advs_list = []
        adv_revs_list = []
        adv_exp_list = []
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
            rjson = canonical_json(ranges)
            advs_list.append((aid, "plain", pkg, rjson, sev, lik, pub_day, exp_day, None, None, None))
            adv_revs_list.append((0, pub_day, aid, rjson, sev, 0))
            if exp_day is not None:
                adv_exp_list.append((0, exp_day, aid, exp_day))

        if not isinstance(p["exposures"], list):
            raise ValidationError("exposures must be a list")
        s3_open_list = []
        s3_exp_list = []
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
            s3_open_list.append((did, aid, "plain", pkg, ver, opened, due))
            s3_exp_list.append((did, aid, highest_day, 1, "plain", pkg, ver, opened, due))

        expected_exp_count = 0
        for adv_pkg, adv_ranges, _adv_sev in adv_map.values():
            for vkey in deps_by_pkg.get(("plain", adv_pkg), ()):
                if version_in_ranges(vkey, "plain", adv_ranges):
                    expected_exp_count += 1
        if len(exp_keys) != expected_exp_count:
            raise ValidationError("exposures set is incomplete")

        if not isinstance(p["plans"], list):
            raise ValidationError("plans must be a list")
        plans_list = []
        plan_days: set[int] = set()
        for idx, item in enumerate(p["plans"]):
            pl = require_exact_keys(item, {"day", "slots", "upgrades"}, f"plans[{idx}]")
            day = require_int_range(pl["day"], "plan.day", 0, highest_day)
            slots = require_int_range(pl["slots"], "plan.slots", 0, 1000)
            upgrades = pl["upgrades"]
            if not isinstance(upgrades, list) or len(upgrades) > slots:
                raise ValidationError("invalid plan upgrades")
            val_upgrades = []
            seen_dp: set[tuple[str, str]] = set()
            for u in upgrades:
                uo = require_exact_keys(u, {"deployment_id", "package", "version"}, "upgrade")
                u_did = require_id(uo["deployment_id"], "upgrade.deployment_id")
                u_pkg = require_package(uo["package"], "upgrade.package")
                u_ver = require_version(uo["version"], "plain", "upgrade.version")
                if u_did not in dep_map or ("plain", u_pkg, parse_version("plain", u_ver)) not in release_set:
                    raise ValidationError("plan upgrade references unknown deployment or release")
                if (u_did, u_pkg) in seen_dp:
                    raise ValidationError("duplicate upgrade for deployment/package")
                seen_dp.add((u_did, u_pkg))
                val_upgrades.append(
                    {"deployment_id": u_did, "ecosystem": "plain", "package": u_pkg, "version": u_ver}
                )
            if day in plan_days:
                raise ValidationError("duplicate plan day")
            plan_days.add(day)
            plans_list.append((day, slots, val_upgrades))

        idem_list = self._validate_idempotency_section(p["idempotency"])
        s3_meta_list = [
            (did, highest_day, crit, canonical_json(w))
            for did, _tid, crit, w, _pkgs, _lsd in deps_list
        ]
        s3_scan_list = [
            (did, highest_day, lsd, _encode_dep_packages(pkgs))
            for did, _tid, _crit, _w, pkgs, lsd in deps_list
        ]
        s3_cur_list = [
            (did, lsd, _encode_dep_packages(pkgs))
            for did, _tid, _crit, _w, pkgs, lsd in deps_list
        ]
        meta_hist_list = [
            (0, highest_day, did, crit, canonical_json(w))
            for did, _tid, crit, w, _pkgs, _lsd in deps_list
        ]

        self._apply_imported_state(
            highest_day=highest_day,
            min_as_of=highest_day,
            min_scan_day=highest_day,
            min_known=highest_day,
            next_seq=1,
            s3_baseline_day=highest_day,
            watermarks=[],
            role_tokens=role_tokens,
            teams_list=teams_list,
            hist_tokens=hist_tokens,
            releases_list=releases_list,
            yanks_list=[],
            freezes_list=[],
            deps_list=deps_list,
            advs_list=advs_list,
            plans_list=plans_list,
            idem_list=idem_list,
            scans_list=[],
            adv_revs_list=adv_revs_list,
            adv_exp_list=adv_exp_list,
            meta_hist_list=meta_hist_list,
            acc_list=[],
            s3_meta_list=s3_meta_list,
            s3_scan_list=s3_scan_list,
            s3_exp_list=s3_exp_list,
            s3_cur_list=s3_cur_list,
            s3_open_list=s3_open_list,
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
        releases_list = []
        release_map: dict[tuple[str, str, VerKey], str] = {}
        for idx, item in enumerate(p["releases"]):
            r = require_exact_keys(item, {"ecosystem", "package", "version", "day"}, f"releases[{idx}]")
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
        yanks_list = []
        yank_set: set[tuple[str, str, VerKey]] = set()
        for idx, item in enumerate(p["yanks"]):
            y = require_exact_keys(item, {"ecosystem", "package", "version", "day"}, f"yanks[{idx}]")
            eco = require_ecosystem(y["ecosystem"], f"yanks[{idx}].ecosystem")
            pkg = require_package(y["package"], f"yanks[{idx}].package")
            ver = require_version(y["version"], eco, f"yanks[{idx}].version")
            vkey = parse_version(eco, ver)
            day = require_int_range(y["day"], f"yanks[{idx}].day", 0, highest_day)
            rk = (eco, pkg, vkey)
            if rk not in release_map or release_map[rk] != ver or rk in yank_set:
                raise ValidationError("invalid yank")
            yank_set.add(rk)
            yanks_list.append((eco, pkg, canonical_json(vkey), ver, day))

        if not isinstance(p["deployments"], list):
            raise ValidationError("deployments must be a list")
        deps_list = []
        dep_map: dict[str, dict[PkgKey, str]] = {}
        deps_by_pkg: dict[PkgKey, list[VerKey]] = {}
        for idx, item in enumerate(p["deployments"]):
            d = require_exact_keys(
                item,
                {"deployment_id", "team_id", "criticality", "windows", "packages", "last_scan_day"},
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
                    entry, {"ecosystem", "package", "version"}, f"deployments[{idx}].packages[{pidx}]"
                )
                eco = require_ecosystem(pe["ecosystem"], "deployment package ecosystem")
                pkg = require_package(pe["package"], "deployment package")
                ver = require_version(pe["version"], eco, "deployment package version")
                vkey = parse_version(eco, ver)
                if (eco, pkg) in validated_pkgs or (eco, pkg, vkey) not in release_map:
                    raise ValidationError("invalid deployment package")
                validated_pkgs[(eco, pkg)] = ver
                deps_by_pkg.setdefault((eco, pkg), []).append(vkey)
            lsd = d["last_scan_day"]
            if lsd is not None:
                lsd = require_int_range(lsd, "last_scan_day", 0, highest_day)
            dep_map[did] = validated_pkgs
            deps_list.append((did, tid, crit, windows, validated_pkgs, lsd))

        if not isinstance(p["freezes"], list):
            raise ValidationError("freezes must be a list")
        freezes_list = []
        for idx, item in enumerate(p["freezes"]):
            fr = require_exact_keys(item, {"deployment_id", "from", "until", "day"}, f"freezes[{idx}]")
            did = require_id(fr["deployment_id"], f"freezes[{idx}].deployment_id")
            day = require_int_range(fr["day"], f"freezes[{idx}].day", 0, highest_day)
            from_day = require_int_range(fr["from"], f"freezes[{idx}].from", day)
            until_day = require_int_range(fr["until"], f"freezes[{idx}].until", from_day)
            if did not in dep_map:
                raise ValidationError("freeze references unknown deployment")
            freezes_list.append((did, from_day, until_day, day))

        if not isinstance(p["advisories"], list):
            raise ValidationError("advisories must be a list")
        advs_list = []
        adv_revs_list = []
        adv_exp_list = []
        adv_map: dict[str, tuple[str, str, list[dict[str, str | None]], int]] = {}
        for idx, item in enumerate(p["advisories"]):
            a = require_exact_keys(
                item,
                {"advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood", "published_day", "exploited_day"},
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
            rjson = canonical_json(ranges)
            advs_list.append((aid, eco, pkg, rjson, sev, lik, pub_day, exp_day, None, None, None))
            adv_revs_list.append((0, pub_day, aid, rjson, sev, 0))
            if exp_day is not None:
                adv_exp_list.append((0, exp_day, aid, exp_day))

        if not isinstance(p["exposures"], list):
            raise ValidationError("exposures must be a list")
        s3_open_list = []
        s3_exp_list = []
        exp_keys: set[tuple[str, str]] = set()
        for idx, item in enumerate(p["exposures"]):
            e = require_exact_keys(
                item,
                {"deployment_id", "advisory_id", "ecosystem", "package", "version", "opened_day", "fix_by"},
                f"exposures[{idx}]",
            )
            did = require_id(e["deployment_id"], "exposure.deployment_id")
            aid = require_id(e["advisory_id"], "exposure.advisory_id")
            eco = require_ecosystem(e["ecosystem"], "exposure.ecosystem")
            pkg = require_package(e["package"], "exposure.package")
            ver = require_version(e["version"], eco, "exposure.version")
            opened = require_int_range(e["opened_day"], "exposure.opened_day", 0, highest_day)
            due = require_int_range(e["fix_by"], "exposure.fix_by", 0)
            if (did, aid) in exp_keys or did not in dep_map or aid not in adv_map:
                raise ValidationError("invalid exposure")
            adv_eco, adv_pkg, adv_ranges, adv_sev = adv_map[aid]
            if (eco, pkg) != (adv_eco, adv_pkg) or dep_map[did].get((eco, pkg)) != ver:
                raise ValidationError("exposure mismatch")
            if not version_in_ranges(parse_version(eco, ver), eco, adv_ranges):
                raise ValidationError("exposure version outside range")
            if due != compute_fix_by(opened, adv_sev):
                raise ValidationError("exposure fix_by mismatch")
            exp_keys.add((did, aid))
            s3_open_list.append((did, aid, eco, pkg, ver, opened, due))
            s3_exp_list.append((did, aid, highest_day, 1, eco, pkg, ver, opened, due))

        expected_exp_count = 0
        for adv_eco, adv_pkg, adv_ranges, _adv_sev in adv_map.values():
            for vkey in deps_by_pkg.get((adv_eco, adv_pkg), ()):
                if version_in_ranges(vkey, adv_eco, adv_ranges):
                    expected_exp_count += 1
        if len(exp_keys) != expected_exp_count:
            raise ValidationError("exposures set is incomplete")

        if not isinstance(p["plans"], list):
            raise ValidationError("plans must be a list")
        plans_list = []
        plan_days: set[int] = set()
        for idx, item in enumerate(p["plans"]):
            pl = require_exact_keys(item, {"day", "slots", "upgrades"}, f"plans[{idx}]")
            day = require_int_range(pl["day"], "plan.day", 0, highest_day)
            slots = require_int_range(pl["slots"], "plan.slots", 0, 1000)
            upgrades = pl["upgrades"]
            if not isinstance(upgrades, list):
                raise ValidationError("invalid plan upgrades")
            val_upgrades = []
            seen_dp: set[tuple[str, str, str]] = set()
            for u in upgrades:
                uo = require_exact_keys(u, {"deployment_id", "ecosystem", "package", "version"}, "upgrade")
                u_did = require_id(uo["deployment_id"], "upgrade.deployment_id")
                u_eco = require_ecosystem(uo["ecosystem"], "upgrade.ecosystem")
                u_pkg = require_package(uo["package"], "upgrade.package")
                u_ver = require_version(uo["version"], u_eco, "upgrade.version")
                if u_did not in dep_map or (u_eco, u_pkg, parse_version(u_eco, u_ver)) not in release_map:
                    raise ValidationError("plan upgrade references unknown deployment or release")
                if (u_did, u_eco, u_pkg) in seen_dp:
                    raise ValidationError("duplicate upgrade for deployment/package")
                seen_dp.add((u_did, u_eco, u_pkg))
                val_upgrades.append(
                    {"deployment_id": u_did, "ecosystem": u_eco, "package": u_pkg, "version": u_ver}
                )
            if plan_slot_cost(val_upgrades) > slots or day in plan_days:
                raise ValidationError("invalid plan")
            plan_days.add(day)
            plans_list.append((day, slots, val_upgrades))

        idem_list = self._validate_idempotency_section(p["idempotency"])
        s3_meta_list = [
            (did, highest_day, crit, canonical_json(w))
            for did, _tid, crit, w, _pkgs, _lsd in deps_list
        ]
        s3_scan_list = [
            (did, highest_day, lsd, _encode_dep_packages(pkgs))
            for did, _tid, _crit, _w, pkgs, lsd in deps_list
        ]
        s3_cur_list = [
            (did, lsd, _encode_dep_packages(pkgs))
            for did, _tid, _crit, _w, pkgs, lsd in deps_list
        ]
        meta_hist_list = [
            (0, highest_day, did, crit, canonical_json(w))
            for did, _tid, crit, w, _pkgs, _lsd in deps_list
        ]

        self._apply_imported_state(
            highest_day=highest_day,
            min_as_of=highest_day,
            min_scan_day=highest_day,
            min_known=highest_day,
            next_seq=1,
            s3_baseline_day=highest_day,
            watermarks=[],
            role_tokens=role_tokens,
            teams_list=teams_list,
            hist_tokens=hist_tokens,
            releases_list=releases_list,
            yanks_list=yanks_list,
            freezes_list=freezes_list,
            deps_list=deps_list,
            advs_list=advs_list,
            plans_list=plans_list,
            idem_list=idem_list,
            scans_list=[],
            adv_revs_list=adv_revs_list,
            adv_exp_list=adv_exp_list,
            meta_hist_list=meta_hist_list,
            acc_list=[],
            s3_meta_list=s3_meta_list,
            s3_scan_list=s3_scan_list,
            s3_exp_list=s3_exp_list,
            s3_cur_list=s3_cur_list,
            s3_open_list=s3_open_list,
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
        releases_list = []
        release_map: dict[tuple[str, str, VerKey], str] = {}
        req_compiled_map: dict[PkgKey, dict[VerKey, list[ReqTuple]]] = {}
        for idx, item in enumerate(p["releases"]):
            r = require_exact_keys(
                item, {"ecosystem", "package", "version", "day", "requires"}, f"releases[{idx}]"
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
                req_compiled_map.setdefault((eco, pkg), {})[vkey] = _compile_requires(eco, reqs)
            releases_list.append((eco, pkg, canonical_json(vkey), ver, day, canonical_json(reqs)))

        if not isinstance(p["yanks"], list):
            raise ValidationError("yanks must be a list")
        yanks_list = []
        yank_set: set[tuple[str, str, VerKey]] = set()
        for idx, item in enumerate(p["yanks"]):
            y = require_exact_keys(item, {"ecosystem", "package", "version", "day"}, f"yanks[{idx}]")
            eco = require_ecosystem(y["ecosystem"], f"yanks[{idx}].ecosystem")
            pkg = require_package(y["package"], f"yanks[{idx}].package")
            ver = require_version(y["version"], eco, f"yanks[{idx}].version")
            vkey = parse_version(eco, ver)
            day = require_int_range(y["day"], f"yanks[{idx}].day", 0, highest_day)
            rk = (eco, pkg, vkey)
            if rk not in release_map or release_map[rk] != ver or rk in yank_set:
                raise ValidationError("invalid yank")
            yank_set.add(rk)
            yanks_list.append((eco, pkg, canonical_json(vkey), ver, day))

        if not isinstance(p["deployments"], list):
            raise ValidationError("deployments must be a list")
        deps_list = []
        dep_map: dict[str, dict[PkgKey, str]] = {}
        dep_meta_now: dict[str, tuple[int, list[int], int | None]] = {}
        dep_via_map: dict[str, dict[PkgKey, list[str]]] = {}
        deps_by_pkg: dict[PkgKey, list[VerKey]] = {}
        for idx, item in enumerate(p["deployments"]):
            d = require_exact_keys(
                item,
                {"deployment_id", "team_id", "criticality", "windows", "packages", "last_scan_day"},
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
                    entry, {"ecosystem", "package", "version"}, f"deployments[{idx}].packages[{pidx}]"
                )
                eco = require_ecosystem(pe["ecosystem"], "deployment package ecosystem")
                pkg = require_package(pe["package"], "deployment package")
                ver = require_version(pe["version"], eco, "deployment package version")
                vkey = parse_version(eco, ver)
                if (eco, pkg) in validated_pkgs or (eco, pkg, vkey) not in release_map:
                    raise ValidationError("invalid deployment package")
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
        freezes_list = []
        for idx, item in enumerate(p["freezes"]):
            fr = require_exact_keys(item, {"deployment_id", "from", "until", "day"}, f"freezes[{idx}]")
            did = require_id(fr["deployment_id"], f"freezes[{idx}].deployment_id")
            day = require_int_range(fr["day"], f"freezes[{idx}].day", 0, highest_day)
            from_day = require_int_range(fr["from"], f"freezes[{idx}].from", day)
            until_day = require_int_range(fr["until"], f"freezes[{idx}].until", from_day)
            if did not in dep_map:
                raise ValidationError("freeze references unknown deployment")
            freezes_list.append((did, from_day, until_day, day))

        if not isinstance(p["advisories"], list):
            raise ValidationError("advisories must be a list")
        advs_list = []
        adv_revs_list = []
        adv_exp_list = []
        adv_map: dict[str, tuple[str, str, list[dict[str, str | None]], int]] = {}
        for idx, item in enumerate(p["advisories"]):
            a = require_exact_keys(
                item,
                {"advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood", "published_day", "exploited_day"},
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
            rjson = canonical_json(ranges)
            advs_list.append((aid, eco, pkg, rjson, sev, lik, pub_day, exp_day, None, None, None))
            adv_revs_list.append((0, pub_day, aid, rjson, sev, 0))
            if exp_day is not None:
                adv_exp_list.append((0, exp_day, aid, exp_day))

        if not isinstance(p["exposures"], list):
            raise ValidationError("exposures must be a list")
        s3_open_list = []
        exp_now_map: dict[tuple[str, str], tuple[str, str, str, int, int]] = {}
        for idx, item in enumerate(p["exposures"]):
            e = require_exact_keys(
                item,
                {"deployment_id", "advisory_id", "ecosystem", "package", "version", "via", "opened_day", "fix_by"},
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
            if (did, aid) in exp_now_map or did not in dep_map or aid not in adv_map:
                raise ValidationError("invalid exposure")
            adv_eco, adv_pkg, adv_ranges, adv_sev = adv_map[aid]
            if (eco, pkg) != (adv_eco, adv_pkg) or dep_map[did].get((eco, pkg)) != ver:
                raise ValidationError("exposure mismatch")
            if not version_in_ranges(parse_version(eco, ver), eco, adv_ranges):
                raise ValidationError("exposure version outside range")
            if due != compute_fix_by(opened, adv_sev):
                raise ValidationError("exposure fix_by mismatch")
            expected_via = dep_via_map[did].get((eco, pkg), [])
            if not isinstance(via, list) or via != expected_via:
                raise ValidationError("exposure via mismatch")
            exp_now_map[(did, aid)] = (eco, pkg, ver, opened, due)
            s3_open_list.append((did, aid, eco, pkg, ver, opened, due))

        expected_exp_count = 0
        for adv_eco, adv_pkg, adv_ranges, _adv_sev in adv_map.values():
            for vkey in deps_by_pkg.get((adv_eco, adv_pkg), ()):
                if version_in_ranges(vkey, adv_eco, adv_ranges):
                    expected_exp_count += 1
        if len(exp_now_map) != expected_exp_count:
            raise ValidationError("exposures set is incomplete")

        if not isinstance(p["plans"], list):
            raise ValidationError("plans must be a list")
        plans_list = []
        plan_days: set[int] = set()
        for idx, item in enumerate(p["plans"]):
            pl = require_exact_keys(item, {"day", "slots", "upgrades"}, f"plans[{idx}]")
            day = require_int_range(pl["day"], "plan.day", 0, highest_day)
            slots = require_int_range(pl["slots"], "plan.slots", 0, 1000)
            upgrades = pl["upgrades"]
            if not isinstance(upgrades, list):
                raise ValidationError("invalid plan upgrades")
            val_upgrades = []
            seen_dp: set[tuple[str, str, str]] = set()
            for u in upgrades:
                uo = require_exact_keys(u, {"deployment_id", "ecosystem", "package", "version"}, "upgrade")
                u_did = require_id(uo["deployment_id"], "upgrade.deployment_id")
                u_eco = require_ecosystem(uo["ecosystem"], "upgrade.ecosystem")
                u_pkg = require_package(uo["package"], "upgrade.package")
                u_ver = require_version(uo["version"], u_eco, "upgrade.version")
                if u_did not in dep_map or (u_eco, u_pkg, parse_version(u_eco, u_ver)) not in release_map:
                    raise ValidationError("plan upgrade references unknown deployment or release")
                if (u_did, u_eco, u_pkg) in seen_dp:
                    raise ValidationError("duplicate upgrade for deployment/package")
                seen_dp.add((u_did, u_eco, u_pkg))
                val_upgrades.append(
                    {"deployment_id": u_did, "ecosystem": u_eco, "package": u_pkg, "version": u_ver}
                )
            if plan_slot_cost(val_upgrades) > slots or day in plan_days:
                raise ValidationError("invalid plan")
            plan_days.add(day)
            plans_list.append((day, slots, val_upgrades))

        idem_list = self._validate_idempotency_section(p["idempotency"])

        if not isinstance(p["deployment_meta_history"], list):
            raise ValidationError("deployment_meta_history must be a list")
        s3_meta_list = []
        meta_hist_list = []
        meta_hist_seen: set[tuple[str, int]] = set()
        meta_latest: dict[str, tuple[int, int, list[int]]] = {}
        for idx, item in enumerate(p["deployment_meta_history"]):
            mh = require_exact_keys(
                item, {"deployment_id", "day", "criticality", "windows"}, f"deployment_meta_history[{idx}]"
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
            wjson = canonical_json(windows)
            s3_meta_list.append((did, day, crit, wjson))
            meta_hist_list.append((0, day, did, crit, wjson))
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
        s3_scan_list = []
        scan_hist_seen: set[tuple[str, int]] = set()
        scan_latest: dict[str, tuple[int, int | None, dict[PkgKey, str]]] = {}
        for idx, item in enumerate(p["deployment_scan_history"]):
            sh = require_exact_keys(
                item, {"deployment_id", "day", "last_scan_day", "packages"}, f"deployment_scan_history[{idx}]"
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
                pe = require_exact_keys(pe_raw, {"ecosystem", "package", "version"}, "scan_history.package")
                eco = require_ecosystem(pe["ecosystem"], "scan_history.package.ecosystem")
                pkg = require_package(pe["package"], "scan_history.package.package")
                ver = require_version(pe["version"], eco, "scan_history.package.version")
                if (eco, pkg) in spkgs or (eco, pkg, parse_version(eco, ver)) not in release_map:
                    raise ValidationError("invalid scan_history package")
                spkgs[(eco, pkg)] = ver
            if (did, day) in scan_hist_seen:
                raise ValidationError("duplicate scan_history entry")
            scan_hist_seen.add((did, day))
            s3_scan_list.append((did, day, lsd, _encode_dep_packages(spkgs)))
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
        s3_exp_list = []
        exp_hist_seen: set[tuple[str, str, int]] = set()
        exp_latest: dict[tuple[str, str], tuple[int, bool, str, str, str, int, int]] = {}
        for idx, item in enumerate(p["exposure_history"]):
            eh = require_exact_keys(
                item,
                {"deployment_id", "advisory_id", "day", "is_open", "ecosystem", "package", "version", "opened_day", "fix_by"},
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
            s3_exp_list.append((did, aid, day, 1 if is_open else 0, eco, pkg, ver, opened, due))
            prev = exp_latest.get((did, aid))
            if prev is None or day > prev[0]:
                exp_latest[(did, aid)] = (day, is_open, eco, pkg, ver, opened, due)

        open_from_hist = {
            key: (eco, pkg, ver, opened, due)
            for key, (_d, is_open, eco, pkg, ver, opened, due) in exp_latest.items()
            if is_open
        }
        if open_from_hist != exp_now_map:
            raise ValidationError("exposure_history inconsistent with current exposures")

        s3_cur_list = [
            (did, lsd, _encode_dep_packages(pkgs))
            for did, _tid, _crit, _w, pkgs, lsd in deps_list
        ]

        self._apply_imported_state(
            highest_day=highest_day,
            min_as_of=min_as_of,
            min_scan_day=highest_day,
            min_known=highest_day,
            next_seq=1,
            s3_baseline_day=highest_day,
            watermarks=[],
            role_tokens=role_tokens,
            teams_list=teams_list,
            hist_tokens=hist_tokens,
            releases_list=releases_list,
            yanks_list=yanks_list,
            freezes_list=freezes_list,
            deps_list=deps_list,
            advs_list=advs_list,
            plans_list=plans_list,
            idem_list=idem_list,
            scans_list=[],
            adv_revs_list=adv_revs_list,
            adv_exp_list=adv_exp_list,
            meta_hist_list=meta_hist_list,
            acc_list=[],
            s3_meta_list=s3_meta_list,
            s3_scan_list=s3_scan_list,
            s3_exp_list=s3_exp_list,
            s3_cur_list=s3_cur_list,
            s3_open_list=s3_open_list,
        )

    def _import_stage4(self, payload: dict[str, Any]) -> None:
        p = require_exact_keys(
            payload,
            {
                "highest_day",
                "min_as_of",
                "min_scan_day",
                "min_known",
                "next_seq",
                "day_watermarks",
                "role_tokens",
                "teams",
                "historical_tokens",
                "deployments",
                "releases",
                "yanks",
                "freezes",
                "advisories",
                "plans",
                "idempotency",
                "scans",
                "advisory_revisions",
                "advisory_exploits",
                "meta_history",
                "acceptances",
                "s3_baseline",
            },
            "payload",
        )
        highest_day = require_int_range(p["highest_day"], "highest_day", 0)
        min_as_of = require_int_range(p["min_as_of"], "min_as_of", 0, highest_day)
        min_scan_day = require_int_range(p["min_scan_day"], "min_scan_day", 0, highest_day)
        min_known = require_int_range(p["min_known"], "min_known", 0, highest_day)
        next_seq = require_int_range(p["next_seq"], "next_seq", 1)
        role_tokens, teams_list, team_ids, hist_tokens = self._validate_tokens_section(p)

        if not isinstance(p["day_watermarks"], list):
            raise ValidationError("day_watermarks must be a list")
        watermarks: list[tuple[int, int]] = []
        prev_wd = -1
        prev_ws = 0
        for item in p["day_watermarks"]:
            wm = require_exact_keys(item, {"day", "first_seq"}, "watermark")
            wd = require_int_range(wm["day"], "watermark.day", 0, highest_day)
            ws = require_int_range(wm["first_seq"], "watermark.first_seq", 1, next_seq - 1)
            if wd <= prev_wd or ws <= prev_ws:
                raise ValidationError("day_watermarks must be strictly increasing")
            prev_wd, prev_ws = wd, ws
            watermarks.append((wd, ws))

        if not isinstance(p["releases"], list):
            raise ValidationError("releases must be a list")
        releases_list = []
        release_map: dict[tuple[str, str, VerKey], str] = {}
        for idx, item in enumerate(p["releases"]):
            r = require_exact_keys(
                item, {"ecosystem", "package", "version", "day", "requires"}, f"releases[{idx}]"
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
            releases_list.append((eco, pkg, canonical_json(vkey), ver, day, canonical_json(reqs)))

        if not isinstance(p["yanks"], list):
            raise ValidationError("yanks must be a list")
        yanks_list = []
        yank_set: set[tuple[str, str, VerKey]] = set()
        for idx, item in enumerate(p["yanks"]):
            y = require_exact_keys(item, {"ecosystem", "package", "version", "day"}, f"yanks[{idx}]")
            eco = require_ecosystem(y["ecosystem"], f"yanks[{idx}].ecosystem")
            pkg = require_package(y["package"], f"yanks[{idx}].package")
            ver = require_version(y["version"], eco, f"yanks[{idx}].version")
            vkey = parse_version(eco, ver)
            day = require_int_range(y["day"], f"yanks[{idx}].day", 0, highest_day)
            rk = (eco, pkg, vkey)
            if rk not in release_map or release_map[rk] != ver or rk in yank_set:
                raise ValidationError("invalid yank")
            yank_set.add(rk)
            yanks_list.append((eco, pkg, canonical_json(vkey), ver, day))

        if not isinstance(p["deployments"], list):
            raise ValidationError("deployments must be a list")
        deps_list = []
        dep_ids: set[str] = set()
        for idx, item in enumerate(p["deployments"]):
            d = require_exact_keys(
                item,
                {"deployment_id", "team_id", "criticality", "windows", "packages", "last_scan_day"},
                f"deployments[{idx}]",
            )
            did = require_id(d["deployment_id"], f"deployments[{idx}].deployment_id")
            tid = require_id(d["team_id"], f"deployments[{idx}].team_id")
            crit = require_int_range(d["criticality"], f"deployments[{idx}].criticality", 1, 5)
            windows = require_windows(d["windows"], f"deployments[{idx}].windows")
            if did in dep_ids or tid not in team_ids:
                raise ValidationError("invalid deployment id or team_id")
            raw_pkgs = d["packages"]
            if not isinstance(raw_pkgs, list):
                raise ValidationError("deployment packages must be a list")
            validated_pkgs: dict[PkgKey, str] = {}
            for entry in raw_pkgs:
                pe = require_exact_keys(entry, {"ecosystem", "package", "version"}, "dep.pkg")
                eco = require_ecosystem(pe["ecosystem"], "dep.pkg.eco")
                pkg = require_package(pe["package"], "dep.pkg.pkg")
                ver = require_version(pe["version"], eco, "dep.pkg.ver")
                if (eco, pkg) in validated_pkgs or (eco, pkg, parse_version(eco, ver)) not in release_map:
                    raise ValidationError("invalid deployment package")
                validated_pkgs[(eco, pkg)] = ver
            lsd = d["last_scan_day"]
            if lsd is not None:
                lsd = require_int_range(lsd, "last_scan_day", 0, highest_day)
            dep_ids.add(did)
            deps_list.append((did, tid, crit, windows, validated_pkgs, lsd))

        if not isinstance(p["freezes"], list):
            raise ValidationError("freezes must be a list")
        freezes_list = []
        for idx, item in enumerate(p["freezes"]):
            fr = require_exact_keys(item, {"deployment_id", "from", "until", "day"}, f"freezes[{idx}]")
            did = require_id(fr["deployment_id"], "freeze.deployment_id")
            day = require_int_range(fr["day"], "freeze.day", 0, highest_day)
            from_day = require_int_range(fr["from"], "freeze.from", day)
            until_day = require_int_range(fr["until"], "freeze.until", from_day)
            if did not in dep_ids:
                raise ValidationError("freeze references unknown deployment")
            freezes_list.append((did, from_day, until_day, day))

        if not isinstance(p["advisories"], list):
            raise ValidationError("advisories must be a list")
        advs_list = []
        adv_ecos: dict[str, str] = {}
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
                    "amended_day",
                    "withdrawn_day",
                    "withdrawn_seq",
                },
                f"advisories[{idx}]",
            )
            aid = require_id(a["advisory_id"], "advisory.advisory_id")
            eco = require_ecosystem(a["ecosystem"], "advisory.ecosystem")
            pkg = require_package(a["package"], "advisory.package")
            ranges = require_ranges(a["ranges"], eco, "advisory.ranges")
            sev = require_int_range(a["severity"], "advisory.severity", 0, 100)
            lik = require_int_range(a["likelihood"], "advisory.likelihood", 0, 1000)
            pub_day = require_int_range(a["published_day"], "advisory.published_day", 0, highest_day)
            exp_day = a["exploited_day"]
            if exp_day is not None:
                exp_day = require_int_range(exp_day, "advisory.exploited_day", pub_day, highest_day)
            amend_day = a["amended_day"]
            if amend_day is not None:
                amend_day = require_int_range(amend_day, "advisory.amended_day", pub_day, highest_day)
            wd_day = a["withdrawn_day"]
            wd_seq = a["withdrawn_seq"]
            if (wd_day is None) != (wd_seq is None):
                raise ValidationError("inconsistent withdrawn_day/withdrawn_seq")
            if wd_day is not None:
                wd_day = require_int_range(wd_day, "advisory.withdrawn_day", pub_day, highest_day)
                wd_seq = require_int_range(wd_seq, "advisory.withdrawn_seq", 1, next_seq - 1)
            if aid in adv_ecos:
                raise ValidationError("duplicate advisory_id")
            adv_ecos[aid] = eco
            advs_list.append(
                (aid, eco, pkg, canonical_json(ranges), sev, lik, pub_day, exp_day, amend_day, wd_day, wd_seq)
            )

        if not isinstance(p["plans"], list):
            raise ValidationError("plans must be a list")
        plans_list = []
        plan_days: set[int] = set()
        for item in p["plans"]:
            pl = require_exact_keys(item, {"day", "slots", "upgrades"}, "plan")
            day = require_int_range(pl["day"], "plan.day", 0, highest_day)
            slots = require_int_range(pl["slots"], "plan.slots", 0, 1000)
            upgrades = pl["upgrades"]
            if not isinstance(upgrades, list):
                raise ValidationError("invalid plan upgrades")
            val_upgrades = []
            seen_dp: set[tuple[str, str, str]] = set()
            for u in upgrades:
                uo = require_exact_keys(u, {"deployment_id", "ecosystem", "package", "version"}, "upgrade")
                u_did = require_id(uo["deployment_id"], "upgrade.deployment_id")
                u_eco = require_ecosystem(uo["ecosystem"], "upgrade.ecosystem")
                u_pkg = require_package(uo["package"], "upgrade.package")
                u_ver = require_version(uo["version"], u_eco, "upgrade.version")
                if u_did not in dep_ids or (u_eco, u_pkg, parse_version(u_eco, u_ver)) not in release_map:
                    raise ValidationError("invalid plan upgrade")
                if (u_did, u_eco, u_pkg) in seen_dp:
                    raise ValidationError("duplicate plan upgrade")
                seen_dp.add((u_did, u_eco, u_pkg))
                val_upgrades.append(
                    {"deployment_id": u_did, "ecosystem": u_eco, "package": u_pkg, "version": u_ver}
                )
            if plan_slot_cost(val_upgrades) > slots or day in plan_days:
                raise ValidationError("invalid plan")
            plan_days.add(day)
            plans_list.append((day, slots, val_upgrades))

        idem_list = self._validate_idempotency_section(p["idempotency"])

        if not isinstance(p["scans"], list):
            raise ValidationError("scans must be a list")
        scans_list = []
        seen_scan_seqs: set[int] = set()
        for item in p["scans"]:
            sc = require_exact_keys(item, {"seq", "day", "deployment_id", "packages"}, "scan")
            seq = require_int_range(sc["seq"], "scan.seq", 1, next_seq - 1)
            day = require_int_range(sc["day"], "scan.day", 0, highest_day)
            did = require_id(sc["deployment_id"], "scan.deployment_id")
            if did not in dep_ids or seq in seen_scan_seqs:
                raise ValidationError("invalid scan entry")
            raw_pkgs = sc["packages"]
            if not isinstance(raw_pkgs, list):
                raise ValidationError("scan.packages must be a list")
            spkgs: dict[PkgKey, str] = {}
            for pe_raw in raw_pkgs:
                pe = require_exact_keys(pe_raw, {"ecosystem", "package", "version"}, "scan.pkg")
                eco = require_ecosystem(pe["ecosystem"], "scan.pkg.eco")
                pkg = require_package(pe["package"], "scan.pkg.pkg")
                ver = require_version(pe["version"], eco, "scan.pkg.ver")
                if (eco, pkg) in spkgs or (eco, pkg, parse_version(eco, ver)) not in release_map:
                    raise ValidationError("invalid scan package")
                spkgs[(eco, pkg)] = ver
            seen_scan_seqs.add(seq)
            scans_list.append((seq, day, did, _encode_dep_packages(spkgs)))

        if not isinstance(p["advisory_revisions"], list):
            raise ValidationError("advisory_revisions must be a list")
        adv_revs_list = []
        for item in p["advisory_revisions"]:
            ar = require_exact_keys(
                item, {"seq", "day", "advisory_id", "ranges", "severity", "is_withdrawal"}, "adv_rev"
            )
            seq = require_int_range(ar["seq"], "adv_rev.seq", 0, next_seq - 1)
            day = require_int_range(ar["day"], "adv_rev.day", 0, highest_day)
            aid = require_id(ar["advisory_id"], "adv_rev.advisory_id")
            if aid not in adv_ecos:
                raise ValidationError("adv_rev references unknown advisory")
            is_wd = ar["is_withdrawal"]
            if not isinstance(is_wd, bool):
                raise ValidationError("adv_rev.is_withdrawal must be bool")
            if is_wd:
                if ar["ranges"] is not None or ar["severity"] is not None:
                    raise ValidationError("withdrawal revision cannot carry ranges/severity")
                adv_revs_list.append((seq, day, aid, None, None, 1))
            else:
                rngs = require_ranges(ar["ranges"], adv_ecos[aid], "adv_rev.ranges")
                sev = require_int_range(ar["severity"], "adv_rev.severity", 0, 100)
                adv_revs_list.append((seq, day, aid, canonical_json(rngs), sev, 0))

        if not isinstance(p["advisory_exploits"], list):
            raise ValidationError("advisory_exploits must be a list")
        adv_exp_list = []
        for item in p["advisory_exploits"]:
            ae = require_exact_keys(
                item, {"seq", "day", "advisory_id", "exploited_day"}, "adv_exp"
            )
            seq = require_int_range(ae["seq"], "adv_exp.seq", 0, next_seq - 1)
            day = require_int_range(ae["day"], "adv_exp.day", 0, highest_day)
            aid = require_id(ae["advisory_id"], "adv_exp.advisory_id")
            exp_day = require_int_range(ae["exploited_day"], "adv_exp.exploited_day", 0, day)
            if aid not in adv_ecos:
                raise ValidationError("adv_exp references unknown advisory")
            adv_exp_list.append((seq, day, aid, exp_day))

        if not isinstance(p["meta_history"], list):
            raise ValidationError("meta_history must be a list")
        meta_hist_list = []
        for item in p["meta_history"]:
            mh = require_exact_keys(
                item, {"seq", "day", "deployment_id", "criticality", "windows"}, "meta_history"
            )
            seq = require_int_range(mh["seq"], "meta_history.seq", 0, next_seq - 1)
            day = require_int_range(mh["day"], "meta_history.day", 0, highest_day)
            did = require_id(mh["deployment_id"], "meta_history.deployment_id")
            crit = require_int_range(mh["criticality"], "meta_history.criticality", 1, 5)
            windows = require_windows(mh["windows"], "meta_history.windows")
            if did not in dep_ids:
                raise ValidationError("meta_history references unknown deployment")
            meta_hist_list.append((seq, day, did, crit, canonical_json(windows)))

        if not isinstance(p["acceptances"], list):
            raise ValidationError("acceptances must be a list")
        acc_list = []
        for item in p["acceptances"]:
            ac = require_exact_keys(
                item, {"seq", "day", "deployment_id", "advisory_id", "from", "until"}, "acceptance"
            )
            seq = require_int_range(ac["seq"], "acceptance.seq", 1, next_seq - 1)
            day = require_int_range(ac["day"], "acceptance.day", 0, highest_day)
            did = require_id(ac["deployment_id"], "acceptance.deployment_id")
            aid = require_id(ac["advisory_id"], "acceptance.advisory_id")
            from_d = require_int_range(ac["from"], "acceptance.from", 0, highest_day)
            until_d = require_int_range(ac["until"], "acceptance.until", from_d)
            if did not in dep_ids or aid not in adv_ecos:
                raise ValidationError("acceptance references unknown deployment or advisory")
            acc_list.append((seq, day, did, aid, from_d, until_d))

        s3_baseline_day: int | None = None
        s3_meta_list = []
        s3_scan_list = []
        s3_exp_list = []
        s3_cur_list = []
        s3_open_list = []
        raw_s3b = p["s3_baseline"]
        if raw_s3b is not None:
            sb = require_exact_keys(
                raw_s3b,
                {"day", "meta_history", "scan_history", "exposure_history", "current_scans", "open_exposures"},
                "s3_baseline",
            )
            s3_baseline_day = require_int_range(sb["day"], "s3_baseline.day", 0, highest_day)
            for item in sb["meta_history"]:
                mh = require_exact_keys(item, {"deployment_id", "day", "criticality", "windows"}, "s3b.meta")
                did = require_id(mh["deployment_id"], "s3b.meta.did")
                if did not in dep_ids:
                    raise ValidationError("s3b.meta unknown deployment")
                d = require_int_range(mh["day"], "s3b.meta.day", 0, s3_baseline_day)
                c = require_int_range(mh["criticality"], "s3b.meta.crit", 1, 5)
                w = require_windows(mh["windows"], "s3b.meta.win")
                s3_meta_list.append((did, d, c, canonical_json(w)))
            for item in sb["scan_history"]:
                sh = require_exact_keys(item, {"deployment_id", "day", "last_scan_day", "packages"}, "s3b.scan")
                did = require_id(sh["deployment_id"], "s3b.scan.did")
                if did not in dep_ids:
                    raise ValidationError("s3b.scan unknown deployment")
                d = require_int_range(sh["day"], "s3b.scan.day", 0, s3_baseline_day)
                lsd = sh["last_scan_day"]
                if lsd is not None:
                    lsd = require_int_range(lsd, "s3b.scan.lsd", 0, d)
                spkgs: dict[PkgKey, str] = {}
                for pe_raw in sh["packages"]:
                    pe = require_exact_keys(pe_raw, {"ecosystem", "package", "version"}, "s3b.scan.pkg")
                    eco = require_ecosystem(pe["ecosystem"], "s3b.scan.eco")
                    pkg = require_package(pe["package"], "s3b.scan.pkg")
                    ver = require_version(pe["version"], eco, "s3b.scan.ver")
                    spkgs[(eco, pkg)] = ver
                s3_scan_list.append((did, d, lsd, _encode_dep_packages(spkgs)))
            for item in sb["exposure_history"]:
                eh = require_exact_keys(
                    item,
                    {"deployment_id", "advisory_id", "day", "is_open", "ecosystem", "package", "version", "opened_day", "fix_by"},
                    "s3b.exp",
                )
                did = require_id(eh["deployment_id"], "s3b.exp.did")
                aid = require_id(eh["advisory_id"], "s3b.exp.aid")
                if did not in dep_ids or aid not in adv_ecos:
                    raise ValidationError("s3b.exp unknown ref")
                d = require_int_range(eh["day"], "s3b.exp.day", 0, s3_baseline_day)
                io = eh["is_open"]
                if not isinstance(io, bool):
                    raise ValidationError("s3b.exp.is_open must be bool")
                eco = require_ecosystem(eh["ecosystem"], "s3b.exp.eco")
                pkg = require_package(eh["package"], "s3b.exp.pkg")
                ver = eh["version"]
                if not isinstance(ver, str):
                    raise ValidationError("s3b.exp.ver must be str")
                opened = require_int_range(eh["opened_day"], "s3b.exp.opened", 0, s3_baseline_day)
                due = require_int_range(eh["fix_by"], "s3b.exp.due", 0)
                s3_exp_list.append((did, aid, d, 1 if io else 0, eco, pkg, ver, opened, due))
            for item in sb["current_scans"]:
                cs = require_exact_keys(item, {"deployment_id", "last_scan_day", "packages"}, "s3b.cur")
                did = require_id(cs["deployment_id"], "s3b.cur.did")
                if did not in dep_ids:
                    raise ValidationError("s3b.cur unknown deployment")
                lsd = cs["last_scan_day"]
                if lsd is not None:
                    lsd = require_int_range(lsd, "s3b.cur.lsd", 0, s3_baseline_day)
                spkgs = {}
                for pe_raw in cs["packages"]:
                    pe = require_exact_keys(pe_raw, {"ecosystem", "package", "version"}, "s3b.cur.pkg")
                    eco = require_ecosystem(pe["ecosystem"], "s3b.cur.eco")
                    pkg = require_package(pe["package"], "s3b.cur.pkg")
                    ver = require_version(pe["version"], eco, "s3b.cur.ver")
                    spkgs[(eco, pkg)] = ver
                s3_cur_list.append((did, lsd, _encode_dep_packages(spkgs)))
            for item in sb["open_exposures"]:
                oe = require_exact_keys(
                    item,
                    {"deployment_id", "advisory_id", "ecosystem", "package", "version", "opened_day", "fix_by"},
                    "s3b.open",
                )
                did = require_id(oe["deployment_id"], "s3b.open.did")
                aid = require_id(oe["advisory_id"], "s3b.open.aid")
                eco = require_ecosystem(oe["ecosystem"], "s3b.open.eco")
                pkg = require_package(oe["package"], "s3b.open.pkg")
                ver = require_version(oe["version"], eco, "s3b.open.ver")
                opened = require_int_range(oe["opened_day"], "s3b.open.opened", 0, s3_baseline_day)
                due = require_int_range(oe["fix_by"], "s3b.open.due", 0)
                if did not in dep_ids or aid not in adv_ecos:
                    raise ValidationError("s3b.open unknown ref")
                s3_open_list.append((did, aid, eco, pkg, ver, opened, due))

        self._apply_imported_state(
            highest_day=highest_day,
            min_as_of=min_as_of,
            min_scan_day=min_scan_day,
            min_known=min_known,
            next_seq=next_seq,
            s3_baseline_day=s3_baseline_day,
            watermarks=watermarks,
            role_tokens=role_tokens,
            teams_list=teams_list,
            hist_tokens=hist_tokens,
            releases_list=releases_list,
            yanks_list=yanks_list,
            freezes_list=freezes_list,
            deps_list=deps_list,
            advs_list=advs_list,
            plans_list=plans_list,
            idem_list=idem_list,
            scans_list=scans_list,
            adv_revs_list=adv_revs_list,
            adv_exp_list=adv_exp_list,
            meta_hist_list=meta_hist_list,
            acc_list=acc_list,
            s3_meta_list=s3_meta_list,
            s3_scan_list=s3_scan_list,
            s3_exp_list=s3_exp_list,
            s3_cur_list=s3_cur_list,
            s3_open_list=s3_open_list,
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

        if fmt == EXPORT_FORMAT_S4 and ver == EXPORT_VERSION_S4:
            self._import_stage4(payload)
        elif fmt == EXPORT_FORMAT_S3 and ver == EXPORT_VERSION_S3:
            self._import_stage3(payload)
        elif fmt == EXPORT_FORMAT_S2 and ver == EXPORT_VERSION_S2:
            self._import_stage2(payload)
        elif fmt == EXPORT_FORMAT_S1 and ver == EXPORT_VERSION_S1:
            self._import_stage1(payload)
        else:
            raise ValidationError("unsupported export format or version")

    # --- Write operations (idempotent, strictly ordered per spec §4) ------------------

    def _bump_seq_tx(self) -> int:
        seq = self.next_seq
        self._conn.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('next_seq', ?)",
            (str(seq + 1),),
        )
        return seq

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

            self._conn.execute("BEGIN IMMEDIATE")
            try:
                seq = self._bump_seq_tx()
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
                advanced = self._record_watermark_tx(day, seq)
                self._save_idempotency_tx(caller_id, key, path, bhash, 200, resp_json)
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

            self.next_seq = seq + 1
            self._apply_watermark_mirror(day, seq, advanced)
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

            self._conn.execute("BEGIN IMMEDIATE")
            try:
                seq = self._bump_seq_tx()
                self._conn.execute(
                    "INSERT INTO releases (ecosystem, package, version_key, version, day, requires_json) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (eco, pkg, canonical_json(vkey), ver, day, canonical_json(reqs_clean)),
                )
                advanced = self._record_watermark_tx(day, seq)
                self._save_idempotency_tx(caller_id, key, path, bhash, 201, resp_json)
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

            self.next_seq = seq + 1
            self._apply_watermark_mirror(day, seq, advanced)
            self.releases.setdefault(pkg_key, {})[vkey] = ver
            self.release_days[(eco, pkg, vkey)] = day
            self.release_requires.setdefault(pkg_key, {})[vkey] = reqs_clean
            if reqs_clean:
                self.requires_compiled.setdefault(pkg_key, {})[vkey] = _compile_requires(
                    eco, reqs_clean
                )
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

            self._conn.execute("BEGIN IMMEDIATE")
            try:
                seq = self._bump_seq_tx()
                self._conn.execute(
                    "INSERT INTO yanks (ecosystem, package, version_key, version, day) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (eco, pkg, canonical_json(vkey), released_ver, day),
                )
                advanced = self._record_watermark_tx(day, seq)
                self._save_idempotency_tx(caller_id, key, path, bhash, 200, resp_json)
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

            self.next_seq = seq + 1
            self._apply_watermark_mirror(day, seq, advanced)
            self.yanks.setdefault(pkg_key, {})[vkey] = (released_ver, day)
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

            self._conn.execute("BEGIN IMMEDIATE")
            try:
                seq = self._bump_seq_tx()
                self._conn.execute(
                    "INSERT INTO freezes (deployment_id, from_day, until_day, day) "
                    "VALUES (?, ?, ?, ?)",
                    (dep_id, from_day, until_day, day),
                )
                advanced = self._record_watermark_tx(day, seq)
                self._save_idempotency_tx(caller_id, key, path, bhash, 201, resp_json)
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

            self.next_seq = seq + 1
            self._apply_watermark_mirror(day, seq, advanced)
            self.freezes_by_deployment.setdefault(dep_id, []).append(
                (from_day, until_day, day)
            )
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
        rjson = canonical_json(ranges)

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
                "amended_day": None,
                "withdrawn_day": None,
                "_withdrawn_seq": None,
            }
            resp_json = canonical_json({"advisory": _format_advisory(adv_record)})

            self._conn.execute("BEGIN IMMEDIATE")
            try:
                seq = self._bump_seq_tx()
                self._conn.execute(
                    "INSERT INTO advisories "
                    "(advisory_id, ecosystem, package, ranges_json, severity, likelihood, "
                    "published_day, exploited_day, amended_day, withdrawn_day, withdrawn_seq) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, NULL)",
                    (adv_id, eco, pkg, rjson, severity, likelihood, day),
                )
                self._conn.execute(
                    "INSERT INTO advisory_revisions "
                    "(seq, day, advisory_id, ranges_json, severity, is_withdrawal) "
                    "VALUES (?, ?, ?, ?, ?, 0)",
                    (seq, day, adv_id, rjson, severity),
                )
                advanced = self._record_watermark_tx(day, seq)
                self._save_idempotency_tx(caller_id, key, path, bhash, 201, resp_json)
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

            self.next_seq = seq + 1
            self._apply_watermark_mirror(day, seq, advanced)
            self.advisories[adv_id] = adv_record
            self.advisories_by_package.setdefault(pkg_key, []).append(adv_id)
            self.adv_pkg_key[adv_id] = pkg_key
            self.adv_revs[adv_id] = [(day, seq, compiled, severity)]
            self.adv_revs_raw[adv_id] = [(day, seq, rjson, severity, False)]

            # Apply incremental moment (day >= highest_day, seq > all previous).
            for dep_id, live in self.live.items():
                if pkg_key in live["running"]:
                    self._apply_moment_to(
                        self.live, dep_id, day, seq, None, adv_id, self.adv_revs, self.adv_gone
                    )
                    self.dep_max_moment[dep_id] = (day, seq)
                    self._sync_dep_exposure_mirror(dep_id)

            self.idempotency[(caller_id, key)] = (path, bhash, 201, resp_json)
            return (201, resp_json)

    def amend_advisory(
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
            if adv["withdrawn_day"] is not None:
                return self._record_and_return_error(
                    caller_id, key, path, bhash, 409, "withdrawn", "advisory has been withdrawn"
                )

            eco = adv["ecosystem"]
            pkg_key: PkgKey = (eco, adv["package"])
            new_ranges = (
                [dict(r) for r in body["ranges"]]
                if "ranges" in body
                else [dict(r) for r in adv["ranges"]]
            )
            new_compiled = (
                compile_ranges(eco, new_ranges)
                if "ranges" in body
                else adv["_compiled_ranges"]
            )
            new_sev = body["severity"] if "severity" in body else adv["severity"]
            rjson = canonical_json(new_ranges)

            updated = _format_advisory(adv)
            updated["ranges"] = [dict(r) for r in new_ranges]
            updated["severity"] = new_sev
            updated["amended_day"] = day
            resp_json = canonical_json({"advisory": updated})

            self._conn.execute("BEGIN IMMEDIATE")
            try:
                seq = self._bump_seq_tx()
                self._conn.execute(
                    "UPDATE advisories SET ranges_json = ?, severity = ?, amended_day = ? "
                    "WHERE advisory_id = ?",
                    (rjson, new_sev, day, advisory_id),
                )
                self._conn.execute(
                    "INSERT INTO advisory_revisions "
                    "(seq, day, advisory_id, ranges_json, severity, is_withdrawal) "
                    "VALUES (?, ?, ?, ?, ?, 0)",
                    (seq, day, advisory_id, rjson, new_sev),
                )
                advanced = self._record_watermark_tx(day, seq)
                self._save_idempotency_tx(caller_id, key, path, bhash, 200, resp_json)
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

            self.next_seq = seq + 1
            self._apply_watermark_mirror(day, seq, advanced)
            adv["ranges"] = new_ranges
            adv["_compiled_ranges"] = new_compiled
            adv["severity"] = new_sev
            adv["amended_day"] = day
            self.adv_revs.setdefault(advisory_id, []).append(
                (day, seq, new_compiled, new_sev)
            )
            self.adv_revs_raw.setdefault(advisory_id, []).append(
                (day, seq, rjson, new_sev, False)
            )

            for dep_id, live in self.live.items():
                if pkg_key in live["running"] or advisory_id in live["held"]:
                    self._apply_moment_to(
                        self.live, dep_id, day, seq, None, advisory_id, self.adv_revs, self.adv_gone
                    )
                    self.dep_max_moment[dep_id] = (day, seq)
                    self._sync_dep_exposure_mirror(dep_id)
            self._refresh_adv_fix_by_mirror(advisory_id, new_sev)

            self.idempotency[(caller_id, key)] = (path, bhash, 200, resp_json)
            return (200, resp_json)

    def withdraw_advisory(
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
            if adv["withdrawn_day"] is not None:
                return self._record_and_return_error(
                    caller_id, key, path, bhash, 409, "withdrawn", "advisory has already been withdrawn"
                )

            updated = _format_advisory(adv)
            updated["withdrawn_day"] = day
            resp_json = canonical_json({"advisory": updated})

            self._conn.execute("BEGIN IMMEDIATE")
            try:
                seq = self._bump_seq_tx()
                self._conn.execute(
                    "UPDATE advisories SET withdrawn_day = ?, withdrawn_seq = ? "
                    "WHERE advisory_id = ?",
                    (day, seq, advisory_id),
                )
                self._conn.execute(
                    "INSERT INTO advisory_revisions "
                    "(seq, day, advisory_id, ranges_json, severity, is_withdrawal) "
                    "VALUES (?, ?, ?, NULL, NULL, 1)",
                    (seq, day, advisory_id),
                )
                advanced = self._record_watermark_tx(day, seq)
                self._save_idempotency_tx(caller_id, key, path, bhash, 200, resp_json)
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

            self.next_seq = seq + 1
            self._apply_watermark_mirror(day, seq, advanced)
            adv["withdrawn_day"] = day
            adv["_withdrawn_seq"] = seq
            self.adv_gone[advisory_id] = (day, seq)
            self.adv_revs_raw.setdefault(advisory_id, []).append(
                (day, seq, None, None, True)
            )

            pkg_key: PkgKey = (adv["ecosystem"], adv["package"])
            for dep_id, live in self.live.items():
                if advisory_id in live["held"] or pkg_key in live["running"]:
                    self._apply_moment_to(
                        self.live, dep_id, day, seq, None, advisory_id, self.adv_revs, self.adv_gone
                    )
                    self.dep_max_moment[dep_id] = (day, seq)
                    self._sync_dep_exposure_mirror(dep_id)

            self.idempotency[(caller_id, key)] = (path, bhash, 200, resp_json)
            return (200, resp_json)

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
        since = body.get("since")

        with self._lock:
            replay = self._check_idempotency(caller_id, key, path, bhash)
            if replay is not None:
                return replay
            if day < self.highest_day:
                return self._record_and_return_error(
                    caller_id, key, path, bhash, 409, "stale_time", "day is older than highest accepted day"
                )
            adv = self.advisories[advisory_id]
            if adv["withdrawn_day"] is not None:
                return self._record_and_return_error(
                    caller_id, key, path, bhash, 409, "withdrawn", "advisory has been withdrawn"
                )
            if adv["exploited_day"] is not None:
                return self._record_and_return_error(
                    caller_id, key, path, bhash, 409, "already_exploited", "advisory already flagged exploited"
                )
            if since is not None and since < adv["published_day"]:
                return self._record_and_return_error(
                    caller_id, key, path, bhash, 409, "before_publication", "since cannot be earlier than published_day"
                )

            exp_day = since if since is not None else day
            updated = _format_advisory(adv)
            updated["exploited_day"] = exp_day
            resp_json = canonical_json({"advisory": updated})

            self._conn.execute("BEGIN IMMEDIATE")
            try:
                seq = self._bump_seq_tx()
                self._conn.execute(
                    "UPDATE advisories SET exploited_day = ? WHERE advisory_id = ?",
                    (exp_day, advisory_id),
                )
                self._conn.execute(
                    "INSERT INTO advisory_exploits (seq, day, advisory_id, exploited_day) "
                    "VALUES (?, ?, ?, ?)",
                    (seq, day, advisory_id, exp_day),
                )
                advanced = self._record_watermark_tx(day, seq)
                self._save_idempotency_tx(caller_id, key, path, bhash, 200, resp_json)
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

            self.next_seq = seq + 1
            self._apply_watermark_mirror(day, seq, advanced)
            adv["exploited_day"] = exp_day
            self.adv_exploits.setdefault(advisory_id, []).append((day, seq, exp_day))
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
            min_allowed = max(self.min_scan_day, self.highest_day - LATE_SCAN_WINDOW)
            if day < min_allowed:
                return self._record_and_return_error(
                    caller_id,
                    key,
                    path,
                    bhash,
                    409,
                    "stale_time",
                    "scan day is too old",
                )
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

            new_pkgs: dict[PkgKey, str] = {
                (item["ecosystem"], item["package"]): item["version"]
                for item in pkg_list
            }
            encoded_pkgs = _encode_dep_packages(new_pkgs)

            dep = self.deployments[deployment_id]
            prev_lsd = dep["last_scan_day"]
            # Determine whether this scan becomes the deployment's latest (by highest day;
            # ties broken by acceptance order, and this scan has the newest seq).
            becomes_latest = prev_lsd is None or day >= prev_lsd
            out_pkgs = new_pkgs if becomes_latest else dep["packages"]
            out_lsd = day if becomes_latest else prev_lsd
            out_encoded = encoded_pkgs if becomes_latest else _encode_dep_packages(out_pkgs)

            resp_json = canonical_json(
                {
                    "deployment": _format_deployment_fields(
                        deployment_id,
                        dep["team_id"],
                        dep["criticality"],
                        dep["windows"],
                        out_pkgs,
                        out_lsd,
                    )
                }
            )

            self._conn.execute("BEGIN IMMEDIATE")
            try:
                seq = self._bump_seq_tx()
                self._conn.execute(
                    "INSERT INTO scans (seq, day, deployment_id, packages_json) "
                    "VALUES (?, ?, ?, ?)",
                    (seq, day, deployment_id, encoded_pkgs),
                )
                if becomes_latest:
                    self._conn.execute(
                        "UPDATE deployments SET packages_json = ?, last_scan_day = ? "
                        "WHERE deployment_id = ?",
                        (out_encoded, out_lsd, deployment_id),
                    )
                advanced = self._record_watermark_tx(day, seq)
                self._save_idempotency_tx(caller_id, key, path, bhash, 200, resp_json)
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

            self.next_seq = seq + 1
            self._apply_watermark_mirror(day, seq, advanced)
            self.scan_vkeys[seq] = {pk: parse_version(pk[0], v) for pk, v in new_pkgs.items()}
            self.scan_via[seq] = self._compute_via_for_pkgs(new_pkgs)

            prev_max_m = self.dep_max_moment.get(deployment_id)
            scans_list = self.scans_by_dep.setdefault(deployment_id, [])
            is_late_for_dep = (
                day < self.highest_day
                or (prev_max_m is not None and (day, seq) < prev_max_m)
            )
            if is_late_for_dep:
                # Insert in (day, seq) sorted position and rebuild this deployment only.
                scans_list.append((seq, day, new_pkgs))
                scans_list.sort(key=lambda s: (s[1], s[0]))
            else:
                scans_list.append((seq, day, new_pkgs))
            self.ran_by_dep.setdefault(deployment_id, set()).update(new_pkgs.keys())

            if becomes_latest:
                dep["packages"] = new_pkgs
                dep["last_scan_day"] = day

            if is_late_for_dep:
                self._rebuild_dep_live(deployment_id)
            else:
                self._apply_moment_to(
                    self.live,
                    deployment_id,
                    day,
                    seq,
                    new_pkgs,
                    None,
                    self.adv_revs,
                    self.adv_gone,
                )
                self.dep_max_moment[deployment_id] = (day, seq)
                self._sync_dep_exposure_mirror(deployment_id)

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
            win_json = canonical_json(new_windows)
            resp_json = canonical_json(
                {
                    "deployment": _format_deployment_fields(
                        deployment_id,
                        dep["team_id"],
                        new_crit,
                        new_windows,
                        dep["packages"],
                        dep["last_scan_day"],
                    )
                }
            )

            self._conn.execute("BEGIN IMMEDIATE")
            try:
                seq = self._bump_seq_tx()
                self._conn.execute(
                    "UPDATE deployments SET criticality = ?, windows_json = ? "
                    "WHERE deployment_id = ?",
                    (new_crit, win_json, deployment_id),
                )
                self._conn.execute(
                    "INSERT INTO meta_history "
                    "(seq, day, deployment_id, criticality, windows_json) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (seq, day, deployment_id, new_crit, win_json),
                )
                advanced = self._record_watermark_tx(day, seq)
                self._save_idempotency_tx(caller_id, key, path, bhash, 200, resp_json)
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

            self.next_seq = seq + 1
            self._apply_watermark_mirror(day, seq, advanced)
            dep["criticality"] = new_crit
            dep["windows"] = new_windows
            self.meta_history.setdefault(deployment_id, []).append(
                (seq, day, new_crit, list(new_windows))
            )
            self.idempotency[(caller_id, key)] = (path, bhash, 200, resp_json)
            return (200, resp_json)

    def create_acceptance(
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
        adv_id = body["advisory_id"]
        day = body["day"]
        until_day = body["until"]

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
            if adv_id not in self.exposures_by_deployment.get(dep_id, ()):
                return self._record_and_return_error(
                    caller_id,
                    key,
                    path,
                    bhash,
                    409,
                    "not_exposed",
                    "deployment has no open exposure to advisory",
                )

            resp_json = canonical_json(
                {
                    "acceptance": {
                        "deployment_id": dep_id,
                        "advisory_id": adv_id,
                        "from": day,
                        "until": until_day,
                    }
                }
            )

            self._conn.execute("BEGIN IMMEDIATE")
            try:
                seq = self._bump_seq_tx()
                self._conn.execute(
                    "INSERT INTO acceptances "
                    "(seq, day, deployment_id, advisory_id, from_day, until_day) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (seq, day, dep_id, adv_id, day, until_day),
                )
                advanced = self._record_watermark_tx(day, seq)
                self._save_idempotency_tx(caller_id, key, path, bhash, 201, resp_json)
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

            self.next_seq = seq + 1
            self._apply_watermark_mirror(day, seq, advanced)
            self.acceptances_by_pair.setdefault((dep_id, adv_id), []).append(
                (seq, day, day, until_day)
            )
            self.acceptances_list.append((seq, day, dep_id, adv_id, day, until_day))
            self.idempotency[(caller_id, key)] = (path, bhash, 201, resp_json)
            return (201, resp_json)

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

            accepted_until_by_pair: dict[tuple[str, str], int] = {}
            for pair, alist in self.acceptances_by_pair.items():
                best: int | None = None
                for _s, _d, from_d, until_d in alist:
                    if from_d <= day <= until_d:
                        if best is None or until_d > best:
                            best = until_d
                if best is not None:
                    accepted_until_by_pair[pair] = best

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
                accepted_until_by_pair=accepted_until_by_pair,
            )
            plan_obj = {"day": day, "slots": slots, "upgrades": upgrades}
            resp_json = canonical_json({"plan": plan_obj})

            self._conn.execute("BEGIN IMMEDIATE")
            try:
                seq = self._bump_seq_tx()
                self._conn.execute(
                    "INSERT INTO plans (day, slots, upgrades_json) VALUES (?, ?, ?)",
                    (day, slots, canonical_json(upgrades)),
                )
                advanced = self._record_watermark_tx(day, seq)
                self._save_idempotency_tx(caller_id, key, path, bhash, 201, resp_json)
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

            self.next_seq = seq + 1
            self._apply_watermark_mirror(day, seq, advanced)
            self.plans[day] = plan_obj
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
            crit, windows = self._get_crit_at_from(deployment_id, as_of, self.meta_history)
            if self.s3_baseline_day is not None and as_of < self.s3_baseline_day:
                lsd, pkgs = _get_s3_hist_at(
                    self.s3_base_scans.get(deployment_id), as_of, (None, {})
                )
            else:
                lsd = None
                pkgs = {}
                if self.s3_baseline_day is not None:
                    base_cur = self.s3_base_current.get(deployment_id)
                    if base_cur is not None and base_cur[0] is not None:
                        lsd, pkgs = base_cur
                for _seq, sday, spkgs in self.scans_by_dep.get(deployment_id, ()):
                    if sday <= as_of:
                        pkgs = spkgs
                        if lsd is None or sday > lsd:
                            lsd = sday
                    else:
                        break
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
        known: int | None = None,
    ) -> str | None:
        with self._lock:
            if deployment_id is not None:
                dep = self.deployments.get(deployment_id)
                if dep is None:
                    return None
                if role == "team" and dep["team_id"] != team_id:
                    return None
            if as_of is not None:
                self._validate_as_of_locked(as_of)
                if known is not None:
                    self._validate_known_locked(as_of, known)
            elif known is not None:
                raise ValidationError("known requires as_of")

            all_rows, _summary = self._get_snapshot(as_of, known)
            rows: list[dict[str, Any]] = []
            has_more = False
            for rec in all_rows:
                did = rec["deployment_id"]
                if deployment_id is not None and did != deployment_id:
                    continue
                if role == "team" and self.deployments[did]["team_id"] != team_id:
                    continue
                if ecosystem is not None and rec["ecosystem"] != ecosystem:
                    continue
                if after is not None and (did, rec["advisory_id"]) <= after:
                    continue
                if len(rows) >= limit:
                    has_more = True
                    break
                rows.append(rec)
            return canonical_json({"exposures": rows, "has_more": has_more})

    def get_summary(
        self, *, as_of: int | None = None, known: int | None = None
    ) -> str:
        with self._lock:
            if as_of is not None:
                self._validate_as_of_locked(as_of)
                if known is not None:
                    self._validate_known_locked(as_of, known)
            elif known is not None:
                raise ValidationError("known requires as_of")
            _rows, summary = self._get_snapshot(as_of, known)
            return canonical_json(summary)
