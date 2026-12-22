"""Comprehensive Stage 4 specification & regression tests (host-mode, stdlib + pytest/httpx/playwright)."""
from __future__ import annotations

import copy
import hashlib
import json
import os
import random
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import httpx
import pytest

STAGE4_DIR = Path(__file__).resolve().parents[1]
STAGE3_DIR = STAGE4_DIR.parent / "stage-3"
STARFIELD_TEST_DIR = Path(
    r"C:\Users\user\band-work\starfield-buildathon-2026\challenges\exposure\test"
)
PYTHON = sys.executable
CHROMIUM_1117 = Path(
    r"C:\Users\user\AppData\Local\ms-playwright\chromium-1117\chrome-win\chrome.exe"
)

if str(STARFIELD_TEST_DIR) not in sys.path:
    sys.path.insert(0, str(STARFIELD_TEST_DIR))
if str(STAGE4_DIR) not in sys.path:
    sys.path.insert(0, str(STAGE4_DIR))

import planner as s4_planner  # noqa: E402
import store as s4_store  # noqa: E402
import versions as s4_versions  # noqa: E402
import world_4 as sim4  # noqa: E402


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait_health(base_url: str, timeout: float = 15.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            r = httpx.get(f"{base_url}/health", timeout=1.0)
            if r.status_code == 200:
                return
        except Exception:
            time.sleep(0.05)
    raise RuntimeError(f"Service did not start at {base_url}")


def _cleanup_db(db_path: Path) -> None:
    for ext in ("", "-wal", "-shm"):
        p = Path(str(db_path) + ext)
        if p.exists():
            try:
                p.unlink()
            except OSError:
                pass


class _ServerHandle:
    def __init__(self, script_dir: Path, db_path: Path):
        self.script_dir = script_dir
        self.db_path = db_path
        self.port = _free_port()
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.proc: subprocess.Popen[bytes] | None = None
        self.start()

    def start(self) -> None:
        env = os.environ.copy()
        env["PORT"] = str(self.port)
        env["EXPOSURE_DB"] = str(self.db_path)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        self.proc = subprocess.Popen(
            [PYTHON, "-u", "server.py"],
            cwd=str(self.script_dir),
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        _wait_health(self.base_url)

    def kill_hard(self) -> None:
        if self.proc is not None and self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=5)
        self.proc = None

    def stop(self) -> None:
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        self.proc = None


@pytest.fixture()
def s4(tmp_path: Path):
    db = tmp_path / "s4.db"
    srv = _ServerHandle(STAGE4_DIR, db)
    try:
        yield srv
    finally:
        srv.stop()
        _cleanup_db(db)


def _reset(
    base_url: str,
    *,
    teams: list[dict[str, str]] | None = None,
    deployments: list[dict[str, Any]] | None = None,
) -> dict[str, str]:
    toks = {
        "feed": "tok-feed",
        "scanner": "tok-scan",
        "ops": "tok-ops",
        "t1": "tok-t1",
        "t2": "tok-t2",
    }
    if teams is None:
        teams = [
            {"team_id": "t1", "token": toks["t1"]},
            {"team_id": "t2", "token": toks["t2"]},
        ]
    if deployments is None:
        deployments = [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]},
            {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
        ]
    r = httpx.post(
        f"{base_url}/_test/reset",
        json={
            "teams": teams,
            "deployments": deployments,
            "feed_token": toks["feed"],
            "scanner_token": toks["scanner"],
            "ops_token": toks["ops"],
        },
        timeout=10.0,
    )
    assert r.status_code == 204, r.text
    return toks


_KEY_SEQ = 0


def _post(
    base_url: str,
    path: str,
    token: str,
    body: dict[str, Any],
    key: str | None = None,
) -> httpx.Response:
    global _KEY_SEQ
    if key is None:
        _KEY_SEQ += 1
        key = f"k-{_KEY_SEQ}"
    return httpx.post(
        f"{base_url}{path}",
        json=body,
        headers={"Authorization": f"Bearer {token}", "Idempotency-Key": key},
        timeout=10.0,
    )


def _get(
    base_url: str, path: str, token: str, params: dict[str, Any] | None = None
) -> httpx.Response:
    return httpx.get(
        f"{base_url}{path}",
        params=params,
        headers={"Authorization": f"Bearer {token}"},
        timeout=10.0,
    )


def _assert_err(resp: httpx.Response, status: int, code: str) -> None:
    assert resp.status_code == status, f"expected {status} {code}, got {resp.status_code}: {resp.text}"
    err = resp.json()["error"]
    assert err["code"] == code, f"expected code {code}, got {err}"


def _seed_basic(base_url: str, toks: dict[str, str]) -> None:
    for v in ("1.0.0", "1.1.0", "1.2.0", "1.3.0"):
        assert _post(
            base_url,
            "/releases",
            toks["feed"],
            {"package": "libz", "version": v, "day": 0},
        ).status_code == 201
    r = _post(
        base_url,
        "/advisories",
        toks["feed"],
        {
            "advisory_id": "A1",
            "package": "libz",
            "ranges": [{"introduced": None, "fixed": "1.1.0"}],
            "severity": 50,
            "likelihood": 100,
            "day": 0,
        },
    )
    assert r.status_code == 201
    adv = r.json()["advisory"]
    assert adv["amended_day"] is None and adv["withdrawn_day"] is None


# --- 1. Amendments & withdrawals -----------------------------------------------------


def test_amendments_withdrawals_validation_and_idempotency(s4: _ServerHandle) -> None:
    toks = _reset(s4.base_url)
    _seed_basic(s4.base_url, toks)

    # d1 runs 1.0.0, d2 runs 1.1.0
    assert _post(
        s4.base_url,
        "/deployments/d1/scans",
        toks["scanner"],
        {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]},
    ).status_code == 200
    assert _post(
        s4.base_url,
        "/deployments/d2/scans",
        toks["scanner"],
        {"day": 0, "packages": [{"package": "libz", "version": "1.1.0"}]},
    ).status_code == 200

    # Auth / role / path / body checks (§4 order)
    _assert_err(
        _post(s4.base_url, "/advisories/A1/amendments", toks["ops"], {"day": 1, "severity": 80}),
        403,
        "forbidden",
    )
    _assert_err(
        _post(s4.base_url, "/advisories/NOPE/amendments", toks["feed"], {"day": 1}),
        404,
        "not_found",
    )
    _assert_err(
        _post(s4.base_url, "/advisories/A1/amendments", toks["feed"], {"day": 1}),
        422,
        "validation_failed",
    )
    _assert_err(
        _post(s4.base_url, "/advisories/A1/amendments", toks["feed"], {"day": 1, "severity": 101}),
        422,
        "validation_failed",
    )
    _assert_err(
        _post(
            s4.base_url,
            "/advisories/A1/amendments",
            toks["feed"],
            {"day": 1, "ranges": [{"introduced": "2.0.0", "fixed": "1.0.0"}]},
        ),
        422,
        "validation_failed",
    )
    _assert_err(
        _post(s4.base_url, "/advisories/A1/withdrawal", toks["feed"], {"day": 1, "extra": 1}),
        422,
        "validation_failed",
    )

    # Amend ranges on day 3 (expands to < 1.2.0 -> opens d2 on day 3)
    r1 = _post(
        s4.base_url,
        "/advisories/A1/amendments",
        toks["feed"],
        {"day": 3, "ranges": [{"introduced": None, "fixed": "1.2.0"}]},
        key="amend-1",
    )
    assert r1.status_code == 200
    assert r1.json()["advisory"]["amended_day"] == 3
    assert r1.json()["advisory"]["withdrawn_day"] is None
    assert r1.json()["advisory"]["severity"] == 50

    # Idempotent replay & key reuse conflict
    r1_dup = _post(
        s4.base_url,
        "/advisories/A1/amendments",
        toks["feed"],
        {"day": 3, "ranges": [{"introduced": None, "fixed": "1.2.0"}]},
        key="amend-1",
    )
    assert r1_dup.status_code == 200 and r1_dup.text == r1.text
    _assert_err(
        _post(
            s4.base_url,
            "/advisories/A1/amendments",
            toks["feed"],
            {"day": 3, "severity": 90},
            key="amend-1",
        ),
        409,
        "idempotency_key_reuse",
    )

    # Stale amendment refused
    _assert_err(
        _post(s4.base_url, "/advisories/A1/amendments", toks["feed"], {"day": 2, "severity": 90}),
        409,
        "stale_time",
    )

    # Severity amendment on day 5 shifts fix_by for BOTH d1 (opened 0) and d2 (opened 3)
    r2 = _post(
        s4.base_url,
        "/advisories/A1/amendments",
        toks["feed"],
        {"day": 5, "severity": 95},
    )
    assert r2.status_code == 200
    assert r2.json()["advisory"]["amended_day"] == 5

    # Read at day 5: sev 95 -> +7 days
    exps5 = _get(s4.base_url, "/exposures", toks["ops"]).json()["exposures"]
    assert [(e["deployment_id"], e["opened_day"], e["fix_by"]) for e in exps5] == [
        ("d1", 0, 7),
        ("d2", 3, 10),
    ]
    # Read past day 4 (no known): sev was 50 -> +90 days
    exps4 = _get(s4.base_url, "/exposures", toks["ops"], {"as_of": 4}).json()["exposures"]
    assert [(e["deployment_id"], e["opened_day"], e["fix_by"]) for e in exps4] == [
        ("d1", 0, 90),
        ("d2", 3, 93),
    ]

    # Withdraw on day 8
    rw = _post(
        s4.base_url,
        "/advisories/A1/withdrawal",
        toks["feed"],
        {"day": 8},
        key="wd-1",
    )
    assert rw.status_code == 200
    adv_w = rw.json()["advisory"]
    assert adv_w["withdrawn_day"] == 8 and adv_w["amended_day"] == 5 and adv_w["severity"] == 95
    assert _post(
        s4.base_url, "/advisories/A1/withdrawal", toks["feed"], {"day": 8}, key="wd-1"
    ).text == rw.text

    # Withdrawn advisory exposes nothing now, still present as_of=7
    assert _get(s4.base_url, "/exposures", toks["ops"]).json()["exposures"] == []
    assert len(_get(s4.base_url, "/exposures", toks["ops"], {"as_of": 7}).json()["exposures"]) == 2
    assert _get(s4.base_url, "/exposures", toks["ops"], {"as_of": 8}).json()["exposures"] == []

    # Amending, withdrawing, or flagging a withdrawn advisory -> 409 withdrawn
    _assert_err(
        _post(s4.base_url, "/advisories/A1/amendments", toks["feed"], {"day": 8, "severity": 40}),
        409,
        "withdrawn",
    )
    _assert_err(
        _post(s4.base_url, "/advisories/A1/withdrawal", toks["feed"], {"day": 8}),
        409,
        "withdrawn",
    )
    _assert_err(
        _post(s4.base_url, "/advisories/A1/exploited", toks["feed"], {"day": 8}),
        409,
        "withdrawn",
    )


def test_same_day_amendment_close_and_reopen_and_planner_ignores_withdrawn(s4: _ServerHandle) -> None:
    toks = _reset(s4.base_url)
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        assert _post(
            s4.base_url, "/releases", toks["feed"], {"package": "libz", "version": v, "day": 0}
        ).status_code == 201
    assert _post(
        s4.base_url,
        "/advisories",
        toks["feed"],
        {
            "advisory_id": "A1",
            "package": "libz",
            "ranges": [{"introduced": None, "fixed": "1.1.0"}],
            "severity": 50,
            "likelihood": 100,
            "day": 0,
        },
    ).status_code == 201
    assert _post(
        s4.base_url,
        "/deployments/d1/scans",
        toks["scanner"],
        {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]},
    ).status_code == 200

    # Shrink then expand on day 5: closes & reopens -> opened_day becomes 5
    assert _post(
        s4.base_url,
        "/advisories/A1/amendments",
        toks["feed"],
        {"day": 5, "ranges": [{"introduced": "1.1.0", "fixed": "1.2.0"}]},
    ).status_code == 200
    assert _post(
        s4.base_url,
        "/advisories/A1/amendments",
        toks["feed"],
        {"day": 5, "ranges": [{"introduced": None, "fixed": "1.2.0"}]},
    ).status_code == 200
    exps = _get(s4.base_url, "/exposures", toks["ops"]).json()["exposures"]
    assert [(e["deployment_id"], e["opened_day"], e["fix_by"]) for e in exps] == [("d1", 5, 95)]
    # Day 4 still had opened_day 0
    exps4 = _get(s4.base_url, "/exposures", toks["ops"], {"as_of": 4}).json()["exposures"]
    assert [(e["deployment_id"], e["opened_day"], e["fix_by"]) for e in exps4] == [("d1", 0, 90)]

    # Withdraw on day 6 -> plan on day 6 emits no upgrades
    assert _post(
        s4.base_url, "/advisories/A1/withdrawal", toks["feed"], {"day": 6}
    ).status_code == 200
    plan = _post(s4.base_url, "/plans", toks["ops"], {"day": 6, "slots": 5})
    assert plan.status_code == 201 and plan.json()["plan"]["upgrades"] == []


# --- 2. Exploits found late (`since`) ------------------------------------------------


def test_exploited_since_and_known_semantics(s4: _ServerHandle) -> None:
    toks = _reset(s4.base_url)
    for v in ("1.0.0", "1.1.0"):
        assert _post(
            s4.base_url, "/releases", toks["feed"], {"package": "libz", "version": v, "day": 0}
        ).status_code == 201
    assert _post(
        s4.base_url,
        "/advisories",
        toks["feed"],
        {
            "advisory_id": "A1",
            "package": "libz",
            "ranges": [{"introduced": None, "fixed": "1.1.0"}],
            "severity": 50,
            "likelihood": 100,
            "day": 4,
        },
    ).status_code == 201
    assert _post(
        s4.base_url,
        "/deployments/d1/scans",
        toks["scanner"],
        {"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]},
    ).status_code == 200

    # Validation errors on since
    _assert_err(
        _post(s4.base_url, "/advisories/A1/exploited", toks["feed"], {"day": 10, "since": 11}),
        422,
        "validation_failed",
    )
    _assert_err(
        _post(s4.base_url, "/advisories/A1/exploited", toks["feed"], {"day": 10, "since": -1}),
        422,
        "validation_failed",
    )
    _assert_err(
        _post(s4.base_url, "/advisories/A1/exploited", toks["feed"], {"day": 10, "since": True}),
        422,
        "validation_failed",
    )
    # since < published_day (4) -> 409 before_publication
    _assert_err(
        _post(s4.base_url, "/advisories/A1/exploited", toks["feed"], {"day": 10, "since": 3}),
        409,
        "before_publication",
    )
    # Valid late flag on day 10 with since=6
    rf = _post(s4.base_url, "/advisories/A1/exploited", toks["feed"], {"day": 10, "since": 6})
    assert rf.status_code == 200
    assert rf.json()["advisory"]["exploited_day"] == 6
    # Repeat -> 409 already_exploited
    _assert_err(
        _post(s4.base_url, "/advisories/A1/exploited", toks["feed"], {"day": 10, "since": 6}),
        409,
        "already_exploited",
    )

    # Reading the past without known shows exploited=True from day 6 on
    assert _get(s4.base_url, "/exposures", toks["ops"], {"as_of": 5}).json()["exposures"][0]["exploited"] is False
    assert _get(s4.base_url, "/exposures", toks["ops"], {"as_of": 6}).json()["exposures"][0]["exploited"] is True
    # Reading what was known at end of day 8 (before day 10 flag!) shows exploited=False
    assert _get(s4.base_url, "/exposures", toks["ops"], {"as_of": 6, "known": 8}).json()["exposures"][0]["exploited"] is False
    assert _get(s4.base_url, "/summary", toks["ops"], {"as_of": 6, "known": 8}).json()["exploited_open"] == 0
    assert _get(s4.base_url, "/summary", toks["ops"], {"as_of": 6, "known": 8}).json()["risk"] == 150
    # Known at end of day 10 includes the flag!
    assert _get(s4.base_url, "/exposures", toks["ops"], {"as_of": 6, "known": 10}).json()["exposures"][0]["exploited"] is True
    assert _get(s4.base_url, "/summary", toks["ops"], {"as_of": 6, "known": 10}).json()["risk"] == 1500


# --- 3. Late scans & moment-ordered timeline & known watermarks ----------------------


def test_late_scans_split_reopen_via_and_known_watermarks(s4: _ServerHandle) -> None:
    toks = _reset(s4.base_url)
    for pkg in ("app", "libz"):
        for v in ("1.0.0", "1.1.0"):
            reqs = (
                [{"package": "libz", "range": {"introduced": None, "fixed": None}}]
                if pkg == "app"
                else []
            )
            assert _post(
                s4.base_url,
                "/releases",
                toks["feed"],
                {"package": pkg, "version": v, "day": 0, "requires": reqs},
            ).status_code == 201
    assert _post(
        s4.base_url,
        "/advisories",
        toks["feed"],
        {
            "advisory_id": "A1",
            "package": "libz",
            "ranges": [{"introduced": None, "fixed": "1.1.0"}],
            "severity": 50,
            "likelihood": 100,
            "day": 0,
        },
    ).status_code == 201

    # d1 runs libz 1.0.0 on day 0, and app+libz 1.0.0 on day 10 (continuous exposure opened_day=0)
    assert _post(
        s4.base_url,
        "/deployments/d1/scans",
        toks["scanner"],
        {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]},
    ).status_code == 200
    assert _post(
        s4.base_url,
        "/deployments/d1/scans",
        toks["scanner"],
        {
            "day": 10,
            "packages": [
                {"package": "app", "version": "1.0.0"},
                {"package": "libz", "version": "1.0.0"},
            ],
        },
    ).status_code == 200
    # Advance highest_day to 18
    assert _post(
        s4.base_url, "/releases", toks["feed"], {"package": "marker", "version": "1.0.0", "day": 18}
    ).status_code == 201

    # Day 3 is 15 days behind 18 -> 409 stale_time
    _assert_err(
        _post(s4.base_url, "/deployments/d1/scans", toks["scanner"], {"day": 3, "packages": []}),
        409,
        "stale_time",
    )
    # Day 4 is 14 days behind 18 -> accepted! Splits [0, 10+] into [0, 4) and [10, None)
    r_late = _post(
        s4.base_url,
        "/deployments/d1/scans",
        toks["scanner"],
        {"day": 4, "packages": [{"package": "libz", "version": "1.1.0"}]},
    )
    assert r_late.status_code == 200
    # Current deployment state & last_scan_day remain from day 10!
    dep_now = r_late.json()["deployment"]
    assert dep_now["last_scan_day"] == 10
    assert len(dep_now["packages"]) == 2
    assert _get(s4.base_url, "/deployments/d1", toks["ops"]).json()["deployment"]["last_scan_day"] == 10

    # Current exposure now has opened_day=10 (split by day 4 late scan) and via=["app"]!
    now_exps = _get(s4.base_url, "/exposures", toks["ops"]).json()["exposures"]
    assert [(e["opened_day"], e["fix_by"], e["via"]) for e in now_exps] == [(10, 100, ["app"])]

    # Reading the past WITHOUT known reflects the late scan!
    assert _get(s4.base_url, "/exposures", toks["ops"], {"as_of": 5}).json()["exposures"] == []
    assert _get(s4.base_url, "/exposures", toks["ops"], {"as_of": 3}).json()["exposures"][0]["opened_day"] == 0
    assert _get(s4.base_url, "/deployments/d1", toks["ops"], {"as_of": 5}).json()["deployment"]["last_scan_day"] == 4
    assert _get(s4.base_url, "/deployments/d1", toks["ops"], {"as_of": 5}).json()["deployment"]["packages"] == [
        {"ecosystem": "plain", "package": "libz", "version": "1.1.0"}
    ]

    # Reading what was known at end of day 12 (before day 18 late scan arrived) still shows exposure open!
    k12 = _get(s4.base_url, "/exposures", toks["ops"], {"as_of": 5, "known": 12}).json()["exposures"]
    assert [(e["opened_day"], e["fix_by"], e["via"]) for e in k12] == [(0, 90, ["libz"])]
    k12_10 = _get(s4.base_url, "/exposures", toks["ops"], {"as_of": 10, "known": 12}).json()["exposures"]
    assert [(e["opened_day"], e["fix_by"], e["via"]) for e in k12_10] == [(0, 90, ["app"])]
    # Known at end of day 18 includes the late scan!
    assert _get(s4.base_url, "/exposures", toks["ops"], {"as_of": 5, "known": 18}).json()["exposures"] == []

    # Query param validation & ordering
    _assert_err(_get(s4.base_url, "/exposures", toks["ops"], {"known": 10}), 422, "validation_failed")
    _assert_err(_get(s4.base_url, "/exposures", toks["ops"], {"as_of": 5, "known": 4}), 422, "validation_failed")
    _assert_err(_get(s4.base_url, "/exposures", toks["ops"], {"as_of": 5, "known": 19}), 422, "validation_failed")
    _assert_err(_get(s4.base_url, "/exposures", toks["ops"], {"as_of": "01"}), 422, "validation_failed")
    _assert_err(_get(s4.base_url, "/exposures", toks["ops"], {"as_of": 0, "known": "05"}), 422, "validation_failed")
    _assert_err(_get(s4.base_url, "/exposures", toks["ops"], {"limit": "05"}), 422, "validation_failed")
    _assert_err(_get(s4.base_url, "/deployments/d1", toks["ops"], {"as_of": 5, "known": 10}), 422, "validation_failed")
    _assert_err(_get(s4.base_url, "/summary", toks["ops"], {"known": 10}), 422, "validation_failed")


def test_late_scan_after_earlier_last_scan_respects_intervening_amendment(s4: _ServerHandle) -> None:
    toks = _reset(s4.base_url)
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        assert _post(
            s4.base_url, "/releases", toks["feed"], {"package": "libz", "version": v, "day": 0}
        ).status_code == 201
    assert _post(
        s4.base_url,
        "/advisories",
        toks["feed"],
        {
            "advisory_id": "A1",
            "package": "libz",
            "ranges": [{"introduced": None, "fixed": "1.1.0"}],
            "severity": 50,
            "likelihood": 100,
            "day": 0,
        },
    ).status_code == 201
    assert _post(
        s4.base_url,
        "/deployments/d1/scans",
        toks["scanner"],
        {"day": 2, "packages": [{"package": "libz", "version": "1.2.0"}]},
    ).status_code == 200
    # Amendment on day 10 widens to < 1.2.0
    assert _post(
        s4.base_url,
        "/advisories/A1/amendments",
        toks["feed"],
        {"day": 10, "ranges": [{"introduced": None, "fixed": "1.2.0"}]},
    ).status_code == 200
    # Late scan dated day 5 reports 1.1.0 (not covered on day 5, covered on day 10!)
    r = _post(
        s4.base_url,
        "/deployments/d1/scans",
        toks["scanner"],
        {"day": 5, "packages": [{"package": "libz", "version": "1.1.0"}]},
    )
    assert r.status_code == 200
    assert r.json()["deployment"]["last_scan_day"] == 5
    exps = _get(s4.base_url, "/exposures", toks["ops"]).json()["exposures"]
    assert [(e["opened_day"], e["version"]) for e in exps] == [(10, "1.1.0")]
    assert _get(s4.base_url, "/exposures", toks["ops"], {"as_of": 6}).json()["exposures"] == []


# --- 4. Accepted risk & Rule 4 -------------------------------------------------------


def test_acceptances_auth_overlap_overdue_weight_and_rule4(s4: _ServerHandle) -> None:
    toks = _reset(s4.base_url)
    for v in ("1.0.0", "1.1.0"):
        assert _post(
            s4.base_url, "/releases", toks["feed"], {"package": "libz", "version": v, "day": 0}
        ).status_code == 201
    assert _post(
        s4.base_url,
        "/advisories",
        toks["feed"],
        {
            "advisory_id": "A1",
            "package": "libz",
            "ranges": [{"introduced": None, "fixed": "1.1.0"}],
            "severity": 95,  # fix_by = opened + 7
            "likelihood": 100,
            "day": 0,
        },
    ).status_code == 201
    assert _post(
        s4.base_url,
        "/deployments/d1/scans",
        toks["scanner"],
        {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]},
    ).status_code == 200
    assert _post(
        s4.base_url, "/advisories/A1/exploited", toks["feed"], {"day": 10}
    ).status_code == 200

    # Role / ownership / validation / not_exposed
    _assert_err(
        _post(
            s4.base_url,
            "/acceptances",
            toks["feed"],
            {"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 10},
        ),
        403,
        "forbidden",
    )
    _assert_err(
        _post(
            s4.base_url,
            "/acceptances",
            toks["t2"],
            {"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 10},
        ),
        404,
        "not_found",
    )
    _assert_err(
        _post(
            s4.base_url,
            "/acceptances",
            toks["t1"],
            {"deployment_id": "d1", "advisory_id": "NOPE", "until": 20, "day": 10},
        ),
        409,
        "not_exposed",
    )
    _assert_err(
        _post(
            s4.base_url,
            "/acceptances",
            toks["t1"],
            {"deployment_id": "d1", "advisory_id": "A1", "until": 9, "day": 10},
        ),
        422,
        "validation_failed",
    )

    # Before acceptance: overdue=True, exploited=True, risk = 3*95*10*5 = 14250
    s_before = _get(s4.base_url, "/summary", toks["ops"]).json()
    assert s_before["overdue"] == 1 and s_before["exploited_open"] == 1 and s_before["risk"] == 14250

    # Accept until 15 (t1 own)
    ra1 = _post(
        s4.base_url,
        "/acceptances",
        toks["t1"],
        {"deployment_id": "d1", "advisory_id": "A1", "until": 15, "day": 10},
        key="acc-1",
    )
    assert ra1.status_code == 201
    assert ra1.json()["acceptance"] == {
        "deployment_id": "d1",
        "advisory_id": "A1",
        "from": 10,
        "until": 15,
    }
    assert _post(
        s4.base_url,
        "/acceptances",
        toks["t1"],
        {"deployment_id": "d1", "advisory_id": "A1", "until": 15, "day": 10},
        key="acc-1",
    ).text == ra1.text

    # Overlapping acceptance by ops until 25 -> accepted_until becomes 25
    ra2 = _post(
        s4.base_url,
        "/acceptances",
        toks["ops"],
        {"deployment_id": "d1", "advisory_id": "A1", "until": 25, "day": 12},
    )
    assert ra2.status_code == 201
    exp12 = _get(s4.base_url, "/exposures", toks["ops"]).json()["exposures"][0]
    assert exp12["accepted_until"] == 25
    assert exp12["overdue"] is False
    assert exp12["exploited"] is True
    s12 = _get(s4.base_url, "/summary", toks["ops"]).json()
    assert s12["open_exposures"] == 1 and s12["overdue"] == 0 and s12["exploited_open"] == 1 and s12["risk"] == 0

    # Plan on day 12: Rule 4 excludes accepted exposure -> emits NO upgrades!
    p12 = _post(s4.base_url, "/plans", toks["ops"], {"day": 12, "slots": 5})
    assert p12.status_code == 201 and p12.json()["plan"]["upgrades"] == []

    # Past day 9 (before acceptance): overdue=True, accepted_until=None
    exp9 = _get(s4.base_url, "/exposures", toks["ops"], {"as_of": 9}).json()["exposures"][0]
    assert exp9["accepted_until"] is None and exp9["overdue"] is True

    # Day 26 (after expiry): accepted_until=None, overdue=True, plan DOES upgrade!
    assert _post(
        s4.base_url, "/releases", toks["feed"], {"package": "marker", "version": "1.0.0", "day": 26}
    ).status_code == 201
    exp26 = _get(s4.base_url, "/exposures", toks["ops"]).json()["exposures"][0]
    assert exp26["accepted_until"] is None and exp26["overdue"] is True
    p26 = _post(s4.base_url, "/plans", toks["ops"], {"day": 26, "slots": 5})
    assert len(p26.json()["plan"]["upgrades"]) == 1


# --- 5. Stage 3 -> Stage 4 import + Stage 4 round-trip -------------------------------


def test_stage3_to_stage4_import_and_stage4_roundtrip(tmp_path: Path, s4: _ServerHandle) -> None:
    db3 = tmp_path / "s3.db"
    s3 = _ServerHandle(STAGE3_DIR, db3)
    try:
        toks = _reset(s3.base_url)
        assert _post(
            s3.base_url,
            "/releases",
            toks["feed"],
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0},
        ).status_code == 201
        assert _post(
            s3.base_url,
            "/releases",
            toks["feed"],
            {"ecosystem": "wren", "package": "libz", "version": "1.1.0", "day": 0},
        ).status_code == 201
        assert _post(
            s3.base_url,
            "/releases",
            toks["feed"],
            {
                "ecosystem": "wren",
                "package": "app",
                "version": "1.0.0",
                "day": 0,
                "requires": [{"package": "libz", "range": {"introduced": None, "fixed": None}}],
            },
        ).status_code == 201
        r_adv = _post(
            s3.base_url,
            "/advisories",
            toks["feed"],
            {
                "advisory_id": "A1",
                "ecosystem": "wren",
                "package": "libz",
                "ranges": [{"introduced": None, "fixed": "1.1.0"}],
                "severity": 50,
                "likelihood": 100,
                "day": 2,
            },
            key="s3-adv-key",
        )
        assert r_adv.status_code == 201
        s3_adv_text = r_adv.text
        assert _post(
            s3.base_url,
            "/deployments/d1/scans",
            toks["scanner"],
            {
                "day": 5,
                "packages": [
                    {"ecosystem": "wren", "package": "app", "version": "1.0.0"},
                    {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                ],
            },
        ).status_code == 200
        assert _post(
            s3.base_url, "/releases", toks["feed"], {"ecosystem": "wren", "package": "marker", "version": "1.0.0", "day": 10}
        ).status_code == 201
        exported_s3 = httpx.get(f"{s3.base_url}/_test/export", timeout=10.0).json()
    finally:
        s3.stop()
        _cleanup_db(db3)

    # Import Stage 3 export into Stage 4
    imp = httpx.post(f"{s4.base_url}/_test/import", json=exported_s3, timeout=10.0)
    assert imp.status_code == 204, imp.text

    # Stage 3 advisory has amended_day=null, withdrawn_day=null
    adv = _get(s4.base_url, "/advisories/A1", toks["ops"]).json()["advisory"]
    assert adv["amended_day"] is None and adv["withdrawn_day"] is None
    # Idempotency response from Stage 3 is repeated verbatim
    replay = _post(
        s4.base_url,
        "/advisories",
        toks["feed"],
        {
            "advisory_id": "A1",
            "ecosystem": "wren",
            "package": "libz",
            "ranges": [{"introduced": None, "fixed": "1.1.0"}],
            "severity": 50,
            "likelihood": 100,
            "day": 2,
        },
        key="s3-adv-key",
    )
    assert replay.status_code == 201 and replay.text == s3_adv_text

    # Current exposure has accepted_until=null, via=["app"], opened_day=5
    exps = _get(s4.base_url, "/exposures", toks["ops"]).json()["exposures"]
    assert len(exps) == 1 and exps[0]["accepted_until"] is None and exps[0]["via"] == ["app"] and exps[0]["opened_day"] == 5

    # Scan dated < highest_day (10) -> 409 stale_time
    _assert_err(
        _post(s4.base_url, "/deployments/d1/scans", toks["scanner"], {"day": 9, "packages": []}),
        409,
        "stale_time",
    )
    # known < highest_day (10) -> 422 validation_failed; known == 10 -> 200; as_of=5 (no known) -> 200
    _assert_err(
        _get(s4.base_url, "/exposures", toks["ops"], {"as_of": 5, "known": 9}),
        422,
        "validation_failed",
    )
    assert _get(s4.base_url, "/exposures", toks["ops"], {"as_of": 5}).status_code == 200
    assert _get(s4.base_url, "/exposures", toks["ops"], {"as_of": 5, "known": 10}).status_code == 200

    # Continue quarter: late exploit flag on day 12 with since=4, amendment on day 12, acceptance, late scan at day 10
    assert _post(
        s4.base_url, "/advisories/A1/exploited", toks["feed"], {"day": 12, "since": 4}
    ).status_code == 200
    assert _post(
        s4.base_url, "/advisories/A1/amendments", toks["feed"], {"day": 12, "severity": 95}
    ).status_code == 200
    assert _post(
        s4.base_url,
        "/acceptances",
        toks["t1"],
        {"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 12},
    ).status_code == 201
    # Late scan at day 10 (== min_scan_day) allowed!
    assert _post(
        s4.base_url,
        "/deployments/d1/scans",
        toks["scanner"],
        {"day": 10, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]},
    ).status_code == 200

    # Verify (as_of=5, known=10) vs (as_of=5, known=12)
    assert _get(s4.base_url, "/exposures", toks["ops"], {"as_of": 5, "known": 10}).json()["exposures"][0]["exploited"] is False
    assert _get(s4.base_url, "/exposures", toks["ops"], {"as_of": 5, "known": 12}).json()["exposures"][0]["exploited"] is True
    assert _get(s4.base_url, "/exposures", toks["ops"], {"as_of": 10, "known": 10}).json()["exposures"][0]["via"] == ["app"]
    assert _get(s4.base_url, "/exposures", toks["ops"], {"as_of": 10, "known": 12}).json()["exposures"][0]["via"] == ["libz"]

    # Round-trip Stage 4 export -> import preserves everything including min_known/min_scan_day
    exp_s4 = httpx.get(f"{s4.base_url}/_test/export", timeout=10.0).json()
    tampered = copy.deepcopy(exp_s4)
    tampered["payload"]["highest_day"] = 999
    assert httpx.post(f"{s4.base_url}/_test/import", json=tampered, timeout=10.0).status_code == 422
    assert httpx.post(f"{s4.base_url}/_test/import", json=exp_s4, timeout=10.0).status_code == 204
    _assert_err(
        _get(s4.base_url, "/exposures", toks["ops"], {"as_of": 5, "known": 9}),
        422,
        "validation_failed",
    )
    assert _get(s4.base_url, "/exposures", toks["ops"], {"as_of": 10, "known": 10}).json()["exposures"][0]["via"] == ["app"]
    assert _get(s4.base_url, "/exposures", toks["ops"], {"as_of": 10, "known": 12}).json()["exposures"][0]["via"] == ["libz"]
    assert _get(s4.base_url, "/exposures", toks["ops"]).json()["exposures"][0]["accepted_until"] == 20


# --- 6. Hard-kill restart persistence & concurrency ----------------------------------


def test_hard_kill_restart_and_concurrency(s4: _ServerHandle) -> None:
    toks = _reset(s4.base_url)
    _seed_basic(s4.base_url, toks)
    assert _post(
        s4.base_url,
        "/deployments/d1/scans",
        toks["scanner"],
        {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]},
    ).status_code == 200
    assert _post(
        s4.base_url, "/advisories/A1/amendments", toks["feed"], {"day": 5, "severity": 92}, key="k-am"
    ).status_code == 200
    assert _post(
        s4.base_url,
        "/acceptances",
        toks["t1"],
        {"deployment_id": "d1", "advisory_id": "A1", "until": 15, "day": 5},
        key="k-ac",
    ).status_code == 201
    # Advance to day 10 and send late scan for day 2
    assert _post(
        s4.base_url, "/deployments/d2/scans", toks["scanner"], {"day": 10, "packages": [{"package": "libz", "version": "1.0.0"}]}
    ).status_code == 200
    assert _post(
        s4.base_url, "/deployments/d1/scans", toks["scanner"], {"day": 2, "packages": [{"package": "libz", "version": "1.2.0"}]}
    ).status_code == 200

    snap_now = _get(s4.base_url, "/exposures", toks["ops"]).json()
    snap_k5 = _get(s4.base_url, "/exposures", toks["ops"], {"as_of": 3, "known": 5}).json()

    s4.kill_hard()
    s4.start()

    assert _get(s4.base_url, "/exposures", toks["ops"]).json() == snap_now
    assert _get(s4.base_url, "/exposures", toks["ops"], {"as_of": 3, "known": 5}).json() == snap_k5
    assert _post(
        s4.base_url, "/advisories/A1/amendments", toks["feed"], {"day": 5, "severity": 92}, key="k-am"
    ).status_code == 200

    # Concurrent reads and writes produce zero 500s
    def worker(i: int) -> int:
        if i % 3 == 0:
            return _get(s4.base_url, "/exposures", toks["ops"], {"as_of": 3, "known": 5}).status_code
        if i % 3 == 1:
            return _get(s4.base_url, "/summary", toks["ops"], {"as_of": 5, "known": 10}).status_code
        return _post(
            s4.base_url,
            "/releases",
            toks["feed"],
            {"package": f"pkg-{i}", "version": "1.0.0", "day": 10},
        ).status_code

    with ThreadPoolExecutor(max_workers=12) as ex:
        statuses = list(ex.map(worker, range(36)))
    assert all(s in (200, 201) for s in statuses), statuses


# --- 7. Rule 3 & Rule 4 soundness fuzzing with acceptances & withdrawals -------------


def test_rule3_rule4_soundness_with_acceptances_and_withdrawals() -> None:
    rng = random.Random(20261222)
    for trial in range(40):
        eco = rng.choice(["plain", "wren"])
        lib = ("plain", "lib") if eco == "plain" else ("wren", "lib")
        c1 = ("plain", "c1") if eco == "plain" else ("wren", "c1")
        c2 = ("plain", "c2") if eco == "plain" else ("wren", "c2")
        vs = ["1.0.0", "1.1.0", "2.0.0", "3.0.0"]
        releases = {
            lib: {s4_versions.parse_version(eco, v): v for v in vs},
            c1: {s4_versions.parse_version(eco, v): v for v in vs},
            c2: {s4_versions.parse_version(eco, v): v for v in vs},
        }
        v10, v11, v20, v30 = [s4_versions.parse_version(eco, v) for v in vs]
        reqs = {
            c1: {
                v10: [(lib, (None, v11))],
                v11: [(lib, (v11, v20))],
                v20: [(lib, (v11, None))],
                v30: [(lib, (v20, None))],
            },
            c2: {
                v10: [(lib, (None, v11))],
                v11: [(lib, (v11, v30))],
                v20: [(lib, (v11, None))],
                v30: [(lib, (v30, None))],
            },
        }
        advisories = {
            "A1": {
                "advisory_id": "A1",
                "ecosystem": eco,
                "package": "lib",
                "ranges": [{"introduced": None, "fixed": "1.1.0"}],
                "_compiled_ranges": s4_versions.compile_ranges(eco, [{"introduced": None, "fixed": "1.1.0"}]),
                "severity": 60,
                "likelihood": 100,
                "published_day": 0,
                "exploited_day": None,
                "amended_day": None,
                "withdrawn_day": None,
            },
            "A2": {
                "advisory_id": "A2",
                "ecosystem": eco,
                "package": "lib",
                "ranges": [{"introduced": None, "fixed": "2.0.0"}],
                "_compiled_ranges": s4_versions.compile_ranges(eco, [{"introduced": None, "fixed": "2.0.0"}]),
                "severity": 40,
                "likelihood": 100,
                "published_day": 0,
                "exploited_day": None,
                "amended_day": None,
                "withdrawn_day": 1 if rng.random() < 0.5 else None,
            },
        }
        deps = {
            "d1": {
                "deployment_id": "d1",
                "team_id": "t1",
                "criticality": 3,
                "windows": [0],
                "packages": {lib: "1.0.0", c1: "1.0.0", c2: "1.0.0"},
                "last_scan_day": 0,
            }
        }
        exps = {
            "d1": {
                "A1": {
                    "deployment_id": "d1",
                    "advisory_id": "A1",
                    "ecosystem": eco,
                    "package": "lib",
                    "version": "1.0.0",
                    "opened_day": 0,
                    "fix_by": 90,
                }
            }
        }
        if advisories["A2"]["withdrawn_day"] is None:
            exps["d1"]["A2"] = {
                "deployment_id": "d1",
                "advisory_id": "A2",
                "ecosystem": eco,
                "package": "lib",
                "version": "1.0.0",
                "opened_day": 0,
                "fix_by": 180,
            }
        acc = {}
        if rng.random() < 0.4:
            acc[("d1", "A1")] = 30
        if rng.random() < 0.4:
            acc[("d1", "A2")] = 30

        slots = rng.choice([1, 2, 3, 4])
        upgrades = s4_planner.build_plan(
            day=7,
            slots=slots,
            deployments=deps,
            advisories=advisories,
            advisories_by_package={lib: ["A1", "A2"]},
            releases_by_package=releases,
            requires_by_release=reqs,
            yanks_by_package={},
            freezes_by_deployment={},
            exposures_by_deployment=exps,
            accepted_until_by_pair=acc,
        )
        assert s4_versions.plan_slot_cost(upgrades) <= slots
        unaccepted = [
            aid for aid in exps["d1"]
            if ("d1", aid) not in acc and advisories[aid]["withdrawn_day"] is None
        ]
        if not unaccepted:
            assert upgrades == [], f"trial {trial}: expected empty plan when all accepted/withdrawn"
        elif slots >= 3:
            assert upgrades, f"trial {trial}: expected bundle upgrade closing {unaccepted}"
        elif slots <= 2:
            assert upgrades == [], f"trial {trial}: impossible bundle in {slots} slots"


# --- 8. world_4 small quarter audit (incl. failed upgrades & late scans) -------------


def test_world4_small_quarters_audit(s4: _ServerHandle) -> None:
    http = sim4.Http(s4.base_url)
    try:
        for seed, profile in [(11, "standard"), (12, "shared"), (13, "interrupted")]:
            q = sim4.make_quarter(
                seed, deployments=24, teams=3, packages=14, advisories=50, days=35, profile=profile
            )
            played = sim4.World(q, http, stage=4)
            played.play()
            sim4.audit(played, days="all")
    finally:
        http.close()


# --- 9. Dashboard Playwright check (chromium-1117, zero outbound URLs) ---------------


def test_dashboard_stage4_playwright(s4: _ServerHandle) -> None:
    if not CHROMIUM_1117.exists():
        pytest.skip("chromium-1117 not installed locally")
    from playwright.sync_api import sync_playwright

    toks = _reset(s4.base_url)
    _seed_basic(s4.base_url, toks)
    assert _post(
        s4.base_url,
        "/deployments/d1/scans",
        toks["scanner"],
        {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]},
    ).status_code == 200
    assert _post(
        s4.base_url,
        "/acceptances",
        toks["t1"],
        {"deployment_id": "d1", "advisory_id": "A1", "until": 25, "day": 2},
    ).status_code == 201

    external_requests: list[str] = []
    console_errors: list[str] = []
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=str(CHROMIUM_1117), headless=True)
        page = browser.new_page()
        page.on(
            "request",
            lambda req: external_requests.append(req.url)
            if not req.url.startswith(s4.base_url)
            else None,
        )
        page.on(
            "console",
            lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
        )
        page.goto(f"{s4.base_url}/dashboard")
        page.get_by_test_id("dashboard-token").fill("bad-token")
        page.get_by_test_id("dashboard-open").click()
        page.get_by_test_id("dashboard-error").wait_for(state="visible")
        assert "401" in page.get_by_test_id("dashboard-error").inner_text()

        page.get_by_test_id("dashboard-token").fill(toks["ops"])
        page.get_by_test_id("dashboard-open").click()
        page.get_by_test_id("exposure-d1/A1").wait_for(state="visible")
        assert page.get_by_test_id("summary-risk").inner_text() == "0"
        assert "accepted until 25" in page.get_by_test_id("exposure-d1/A1-accepted").inner_text()
        assert page.get_by_test_id("exposure-d1/A1-state").inner_text() == "open"
        browser.close()

    assert external_requests == [], f"Unexpected outbound requests: {external_requests}"
    # Ignore the expected browser console log for the 401 test request.
    non_auth_errors = [e for e in console_errors if "401" not in e]
    assert non_auth_errors == [], f"Unexpected console errors: {non_auth_errors}"


# --- 10. Late-scan regressions (Defects 1 & 2) & differential fuzz -------------------


def test_late_scan_live_and_checkpoint_regressions(tmp_path: Path, s4: _ServerHandle) -> None:
    # Part A (HTTP): Defect 1 — late scans on never-scanned / earlier-unrelated-scanned deps
    # spanning publish, amendment (narrowing, widening, severity change), and withdrawal.
    toks = _reset(
        s4.base_url,
        deployments=[
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]},
            {"deployment_id": "d2", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]},
            {"deployment_id": "d3", "team_id": "t2", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]},
        ],
    )
    for pkg, ver in [
        ("vuln", "1.0.0"),
        ("vuln", "1.1.0"),
        ("vuln", "2.0.0"),
        ("vuln2", "1.0.0"),
        ("vuln2", "1.1.0"),
        ("vuln2", "2.0.0"),
        ("other", "1.0.0"),
        ("wpkg", "1.0.0"),
        ("marker", "1.0.0"),
    ]:
        assert _post(
            s4.base_url,
            "/releases",
            toks["feed"],
            {"ecosystem": "plain", "package": pkg, "version": ver, "day": 0},
        ).status_code == 201

    # d2 has an earlier scan on an unrelated package on day 1
    assert _post(
        s4.base_url,
        "/deployments/d2/scans",
        toks["scanner"],
        {"day": 1, "packages": [{"ecosystem": "plain", "package": "other", "version": "1.0.0"}]},
    ).status_code == 200
    # Day 2: publish advW (wpkg, will be withdrawn day 8)
    assert _post(
        s4.base_url,
        "/advisories",
        toks["feed"],
        {
            "advisory_id": "advW",
            "ecosystem": "plain",
            "package": "wpkg",
            "ranges": [{"introduced": None, "fixed": None}],
            "severity": 50,
            "likelihood": 10,
            "day": 2,
        },
    ).status_code == 201
    # Day 3: publish adv2 (vuln2 <2.0.0, sev 40; narrowed day 6 to <1.1.0)
    assert _post(
        s4.base_url,
        "/advisories",
        toks["feed"],
        {
            "advisory_id": "adv2",
            "ecosystem": "plain",
            "package": "vuln2",
            "ranges": [{"introduced": None, "fixed": "2.0.0"}],
            "severity": 40,
            "likelihood": 10,
            "day": 3,
        },
    ).status_code == 201
    # Day 5: publish adv1 (vuln <1.1.0, sev 50; widened day 7 to <2.0.0 & sev 92)
    assert _post(
        s4.base_url,
        "/advisories",
        toks["feed"],
        {
            "advisory_id": "adv1",
            "ecosystem": "plain",
            "package": "vuln",
            "ranges": [{"introduced": None, "fixed": "1.1.0"}],
            "severity": 50,
            "likelihood": 10,
            "day": 5,
        },
    ).status_code == 201
    # Day 6: narrow adv2 to <1.1.0
    assert _post(
        s4.base_url,
        "/advisories/adv2/amendments",
        toks["feed"],
        {"day": 6, "ranges": [{"introduced": None, "fixed": "1.1.0"}]},
    ).status_code == 200
    # Day 7: widen adv1 to <2.0.0 and raise severity to 92
    assert _post(
        s4.base_url,
        "/advisories/adv1/amendments",
        toks["feed"],
        {"day": 7, "ranges": [{"introduced": None, "fixed": "2.0.0"}], "severity": 92},
    ).status_code == 200
    # Day 8: withdraw advW
    assert _post(
        s4.base_url,
        "/advisories/advW/withdrawal",
        toks["feed"],
        {"day": 8},
    ).status_code == 200

    # Late scans arriving on day 8:
    # - d1 never scanned before, dated day 2
    assert _post(
        s4.base_url,
        "/deployments/d1/scans",
        toks["scanner"],
        {
            "day": 2,
            "packages": [
                {"ecosystem": "plain", "package": "vuln", "version": "1.0.0"},
                {"ecosystem": "plain", "package": "vuln2", "version": "1.1.0"},
            ],
        },
    ).status_code == 200
    # - d2 had only unrelated scan on day 1, dated day 2 (matches adv1 only after day-7 widening)
    assert _post(
        s4.base_url,
        "/deployments/d2/scans",
        toks["scanner"],
        {"day": 2, "packages": [{"ecosystem": "plain", "package": "vuln", "version": "1.1.0"}]},
    ).status_code == 200
    # - d3 never scanned before, dated day 3 (wpkg, withdrawn on day 8)
    assert _post(
        s4.base_url,
        "/deployments/d3/scans",
        toks["scanner"],
        {"day": 3, "packages": [{"ecosystem": "plain", "package": "wpkg", "version": "1.0.0"}]},
    ).status_code == 200

    live_exps = _get(s4.base_url, "/exposures", toks["ops"]).json()["exposures"]
    assert [(e["deployment_id"], e["advisory_id"], e["opened_day"], e["fix_by"]) for e in live_exps] == [
        ("d1", "adv1", 5, 12),
        ("d2", "adv1", 7, 14),
    ]
    live_sum = _get(s4.base_url, "/summary", toks["ops"]).json()
    assert live_sum["day"] == 8 and live_sum["open_exposures"] == 2 and live_sum["overdue"] == 0

    as_of_5 = _get(s4.base_url, "/exposures", toks["ops"], {"as_of": 5}).json()["exposures"]
    assert [(e["deployment_id"], e["advisory_id"], e["opened_day"]) for e in as_of_5] == [
        ("d1", "adv1", 5),
        ("d1", "adv2", 3),
        ("d3", "advW", 3),
    ]
    sum_5 = _get(s4.base_url, "/summary", toks["ops"], {"as_of": 5}).json()
    assert sum_5["day"] == 5 and sum_5["open_exposures"] == 3

    as_of_8_k8 = _get(s4.base_url, "/exposures", toks["ops"], {"as_of": 8, "known": 8}).json()["exposures"]
    assert [(e["deployment_id"], e["advisory_id"], e["opened_day"], e["fix_by"]) for e in as_of_8_k8] == [
        ("d1", "adv1", 5, 12),
        ("d2", "adv1", 7, 14),
    ]
    sum_8_k8 = _get(s4.base_url, "/summary", toks["ops"], {"as_of": 8, "known": 8}).json()
    assert sum_8_k8 == live_sum

    # Part B (in-process ExposureStore): Defect 2 — warmed checkpoint followed by late scans
    db_path = tmp_path / "defect2.db"
    st = s4_store.ExposureStore(str(db_path))
    try:
        reset_payload = {
            "feed_token": "tok-feed",
            "scanner_token": "tok-scan",
            "ops_token": "tok-ops",
            "teams": [{"team_id": "t1", "token": "tok-t1"}],
            "deployments": [
                {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]},
                {"deployment_id": "d2", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]},
                {"deployment_id": "d3", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]},
            ],
        }
        st.reset(reset_payload)
        for pkg in ("vuln", "other", "wpkg", "m9", "m10"):
            st.create_release(
                "feed", f"rel-{pkg}", "/releases",
                {"ecosystem": "plain", "package": pkg, "version": "1.0.0", "day": 0, "requires": []},
            )
        st.record_scan(
            "scanner", "s-d2-1", "/deployments/d2/scans", "d2",
            {"day": 1, "packages": [{"ecosystem": "plain", "package": "other", "version": "1.0.0"}]},
        )
        st.create_advisory(
            "feed", "a-w", "/advisories",
            {"advisory_id": "advW", "ecosystem": "plain", "package": "wpkg",
             "ranges": [{"introduced": None, "fixed": None}], "severity": 50, "likelihood": 0, "day": 2},
        )
        st.create_advisory(
            "feed", "a-1", "/advisories",
            {"advisory_id": "adv1", "ecosystem": "plain", "package": "vuln",
             "ranges": [{"introduced": None, "fixed": None}], "severity": 50, "likelihood": 0, "day": 5},
        )
        st.withdraw_advisory("feed", "w-w", "/advisories/advW/withdrawal", "advW", {"day": 8})
        # Advance to day 9 and warm checkpoint at known=8
        st.create_release(
            "feed", "rel-d9", "/releases",
            {"ecosystem": "plain", "package": "m9", "version": "2.0.0", "day": 9, "requires": []},
        )
        st.list_exposures(role="ops", team_id=None, deployment_id=None, ecosystem=None, limit=100, after=None, as_of=8, known=8)
        assert len(st._checkpoints) == 1
        assert "cp_adv_max_day" in next(iter(st._checkpoints.values()))

        # Late scans on day 9
        st.record_scan(
            "scanner", "s-d1-2", "/deployments/d1/scans", "d1",
            {"day": 2, "packages": [{"ecosystem": "plain", "package": "vuln", "version": "1.0.0"}]},
        )
        st.record_scan(
            "scanner", "s-d2-2", "/deployments/d2/scans", "d2",
            {"day": 2, "packages": [{"ecosystem": "plain", "package": "vuln", "version": "1.0.0"}]},
        )
        st.record_scan(
            "scanner", "s-d3-3", "/deployments/d3/scans", "d3",
            {"day": 3, "packages": [{"ecosystem": "plain", "package": "wpkg", "version": "1.0.0"}]},
        )
        # Advance to day 10 so known=9 uses base_cp (known=8)
        st.create_release(
            "feed", "rel-d10", "/releases",
            {"ecosystem": "plain", "package": "m10", "version": "2.0.0", "day": 10, "requires": []},
        )

        # Verify live vkeys consistency and sorted scans
        for dep_id, live in st.live.items():
            assert set(live["vkeys"].keys()) == set(live["running"].keys())
        for dep_id, slist in st.scans_by_dep.items():
            keys = [(s[1], s[0]) for s in slist]
            assert keys == sorted(keys)

        cached_by_day: dict[int, tuple[Any, Any]] = {}
        for d in (2, 3, 4, 5, 7, 8, 9):
            cached_by_day[d] = (
                json.loads(st.list_exposures(role="ops", team_id=None, deployment_id=None, ecosystem=None, limit=100, after=None, as_of=d, known=9)),
                json.loads(st.get_summary(as_of=d, known=9)),
            )

        assert [(e["deployment_id"], e["advisory_id"], e["opened_day"]) for e in cached_by_day[2][0]["exposures"]] == []
        assert [(e["deployment_id"], e["advisory_id"], e["opened_day"]) for e in cached_by_day[3][0]["exposures"]] == [
            ("d3", "advW", 3),
        ]
        assert [(e["deployment_id"], e["advisory_id"], e["opened_day"]) for e in cached_by_day[9][0]["exposures"]] == [
            ("d1", "adv1", 5),
            ("d2", "adv1", 5),
        ]

        st._clear_known_caches()
        for d in (2, 3, 4, 5, 7, 8, 9):
            fresh_exp = json.loads(st.list_exposures(role="ops", team_id=None, deployment_id=None, ecosystem=None, limit=100, after=None, as_of=d, known=9))
            fresh_sum = json.loads(st.get_summary(as_of=d, known=9))
            assert cached_by_day[d][0] == fresh_exp, f"exp mismatch at as_of={d}"
            assert cached_by_day[d][1] == fresh_sum, f"sum mismatch at as_of={d}"

        # Also check exact Checker Case 2 (prior scan day 4, adv day 10, warm known=10, late scan day 5)
        st.reset(reset_payload)
        st.create_release("feed", "c2-r", "/releases", {"ecosystem": "plain", "package": "r", "version": "1.0.0", "day": 0, "requires": []})
        st.record_scan("scanner", "c2-s1", "/deployments/d2/scans", "d2", {"day": 4, "packages": []})
        st.create_advisory("feed", "c2-a", "/advisories", {
            "advisory_id": "A2", "ecosystem": "plain", "package": "r",
            "ranges": [{"introduced": None, "fixed": None}], "severity": 50, "likelihood": 0, "day": 10,
        })
        st.create_release("feed", "c2-z1", "/releases", {"ecosystem": "plain", "package": "z", "version": "1.0.0", "day": 11, "requires": []})
        assert json.loads(st.list_exposures(role="ops", team_id=None, deployment_id="d2", ecosystem=None, limit=100, after=None, as_of=10, known=10))["exposures"] == []
        st.record_scan("scanner", "c2-s2", "/deployments/d2/scans", "d2", {"day": 5, "packages": [{"ecosystem": "plain", "package": "r", "version": "1.0.0"}]})
        st.create_release("feed", "c2-z2", "/releases", {"ecosystem": "plain", "package": "z", "version": "2.0.0", "day": 12, "requires": []})
        assert json.loads(st.list_exposures(role="ops", team_id=None, deployment_id="d2", ecosystem=None, limit=100, after=None, as_of=5, known=11))["exposures"] == []
        e10 = json.loads(st.list_exposures(role="ops", team_id=None, deployment_id="d2", ecosystem=None, limit=100, after=None, as_of=10, known=11))["exposures"]
        assert [(e["advisory_id"], e["opened_day"], e["fix_by"]) for e in e10] == [("A2", 10, 100)]
    finally:
        st.close()
        _cleanup_db(db_path)


def test_late_scan_differential_fuzz(tmp_path: Path) -> None:
    rng = random.Random(20261223)
    db_path = tmp_path / "late_fuzz.db"
    st = s4_store.ExposureStore(str(db_path))
    try:
        deps = [
            {"deployment_id": f"d{i}", "team_id": "t1", "criticality": rng.randint(1, 5), "windows": [0, 1, 2, 3, 4, 5, 6]}
            for i in range(6)
        ]
        reset_payload = {
            "feed_token": "tok-feed",
            "scanner_token": "tok-scan",
            "ops_token": "tok-ops",
            "teams": [{"team_id": "t1", "token": "tok-t1"}],
            "deployments": deps,
        }
        pkgs = [("plain", "p0"), ("plain", "p1"), ("plain", "p2"), ("wren", "w0"), ("wren", "w1")]
        vers = ["1.0.0", "1.1.0", "2.0.0", "2.1.0"]

        def _rand_ranges() -> list[dict[str, Any]]:
            choice = rng.randint(0, 3)
            if choice == 0:
                return [{"introduced": None, "fixed": None}]
            if choice == 1:
                return [{"introduced": None, "fixed": rng.choice(vers[1:])}]
            if choice == 2:
                return [{"introduced": rng.choice(vers[:2]), "fixed": rng.choice(vers[2:])}]
            return [{"introduced": rng.choice(vers[:3]), "fixed": None}]

        for trial in range(10):
            st.reset(reset_payload)
            seq_k = 0

            def _k() -> str:
                nonlocal seq_k
                seq_k += 1
                return f"t{trial}-k{seq_k}"

            for eco, pkg in pkgs:
                for ver in vers:
                    st.create_release(
                        "feed", _k(), "/releases",
                        {"ecosystem": eco, "package": pkg, "version": ver, "day": 0, "requires": []},
                    )

            day = 0
            adv_ids: list[str] = []
            withdrawn: set[str] = set()
            exploited: set[str] = set()
            warmed_knowns: list[int] = []
            adv_idx = 0

            def _assert_live_matches_fresh(cur_day: int) -> None:
                live_exp = json.loads(st.list_exposures(role="ops", team_id=None, deployment_id=None, ecosystem=None, limit=500, after=None))
                live_sum = json.loads(st.get_summary())
                as_of_days = sorted({cur_day, max(0, cur_day - 3), max(0, cur_day - 7), max(0, cur_day - 12)})
                live_as_of = {
                    d: (
                        json.loads(st.list_exposures(role="ops", team_id=None, deployment_id=None, ecosystem=None, limit=500, after=None, as_of=d)),
                        json.loads(st.get_summary(as_of=d)),
                    )
                    for d in as_of_days
                }
                fresh_state = st._run_global_sweep(None)
                f_rows, f_sum = st._compute_rows_at(
                    cur_day, fresh_state["live"], fresh_state["revs"], fresh_state["exploits"],
                    fresh_state["acceptances"], fresh_state["meta"],
                )
                assert live_exp["exposures"] == f_rows, f"trial={trial} day={cur_day}: live exposures mismatch"
                assert live_sum == f_sum, f"trial={trial} day={cur_day}: live summary mismatch"
                for d in as_of_days:
                    d_rows, d_sum = st._compute_rows_at(
                        d, fresh_state["live"], fresh_state["revs"], fresh_state["exploits"],
                        fresh_state["acceptances"], fresh_state["meta"],
                    )
                    assert live_as_of[d][0]["exposures"] == d_rows, f"trial={trial} day={cur_day} as_of={d}: exposures mismatch"
                    assert live_as_of[d][1] == d_sum, f"trial={trial} day={cur_day} as_of={d}: summary mismatch"
                for dep_id, live in st.live.items():
                    assert set(live["vkeys"].keys()) == set(live["running"].keys())
                for dep_id, slist in st.scans_by_dep.items():
                    order = [(s[1], s[0]) for s in slist]
                    assert order == sorted(order)

            for step in range(45):
                if rng.random() < 0.45:
                    prev_day = day
                    day += rng.choice([1, 1, 2])
                    # Release marker on new day to open watermark
                    st.create_release(
                        "feed", _k(), "/releases",
                        {"ecosystem": "plain", "package": f"mk{step}", "version": "1.0.0", "day": day, "requires": []},
                    )
                    # Warm checkpoint for prev_day so subsequent late scans extend a warmed base_cp
                    if rng.random() < 0.65:
                        st.list_exposures(
                            role="ops", team_id=None, deployment_id=None, ecosystem=None,
                            limit=500, after=None, as_of=prev_day, known=prev_day,
                        )
                        warmed_knowns.append(prev_day)

                op = rng.choices(
                    ["scan", "late_scan", "pub", "amend", "withdraw", "exploit", "accept"],
                    weights=[22, 28, 16, 14, 7, 6, 7],
                )[0]
                if op == "scan":
                    dep_id = f"d{rng.randint(0, 5)}"
                    chosen = rng.sample(pkgs, rng.randint(0, 3))
                    st.record_scan(
                        "scanner", _k(), f"/deployments/{dep_id}/scans", dep_id,
                        {"day": day, "packages": [{"ecosystem": e, "package": p, "version": rng.choice(vers)} for e, p in chosen]},
                    )
                elif op == "late_scan":
                    dep_id = f"d{rng.randint(0, 5)}"
                    sday = rng.randint(max(0, day - 14), day)
                    chosen = rng.sample(pkgs, rng.randint(0, 3))
                    st.record_scan(
                        "scanner", _k(), f"/deployments/{dep_id}/scans", dep_id,
                        {"day": sday, "packages": [{"ecosystem": e, "package": p, "version": rng.choice(vers)} for e, p in chosen]},
                    )
                elif op == "pub":
                    adv_idx += 1
                    aid = f"A{adv_idx}"
                    eco, pkg = rng.choice(pkgs)
                    st.create_advisory(
                        "feed", _k(), "/advisories",
                        {"advisory_id": aid, "ecosystem": eco, "package": pkg,
                         "ranges": _rand_ranges(), "severity": rng.choice([25, 50, 75, 92]),
                         "likelihood": rng.choice([0, 40, 90]), "day": day},
                    )
                    adv_ids.append(aid)
                elif op == "amend":
                    active = [a for a in adv_ids if a not in withdrawn]
                    if active:
                        aid = rng.choice(active)
                        body: dict[str, Any] = {"day": day}
                        if rng.random() < 0.8:
                            body["ranges"] = _rand_ranges()
                        if rng.random() < 0.6:
                            body["severity"] = rng.choice([25, 50, 75, 92])
                        if len(body) > 1:
                            st.amend_advisory("feed", _k(), f"/advisories/{aid}/amendments", aid, body)
                elif op == "withdraw":
                    active = [a for a in adv_ids if a not in withdrawn]
                    if active:
                        aid = rng.choice(active)
                        st.withdraw_advisory("feed", _k(), f"/advisories/{aid}/withdrawal", aid, {"day": day})
                        withdrawn.add(aid)
                elif op == "exploit":
                    active = [a for a in adv_ids if a not in withdrawn and a not in exploited]
                    if active:
                        aid = rng.choice(active)
                        pub_d = st.advisories[aid]["published_day"]
                        since = rng.randint(pub_d, day) if rng.random() < 0.5 else day
                        st.flag_exploited("feed", _k(), f"/advisories/{aid}/exploited", aid, {"day": day, "since": since})
                        exploited.add(aid)
                elif op == "accept":
                    live_now = json.loads(st.list_exposures(role="ops", team_id=None, deployment_id=None, ecosystem=None, limit=500, after=None))["exposures"]
                    if live_now:
                        pick = rng.choice(live_now)
                        st.create_acceptance(
                            "ops", "ops", None, _k(), "/acceptances",
                            {"deployment_id": pick["deployment_id"], "advisory_id": pick["advisory_id"],
                             "until": day + rng.randint(1, 10), "day": day},
                        )

                if step % 15 == 14:
                    _assert_live_matches_fresh(day)

            # Final advance so every warmed known day (including latest `day`) is queryable
            final_day = day + 1
            st.create_release(
                "feed", _k(), "/releases",
                {"ecosystem": "plain", "package": "mk-final", "version": "1.0.0", "day": final_day, "requires": []},
            )
            _assert_live_matches_fresh(final_day)

            # Check warmed checkpoints + final day against completely cleared cache rebuild
            check_knowns = sorted(set(warmed_knowns[-6:] + [day]))
            cached_snaps: dict[tuple[int, int], tuple[Any, Any]] = {}
            for k in check_knowns:
                for a in sorted({k, max(0, k - 2), max(0, k - 5), 0}):
                    cached_snaps[(k, a)] = (
                        json.loads(st.list_exposures(role="ops", team_id=None, deployment_id=None, ecosystem=None, limit=500, after=None, as_of=a, known=k)),
                        json.loads(st.get_summary(as_of=a, known=k)),
                    )
            st._clear_known_caches()
            for (k, a), (c_exp, c_sum) in cached_snaps.items():
                f_exp = json.loads(st.list_exposures(role="ops", team_id=None, deployment_id=None, ecosystem=None, limit=500, after=None, as_of=a, known=k))
                f_sum = json.loads(st.get_summary(as_of=a, known=k))
                assert c_exp == f_exp, f"trial={trial} known={k} as_of={a}: checkpoint exp mismatch"
                assert c_sum == f_sum, f"trial={trial} known={k} as_of={a}: checkpoint sum mismatch"
    finally:
        st.close()
        _cleanup_db(db_path)
