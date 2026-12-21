"""Comprehensive Stage 1 spec self-tests (§1–§13), crash-restart, and concurrency."""
from __future__ import annotations

import concurrent.futures
import copy
import json
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import time

import httpx
import pytest

STAGE1_DIR = pathlib.Path(__file__).resolve().parents[1]
SERVER_PY = STAGE1_DIR / "server.py"
PYTHON = sys.executable


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait_healthy(url: str, timeout: float = 15.0, proc: subprocess.Popen | None = None) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            out, err = proc.communicate(timeout=2)
            raise RuntimeError(
                f"server exited early with {proc.returncode}: {err.decode(errors='replace')[:500]}"
            )
        try:
            r = httpx.get(f"{url}/health", timeout=2.0)
            if r.status_code == 200 and r.json().get("status") == "ok":
                return
        except httpx.HTTPError:
            pass
        time.sleep(0.05)
    raise RuntimeError(f"server at {url} did not become healthy within {timeout}s")


def _spawn_server(db_path: str, port: int) -> subprocess.Popen:
    env = dict(os.environ)
    env["PORT"] = str(port)
    env["EXPOSURE_DB"] = db_path
    return subprocess.Popen(
        [PYTHON, "-u", str(SERVER_PY)],
        cwd=str(STAGE1_DIR),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


@pytest.fixture(scope="module")
def srv():
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        db_path = os.path.join(tmp, "exposure.db")
        port = _free_port()
        url = f"http://127.0.0.1:{port}"
        proc = _spawn_server(db_path, port)
        try:
            _wait_healthy(url, proc=proc)
            yield {"url": url, "db_path": db_path, "port": port, "proc": proc}
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)


def _reset(url: str, body: dict | None = None) -> dict:
    if body is None:
        body = {
            "teams": [
                {"team_id": "t1", "token": "tok-t1"},
                {"team_id": "t2", "token": "tok-t2"},
            ],
            "deployments": [
                {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]},
                {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [0, 3]},
                {"deployment_id": "d3", "team_id": "t1", "criticality": 1, "windows": [0, 1, 2, 3, 4, 5, 6]},
            ],
            "feed_token": "tok-feed",
            "scanner_token": "tok-scan",
            "ops_token": "tok-ops",
        }
    r = httpx.post(f"{url}/_test/reset", json=body, timeout=10.0)
    assert r.status_code == 204, r.text
    return body


def _err(r: httpx.Response, status: int, code: str) -> None:
    assert r.status_code == status, f"expected {status} {code}, got {r.status_code} {r.text}"
    data = r.json()
    assert isinstance(data, dict) and isinstance(data.get("error"), dict)
    assert data["error"]["code"] == code, f"expected {code}, got {data}"
    assert isinstance(data["error"].get("message"), str) and data["error"]["message"]


def _post(url: str, path: str, token: str, body: dict, key: str) -> httpx.Response:
    return httpx.post(
        f"{url}{path}",
        json=body,
        headers={"Authorization": f"Bearer {token}", "Idempotency-Key": key},
        timeout=5.0,
    )


def _post_raw(url: str, path: str, token: str | None, raw: bytes, key: str | None) -> httpx.Response:
    hdrs = {"Content-Type": "application/json"}
    if token is not None:
        hdrs["Authorization"] = f"Bearer {token}"
    if key is not None:
        hdrs["Idempotency-Key"] = key
    return httpx.post(f"{url}{path}", content=raw, headers=hdrs, timeout=5.0)


def test_health_and_reset_validation(srv):
    url = srv["url"]
    r = httpx.get(f"{url}/health")
    assert r.status_code == 200 and r.json() == {"status": "ok"}

    good = _reset(url)
    # Invalid resets must return 422 and leave state untouched
    bad_cases = [
        {**good, "extra": 1},
        {**good, "feed_token": ""},
        {**good, "feed_token": "tok-ops"},
        {**good, "teams": [{"team_id": "t1", "token": "a"}, {"team_id": "t1", "token": "b"}]},
        {**good, "teams": [{"team_id": "t1", "token": "a"}, {"team_id": "t2", "token": "a"}]},
        {**good, "deployments": [{"deployment_id": "d1", "team_id": "nope", "criticality": 3, "windows": [0]}]},
        {**good, "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 0, "windows": [0]}]},
        {**good, "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 6, "windows": [0]}]},
        {**good, "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": True, "windows": [0]}]},
        {**good, "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": []}]},
        {**good, "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 0]}]},
        {**good, "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [7]}]},
        {**good, "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [False]}]},
    ]
    for bad in bad_cases:
        _err(httpx.post(f"{url}/_test/reset", json=bad), 422, "validation_failed")
    # Duplicate JSON key
    _err(
        _post_raw(
            url,
            "/_test/reset",
            None,
            b'{"teams":[],"deployments":[],"feed_token":"f","feed_token":"f2","scanner_token":"s","ops_token":"o"}',
            None,
        ),
        422,
        "validation_failed",
    )
    # State preserved
    r = httpx.get(f"{url}/deployments/d1", headers={"Authorization": "Bearer tok-ops"})
    assert r.status_code == 200 and r.json()["deployment"]["deployment_id"] == "d1"


def test_auth_roles_and_check_order(srv):
    url = srv["url"]
    _reset(url)

    # 401 before 403/404/422
    _err(httpx.post(f"{url}/deployments/missing/scans", content=b"{bad"), 401, "unauthenticated")
    _err(
        httpx.get(f"{url}/summary", headers={"Authorization": "Bearer unknown"}),
        401,
        "unauthenticated",
    )
    _err(
        httpx.get(f"{url}/summary", headers={"Authorization": "Basic abc"}),
        401,
        "unauthenticated",
    )

    # 403 before 404/422
    _err(_post_raw(url, "/deployments/missing/scans", "tok-ops", b"{bad", None), 403, "forbidden")
    _err(httpx.get(f"{url}/summary", headers={"Authorization": "Bearer tok-feed"}), 403, "forbidden")
    _err(httpx.get(f"{url}/summary", headers={"Authorization": "Bearer tok-scan"}), 403, "forbidden")
    _err(httpx.get(f"{url}/summary", headers={"Authorization": "Bearer tok-t1"}), 403, "forbidden")
    _err(httpx.get(f"{url}/advisories/A1", headers={"Authorization": "Bearer tok-t1"}), 403, "forbidden")
    _err(httpx.get(f"{url}/deployments/d1", headers={"Authorization": "Bearer tok-feed"}), 403, "forbidden")
    _err(httpx.get(f"{url}/exposures", headers={"Authorization": "Bearer tok-scan"}), 403, "forbidden")

    # 404 before 422 (path ID)
    _err(_post_raw(url, "/deployments/missing/scans", "tok-scan", b"{bad", None), 404, "not_found")
    _err(_post_raw(url, "/deployments/missing/changes", "tok-ops", b"{bad", None), 404, "not_found")
    _err(_post_raw(url, "/advisories/missing/exploited", "tok-feed", b"{bad", None), 404, "not_found")

    # Team isolation: another team's deployment is 404 (even with bad limit/after)
    _err(httpx.get(f"{url}/deployments/d2", headers={"Authorization": "Bearer tok-t1"}), 404, "not_found")
    _err(
        httpx.get(
            f"{url}/exposures?deployment_id=d2&limit=999",
            headers={"Authorization": "Bearer tok-t1"},
        ),
        404,
        "not_found",
    )

    # Advance highest_day to 10
    r = _post(url, "/releases", "tok-feed", {"package": "libz", "version": "1.0.0", "day": 10}, "r1")
    assert r.status_code == 201

    # 422 before stale_time
    _err(_post(url, "/releases", "tok-feed", {"package": "BAD!", "version": "1.0.0", "day": 5}, "r2"), 422, "validation_failed")
    # Missing / empty / too-long Idempotency-Key -> 422
    _err(_post_raw(url, "/releases", "tok-feed", b'{"package":"libz","version":"1.0.1","day":5}', None), 422, "validation_failed")
    _err(_post_raw(url, "/releases", "tok-feed", b'{"package":"libz","version":"1.0.1","day":5}', ""), 422, "validation_failed")
    _err(_post_raw(url, "/releases", "tok-feed", b'{"package":"libz","version":"1.0.1","day":5}', "x" * 201), 422, "validation_failed")
    # Whitespace-only Idempotency-Key over raw TCP socket (httpx refuses to emit it)
    raw_body = b'{"package":"libz","version":"1.0.1","day":5}'
    with socket.create_connection(("127.0.0.1", srv["port"]), timeout=5.0) as sock:
        req = (
            b"POST /releases HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Authorization: Bearer tok-feed\r\n"
            b"Idempotency-Key:    \r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Length: " + str(len(raw_body)).encode() + b"\r\n"
            b"Connection: close\r\n\r\n" + raw_body
        )
        sock.sendall(req)
        resp_raw = b""
        while chunk := sock.recv(4096):
            resp_raw += chunk
    assert b"422" in resp_raw.split(b"\r\n", 1)[0]
    assert b"validation_failed" in resp_raw

    # Replay recognized BEFORE stale_time (r1 had day=10, still ok; advance to 20 first)
    assert _post(url, "/releases", "tok-feed", {"package": "libz", "version": "1.1.0", "day": 20}, "r3").status_code == 201
    # Retry r1 (day=10 < highest_day=20) with reordered keys -> returns 201 replay!
    replay = _post_raw(url, "/releases", "tok-feed", b'{"day":10,"version":"1.0.0","package":"libz"}', "r1")
    assert replay.status_code == 201
    assert replay.json() == {"release": {"package": "libz", "version": "1.0.0", "day": 10}}

    # Reuse r1 with different body or path -> 409 idempotency_key_reuse BEFORE stale_time
    _err(_post(url, "/releases", "tok-feed", {"package": "libz", "version": "2.0.0", "day": 1}, "r1"), 409, "idempotency_key_reuse")
    _err(_post(url, "/advisories", "tok-feed", {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": None, "fixed": "1.1.0"}], "severity": 50, "likelihood": 10, "day": 1}, "r1"), 409, "idempotency_key_reuse")

    # stale_time BEFORE state checks (unknown team_id / already_released / token_taken)
    _err(_post(url, "/tokens", "tok-ops", {"team_id": "nope", "token": "tok-ops", "day": 5}, "t-stale"), 409, "stale_time")
    # Replaying t-stale returns same 409 stale_time even later
    _err(_post(url, "/tokens", "tok-ops", {"team_id": "nope", "token": "tok-ops", "day": 5}, "t-stale"), 409, "stale_time")
    # State checks when day >= highest_day
    _err(_post(url, "/tokens", "tok-ops", {"team_id": "nope", "token": "new-tok", "day": 20}, "t-404"), 404, "not_found")
    _err(_post(url, "/tokens", "tok-ops", {"team_id": "t1", "token": "tok-feed", "day": 20}, "t-taken"), 409, "token_taken")
    _err(_post(url, "/releases", "tok-feed", {"package": "libz", "version": "1.0.0", "day": 20}, "r-dup"), 409, "already_released")
    # Another caller can use same key "r1"
    assert _post(url, "/deployments/d1/scans", "tok-scan", {"day": 20, "packages": []}, "r1").status_code == 200


def test_strict_validation_matrix(srv):
    url = srv["url"]
    _reset(url)

    # Bad versions
    for i, bad_ver in enumerate(("01.0.0", "1.00.0", "1.2.03", "1.2", "1.2.3.4", "v1.2.3", "1.2.3-rc1", "1.2.3\n", "1000000000.0.0", 123, None)):
        _err(_post(url, "/releases", "tok-feed", {"package": "libz", "version": bad_ver, "day": 0}, f"bv-{i}"), 422, "validation_failed")
    # Valid edge versions
    for i, good_ver in enumerate(("0.0.0", "1.9.0", "1.10.0", "999999999.0.1")):
        assert _post(url, "/releases", "tok-feed", {"package": "libz", "version": good_ver, "day": 0}, f"gv-{i}").status_code == 201

    # Bad package names
    for i, bad_pkg in enumerate(("Lib", "-a", "a_b", "a" * 65, "a\n", "", 42)):
        _err(_post(url, "/releases", "tok-feed", {"package": bad_pkg, "version": "1.0.0", "day": 0}, f"bp-{i}"), 422, "validation_failed")

    # Bad advisory payloads
    base_adv = {"advisory_id": "A1", "package": "future-pkg", "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 50, "likelihood": 100, "day": 0}
    bad_advs = [
        {**base_adv, "ranges": []},
        {**base_adv, "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}] * 11},
        {**base_adv, "ranges": [{"introduced": "1.2.0", "fixed": "1.2.0"}]},
        {**base_adv, "ranges": [{"introduced": "1.10.0", "fixed": "1.9.0"}]},
        {**base_adv, "ranges": [{"introduced": "1.0.0"}]},
        {**base_adv, "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0", "x": 1}]},
        {**base_adv, "severity": -1},
        {**base_adv, "severity": 101},
        {**base_adv, "severity": True},
        {**base_adv, "severity": 50.0},
        {**base_adv, "likelihood": -1},
        {**base_adv, "likelihood": 1001},
        {**base_adv, "likelihood": False},
        {**base_adv, "advisory_id": "bad/id"},
        {**base_adv, "advisory_id": "A1\n"},
        {**base_adv, "day": True},
        {**base_adv, "day": -1},
        {**base_adv, "extra": 1},
    ]
    for i, bad in enumerate(bad_advs):
        _err(_post(url, "/advisories", "tok-feed", bad, f"ba-{i}"), 422, "validation_failed")

    # Duplicate keys, NaN, Infinity
    _err(_post_raw(url, "/releases", "tok-feed", b'{"package":"a","package":"b","version":"1.0.0","day":0}', "dk1"), 422, "validation_failed")
    _err(_post_raw(url, "/releases", "tok-feed", b'{"package":"a","version":"1.0.0","day":NaN}', "dk2"), 422, "validation_failed")
    _err(_post_raw(url, "/releases", "tok-feed", b'{"package":"a","version":"1.0.0","day":Infinity}', "dk3"), 422, "validation_failed")
    _err(_post_raw(url, "/releases", "tok-feed", b'[]', "dk4"), 422, "validation_failed")
    _err(_post_raw(url, "/releases", "tok-feed", b'', "dk5"), 422, "validation_failed")

    # Advisory for unreleased package with null/null range is valid
    assert _post(url, "/advisories", "tok-feed", {**base_adv, "ranges": [{"introduced": None, "fixed": None}]}, "adv-ok").status_code == 201
    _err(_post(url, "/advisories", "tok-feed", base_adv, "adv-dup"), 409, "already_exists")

    # Tokens body validation
    _err(_post(url, "/tokens", "tok-ops", {"role": "ops", "token": "t-new", "day": 0}, "tk1"), 422, "validation_failed")
    _err(_post(url, "/tokens", "tok-ops", {"role": "feed", "team_id": "t1", "token": "t-new", "day": 0}, "tk2"), 422, "validation_failed")
    _err(_post(url, "/tokens", "tok-ops", {"token": "t-new", "day": 0}, "tk3"), 422, "validation_failed")

    # Changes validation
    _err(_post(url, "/deployments/d1/changes", "tok-ops", {"day": 0}, "ch1"), 422, "validation_failed")
    _err(_post(url, "/deployments/d1/changes", "tok-ops", {"day": 0, "criticality": 2, "x": 1}, "ch2"), 422, "validation_failed")

    # Scan duplicate package & unknown release
    _err(_post(url, "/deployments/d1/scans", "tok-scan", {"day": 0, "packages": [{"package": "libz", "version": "0.0.0"}, {"package": "libz", "version": "1.9.0"}]}, "sc1"), 422, "validation_failed")
    _err(_post(url, "/deployments/d1/scans", "tok-scan", {"day": 0, "packages": [{"package": "libz", "version": "9.9.9"}]}, "sc2"), 409, "unknown_release")

    # Plans validation
    _err(_post(url, "/plans", "tok-ops", {"day": 0, "slots": -1}, "pl1"), 422, "validation_failed")
    _err(_post(url, "/plans", "tok-ops", {"day": 0, "slots": 1001}, "pl2"), 422, "validation_failed")
    _err(_post(url, "/plans", "tok-ops", {"day": 0, "slots": True}, "pl3"), 422, "validation_failed")

    # Exposures query validation
    for q in ("limit=0", "limit=501", "limit=abc", "limit=10.0", "after=bad", "after=a/b/c", "after=a/b!", "unknown=1", "limit=1&limit=2"):
        _err(httpx.get(f"{url}/exposures?{q}", headers={"Authorization": "Bearer tok-ops"}), 422, "validation_failed")


def test_exposure_lifecycle_fix_by_overdue_and_pagination(srv):
    url = srv["url"]
    _reset(url)

    for i, v in enumerate(("1.0.0", "1.1.0", "1.2.0")):
        assert _post(url, "/releases", "tok-feed", {"package": "libz", "version": v, "day": 0}, f"rel-{i}").status_code == 201
    # All 4 fix_by bands: 90->+7, 70->+30, 40->+90, 39->+180
    advs = [
        ("A90", 90, 7),
        ("A70", 70, 30),
        ("A40", 40, 90),
        ("A39", 39, 180),
    ]
    for aid, sev, _ in advs:
        r = _post(url, "/advisories", "tok-feed", {
            "advisory_id": aid, "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
            "severity": sev, "likelihood": 100, "day": 0,
        }, f"adv-{aid}")
        assert r.status_code == 201

    assert _post(url, "/deployments/d1/scans", "tok-scan", {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]}, "sc-open").status_code == 200
    exps = httpx.get(f"{url}/exposures", headers={"Authorization": "Bearer tok-ops"}).json()["exposures"]
    assert [(e["advisory_id"], e["opened_day"], e["fix_by"]) for e in exps] == [
        ("A39", 2, 182), ("A40", 2, 92), ("A70", 2, 32), ("A90", 2, 9),
    ]

    # Moving to another vulnerable version updates version, keeps opened_day & fix_by
    assert _post(url, "/deployments/d1/scans", "tok-scan", {"day": 5, "packages": [{"package": "libz", "version": "1.1.0"}]}, "sc-stay").status_code == 200
    exps = httpx.get(f"{url}/exposures", headers={"Authorization": "Bearer tok-ops"}).json()["exposures"]
    assert all(e["version"] == "1.1.0" and e["opened_day"] == 2 for e in exps)
    assert exps[-1]["fix_by"] == 9 and exps[-1]["overdue"] is False

    # Change criticality does not move fix_by
    assert _post(url, "/deployments/d1/changes", "tok-ops", {"day": 9, "criticality": 5}, "chg-crit").status_code == 200
    s9 = httpx.get(f"{url}/summary", headers={"Authorization": "Bearer tok-ops"}).json()
    assert s9["day"] == 9 and s9["overdue"] == 0  # d == fix_by is NOT overdue!
    assert s9["risk"] == 5 * (39 + 40 + 70 + 90)

    # Day 10: A90 becomes overdue (10 > 9 => 5x)
    assert _post(url, "/advisories/A90/exploited", "tok-feed", {"day": 10}, "exp-a90").status_code == 200
    _err(_post(url, "/advisories/A90/exploited", "tok-feed", {"day": 10}, "exp-a90-2"), 409, "already_exploited")
    s10 = httpx.get(f"{url}/summary", headers={"Authorization": "Bearer tok-ops"}).json()
    assert s10["overdue"] == 1 and s10["exploited_open"] == 1
    assert s10["risk"] == 5 * (39 + 40 + 70) + 5 * 90 * 10 * 5

    # Pagination
    p1 = httpx.get(f"{url}/exposures?limit=2", headers={"Authorization": "Bearer tok-ops"}).json()
    assert p1["has_more"] is True and [e["advisory_id"] for e in p1["exposures"]] == ["A39", "A40"]
    p2 = httpx.get(f"{url}/exposures?limit=2&after=d1/A40", headers={"Authorization": "Bearer tok-ops"}).json()
    assert p2["has_more"] is False and [e["advisory_id"] for e in p2["exposures"]] == ["A70", "A90"]

    # Close then reopen -> new opened_day & fix_by
    assert _post(url, "/deployments/d1/scans", "tok-scan", {"day": 11, "packages": [{"package": "libz", "version": "1.2.0"}]}, "sc-close").status_code == 200
    assert httpx.get(f"{url}/exposures", headers={"Authorization": "Bearer tok-ops"}).json()["exposures"] == []
    assert _post(url, "/deployments/d1/scans", "tok-scan", {"day": 12, "packages": [{"package": "libz", "version": "1.0.0"}]}, "sc-reopen").status_code == 200
    exps_new = httpx.get(f"{url}/exposures", headers={"Authorization": "Bearer tok-ops"}).json()["exposures"]
    assert all(e["opened_day"] == 12 for e in exps_new)
    assert exps_new[-1]["fix_by"] == 19 and exps_new[-1]["overdue"] is False and exps_new[-1]["exploited"] is True


def test_token_rotation_keeps_idempotency_and_invalidates_old_token(srv):
    url = srv["url"]
    _reset(url)

    assert _post(url, "/releases", "tok-feed", {"package": "libz", "version": "1.0.0", "day": 1}, "feed-k1").status_code == 201
    r = _post(url, "/tokens", "tok-ops", {"role": "feed", "token": "tok-feed-2", "day": 2}, "rot-1")
    assert r.status_code == 200 and r.json() == {"token": {"role": "feed", "day": 2}}
    # Old token is 401 and historical token is 409 token_taken
    _err(_post(url, "/releases", "tok-feed", {"package": "libz", "version": "1.1.0", "day": 2}, "feed-k2"), 401, "unauthenticated")
    _err(_post(url, "/tokens", "tok-ops", {"role": "feed", "token": "tok-feed", "day": 2}, "rot-2"), 409, "token_taken")
    _err(_post(url, "/tokens", "tok-ops", {"role": "feed", "token": "tok-feed-2", "day": 2}, "rot-3"), 409, "token_taken")
    # Retrying feed-k1 with tok-feed-2 replays the 201 response (even though day=1 < highest_day=2)
    replay = _post(url, "/releases", "tok-feed-2", {"package": "libz", "version": "1.0.0", "day": 1}, "feed-k1")
    assert replay.status_code == 201 and replay.json() == {"release": {"package": "libz", "version": "1.0.0", "day": 1}}


def test_planner_bundling_window_gap_and_rule4(srv):
    url = srv["url"]
    _reset(url)

    for i, v in enumerate(("1.0.0", "1.1.0", "1.2.0", "1.3.0")):
        assert _post(url, "/releases", "tok-feed", {"package": "libz", "version": v, "day": 0}, f"r-{i}").status_code == 201
    # A1 affects [1.0.0, 1.2.0), A2 affects [1.0.0, 1.3.0), A3 affects [1.2.0, 1.3.0)
    assert _post(url, "/advisories", "tok-feed", {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 50, "likelihood": 0, "day": 0}, "a1").status_code == 201
    assert _post(url, "/advisories", "tok-feed", {"advisory_id": "A2", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.3.0"}], "severity": 50, "likelihood": 0, "day": 0}, "a2").status_code == 201
    assert _post(url, "/advisories", "tok-feed", {"advisory_id": "A3", "package": "libz", "ranges": [{"introduced": "1.2.0", "fixed": "1.3.0"}], "severity": 95, "likelihood": 0, "day": 0}, "a3").status_code == 201

    # d1 (crit 3, window [0] -> gap 7) vs d3 (crit 3 after change, window [0..6] -> gap 1)
    # Same criticality, longer window gap -> d1 goes first and jumps straight to clean 1.3.0!
    assert _post(url, "/deployments/d3/changes", "tok-ops", {"day": 0, "criticality": 3}, "chg-d3").status_code == 200
    assert _post(url, "/deployments/d1/scans", "tok-scan", {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}, "s1").status_code == 200
    assert _post(url, "/deployments/d3/scans", "tok-scan", {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}, "s2").status_code == 200
    plan = _post(url, "/plans", "tok-ops", {"day": 0, "slots": 1}, "p0")
    assert plan.status_code == 201
    assert plan.json()["plan"]["upgrades"] == [{"deployment_id": "d1", "package": "libz", "version": "1.3.0"}]
    _err(_post(url, "/plans", "tok-ops", {"day": 0, "slots": 1}, "p0-dup"), 409, "already_planned")

    # slots=0 allowed and marks day planned
    p1 = _post(url, "/plans", "tok-ops", {"day": 1, "slots": 0}, "p1")
    assert p1.status_code == 201 and p1.json()["plan"] == {"day": 1, "slots": 0, "upgrades": []}
    _err(_post(url, "/plans", "tok-ops", {"day": 1, "slots": 1}, "p1-dup"), 409, "already_planned")

    # Rule 4: even when closing an exposure opens a worse advisory, must still fill slot
    _reset(url)
    for i, v in enumerate(("1.0.0", "2.0.0")):
        assert _post(url, "/releases", "tok-feed", {"package": "libw", "version": v, "day": 0}, f"rw-{i}").status_code == 201
    assert _post(url, "/advisories", "tok-feed", {"advisory_id": "SMALL", "package": "libw", "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": 10, "likelihood": 0, "day": 0}, "aw1").status_code == 201
    assert _post(url, "/advisories", "tok-feed", {"advisory_id": "HUGE", "package": "libw", "ranges": [{"introduced": "2.0.0", "fixed": None}], "severity": 100, "likelihood": 1000, "day": 0}, "aw2").status_code == 201
    assert _post(url, "/deployments/d1/scans", "tok-scan", {"day": 0, "packages": [{"package": "libw", "version": "1.0.0"}]}, "sw1").status_code == 200
    pr = _post(url, "/plans", "tok-ops", {"day": 0, "slots": 1}, "pw0")
    assert pr.status_code == 201
    assert pr.json()["plan"]["upgrades"] == [{"deployment_id": "d1", "package": "libw", "version": "2.0.0"}]


def test_export_import_roundtrip_and_corrupt_rejection(srv):
    url = srv["url"]
    _reset(url)
    assert _post(url, "/releases", "tok-feed", {"package": "libz", "version": "1.0.0", "day": 1}, "er1").status_code == 201
    assert _post(url, "/advisories", "tok-feed", {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": None}], "severity": 80, "likelihood": 500, "day": 2}, "ea1").status_code == 201
    assert _post(url, "/deployments/d1/scans", "tok-scan", {"day": 3, "packages": [{"package": "libz", "version": "1.0.0"}]}, "es1").status_code == 200
    assert _post(url, "/tokens", "tok-ops", {"team_id": "t1", "token": "tok-t1-new", "day": 4}, "et1").status_code == 200
    summary_before = httpx.get(f"{url}/summary", headers={"Authorization": "Bearer tok-ops"}).json()
    doc = httpx.get(f"{url}/_test/export").json()

    # Corrupt imports rejected with 422 and leave state untouched
    bad_docs = [
        {"not": "an export"},
        {**copy.deepcopy(doc), "checksum": "0" * 64},
        {**copy.deepcopy(doc), "version": 2},
    ]
    for bd in bad_docs:
        _err(httpx.post(f"{url}/_test/import", json=bd), 422, "validation_failed")
    assert httpx.get(f"{url}/summary", headers={"Authorization": "Bearer tok-ops"}).json() == summary_before

    # Reset then import restores everything incl. historical tokens & idempotency
    _reset(url)
    assert httpx.get(f"{url}/summary", headers={"Authorization": "Bearer tok-ops"}).json()["open_exposures"] == 0
    assert httpx.post(f"{url}/_test/import", json=doc).status_code == 204
    assert httpx.get(f"{url}/summary", headers={"Authorization": "Bearer tok-ops"}).json() == summary_before
    _err(_post(url, "/tokens", "tok-ops", {"team_id": "t1", "token": "tok-t1", "day": 4}, "et-old"), 409, "token_taken")
    assert _post(url, "/releases", "tok-feed", {"package": "libz", "version": "1.0.0", "day": 1}, "er1").status_code == 201
    assert httpx.get(f"{url}/deployments/d1", headers={"Authorization": "Bearer tok-t1-new"}).status_code == 200
    _err(httpx.get(f"{url}/deployments/d1", headers={"Authorization": "Bearer tok-t1"}), 401, "unauthenticated")


def test_hard_restart_persistence_and_50_concurrency():
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        db_path = os.path.join(tmp, "persist.db")
        port = _free_port()
        url = f"http://127.0.0.1:{port}"
        proc = _spawn_server(db_path, port)
        try:
            _wait_healthy(url, proc=proc)
            _reset(url)
            assert _post(url, "/releases", "tok-feed", {"package": "libz", "version": "1.0.0", "day": 1}, "pk-rel").status_code == 201
            assert _post(url, "/releases", "tok-feed", {"package": "libz", "version": "2.0.0", "day": 1}, "pk-rel2").status_code == 201
            assert _post(url, "/advisories", "tok-feed", {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": 80, "likelihood": 200, "day": 2}, "pk-adv").status_code == 201
            assert _post(url, "/deployments/d1/scans", "tok-scan", {"day": 3, "packages": [{"package": "libz", "version": "1.0.0"}]}, "pk-sc").status_code == 200
            assert _post(url, "/tokens", "tok-ops", {"role": "scanner", "token": "tok-scan-2", "day": 4}, "pk-tok").status_code == 200
            refused = _post(url, "/releases", "tok-feed", {"package": "libz", "version": "3.0.0", "day": 1}, "pk-stale")
            assert refused.status_code == 409

            # 50 concurrent in-flight requests: mix of reads + duplicate idempotent writes + distinct releases
            def work(i: int):
                if i < 20:
                    return httpx.get(f"{url}/exposures", headers={"Authorization": "Bearer tok-ops"}, timeout=5.0).status_code
                if i < 35:
                    return _post(url, "/releases", "tok-feed", {"package": "libx", "version": "1.0.0", "day": 4}, "conc-dup").status_code
                return _post(url, "/releases", "tok-feed", {"package": f"pkg-{i}", "version": "1.0.0", "day": 4}, f"conc-{i}").status_code

            with concurrent.futures.ThreadPoolExecutor(max_workers=50) as ex:
                statuses = list(ex.map(work, range(50)))
            assert all(s in (200, 201) for s in statuses), statuses

            summary_before = httpx.get(f"{url}/summary", headers={"Authorization": "Bearer tok-ops"}).json()
            export_before = httpx.get(f"{url}/_test/export").json()

            # Hard kill (no graceful shutdown)
            proc.kill()
            proc.wait(timeout=5)

            # Restart against same DB file
            proc = _spawn_server(db_path, port)
            _wait_healthy(url, proc=proc)

            assert httpx.get(f"{url}/summary", headers={"Authorization": "Bearer tok-ops"}).json() == summary_before
            assert httpx.get(f"{url}/_test/export").json() == export_before
            _err(_post(url, "/releases", "tok-feed", {"package": "libz", "version": "3.0.0", "day": 1}, "pk-stale"), 409, "stale_time")
            _err(_post(url, "/tokens", "tok-ops", {"role": "scanner", "token": "tok-scan", "day": 4}, "pk-tok-old"), 409, "token_taken")
            assert _post(url, "/deployments/d1/scans", "tok-scan-2", {"day": 3, "packages": [{"package": "libz", "version": "1.0.0"}]}, "pk-sc").status_code == 200
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)


def test_wal_checkpoint_and_size_limit_bounded():
    sys.path.insert(0, str(STAGE1_DIR))
    import store as store_mod

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        db_path = os.path.join(tmp, "wal_cfg.db")
        st = store_mod.ExposureStore(db_path)
        try:
            autockpt = st._conn.execute("PRAGMA wal_autocheckpoint;").fetchone()[0]
            jslimit = st._conn.execute("PRAGMA journal_size_limit;").fetchone()[0]
            assert autockpt == 1000, f"expected wal_autocheckpoint=1000, got {autockpt}"
            assert jslimit == 67108864, f"expected journal_size_limit=67108864, got {jslimit}"
        finally:
            st.close()


def test_http_keep_alive_unread_body_closes_cleanly(srv):
    url = srv["url"]
    port = srv["port"]
    _reset(url)

    def _raw_send_and_probe(req_bytes: bytes, expect_status: bytes) -> None:
        with socket.create_connection(("127.0.0.1", port), timeout=5.0) as sock:
            # Send request with unread body followed by a pipelined GET /health.
            sock.sendall(
                req_bytes
                + b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
            )
            data = b""
            while chunk := sock.recv(4096):
                data += chunk
        head, _, _ = data.partition(b"\r\n\r\n")
        lines = head.split(b"\r\n")
        assert expect_status in lines[0], f"expected {expect_status!r} in {lines[0]!r} (full={data!r})"
        assert any(l.lower() == b"connection: close" for l in lines[1:]), f"missing Connection: close in {head!r}"
        assert b"501" not in data, f"desync 501 observed: {data!r}"
        # Fresh connection must succeed normally.
        r = httpx.get(f"{url}/health", timeout=5.0)
        assert r.status_code == 200 and r.json() == {"status": "ok"}

    body10 = b"0123456789"
    cases = [
        (b"POST /summary HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 10\r\n\r\n" + body10, b" 405 "),
        (b"POST /health HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 10\r\n\r\n" + body10, b" 405 "),
        (b"GET /_test/reset HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 10\r\n\r\n" + body10, b" 405 "),
        (b"POST /_test/export HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 10\r\n\r\n" + body10, b" 405 "),
        (b"GET /_test/import HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 10\r\n\r\n" + body10, b" 405 "),
        (b"POST /unknown-route HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 10\r\n\r\n" + body10, b" 404 "),
        (b"POST /releases HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 10\r\n\r\n" + body10, b" 401 "),
        (b"POST /releases HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer tok-ops\r\nContent-Length: 10\r\n\r\n" + body10, b" 403 "),
        (b"POST /deployments/missing/scans HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer tok-scan\r\nContent-Length: 10\r\n\r\n" + body10, b" 404 "),
        (b"GET /exposures?limit=999 HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer tok-ops\r\nContent-Length: 10\r\n\r\n" + body10, b" 422 "),
        (b"POST /summary HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n", b" 405 "),
    ]
    for req_bytes, status in cases:
        _raw_send_and_probe(req_bytes, status)

    # httpx pooled keep-alive client recovers cleanly after every early error.
    with httpx.Client(base_url=url, timeout=5.0) as client:
        for method, path, hdrs, content, expected in [
            ("POST", "/summary", {}, body10, 405),
            ("POST", "/health", {}, body10, 405),
            ("POST", "/unknown-route", {}, body10, 404),
            ("GET", "/exposures?limit=999", {"Authorization": "Bearer tok-ops"}, body10, 422),
        ]:
            r = client.request(method, path, headers=hdrs, content=content)
            assert r.status_code == expected
            ok = client.get("/health")
            assert ok.status_code == 200 and ok.json() == {"status": "ok"}

    # Normal keep-alive without unread body remains reusable on the same socket.
    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as sock:
        sock.sendall(
            b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
            b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
        )
        data = b""
        while chunk := sock.recv(4096):
            data += chunk
    assert data.count(b'"status":"ok"') == 2, data


def _raw_http_post(port: int, path: str, token: str, key: str, body: bytes) -> tuple[int, dict]:
    req = (
        f"POST {path} HTTP/1.1\r\n"
        f"Host: 127.0.0.1\r\n"
        f"Authorization: Bearer {token}\r\n"
        f"Idempotency-Key: {key}\r\n"
        f"Content-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii") + body
    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as sock:
        sock.sendall(req)
        raw = b""
        while chunk := sock.recv(4096):
            raw += chunk
    head, _, payload = raw.partition(b"\r\n\r\n")
    status = int(head.split(b"\r\n", 1)[0].split(b" ")[1])
    return status, json.loads(payload.decode("utf-8"))


def test_idempotency_canonical_decoded_path(srv):
    url = srv["url"]
    port = srv["port"]
    _reset(url)

    assert _post(url, "/releases", "tok-feed", {"package": "libz", "version": "1.0.0", "day": 1}, "r1").status_code == 201
    assert _post(url, "/advisories", "tok-feed", {
        "advisory_id": "A1", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": None}],
        "severity": 70, "likelihood": 100, "day": 1,
    }, "a1").status_code == 201

    # Encoded first, decoded second on /advisories/{id}/exploited
    st1, b1 = _raw_http_post(port, "/advisories/A%31/exploited", "tok-feed", "canon-exp", b'{"day":2}')
    st2, b2 = _raw_http_post(port, "/advisories/A1/exploited", "tok-feed", "canon-exp", b'{"day":2}')
    assert st1 == 200 and st2 == 200 and b1 == b2

    # Decoded first, encoded second on /deployments/{id}/scans
    scan_body = b'{"day":3,"packages":[{"package":"libz","version":"1.0.0"}]}'
    ss1, sb1 = _raw_http_post(port, "/deployments/d1/scans", "tok-scan", "canon-scan", scan_body)
    ss2, sb2 = _raw_http_post(port, "/deployments/d%31/scans", "tok-scan", "canon-scan", scan_body)
    assert ss1 == 200 and ss2 == 200 and sb1 == sb2

    # Encoded first, decoded second on /deployments/{id}/changes
    chg_body = b'{"day":4,"criticality":4}'
    sc1, cb1 = _raw_http_post(port, "/deployments/d%31/changes", "tok-ops", "canon-chg", chg_body)
    sc2, cb2 = _raw_http_post(port, "/deployments/d1/changes", "tok-ops", "canon-chg", chg_body)
    assert sc1 == 200 and sc2 == 200 and cb1 == cb2


def test_idempotency_body_hash_before_window_sort(srv):
    url = srv["url"]
    _reset(url)

    r1 = _post_raw(url, "/deployments/d1/changes", "tok-ops", b'{"day":1,"windows":[3,1]}', "win-order-1")
    assert r1.status_code == 200
    assert r1.json()["deployment"]["windows"] == [1, 3]

    # Same window order with reordered object keys replays cleanly.
    r_replay = _post_raw(url, "/deployments/d1/changes", "tok-ops", b'{"windows":[3,1],"day":1}', "win-order-1")
    assert r_replay.status_code == 200 and r_replay.json() == r1.json()

    # Semantically equivalent but differently ordered windows list must return 409.
    r_conflict = _post_raw(url, "/deployments/d1/changes", "tok-ops", b'{"day":1,"windows":[1,3]}', "win-order-1")
    _err(r_conflict, 409, "idempotency_key_reuse")


def test_import_rejects_missing_exposure_even_with_valid_checksum(srv):
    import hashlib
    sys.path.insert(0, str(STAGE1_DIR))
    from versions import canonical_json

    url = srv["url"]
    _reset(url)
    assert _post(url, "/releases", "tok-feed", {"package": "libz", "version": "1.0.0", "day": 1}, "ir1").status_code == 201
    assert _post(url, "/advisories", "tok-feed", {
        "advisory_id": "A1", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": None}],
        "severity": 80, "likelihood": 200, "day": 1,
    }, "ia1").status_code == 201
    assert _post(url, "/deployments/d1/scans", "tok-scan", {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]}, "is1").status_code == 200

    summary_before = httpx.get(f"{url}/summary", headers={"Authorization": "Bearer tok-ops"}).json()
    assert summary_before["open_exposures"] == 1

    doc = httpx.get(f"{url}/_test/export").json()
    tampered = copy.deepcopy(doc)
    tampered["payload"]["exposures"] = []
    tampered["checksum"] = hashlib.sha256(canonical_json(tampered["payload"]).encode("utf-8")).hexdigest()

    _err(httpx.post(f"{url}/_test/import", json=tampered), 422, "validation_failed")
    assert httpx.get(f"{url}/summary", headers={"Authorization": "Bearer tok-ops"}).json() == summary_before
