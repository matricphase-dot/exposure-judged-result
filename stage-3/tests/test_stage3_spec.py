"""Comprehensive Stage 3 specification, edge-case, upgrade, dashboard, and durability tests."""
from __future__ import annotations

import concurrent.futures
import copy
import hashlib
import json
import os
import pathlib
import socket
import subprocess
import sys
import time
import uuid

import httpx
import pytest
from playwright.sync_api import sync_playwright

STAGE3_DIR = pathlib.Path(__file__).resolve().parents[1]
STAGE2_DIR = STAGE3_DIR.parent / "stage-2"
BUILDATHON_TEST = pathlib.Path(r"C:\Users\user\band-work\starfield-buildathon-2026\challenges\exposure\test")
CHROMIUM_1117 = pathlib.Path(
    r"C:\Users\user\AppData\Local\ms-playwright\chromium-1117\chrome-win\chrome.exe"
)
TMP_ROOT = pathlib.Path(r"C:\Users\user\band-work\checks\tmp")
TMP_ROOT.mkdir(parents=True, exist_ok=True)

sys.path.insert(0, str(STAGE3_DIR))
from versions import canonical_json  # noqa: E402


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _start_server(stage_dir: pathlib.Path, db_path: pathlib.Path) -> tuple[subprocess.Popen, str]:
    port = _free_port()
    env = os.environ.copy()
    env["PORT"] = str(port)
    env["EXPOSURE_DB"] = str(db_path)
    env["EXPOSURE_SQLITE_SYNC"] = "NORMAL"
    env["TMPDIR"] = str(TMP_ROOT)
    env["TEMP"] = str(TMP_ROOT)
    env["TMP"] = str(TMP_ROOT)
    env["SQLITE_TMPDIR"] = str(TMP_ROOT)
    proc = subprocess.Popen(
        [sys.executable, "-u", "server.py"],
        cwd=str(stage_dir),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    url = f"http://127.0.0.1:{port}"
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate(timeout=2)
            raise RuntimeError(f"server exited early: {out!r} {err!r}")
        try:
            if httpx.get(f"{url}/health", timeout=1.0).status_code == 200:
                return proc, url
        except httpx.HTTPError:
            time.sleep(0.05)
    proc.kill()
    raise RuntimeError(f"server at {url} did not become healthy")


def _stop_server(proc: subprocess.Popen) -> None:
    if proc.poll() is None:
        proc.kill()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass


def _cleanup_db(db_path: pathlib.Path) -> None:
    for suffix in ("", "-wal", "-shm"):
        p = pathlib.Path(str(db_path) + suffix)
        if p.exists():
            try:
                p.unlink()
            except OSError:
                pass


def _k() -> str:
    return f"k-{uuid.uuid4().hex}"


def _hdr(token: str, key: str | None = None) -> dict[str, str]:
    h = {"Authorization": f"Bearer {token}"}
    if key is not None:
        h["Idempotency-Key"] = key
    return h


def _fleet_reset_body() -> dict:
    return {
        "feed_token": "tok-feed",
        "scanner_token": "tok-scan",
        "ops_token": "tok-ops",
        "teams": [
            {"team_id": "t1", "token": "tok-t1"},
            {"team_id": "t2", "token": "tok-t2"},
        ],
        "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
            {"deployment_id": "d2", "team_id": "t1", "criticality": 4, "windows": [0, 1, 2, 3, 4, 5, 6]},
            {"deployment_id": "d3", "team_id": "t2", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]},
            {"deployment_id": "d4", "team_id": "t2", "criticality": 2, "windows": [0, 1, 2, 3, 4, 5, 6]},
        ],
    }


def _rehash(doc: dict) -> dict:
    out = copy.deepcopy(doc)
    out["checksum"] = hashlib.sha256(
        canonical_json(out["payload"]).encode("utf-8")
    ).hexdigest()
    return out


def _post(c: httpx.Client, token: str, path: str, body: dict, key: str | None = None) -> httpx.Response:
    return c.post(path, json=body, headers=_hdr(token, key or _k()))


def _rel(c: httpx.Client, pkg: str, ver: str, requires=None, eco: str = "wren", day: int = 0) -> httpx.Response:
    body = {"ecosystem": eco, "package": pkg, "version": ver, "day": day}
    if requires is not None:
        body["requires"] = requires
    return _post(c, "tok-feed", "/releases", body)


def _adv(c: httpx.Client, aid: str, pkg: str, fixed: str | None, eco: str = "wren",
         intro: str | None = None, sev: int = 80, lik: int = 500, day: int = 0) -> httpx.Response:
    return _post(c, "tok-feed", "/advisories", {
        "advisory_id": aid,
        "ecosystem": eco,
        "package": pkg,
        "ranges": [{"introduced": intro, "fixed": fixed}],
        "severity": sev,
        "likelihood": lik,
        "day": day,
    })


def _scan(c: httpx.Client, dep_id: str, day: int, pkgs: list[tuple[str, str, str]]) -> httpx.Response:
    return _post(c, "tok-scan", f"/deployments/{dep_id}/scans", {
        "day": day,
        "packages": [{"ecosystem": e, "package": p, "version": v} for e, p, v in pkgs],
    })


@pytest.fixture(scope="module")
def live_s3():
    db = TMP_ROOT / f"s3-spec-{uuid.uuid4().hex}.db"
    proc, url = _start_server(STAGE3_DIR, db)
    try:
        yield url, db
    finally:
        _stop_server(proc)
        _cleanup_db(db)


@pytest.fixture()
def client(live_s3):
    url, _ = live_s3
    with httpx.Client(base_url=url, timeout=10.0) as c:
        r = c.post("/_test/reset", json=_fleet_reset_body())
        assert r.status_code == 204
        yield c


# ---------------------------------------------------------------------------
# 1. Requirements validation, spelling, and raw-body idempotency
# ---------------------------------------------------------------------------

def test_requires_validation_and_spelling(client: httpx.Client):
    # Omitted requires emits []
    r = _post(client, "tok-feed", "/releases", {"package": "plainlib", "version": "1.0.0", "day": 0})
    assert r.status_code == 201
    rel = r.json()["release"]
    assert rel["ecosystem"] == "plain"
    assert rel["requires"] == []

    # Target package need not exist yet; preserve exact spelling (wren build metadata)
    reqs = [{"package": "future-lib", "range": {"introduced": "1.0.0+b1", "fixed": "2.0.0+b2"}}]
    r = _rel(client, "app", "1.0.0+meta", requires=reqs, eco="wren", day=0)
    assert r.status_code == 201
    assert r.json()["release"]["requires"] == reqs
    assert r.json()["release"]["version"] == "1.0.0+meta"

    # Exactly 10 requires allowed
    ten = [{"package": f"dep-{i}", "range": {"introduced": None, "fixed": "2.0.0"}} for i in range(10)]
    assert _rel(client, "big", "1.0.0", requires=ten).status_code == 201

    # 11 requires rejected
    eleven = ten + [{"package": "dep-10", "range": {"introduced": None, "fixed": "2.0.0"}}]
    assert _rel(client, "big2", "1.0.0", requires=eleven).status_code == 422

    # Invalid cases
    bad_cases = [
        "not-a-list",
        [{"package": "selfpkg", "range": {"introduced": "1.0.0", "fixed": None}}],  # self-ref
        [
            {"package": "dup", "range": {"introduced": None, "fixed": "2.0.0"}},
            {"package": "dup", "range": {"introduced": "1.0.0", "fixed": None}},
        ],  # duplicate
        [{"package": "x"}],  # missing range
        [{"package": "x", "range": {"introduced": None, "fixed": None}, "extra": 1}],  # extra key
        [{"package": "x", "range": {"introduced": "1.0.0"}}],  # missing fixed
        [{"package": "x", "range": {"introduced": "2.0.0", "fixed": "1.0.0"}}],  # inverted
        [{"package": "x", "range": {"introduced": "1.0.0+a", "fixed": "1.0.0+b"}}],  # equal in wren
        [{"package": "x", "range": {"introduced": "1.0.0-alpha", "fixed": None}, "ecosystem": "wren"}],  # eco key
        [{"package": "BAD", "range": {"introduced": None, "fixed": None}}],  # bad pkg name
    ]
    for bad in bad_cases:
        resp = _rel(client, "selfpkg", "1.0.0", requires=bad)
        assert resp.status_code == 422, f"expected 422 for {bad!r}, got {resp.status_code}: {resp.text}"
        assert resp.json()["error"]["code"] == "validation_failed"

    # Cross-ecosystem version syntax in range rejected (heron syntax in plain)
    assert _rel(client, "p1", "1.0.0", requires=[
        {"package": "p2", "range": {"introduced": "1.0.0rc1", "fixed": None}}
    ], eco="plain").status_code == 422


def test_requires_raw_body_idempotency(client: httpx.Client):
    key = _k()
    r1 = _post(client, "tok-feed", "/releases", {
        "ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0
    }, key=key)
    assert r1.status_code == 201

    # Same body with different key order -> exact replay
    r_same = client.post(
        "/releases",
        content='{"day":0,"version":"1.0.0","package":"libz","ecosystem":"wren"}',
        headers={**_hdr("tok-feed", key), "Content-Type": "application/json"},
    )
    assert r_same.status_code == 201
    assert r_same.json() == r1.json()

    # Adding explicit "requires": [] changes raw body -> 409 idempotency_key_reuse
    r_diff = _post(client, "tok-feed", "/releases", {
        "ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0, "requires": []
    }, key=key)
    assert r_diff.status_code == 409
    assert r_diff.json()["error"]["code"] == "idempotency_key_reuse"

    # Defaulting ecosystem="plain" also hashes raw body first
    key2 = _k()
    assert _post(client, "tok-feed", "/releases", {
        "package": "plain-a", "version": "1.0.0", "day": 0
    }, key=key2).status_code == 201
    r_eco = _post(client, "tok-feed", "/releases", {
        "ecosystem": "plain", "package": "plain-a", "version": "1.0.0", "day": 0
    }, key=key2)
    assert r_eco.status_code == 409
    assert r_eco.json()["error"]["code"] == "idempotency_key_reuse"


# ---------------------------------------------------------------------------
# 2. Top-level packages and `via`
# ---------------------------------------------------------------------------

def test_via_graph_cycles_and_ecosystems(client: httpx.Client):
    # Graph in wren:
    #   api -> mid -> libz
    #   worker -> libz
    #   cyc1 -> cyc2 -> cyc1 (pure cycle, unreachable from top-level)
    #   entry -> c3 -> c4 -> c3 (cycle reachable from entry)
    #   solo (top-level itself)
    # Separate ecosystem heron:
    #   api (heron) -> libz (heron)  (must NOT link to wren/libz)
    assert _rel(client, "libz", "1.0.0").status_code == 201
    assert _rel(client, "mid", "1.0.0", [{"package": "libz", "range": {"introduced": None, "fixed": None}}]).status_code == 201
    assert _rel(client, "api", "1.0.0", [{"package": "mid", "range": {"introduced": None, "fixed": None}}]).status_code == 201
    assert _rel(client, "worker", "1.0.0", [{"package": "libz", "range": {"introduced": None, "fixed": None}}]).status_code == 201
    assert _rel(client, "cyc1", "1.0.0", [{"package": "cyc2", "range": {"introduced": None, "fixed": None}}]).status_code == 201
    assert _rel(client, "cyc2", "1.0.0", [{"package": "cyc1", "range": {"introduced": None, "fixed": None}}]).status_code == 201
    assert _rel(client, "c3", "1.0.0", [{"package": "c4", "range": {"introduced": None, "fixed": None}}]).status_code == 201
    assert _rel(client, "c4", "1.0.0", [{"package": "c3", "range": {"introduced": None, "fixed": None}}]).status_code == 201
    assert _rel(client, "entry", "1.0.0", [{"package": "c3", "range": {"introduced": None, "fixed": None}}]).status_code == 201
    assert _rel(client, "solo", "1.0.0").status_code == 201
    assert _rel(client, "libz", "1.0", eco="heron").status_code == 201
    assert _rel(client, "other-top", "1.0", [{"package": "libz", "range": {"introduced": None, "fixed": None}}], eco="heron").status_code == 201

    assert _adv(client, "A-libz", "libz", "2.0.0").status_code == 201
    assert _adv(client, "A-cyc", "cyc1", "2.0.0").status_code == 201
    assert _adv(client, "A-c4", "c4", "2.0.0").status_code == 201
    assert _adv(client, "A-solo", "solo", "2.0.0").status_code == 201
    assert _adv(client, "A-hlibz", "libz", "2.0", eco="heron").status_code == 201

    # Use build metadata on wren/api to test version-equivalent matching for requires
    assert _scan(client, "d1", 0, [
        ("wren", "libz", "1.0.0"),
        ("wren", "mid", "1.0.0"),
        ("wren", "api", "1.0.0+build9"),
        ("wren", "worker", "1.0.0"),
        ("wren", "cyc1", "1.0.0"),
        ("wren", "cyc2", "1.0.0"),
        ("wren", "c3", "1.0.0"),
        ("wren", "c4", "1.0.0"),
        ("wren", "entry", "1.0.0"),
        ("wren", "solo", "1.0.0"),
        ("heron", "libz", "1.0.0"),  # heron equivalence with 1.0
        ("heron", "other-top", "1.0"),
    ]).status_code == 200

    exps = {e["advisory_id"]: e["via"] for e in client.get("/exposures", headers=_hdr("tok-ops")).json()["exposures"]}
    assert exps["A-libz"] == ["api", "worker"]
    assert exps["A-cyc"] == []
    assert exps["A-c4"] == ["entry"]
    assert exps["A-solo"] == ["solo"]
    assert exps["A-hlibz"] == ["other-top"]


# ---------------------------------------------------------------------------
# 3. Plans: Rule 3, Rule 4, bundles, slot sharing, yanks, freezes
# ---------------------------------------------------------------------------

def test_spec_bundle_example_slots_2_vs_3(client: httpx.Client):
    # Exact example from stage-3.md
    for v in ("1.0.0", "1.1.0", "2.0.0"):
        assert _rel(client, "libz", v).status_code == 201
    assert _rel(client, "api", "1.0.0", [{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}]).status_code == 201
    assert _rel(client, "api", "2.0.0", [{"package": "libz", "range": {"introduced": "1.1.0", "fixed": None}}]).status_code == 201
    assert _rel(client, "worker", "1.0.0", [{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}]).status_code == 201
    assert _rel(client, "worker", "2.0.0", [{"package": "libz", "range": {"introduced": "1.1.0", "fixed": "2.0.0"}}]).status_code == 201
    assert _adv(client, "A1", "libz", "1.1.0").status_code == 201
    assert _scan(client, "d1", 0, [("wren", "libz", "1.0.0"), ("wren", "api", "1.0.0"), ("wren", "worker", "1.0.0")]).status_code == 200

    # With 2 slots: no valid set fits
    p2 = _post(client, "tok-ops", "/plans", {"day": 0, "slots": 2}).json()["plan"]
    assert p2["upgrades"] == []

    # With 3 slots: must upgrade api 2.0.0, worker 2.0.0, libz 1.1.0 (NOT libz 2.0.0)
    p3 = _post(client, "tok-ops", "/plans", {"day": 1, "slots": 3}).json()["plan"]
    got = {(u["package"], u["version"]) for u in p3["upgrades"]}
    assert got == {("api", "2.0.0"), ("worker", "2.0.0"), ("libz", "1.1.0")}


def test_rule3_yank_freeze_preexisting_broken_and_sharing(client: httpx.Client):
    # libz 1.0 -> 1.1 (fixed), api 1.0 -> 2.0 (requires libz >= 1.1),
    # broken_a -> broken_b (pre-existing broken requirement between untouched packages)
    for v in ("1.0.0", "1.1.0"):
        assert _rel(client, "libz", v).status_code == 201
    assert _rel(client, "api", "1.0.0", [{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}]).status_code == 201
    assert _rel(client, "api", "2.0.0", [{"package": "libz", "range": {"introduced": "1.1.0", "fixed": None}}]).status_code == 201
    assert _rel(client, "api", "2.1.0", [{"package": "libz", "range": {"introduced": "1.1.0", "fixed": None}}]).status_code == 201
    assert _rel(client, "broken-a", "1.0.0", [{"package": "broken-b", "range": {"introduced": "2.0.0", "fixed": None}}]).status_code == 201
    assert _rel(client, "broken-b", "1.0.0").status_code == 201
    assert _rel(client, "missing-req", "1.0.0").status_code == 201
    assert _rel(client, "missing-req", "2.0.0", [{"package": "not-running", "range": {"introduced": None, "fixed": None}}]).status_code == 201

    assert _adv(client, "A1", "libz", "1.1.0").status_code == 201
    assert _adv(client, "A2", "missing-req", "2.0.0").status_code == 201

    # Yank api 2.1.0 so planner must pick api 2.0.0
    assert _post(client, "tok-feed", "/yanks", {"ecosystem": "wren", "package": "api", "version": "2.1.0", "day": 0}).status_code == 200
    # Freeze d2 on day 0
    assert _post(client, "tok-ops", "/freezes", {"deployment_id": "d2", "from": 0, "until": 0, "day": 0}).status_code == 201

    pkgs = [
        ("wren", "libz", "1.0.0"),
        ("wren", "api", "1.0.0"),
        ("wren", "broken-a", "1.0.0"),
        ("wren", "broken-b", "1.0.0"),
        ("wren", "missing-req", "1.0.0"),
    ]
    assert _scan(client, "d1", 0, pkgs).status_code == 200
    assert _scan(client, "d2", 0, pkgs).status_code == 200
    assert _scan(client, "d3", 0, pkgs[:2]).status_code == 200  # eligible, shares slots with d1!

    plan = _post(client, "tok-ops", "/plans", {"day": 0, "slots": 2}).json()["plan"]
    by_dep: dict[str, set[tuple[str, str]]] = {}
    for u in plan["upgrades"]:
        by_dep.setdefault(u["deployment_id"], set()).add((u["package"], u["version"]))

    # d1 and d3 both get the 2-slot bundle (slot sharing!), d2 is frozen, missing-req skipped
    assert by_dep.get("d1") == {("api", "2.0.0"), ("libz", "1.1.0")}
    assert by_dep.get("d3") == {("api", "2.0.0"), ("libz", "1.1.0")}
    assert "d2" not in by_dep


# ---------------------------------------------------------------------------
# 4. Reading the past (as_of) across all three endpoints
# ---------------------------------------------------------------------------

def test_as_of_validation_and_param_order(client: httpx.Client):
    assert _rel(client, "libz", "1.0.0", day=0).status_code == 201
    assert _scan(client, "d1", 2, [("wren", "libz", "1.0.0")]).status_code == 200

    for ep in ("/exposures", "/summary", "/deployments/d1"):
        for bad in ("-1", "+1", "1.0", "abc", "", "3", "99"):
            r = client.get(ep, params={"as_of": bad}, headers=_hdr("tok-ops"))
            assert r.status_code == 422, f"{ep}?as_of={bad!r} -> {r.status_code}"
            assert r.json()["error"]["code"] == "validation_failed"

    # Parameter order on GET /exposures: limit and after checked BEFORE as_of
    r_lim = client.get("/exposures?limit=bad&as_of=999", headers=_hdr("tok-ops"))
    assert r_lim.status_code == 422
    assert "limit" in r_lim.json()["error"]["message"].lower()

    r_aft = client.get("/exposures?after=not-a-cursor&as_of=999", headers=_hdr("tok-ops"))
    assert r_aft.status_code == 422
    assert "after" in r_aft.json()["error"]["message"].lower()

    # Unknown deployment_id returns 404 even with bad as_of
    assert client.get("/deployments/nope?as_of=999", headers=_hdr("tok-ops")).status_code == 404


def test_as_of_same_day_reopen_advisory_after_scan_rbac_and_filters(client: httpx.Client):
    for v in ("1.0.0", "1.0.1", "1.1.0"):
        assert _rel(client, "libz", v, day=0).status_code == 201
    assert _rel(client, "api", "1.0.0", [{"package": "libz", "range": {"introduced": None, "fixed": None}}], day=0).status_code == 201

    # Day 0: d1 scanned with libz 1.0.0 (no advisory yet!), d2 unscanned
    assert _scan(client, "d1", 0, [("wren", "libz", "1.0.0")]).status_code == 200
    assert _scan(client, "d3", 0, [("wren", "libz", "1.0.0")]).status_code == 200  # team t2

    # Day 1: deployment d1 changes criticality 5 -> 2 -> 4 on same day (latest wins = 4)
    assert _post(client, "tok-ops", "/deployments/d1/changes", {"day": 1, "criticality": 2}).status_code == 200
    assert _post(client, "tok-ops", "/deployments/d1/changes", {"day": 1, "criticality": 4, "windows": [1, 3]}).status_code == 200

    # Day 2: advisory A1 arrives (severity 90 -> fix_by = 2 + 7 = 9); opens on d1 and d3
    assert _adv(client, "A1", "libz", "1.1.0", sev=90, day=2).status_code == 201

    # Day 3: d1 scanned twice (1.0.1 then 1.1.0 -> closed at EOD day 3!); d3 adds api wrapper
    assert _scan(client, "d1", 3, [("wren", "libz", "1.0.1")]).status_code == 200
    assert _scan(client, "d1", 3, [("wren", "libz", "1.1.0")]).status_code == 200
    assert _scan(client, "d3", 3, [("wren", "api", "1.0.0"), ("wren", "libz", "1.0.0")]).status_code == 200

    # Day 5: d1 reopens A1 with libz 1.0.0 -> new fix_by = 5 + 7 = 12
    assert _scan(client, "d1", 5, [("wren", "libz", "1.0.0")]).status_code == 200

    # Day 10: A1 flagged exploited (d3 is overdue: 10 > 9; d1 is NOT overdue: 10 <= 12)
    assert _post(client, "tok-feed", "/advisories/A1/exploited", {"day": 10}).status_code == 200

    # Check day 0: no exposures, d2 has last_scan_day None
    assert client.get("/exposures?as_of=0", headers=_hdr("tok-ops")).json()["exposures"] == []
    d2_0 = client.get("/deployments/d2?as_of=0", headers=_hdr("tok-ops")).json()["deployment"]
    assert d2_0["last_scan_day"] is None and d2_0["packages"] == []
    d1_0 = client.get("/deployments/d1?as_of=0", headers=_hdr("tok-ops")).json()["deployment"]
    assert d1_0["criticality"] == 5 and d1_0["last_scan_day"] == 0

    # Check day 1: latest same-day change wins
    d1_1 = client.get("/deployments/d1?as_of=1", headers=_hdr("tok-ops")).json()["deployment"]
    assert d1_1["criticality"] == 4 and d1_1["windows"] == [1, 3]

    # Check day 2: advisory opened on d1 (crit 4) and d3 (crit 3)
    s2 = client.get("/summary?as_of=2", headers=_hdr("tok-ops")).json()
    assert s2 == {"day": 2, "open_exposures": 2, "overdue": 0, "exploited_open": 0, "risk": (4 + 3) * 90}

    # Check day 3: d1 closed at EOD, d3 open with via=["api"]
    e3 = client.get("/exposures?as_of=3", headers=_hdr("tok-ops")).json()["exposures"]
    assert [(e["deployment_id"], e["version"], e["via"]) for e in e3] == [("d3", "1.0.0", ["api"])]

    # Check day 5: d1 reopened with fix_by=12
    e5 = {e["deployment_id"]: e for e in client.get("/exposures?as_of=5", headers=_hdr("tok-ops")).json()["exposures"]}
    assert e5["d1"]["opened_day"] == 5 and e5["d1"]["fix_by"] == 12 and not e5["d1"]["exploited"]
    assert e5["d3"]["opened_day"] == 2 and e5["d3"]["fix_by"] == 9 and not e5["d3"]["exploited"]

    # Check day 10: d3 overdue (10 > 9) & exploited, d1 NOT overdue (10 <= 12) & exploited
    s10 = client.get("/summary?as_of=10", headers=_hdr("tok-ops")).json()
    expected_risk = 4 * 90 * 10 + 3 * 90 * 10 * 5
    assert s10 == {"day": 10, "open_exposures": 2, "overdue": 1, "exploited_open": 2, "risk": expected_risk}

    # RBAC & filters with as_of
    t1_e = client.get("/exposures?as_of=5", headers=_hdr("tok-t1")).json()["exposures"]
    assert [e["deployment_id"] for e in t1_e] == ["d1"]
    assert client.get("/deployments/d3?as_of=5", headers=_hdr("tok-t1")).status_code == 404
    assert client.get("/exposures?as_of=5&deployment_id=d3", headers=_hdr("tok-t1")).status_code == 404
    assert client.get("/exposures?as_of=5&ecosystem=heron", headers=_hdr("tok-ops")).json()["exposures"] == []
    p1 = client.get("/exposures?as_of=5&limit=1", headers=_hdr("tok-ops")).json()
    assert len(p1["exposures"]) == 1 and p1["has_more"] is True
    p2 = client.get(f"/exposures?as_of=5&limit=1&after=d1/A1", headers=_hdr("tok-ops")).json()
    assert [e["deployment_id"] for e in p2["exposures"]] == ["d3"] and p2["has_more"] is False


# ---------------------------------------------------------------------------
# 5. Upgrades (real Stage 2 -> Stage 3), roundtrip, and tampered exports
# ---------------------------------------------------------------------------

def test_stage2_to_stage3_upgrade_and_tampered_exports(client: httpx.Client):
    s2_db = TMP_ROOT / f"s2-src-{uuid.uuid4().hex}.db"
    s2_proc, s2_url = _start_server(STAGE2_DIR, s2_db)
    try:
        with httpx.Client(base_url=s2_url, timeout=10.0) as s2:
            assert s2.post("/_test/reset", json=_fleet_reset_body()).status_code == 204
            rel_key = _k()
            r_rel = _post(s2, "tok-feed", "/releases", {
                "ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0
            }, key=rel_key)
            assert r_rel.status_code == 201
            assert "requires" not in r_rel.json()["release"]
            assert _post(s2, "tok-feed", "/releases", {
                "ecosystem": "wren", "package": "libz", "version": "1.1.0", "day": 1
            }).status_code == 201
            assert _adv(s2, "A1", "libz", "1.1.0", day=2).status_code == 201
            scan_key = _k()
            r_scan = _post(s2, "tok-scan", "/deployments/d1/scans", {
                "day": 4, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]
            }, key=scan_key)
            assert r_scan.status_code == 200
            exp_s2 = s2.get("/_test/export").json()
    finally:
        _stop_server(s2_proc)
        _cleanup_db(s2_db)

    assert exp_s2["format"] == "exposure-stage2-export"
    assert client.post("/_test/import", json=exp_s2).status_code == 204

    # min_as_of == highest_day (4)
    assert client.get("/exposures?as_of=3", headers=_hdr("tok-ops")).status_code == 422
    assert client.get("/summary?as_of=3", headers=_hdr("tok-ops")).status_code == 422
    assert client.get("/deployments/d1?as_of=3", headers=_hdr("tok-ops")).status_code == 422

    # as_of == 4 works and exposes via: ["libz"]
    e4 = client.get("/exposures?as_of=4", headers=_hdr("tok-ops")).json()["exposures"]
    assert len(e4) == 1 and e4[0]["via"] == ["libz"]

    # Verbatim replay of prior Stage 2 idempotency response (NO injected requires!)
    replay_rel = _post(client, "tok-feed", "/releases", {
        "ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0
    }, key=rel_key)
    assert replay_rel.status_code == 201
    assert replay_rel.json() == r_rel.json()
    assert "requires" not in replay_rel.json()["release"]

    # Continue quarter on Stage 3 with a new release carrying requires
    assert _rel(client, "api", "1.0.0", [{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}], day=5).status_code == 201
    assert _scan(client, "d1", 6, [("wren", "api", "1.0.0"), ("wren", "libz", "1.0.0")]).status_code == 200
    assert client.get("/exposures?as_of=6", headers=_hdr("tok-ops")).json()["exposures"][0]["via"] == ["api"]

    # Stage 3 roundtrip export -> import preserves history & min_as_of=4
    exp_s3 = client.get("/_test/export").json()
    assert exp_s3["format"] == "exposure-stage3-export"
    assert client.post("/_test/import", json=exp_s3).status_code == 204
    assert client.get("/exposures?as_of=3", headers=_hdr("tok-ops")).status_code == 422
    assert client.get("/exposures?as_of=4", headers=_hdr("tok-ops")).json()["exposures"][0]["via"] == ["libz"]
    assert client.get("/exposures?as_of=6", headers=_hdr("tok-ops")).json()["exposures"][0]["via"] == ["api"]

    # Tampered exports must be rejected with 422
    bad_csum = copy.deepcopy(exp_s3)
    bad_csum["checksum"] = "0" * 64
    assert client.post("/_test/import", json=bad_csum).status_code == 422

    bad_via = copy.deepcopy(exp_s3)
    bad_via["payload"]["exposures"][0]["via"] = ["wrong"]
    assert client.post("/_test/import", json=_rehash(bad_via)).status_code == 422

    bad_hist = copy.deepcopy(exp_s3)
    bad_hist["payload"]["exposure_history"][0]["day"] = 3  # < min_as_of (4)
    assert client.post("/_test/import", json=_rehash(bad_hist)).status_code == 422

    bad_plan = copy.deepcopy(exp_s3)
    bad_plan["payload"]["plans"].append({
        "day": 6, "slots": 1,
        "upgrades": [{"deployment_id": "nope", "ecosystem": "wren", "package": "libz", "version": "1.1.0"}],
    })
    assert client.post("/_test/import", json=_rehash(bad_plan)).status_code == 422


# ---------------------------------------------------------------------------
# 6. Dashboard (using local chromium-1117), hard-kill persistence, concurrency
# ---------------------------------------------------------------------------

def test_dashboard_headers_and_rendering_with_chromium1117(live_s3):
    url, _ = live_s3
    with httpx.Client(base_url=url, timeout=10.0) as c:
        assert c.post("/_test/reset", json=_fleet_reset_body()).status_code == 204
        assert _rel(c, "libz", "1.0.0").status_code == 201
        assert _adv(c, "A1", "libz", "2.0.0", sev=90).status_code == 201
        assert _scan(c, "d1", 0, [("wren", "libz", "1.0.0")]).status_code == 200
        dash = c.get("/dashboard")
        assert dash.status_code == 200
        csp = dash.headers.get("Content-Security-Policy", "")
        assert "default-src 'none'" in csp and "connect-src 'self'" in csp
        assert "http://" not in dash.text and "https://" not in dash.text

    if not CHROMIUM_1117.exists():
        pytest.skip("local chromium-1117 not present")

    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=str(CHROMIUM_1117), headless=True)
        try:
            page = browser.new_page()
            external_reqs = []
            page.on("request", lambda req: external_reqs.append(req.url) if not req.url.startswith(url) else None)
            page.goto(f"{url}/dashboard", wait_until="domcontentloaded")
            page.locator('[data-testid="dashboard-token"]').fill("tok-ops")
            page.locator('[data-testid="dashboard-open"]').click()
            page.wait_for_selector('[data-testid="summary-risk"]:has-text("450")', timeout=5000)
            assert "libz" in page.content()
            assert "innerHTML" not in dash.text
            assert external_reqs == []
        finally:
            browser.close()


def test_hard_kill_persistence_and_50x_concurrency():
    db = TMP_ROOT / f"s3-dur-{uuid.uuid4().hex}.db"
    proc, url = _start_server(STAGE3_DIR, db)
    try:
        with httpx.Client(base_url=url, timeout=10.0) as c:
            assert c.post("/_test/reset", json=_fleet_reset_body()).status_code == 204
            assert _rel(c, "libz", "1.0.0").status_code == 201
            assert _rel(c, "libz", "1.1.0").status_code == 201
            assert _rel(c, "api", "1.0.0", [{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}]).status_code == 201
            assert _adv(c, "A1", "libz", "1.1.0").status_code == 201

            def _do_req(i: int) -> int:
                return _post(c, "tok-feed", "/releases", {
                    "ecosystem": "wren", "package": f"p-{i}", "version": "1.0.0", "day": 0
                }).status_code

            with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
                statuses = list(ex.map(_do_req, range(50)))
            assert statuses == [201] * 50

            assert _scan(c, "d1", 1, [("wren", "api", "1.0.0"), ("wren", "libz", "1.0.0")]).status_code == 200
            assert _scan(c, "d1", 3, [("wren", "api", "1.0.0"), ("wren", "libz", "1.1.0")]).status_code == 200
        # Hard kill (SIGKILL equivalent)
        proc.kill()
        proc.wait(timeout=5)

        proc2, url2 = _start_server(STAGE3_DIR, db)
        try:
            with httpx.Client(base_url=url2, timeout=10.0) as c2:
                e1 = c2.get("/exposures?as_of=1", headers=_hdr("tok-ops")).json()["exposures"]
                assert len(e1) == 1 and e1[0]["via"] == ["api"] and e1[0]["version"] == "1.0.0"
                assert c2.get("/exposures", headers=_hdr("tok-ops")).json()["exposures"] == []
                assert c2.get("/summary?as_of=2", headers=_hdr("tok-ops")).json()["open_exposures"] == 1
        finally:
            _stop_server(proc2)
    finally:
        _stop_server(proc)
        _cleanup_db(db)


# ---------------------------------------------------------------------------
# 7. Planner Rule 4 completeness regression (solve_bundle forced_slots exits)
# ---------------------------------------------------------------------------

def test_rule4_forced_slots_exits_set_slot_hit():
    """Verify all four forced_slots > rem exits in solve_bundle.search() set slot_hit=True."""
    import planner
    from versions import compile_ranges, parse_version

    def _six_slot_case(eco: str, slots: int, holder_direction: bool, open_unrelated_shared: bool) -> dict:
        pkgs = {
            (eco, "a"): "1.0.0",
            (eco, "c1"): "1.0.0",
            (eco, "c2"): "1.0.0",
            (eco, "c3"): "1.0.0",
            (eco, "c4"): "1.0.0",
            (eco, "c5"): "1.0.0",
        }
        v1, v2 = parse_version(eco, "1.0.0"), parse_version(eco, "2.0.0")
        rels = {pk: {v1: "1.0.0", v2: "2.0.0"} for pk in pkgs}
        if not holder_direction:
            reqs = {(eco, "a"): {v2: [((eco, f"c{i}"), (v2, None)) for i in range(1, 6)]}}
        else:
            reqs = {(eco, f"c{i}"): {v1: [((eco, "a"), (None, v2))]} for i in range(1, 6)}
        adv = {
            "ADV-1": {
                "advisory_id": "ADV-1",
                "ecosystem": eco,
                "package": "a",
                "severity": 10,
                "likelihood": 500,
                "published_day": 1,
                "exploited_day": None,
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "_compiled_ranges": compile_ranges(eco, [{"introduced": "1.0.0", "fixed": "2.0.0"}]),
            }
        }
        abp = {(eco, "a"): ["ADV-1"]}
        deps = {"d1": {"windows": [1], "criticality": 5, "packages": pkgs}}
        exps = {"d1": {"ADV-1": {"advisory_id": "ADV-1", "ecosystem": eco, "package": "a", "fix_by": 10}}}
        if open_unrelated_shared:
            rels[("wren", "z")] = {v1: "1.0.0", v2: "2.0.0"}
            adv["ADV-Z"] = {
                "advisory_id": "ADV-Z",
                "ecosystem": "wren",
                "package": "z",
                "severity": 100,
                "likelihood": 500,
                "published_day": 1,
                "exploited_day": None,
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "_compiled_ranges": compile_ranges("wren", [{"introduced": "1.0.0", "fixed": "2.0.0"}]),
            }
            abp[("wren", "z")] = ["ADV-Z"]
            deps["d2"] = {"windows": [1], "criticality": 100, "packages": {("wren", "z"): "1.0.0"}}
            exps["d2"] = {"ADV-Z": {"advisory_id": "ADV-Z", "ecosystem": "wren", "package": "z", "fix_by": 1}}
        return dict(
            day=1,
            slots=slots,
            deployments=deps,
            advisories=adv,
            advisories_by_package=abp,
            releases_by_package=rels,
            requires_by_release=reqs,
            yanks_by_package={},
            freezes_by_deployment={},
            exposures_by_deployment=exps,
        )

    for name, kw in (
        ("plain_outgoing", _six_slot_case("plain", 6, False, False)),
        ("wren_outgoing", _six_slot_case("wren", 7, False, True)),
        ("plain_incoming", _six_slot_case("plain", 6, True, False)),
        ("wren_incoming", _six_slot_case("wren", 7, True, True)),
    ):
        res = planner.build_plan(**kw)
        got_d1 = sum(1 for u in res if u["deployment_id"] == "d1")
        assert got_d1 == 6, f"{name}: expected 6 upgrades for d1, got {got_d1}"

    # Also verify slots=2 negative-gain companion case (shared a@2.0.0 opened by d2).
    v1, v2 = parse_version("wren", "1.0.0"), parse_version("wren", "2.0.0")
    res_two = planner.build_plan(
        day=1,
        slots=2,
        deployments={
            "d1": {"windows": [1], "criticality": 5, "packages": {("wren", "a"): "1.0.0", ("wren", "b"): "1.0.0"}},
            "d2": {"windows": [1], "criticality": 100, "packages": {("wren", "a"): "1.0.0", ("wren", "b"): "2.0.0"}},
        },
        advisories={
            "ADV-A": {
                "advisory_id": "ADV-A",
                "ecosystem": "wren",
                "package": "a",
                "severity": 1,
                "likelihood": 100,
                "published_day": 1,
                "exploited_day": None,
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "_compiled_ranges": compile_ranges("wren", [{"introduced": "1.0.0", "fixed": "2.0.0"}]),
            },
            "ADV-B": {
                "advisory_id": "ADV-B",
                "ecosystem": "wren",
                "package": "b",
                "severity": 100,
                "likelihood": 900,
                "published_day": 1,
                "exploited_day": 1,
                "ranges": [{"introduced": "2.0.0", "fixed": None}],
                "_compiled_ranges": compile_ranges("wren", [{"introduced": "2.0.0", "fixed": None}]),
            },
        },
        advisories_by_package={("wren", "a"): ["ADV-A"], ("wren", "b"): ["ADV-B"]},
        releases_by_package={("wren", p): {v1: "1.0.0", v2: "2.0.0"} for p in ("a", "b")},
        requires_by_release={("wren", "a"): {v2: [(("wren", "b"), (v2, None))]}},
        yanks_by_package={},
        freezes_by_deployment={},
        exposures_by_deployment={
            "d1": {"ADV-A": {"advisory_id": "ADV-A", "ecosystem": "wren", "package": "a", "fix_by": 10}},
            "d2": {"ADV-A": {"advisory_id": "ADV-A", "ecosystem": "wren", "package": "a", "fix_by": 1}},
        },
    )
    got_d1_two = sum(1 for u in res_two if u["deployment_id"] == "d1")
    assert got_d1_two == 2, f"slots2_negative_gain_companion: expected 2 upgrades for d1, got {got_d1_two}"
