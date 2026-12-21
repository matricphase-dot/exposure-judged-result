"""Comprehensive Stage 2 specification, edge-case, upgrade, dashboard, and durability tests."""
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

STAGE2_DIR = pathlib.Path(__file__).resolve().parents[1]
STAGE1_DIR = STAGE2_DIR.parent / "stage-1"
sys.path.insert(0, str(STAGE2_DIR))

from versions import (  # noqa: E402
    ValidationError,
    canonical_json,
    parse_version,
    plan_slot_cost,
)

TMP_ROOT = pathlib.Path(r"C:\Users\user\band-work\checks\tmp")
TMP_ROOT.mkdir(parents=True, exist_ok=True)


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


@pytest.fixture(scope="module")
def live_s2():
    db = TMP_ROOT / f"s2-spec-{uuid.uuid4().hex}.db"
    proc, url = _start_server(STAGE2_DIR, db)
    try:
        yield url, db
    finally:
        _stop_server(proc)
        _cleanup_db(db)


@pytest.fixture()
def client(live_s2):
    url, _ = live_s2
    with httpx.Client(base_url=url, timeout=5.0) as c:
        r = c.post("/_test/reset", json=_fleet_reset_body())
        assert r.status_code == 204
        yield c


# ---------------------------------------------------------------------------
# 1. Version syntax, validation, and ordering
# ---------------------------------------------------------------------------

def test_version_syntax_and_ordering_all_ecosystems():
    # plain
    assert parse_version("plain", "1.9.0") < parse_version("plain", "1.10.0")
    for bad in ("01.0.0", "1.0", "1.0.0-rc.1", "1.0.0\n", "1234567890.0.0", "", "1.０.0", "1.0.0" + " "):
        with pytest.raises(ValidationError):
            parse_version("plain", bad)

    # wren: numeric pre-release ids are NEWER than alphanumeric; build metadata ignored
    wren_chain = [
        "1.0.0-alpha",
        "1.0.0-alpha.1",
        "1.0.0-alpha.beta",
        "1.0.0-alpha.100",
        "1.0.0-beta",
        "1.0.0-beta.2",
        "1.0.0-beta.11",
        "1.0.0-rc.1",
        "1.0.0-0",
        "1.0.0-1",
        "1.0.0-0a",
        "1.0.0",
    ]
    # Note: 1.0.0-alpha < 1.0.0-alpha.1 < ... ; compare explicit spec rules directly:
    assert parse_version("wren", "1.0.0-alpha") < parse_version("wren", "1.0.0-alpha.beta")
    assert parse_version("wren", "1.0.0-alpha.beta") < parse_version("wren", "1.0.0-alpha.1")
    assert parse_version("wren", "1.0.0-beta.2") < parse_version("wren", "1.0.0-beta.11")
    assert parse_version("wren", "1.0.0-rc.1") < parse_version("wren", "1.0.0")
    assert parse_version("wren", "1.0.0-alpha") < parse_version("wren", "1.0.0-1")
    assert parse_version("wren", "1.0.0-01a") < parse_version("wren", "1.0.0-0")
    assert parse_version("wren", "1.0.0+00123456789") == parse_version("wren", "1.0.0+exp.sha.5114f85")
    assert parse_version("wren", "1.0.0-rc.1+001") == parse_version("wren", "1.0.0-rc.1+999")
    for bad in ("1.0.0-01", "1.0.0-00", "1.0.0-1234567890", "1.0.0-", "1.0.0+", "1.0.0-a..b", "1.0.0\n", "a" * 65):
        with pytest.raises(ValidationError):
            parse_version("wren", bad)

    # heron
    heron_chain = [
        "0.0",
        "0.0.1.dev0",
        "0.0.1a0",
        "0.0.1b1",
        "0.0.1rc1",
        "0.0.1",
        "0.0.1.post0",
        "0.0.1.post1",
        "1.0",
        "1.0.0.1",
        "2.0.0.0.1",
        "9.9.9.9.9",
        "1!0",
        "1!0.1",
    ]
    for a, b in zip(heron_chain, heron_chain[1:]):
        assert parse_version("heron", a) < parse_version("heron", b), f"{a} !< {b}"
    assert parse_version("heron", "0") == parse_version("heron", "0.0.0.0.0")
    assert parse_version("heron", "2.0") == parse_version("heron", "0!2.0.0")
    for bad in ("1.0.0.0.0.0", "1.0dev0", "1.0.a1", "1.0.post1.dev0", "01!1.0", "1.0\n", "1.00"):
        with pytest.raises(ValidationError):
            parse_version("heron", bad)

    # crane
    crane_chain = [
        "1.0~~",
        "1.0~rc1-1",
        "1.0~",
        "1.0",
        "1.0-01",
        "1.0-1",
        "1.0-a",
        "1.0-.",
        "1.0-+",
        "1.0A",
        "1.0a",
        "1.0.",
        "1.0+",
        "1.0+dfsg.1-1",
        "1.2",
        "1.10",
        "1:0.1~",
    ]
    # Check key pairwise spec relations:
    assert parse_version("crane", "1.0~~") < parse_version("crane", "1.0~")
    assert parse_version("crane", "1.0~rc1-1") < parse_version("crane", "1.0-1")
    assert parse_version("crane", "1.0~") < parse_version("crane", "1.0")
    assert parse_version("crane", "1.0") == parse_version("crane", "0:1.0-0")
    assert parse_version("crane", "1.0-01") == parse_version("crane", "1.0-1")
    assert parse_version("crane", "1.000000001") == parse_version("crane", "1.1")
    assert parse_version("crane", "1.0-0") < parse_version("crane", "1.0-A")
    assert parse_version("crane", "1.0-A") < parse_version("crane", "1.0-a")
    assert parse_version("crane", "1.0-a") < parse_version("crane", "1.0-.")
    assert parse_version("crane", "1.0-.") < parse_version("crane", "1.0-+")
    assert parse_version("crane", "1.0") < parse_version("crane", "1.0a")
    assert parse_version("crane", "1.0a") < parse_version("crane", "1.0.")
    assert parse_version("crane", "1.0.") < parse_version("crane", "1.0+")
    assert parse_version("crane", "1.2") < parse_version("crane", "1.10")
    assert parse_version("crane", "99.0") < parse_version("crane", "1:0.1~")
    for bad in ("a1.0", "1.0-", "1.0-1-2", "1.0000000001", "01:1.0", "1.0\n", "1.0_" , "1." + "0" * 63):
        with pytest.raises(ValidationError):
            parse_version("crane", bad)


def test_version_len_64_boundary_and_range_equivalence(client):
    v64 = "1.0.0+" + ("a" * 58)
    v65 = "1.0.0+" + ("a" * 59)
    assert len(v64) == 64
    assert len(v65) == 65
    assert client.post(
        "/releases",
        headers=_hdr("tok-feed", _k()),
        json={"ecosystem": "wren", "package": "libw", "version": v64, "day": 0},
    ).status_code == 201
    assert client.post(
        "/releases",
        headers=_hdr("tok-feed", _k()),
        json={"ecosystem": "wren", "package": "libw", "version": v65, "day": 0},
    ).status_code == 422

    # Equivalent bounds introduced == fixed rejected with 422
    r = client.post(
        "/advisories",
        headers=_hdr("tok-feed", _k()),
        json={
            "advisory_id": "A-eq",
            "ecosystem": "heron",
            "package": "libh",
            "ranges": [{"introduced": "2.0", "fixed": "2.0.0"}],
            "severity": 50,
            "likelihood": 100,
            "day": 0,
        },
    )
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "validation_failed"


# ---------------------------------------------------------------------------
# 2. Ecosystem uniqueness, sorting, spelling preservation, filtering
# ---------------------------------------------------------------------------

def test_ecosystems_sorting_spelling_and_filtering(client):
    # Same package name across all 4 ecosystems; plain omitted
    assert client.post("/releases", headers=_hdr("tok-feed", _k()), json={"package": "libz", "version": "1.0.0", "day": 0}).status_code == 201
    for eco, ver in (("wren", "1.0.0+b1"), ("heron", "2.0"), ("crane", "1.0-1")):
        assert client.post(
            "/releases",
            headers=_hdr("tok-feed", _k()),
            json={"ecosystem": eco, "package": "libz", "version": ver, "day": 0},
        ).status_code == 201
    assert client.post(
        "/releases",
        headers=_hdr("tok-feed", _k()),
        json={"ecosystem": "heron", "package": "libz", "version": "2.1", "day": 0},
    ).status_code == 201

    # Duplicate equivalent release -> 409
    r = client.post(
        "/releases",
        headers=_hdr("tok-feed", _k()),
        json={"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 0},
    )
    assert r.status_code == 409 and r.json()["error"]["code"] == "already_released"

    # Duplicate (ecosystem, package) in scan -> 422
    r = client.post(
        "/deployments/d1/scans",
        headers=_hdr("tok-scan", _k()),
        json={"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}, {"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]},
    )
    assert r.status_code == 422

    # Valid scan with all 4 ecosystems in scrambled order & alternate spellings
    r = client.post(
        "/deployments/d1/scans",
        headers=_hdr("tok-scan", _k()),
        json={
            "day": 1,
            "packages": [
                {"ecosystem": "wren", "package": "libz", "version": "1.0.0+b2"},
                {"ecosystem": "heron", "package": "libz", "version": "0!2.0.0"},
                {"package": "libz", "version": "1.0.0"},
                {"ecosystem": "crane", "package": "libz", "version": "0:1.0-01"},
            ],
        },
    )
    assert r.status_code == 200
    pkgs = r.json()["deployment"]["packages"]
    assert [(p["ecosystem"], p["package"], p["version"]) for p in pkgs] == [
        ("crane", "libz", "0:1.0-01"),
        ("heron", "libz", "0!2.0.0"),
        ("plain", "libz", "1.0.0"),
        ("wren", "libz", "1.0.0+b2"),
    ]

    # Advisory on heron libz using yet another spelling
    r = client.post(
        "/advisories",
        headers=_hdr("tok-feed", _k()),
        json={
            "advisory_id": "A-h",
            "ecosystem": "heron",
            "package": "libz",
            "ranges": [{"introduced": "2.0.0.0", "fixed": "2.1.0"}],
            "severity": 80,
            "likelihood": 100,
            "day": 2,
        },
    )
    assert r.status_code == 201
    # Ranges keep published spelling
    assert r.json()["advisory"]["ranges"] == [{"introduced": "2.0.0.0", "fixed": "2.1.0"}]

    # Exposure keeps scan's spelling; fix_by = 2 + 30 = 32
    exps = client.get("/exposures?ecosystem=heron", headers=_hdr("tok-ops")).json()["exposures"]
    assert len(exps) == 1
    assert exps[0]["version"] == "0!2.0.0"
    assert exps[0]["fix_by"] == 32

    # Rescan with new equivalent spelling updates exposure version but preserves opened_day/fix_by
    assert client.post(
        "/deployments/d1/scans",
        headers=_hdr("tok-scan", _k()),
        json={"day": 5, "packages": [{"ecosystem": "heron", "package": "libz", "version": "2.0.0.0.0"}]},
    ).status_code == 200
    exps = client.get("/exposures?ecosystem=heron", headers=_hdr("tok-ops")).json()["exposures"]
    assert exps[0]["version"] == "2.0.0.0.0"
    assert exps[0]["opened_day"] == 2
    assert exps[0]["fix_by"] == 32

    # Empty & unknown ecosystem query param -> 422
    assert client.get("/exposures?ecosystem=", headers=_hdr("tok-ops")).status_code == 422
    assert client.get("/exposures?ecosystem=npm", headers=_hdr("tok-ops")).status_code == 422
    assert client.get("/exposures?ecosystem=wren", headers=_hdr("tok-ops")).json()["exposures"] == []


# ---------------------------------------------------------------------------
# 3. Yanks and Freezes
# ---------------------------------------------------------------------------

def test_yanks_and_freezes(client):
    assert client.post("/releases", headers=_hdr("tok-feed", _k()), json={"ecosystem": "heron", "package": "liby", "version": "1.0", "day": 0}).status_code == 201
    assert client.post("/releases", headers=_hdr("tok-feed", _k()), json={"ecosystem": "heron", "package": "liby", "version": "1.1", "day": 0}).status_code == 201
    assert client.post("/releases", headers=_hdr("tok-feed", _k()), json={"ecosystem": "heron", "package": "liby", "version": "1.2", "day": 0}).status_code == 201

    # Auth checks on /yanks
    assert client.post("/yanks", headers=_hdr("tok-ops", _k()), json={"ecosystem": "heron", "package": "liby", "version": "1.1", "day": 0}).status_code == 403
    assert client.post("/yanks", json={"ecosystem": "heron", "package": "liby", "version": "1.1", "day": 0}).status_code == 401

    # Unknown release -> 409
    r = client.post("/yanks", headers=_hdr("tok-feed", _k()), json={"ecosystem": "heron", "package": "liby", "version": "9.9", "day": 0})
    assert r.status_code == 409 and r.json()["error"]["code"] == "unknown_release"

    # Yank using alternate spelling returns released spelling "1.1"
    r = client.post("/yanks", headers=_hdr("tok-feed", _k()), json={"ecosystem": "heron", "package": "liby", "version": "0!1.1.0", "day": 1})
    assert r.status_code == 200
    assert r.json() == {"yank": {"ecosystem": "heron", "package": "liby", "version": "1.1", "day": 1}}

    # Already yanked with original spelling -> 409
    r = client.post("/yanks", headers=_hdr("tok-feed", _k()), json={"ecosystem": "heron", "package": "liby", "version": "1.1", "day": 1})
    assert r.status_code == 409 and r.json()["error"]["code"] == "already_yanked"

    # Scan may still report yanked release
    assert client.post(
        "/deployments/d1/scans",
        headers=_hdr("tok-scan", _k()),
        json={"day": 1, "packages": [{"ecosystem": "heron", "package": "liby", "version": "1.1.0"}]},
    ).status_code == 200
    assert client.post(
        "/deployments/d2/scans",
        headers=_hdr("tok-scan", _k()),
        json={"day": 1, "packages": [{"ecosystem": "heron", "package": "liby", "version": "1.0"}]},
    ).status_code == 200
    assert client.post(
        "/advisories",
        headers=_hdr("tok-feed", _k()),
        json={
            "advisory_id": "A-y",
            "ecosystem": "heron",
            "package": "liby",
            "ranges": [{"introduced": None, "fixed": "1.1.0"}],
            "severity": 90,
            "likelihood": 100,
            "day": 1,
        },
    ).status_code == 201

    # Freezes: auth, validation, overlapping
    assert client.post("/freezes", headers=_hdr("tok-feed", _k()), json={"deployment_id": "d2", "from": 2, "until": 3, "day": 1}).status_code == 403
    assert client.post("/freezes", headers=_hdr("tok-t2", _k()), json={"deployment_id": "d2", "from": 2, "until": 3, "day": 1}).status_code == 404
    assert client.post("/freezes", headers=_hdr("tok-t1", _k()), json={"deployment_id": "d2", "from": 0, "until": 3, "day": 1}).status_code == 422
    assert client.post("/freezes", headers=_hdr("tok-t1", _k()), json={"deployment_id": "d2", "from": 3, "until": 2, "day": 1}).status_code == 422

    # Team t1 freezes d2 on [2, 3], ops adds overlapping freeze [3, 4]
    assert client.post("/freezes", headers=_hdr("tok-t1", _k()), json={"deployment_id": "d2", "from": 2, "until": 3, "day": 1}).status_code == 201
    assert client.post("/freezes", headers=_hdr("tok-ops", _k()), json={"deployment_id": "d2", "from": 3, "until": 4, "day": 1}).status_code == 201

    # Plan on day 2: d2 is frozen -> no upgrades
    assert client.post("/plans", headers=_hdr("tok-ops", _k()), json={"day": 2, "slots": 5}).json()["plan"]["upgrades"] == []
    # Plan on day 4: still frozen by overlapping freeze
    assert client.post("/plans", headers=_hdr("tok-ops", _k()), json={"day": 4, "slots": 5}).json()["plan"]["upgrades"] == []
    # Plan on day 5: unfrozen, upgrades to 1.2 (NOT yanked 1.1!)
    upgrades = client.post("/plans", headers=_hdr("tok-ops", _k()), json={"day": 5, "slots": 5}).json()["plan"]["upgrades"]
    assert upgrades == [{"deployment_id": "d2", "ecosystem": "heron", "package": "liby", "version": "1.2"}]


# ---------------------------------------------------------------------------
# 4. Slot sharing & passing over full slots
# ---------------------------------------------------------------------------

def test_slot_sharing_and_saturation(client):
    # Releases: crane libq 1.0-1 -> 1.0-2; plain libp 1.0.0 -> 1.0.1; wren libw 1.0.0 -> 1.0.1
    for eco, pkg, vers in (
        ("crane", "libq", ("1.0-1", "1.0-2")),
        ("plain", "libp", ("1.0.0", "1.0.1")),
        ("wren", "libw", ("1.0.0", "1.0.1")),
    ):
        for v in vers:
            assert client.post("/releases", headers=_hdr("tok-feed", _k()), json={"ecosystem": eco, "package": pkg, "version": v, "day": 0}).status_code == 201

    for aid, eco, pkg, fixed, sev in (
        ("Aq", "crane", "libq", "1.0-2", 60),
        ("Ap", "plain", "libp", "1.0.1", 50),
        ("Aw", "wren", "libw", "1.0.1", 40),
    ):
        assert client.post(
            "/advisories",
            headers=_hdr("tok-feed", _k()),
            json={"advisory_id": aid, "ecosystem": eco, "package": pkg, "ranges": [{"introduced": None, "fixed": fixed}], "severity": sev, "likelihood": 100, "day": 0},
        ).status_code == 201

    # d1, d2, d3 run crane libq (shared slot) AND d1 runs plain libp; d4 runs wren libw
    for dep in ("d1", "d2", "d3"):
        pkgs = [{"ecosystem": "crane", "package": "libq", "version": "0:1.0-01"}]
        if dep == "d1":
            pkgs.append({"ecosystem": "plain", "package": "libp", "version": "1.0.0"})
        assert client.post(f"/deployments/{dep}/scans", headers=_hdr("tok-scan", _k()), json={"day": 0, "packages": pkgs}).status_code == 200
    assert client.post("/deployments/d4/scans", headers=_hdr("tok-scan", _k()), json={"day": 0, "packages": [{"ecosystem": "wren", "package": "libw", "version": "1.0.0"}]}).status_code == 200

    # With slots=1, MUST share the single crane libq slot across d1, d2, d3 (total saving way higher than plain or wren!)
    upgrades = client.post("/plans", headers=_hdr("tok-ops", _k()), json={"day": 0, "slots": 1}).json()["plan"]["upgrades"]
    assert plan_slot_cost(upgrades) == 1
    assert sorted((u["deployment_id"], u["ecosystem"], u["package"], u["version"]) for u in upgrades) == [
        ("d1", "crane", "libq", "1.0-2"),
        ("d2", "crane", "libq", "1.0-2"),
        ("d3", "crane", "libq", "1.0-2"),
    ]


# ---------------------------------------------------------------------------
# 5. D3 idempotency (omitted ecosystem vs "plain") & D4/D5 keep-alive
# ---------------------------------------------------------------------------

def test_idempotency_raw_body_ecosystem_default_and_keep_alive(client):
    key = _k()
    r1 = client.post("/releases", headers=_hdr("tok-feed", key), json={"package": "libk", "version": "1.0.0", "day": 0})
    assert r1.status_code == 201
    # Same key with explicit ecosystem: "plain" -> 409 idempotency_key_reuse
    r2 = client.post("/releases", headers=_hdr("tok-feed", key), json={"ecosystem": "plain", "package": "libk", "version": "1.0.0", "day": 0})
    assert r2.status_code == 409 and r2.json()["error"]["code"] == "idempotency_key_reuse"
    # Same key with exact omitted body -> replay 201
    r3 = client.post("/releases", headers=_hdr("tok-feed", key), json={"package": "libk", "version": "1.0.0", "day": 0})
    assert r3.status_code == 201 and r3.text == r1.text

    # Same check on /yanks
    yk = _k()
    y1 = client.post("/yanks", headers=_hdr("tok-feed", yk), json={"package": "libk", "version": "1.0.0", "day": 0})
    assert y1.status_code == 200
    y2 = client.post("/yanks", headers=_hdr("tok-feed", yk), json={"ecosystem": "plain", "package": "libk", "version": "1.0.0", "day": 0})
    assert y2.status_code == 409 and y2.json()["error"]["code"] == "idempotency_key_reuse"

    # Early 401/403/404 with unread body closes connection cleanly (keep-alive safe)
    r_bad = client.post("/deployments/nonexistent/scans", headers=_hdr("tok-scan", _k()), json={"day": 0, "packages": []})
    assert r_bad.status_code == 404
    assert r_bad.headers.get("connection", "").lower() == "close"
    assert client.get("/health").status_code == 200

    # Strict Transfer-Encoding rejects unsupported encoding (sent via raw socket since h11 refuses)
    host_port = client.base_url.host, client.base_url.port
    raw_req = (
        f"POST /releases HTTP/1.1\r\n"
        f"Host: {host_port[0]}:{host_port[1]}\r\n"
        f"Authorization: Bearer tok-feed\r\n"
        f"Idempotency-Key: {_k()}\r\n"
        f"Transfer-Encoding: gzip\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii")
    with socket.create_connection(host_port, timeout=5.0) as sock:
        sock.sendall(raw_req)
        raw_resp = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            raw_resp += chunk
    assert raw_resp.startswith(b"HTTP/1.1 422 "), raw_resp[:80]


# ---------------------------------------------------------------------------
# 6. Real unmodified Stage 1 -> Stage 2 upgrade & tampered export rejection
# ---------------------------------------------------------------------------

def test_real_stage1_to_stage2_upgrade_and_tamper_rejection():
    db1 = TMP_ROOT / f"s1-upg-{uuid.uuid4().hex}.db"
    db2 = TMP_ROOT / f"s2-upg-{uuid.uuid4().hex}.db"
    p1, u1 = _start_server(STAGE1_DIR, db1)
    p2, u2 = _start_server(STAGE2_DIR, db2)
    try:
        with httpx.Client(base_url=u1, timeout=5.0) as c1, httpx.Client(base_url=u2, timeout=5.0) as c2:
            assert c1.post("/_test/reset", json=_fleet_reset_body()).status_code == 204
            rel_key = _k()
            r_rel = c1.post("/releases", headers=_hdr("tok-feed", rel_key), json={"package": "liba", "version": "1.0.0", "day": 0})
            assert r_rel.status_code == 201
            assert c1.post("/releases", headers=_hdr("tok-feed", _k()), json={"package": "liba", "version": "1.1.0", "day": 0}).status_code == 201
            adv_key = _k()
            r_adv = c1.post(
                "/advisories",
                headers=_hdr("tok-feed", adv_key),
                json={"advisory_id": "A1", "package": "liba", "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}], "severity": 80, "likelihood": 100, "day": 2},
            )
            assert r_adv.status_code == 201
            assert c1.post("/deployments/d1/scans", headers=_hdr("tok-scan", _k()), json={"day": 3, "packages": [{"package": "liba", "version": "1.0.0"}]}).status_code == 200
            plan_key = _k()
            r_plan = c1.post("/plans", headers=_hdr("tok-ops", plan_key), json={"day": 4, "slots": 1})
            assert r_plan.status_code == 201
            rot_key = _k()
            assert c1.post("/tokens", headers=_hdr("tok-ops", rot_key), json={"team_id": "t1", "token": "tok-t1-new", "day": 5}).status_code == 200

            s1_export = c1.get("/_test/export").json()
            assert s1_export["format"] == "exposure-stage1-export"

            # Import unmodified Stage 1 export into Stage 2
            assert c2.post("/_test/import", json=s1_export).status_code == 204

            # State preserved with ecosystem="plain"
            dep = c2.get("/deployments/d1", headers=_hdr("tok-t1-new")).json()["deployment"]
            assert dep["packages"] == [{"ecosystem": "plain", "package": "liba", "version": "1.0.0"}]
            assert c2.get("/deployments/d1", headers=_hdr("tok-t1")).status_code == 401
            exps = c2.get("/exposures", headers=_hdr("tok-ops")).json()["exposures"]
            assert len(exps) == 1 and exps[0]["ecosystem"] == "plain" and exps[0]["fix_by"] == 33
            assert c2.get("/summary", headers=_hdr("tok-ops")).json()["day"] == 5

            # Verbatim idempotency replays (NO "ecosystem" injected into Stage 1 bodies!)
            rep_rel = c2.post("/releases", headers=_hdr("tok-feed", rel_key), json={"package": "liba", "version": "1.0.0", "day": 0})
            assert rep_rel.status_code == 201 and rep_rel.text == r_rel.text
            assert "ecosystem" not in rep_rel.json()["release"]

            rep_plan = c2.post("/plans", headers=_hdr("tok-ops", plan_key), json={"day": 4, "slots": 1})
            assert rep_plan.status_code == 201 and rep_plan.text == r_plan.text
            assert "ecosystem" not in rep_plan.json()["plan"]["upgrades"][0]

            # Continue in Stage 2 with a heron package + yank + freeze
            assert c2.post("/releases", headers=_hdr("tok-feed", _k()), json={"ecosystem": "heron", "package": "libh", "version": "2.0", "day": 6}).status_code == 201
            assert c2.post("/yanks", headers=_hdr("tok-feed", _k()), json={"ecosystem": "heron", "package": "libh", "version": "2.0.0", "day": 6}).status_code == 200
            assert c2.post("/freezes", headers=_hdr("tok-t1-new", _k()), json={"deployment_id": "d1", "from": 7, "until": 9, "day": 6}).status_code == 201

            s2_export = c2.get("/_test/export").json()
            assert s2_export["format"] == "exposure-stage2-export"

            # Tampered exports rejected (422) without mutating live state
            tampered_cases = []
            # 1. bad checksum
            t1 = copy.deepcopy(s2_export)
            t1["payload"]["highest_day"] = 99
            tampered_cases.append(t1)
            # 2. missing exposure
            t2 = copy.deepcopy(s2_export)
            t2["payload"]["exposures"] = []
            tampered_cases.append(_rehash(t2))
            # 3. wrong fix_by
            t3 = copy.deepcopy(s2_export)
            t3["payload"]["exposures"][0]["fix_by"] = 999
            tampered_cases.append(_rehash(t3))
            # 4. bad ecosystem
            t4 = copy.deepcopy(s2_export)
            t4["payload"]["releases"].append({"ecosystem": "pip", "package": "x", "version": "1.0", "day": 6})
            tampered_cases.append(_rehash(t4))
            # 5. yank spelling mismatch
            t5 = copy.deepcopy(s2_export)
            t5["payload"]["yanks"][0]["version"] = "2.0.0"
            tampered_cases.append(_rehash(t5))
            # 6. bad freeze until < from
            t6 = copy.deepcopy(s2_export)
            t6["payload"]["freezes"][0]["until"] = 6
            tampered_cases.append(_rehash(t6))
            # 7. tampered Stage 1 export missing exposure
            t7 = copy.deepcopy(s1_export)
            t7["payload"]["exposures"] = []
            tampered_cases.append(_rehash(t7))

            for bad_doc in tampered_cases:
                r = c2.post("/_test/import", json=bad_doc)
                assert r.status_code == 422 and r.json()["error"]["code"] == "validation_failed"

            # Live state intact after failed imports
            assert c2.get("/summary", headers=_hdr("tok-ops")).json()["day"] == 6
            assert c2.get("/exposures", headers=_hdr("tok-ops")).json()["exposures"][0]["fix_by"] == 33
    finally:
        _stop_server(p1)
        _stop_server(p2)
        _cleanup_db(db1)
        _cleanup_db(db2)


# ---------------------------------------------------------------------------
# 7. Playwright dashboard test
# ---------------------------------------------------------------------------

def test_dashboard_playwright(live_s2, client):
    url, _ = live_s2
    # Seed 55 exposures across plain/wren/heron/crane with exploited, overdue, open states
    assert client.post("/releases", headers=_hdr("tok-feed", _k()), json={"ecosystem": "plain", "package": "p1", "version": "1.0.0", "day": 0}).status_code == 201
    assert client.post("/releases", headers=_hdr("tok-feed", _k()), json={"ecosystem": "heron", "package": "h1", "version": "1.0", "day": 0}).status_code == 201
    assert client.post("/releases", headers=_hdr("tok-feed", _k()), json={"ecosystem": "wren", "package": "w1", "version": "1.0.0", "day": 0}).status_code == 201
    assert client.post("/releases", headers=_hdr("tok-feed", _k()), json={"ecosystem": "crane", "package": "c1", "version": "1.0-1", "day": 0}).status_code == 201

    assert client.post("/deployments/d1/scans", headers=_hdr("tok-scan", _k()), json={
        "day": 0,
        "packages": [
            {"ecosystem": "plain", "package": "p1", "version": "1.0.0"},
            {"ecosystem": "heron", "package": "h1", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "w1", "version": "1.0.0"},
            {"ecosystem": "crane", "package": "c1", "version": "1.0-1"},
        ],
    }).status_code == 200

    # A00: exploited AND overdue (sev 95, day 0 -> fix_by 7)
    assert client.post("/advisories", headers=_hdr("tok-feed", _k()), json={"advisory_id": "A00", "ecosystem": "heron", "package": "h1", "ranges": [{"introduced": None, "fixed": "2.0"}], "severity": 95, "likelihood": 100, "day": 0}).status_code == 201
    # A01: overdue only (sev 95, day 0 -> fix_by 7)
    assert client.post("/advisories", headers=_hdr("tok-feed", _k()), json={"advisory_id": "A01", "ecosystem": "wren", "package": "w1", "ranges": [{"introduced": None, "fixed": "2.0.0"}], "severity": 95, "likelihood": 100, "day": 0}).status_code == 201
    # Flag A00 exploited on day 1 (after A01 published on day 0)
    assert client.post("/advisories/A00/exploited", headers=_hdr("tok-feed", _k()), json={"day": 1}).status_code == 200
    # A02..A54: 53 open exposures (sev 20, day 10 -> fix_by 190)
    for i in range(2, 55):
        eco, pkg, fixed = ("plain", "p1", "2.0.0") if i % 2 == 0 else ("crane", "c1", "2.0-1")
        assert client.post("/advisories", headers=_hdr("tok-feed", _k()), json={"advisory_id": f"A{i:02d}", "ecosystem": eco, "package": pkg, "ranges": [{"introduced": None, "fixed": fixed}], "severity": 20, "likelihood": 10, "day": 10}).status_code == 201

    local_chromium = pathlib.Path(
        r"C:\Users\user\AppData\Local\ms-playwright\chromium-1117\chrome-win\chrome.exe"
    )
    launch_kwargs = {"executable_path": str(local_chromium)} if local_chromium.exists() else {}

    outbound: list[str] = []
    with sync_playwright() as p:
        browser = p.chromium.launch(**launch_kwargs)
        page = browser.new_page()
        page.on("request", lambda req: outbound.append(req.url))

        page.goto(f"{url}/dashboard")
        # Hidden before dashboard-open succeeds
        assert not page.locator('[data-testid="summary-day"]').is_visible()
        assert not page.locator('[data-testid="dashboard-error"]').is_visible()
        assert page.locator('[data-testid^="exposure-"]').count() == 0

        # Non-ops token (403) -> error visible, no fleet visible
        page.fill('[data-testid="dashboard-token"]', "tok-t1")
        page.click('[data-testid="dashboard-open"]')
        page.locator('[data-testid="dashboard-error"]:visible').wait_for()
        assert not page.locator('[data-testid="summary-day"]').is_visible()
        assert not page.locator('[data-testid="exposures"]').is_visible()

        # Valid ops token -> fleet visible
        page.fill('[data-testid="dashboard-token"]', "tok-ops")
        page.click('[data-testid="dashboard-open"]')
        page.locator('[data-testid="summary-day"]:visible').wait_for()
        assert not page.locator('[data-testid="dashboard-error"]').is_visible()

        summary = client.get("/summary", headers=_hdr("tok-ops")).json()
        for f in ("day", "open_exposures", "overdue", "exploited_open", "risk"):
            assert page.locator(f'[data-testid="summary-{f.replace("_", "-")}"]').inner_text().strip() == str(summary[f])

        # Exact 5 select options
        opts = page.locator('[data-testid="exposures-ecosystem"] option').evaluate_all(
            "els => els.map(e => e.value)"
        )
        assert opts == ["", "plain", "wren", "heron", "crane"]

        # 50-row cap
        assert page.locator('[data-testid="exposures"] > *').count() == 50

        # State priority & fields
        assert page.locator('[data-testid="exposure-d1/A00-package"]').inner_text().strip() == "heron h1"
        assert page.locator('[data-testid="exposure-d1/A00-version"]').inner_text().strip() == "1.0.0"
        assert page.locator('[data-testid="exposure-d1/A00-due"]').inner_text().strip() == "7"
        assert page.locator('[data-testid="exposure-d1/A00-state"]').inner_text().strip() == "exploited"
        assert page.locator('[data-testid="exposure-d1/A01-state"]').inner_text().strip() == "overdue"
        assert page.locator('[data-testid="exposure-d1/A02-state"]').inner_text().strip() == "open"

        # Filter by heron
        page.select_option('[data-testid="exposures-ecosystem"]', "heron")
        page.wait_for_function("() => document.querySelector('[data-testid=\"exposures\"]').children.length === 1")
        assert page.locator('[data-testid="exposure-d1/A00"]').is_visible()

        # Refresh preserves token & filter
        page.click('[data-testid="dashboard-refresh"]')
        page.wait_for_timeout(150)
        assert page.locator('[data-testid="exposures-ecosystem"]').input_value() == "heron"
        assert page.locator('[data-testid="exposures"] > *').count() == 1

        # Invalid token after valid open -> hides & clears fleet
        page.fill('[data-testid="dashboard-token"]', "bogus")
        page.click('[data-testid="dashboard-open"]')
        page.locator('[data-testid="dashboard-error"]:visible').wait_for()
        assert not page.locator('[data-testid="summary-day"]').is_visible()
        assert page.locator('[data-testid="exposures"] > *').count() == 0

        browser.close()

    # Zero outbound requests
    for req_url in outbound:
        assert req_url.startswith(url), f"unexpected outbound request: {req_url}"


# ---------------------------------------------------------------------------
# 8. Hard-kill persistence & 50x concurrency probe
# ---------------------------------------------------------------------------

def test_hard_kill_persistence_and_50x_concurrency():
    db = TMP_ROOT / f"s2-kill-{uuid.uuid4().hex}.db"
    proc, url = _start_server(STAGE2_DIR, db)
    try:
        yk = _k()
        fk = _k()
        with httpx.Client(base_url=url, timeout=5.0) as c:
            assert c.post("/_test/reset", json=_fleet_reset_body()).status_code == 204
            assert c.post("/releases", headers=_hdr("tok-feed", _k()), json={"ecosystem": "crane", "package": "libc", "version": "1.0-1", "day": 0}).status_code == 201
            assert c.post("/yanks", headers=_hdr("tok-feed", yk), json={"ecosystem": "crane", "package": "libc", "version": "0:1.0-01", "day": 1}).status_code == 200
            assert c.post("/freezes", headers=_hdr("tok-t1", fk), json={"deployment_id": "d1", "from": 2, "until": 4, "day": 1}).status_code == 201

            # 50x concurrent probe (clients pre-initialized before barrier)
            import http.client
            from urllib.parse import urlsplit
            parsed_url = urlsplit(url)
            barrier = __import__("threading").Barrier(50)

            def worker(idx: int) -> tuple[int, float]:
                conn = http.client.HTTPConnection(parsed_url.hostname, parsed_url.port, timeout=5.0)
                conn.connect()
                try:
                    barrier.wait(timeout=5.0)
                    t0 = time.perf_counter()
                    if idx % 5 == 0:
                        body = json.dumps({"ecosystem": "wren", "package": f"p{idx}", "version": "1.0.0", "day": 1}).encode("utf-8")
                        conn.request("POST", "/releases", body=body, headers={**_hdr("tok-feed", _k()), "Content-Type": "application/json"})
                        resp = conn.getresponse()
                        resp.read()
                        assert resp.status == 201
                    else:
                        conn.request("GET", "/summary", headers=_hdr("tok-ops"))
                        resp = conn.getresponse()
                        resp.read()
                        assert resp.status == 200
                    return resp.status, (time.perf_counter() - t0) * 1000.0
                finally:
                    conn.close()

            wall0 = time.perf_counter()
            with concurrent.futures.ThreadPoolExecutor(max_workers=50) as ex:
                results = list(ex.map(worker, range(50)))
            wall_ms = (time.perf_counter() - wall0) * 1000.0
            latencies = [ms for _, ms in results]
            print(f"\n50x concurrent probe: avg={sum(latencies)/len(latencies):.1f}ms max={max(latencies):.1f}ms wall={wall_ms:.1f}ms")
            assert max(latencies) < 1000.0

        # Hard kill (TerminateProcess / SIGKILL equivalent on Windows)
        _stop_server(proc)
        proc, url = _start_server(STAGE2_DIR, db)
        with httpx.Client(base_url=url, timeout=5.0) as c:
            rep_y = c.post("/yanks", headers=_hdr("tok-feed", yk), json={"ecosystem": "crane", "package": "libc", "version": "0:1.0-01", "day": 1})
            assert rep_y.status_code == 200
            assert rep_y.json()["yank"]["version"] == "1.0-1"
            rep_f = c.post("/freezes", headers=_hdr("tok-t1", fk), json={"deployment_id": "d1", "from": 2, "until": 4, "day": 1})
            assert rep_f.status_code == 201
            assert c.get("/summary", headers=_hdr("tok-ops")).json()["day"] == 1
    finally:
        _stop_server(proc)
        _cleanup_db(db)
