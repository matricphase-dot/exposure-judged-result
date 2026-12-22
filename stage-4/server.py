"""HTTP server for Exposure Stage 4 (Python 3.12 stdlib only)."""
from __future__ import annotations

import os
import re
import signal
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from dashboard import DASHBOARD_HTML
from store import ApiError, ExposureStore
from versions import (
    ValidationError,
    canonical_json,
    parse_json_strict,
    require_ecosystem,
    require_exact_keys,
    require_id,
    require_int_range,
    require_package,
    require_ranges,
    require_requires,
    require_subset_keys,
    require_token,
    require_version,
    require_windows,
)

_RE_ADVISORY = re.compile(r"^/advisories/([^/]+)$")
_RE_ADVISORY_EXPLOITED = re.compile(r"^/advisories/([^/]+)/exploited$")
_RE_ADVISORY_AMENDMENTS = re.compile(r"^/advisories/([^/]+)/amendments$")
_RE_ADVISORY_WITHDRAWAL = re.compile(r"^/advisories/([^/]+)/withdrawal$")
_RE_DEPLOYMENT = re.compile(r"^/deployments/([^/]+)$")
_RE_DEPLOYMENT_SCANS = re.compile(r"^/deployments/([^/]+)/scans$")
_RE_DEPLOYMENT_CHANGES = re.compile(r"^/deployments/([^/]+)/changes$")
_DIGITS_RE = re.compile(r"0|[1-9][0-9]*")

_MAX_BODY_BYTES = 64 * 1024 * 1024  # generous for /_test/import
_DASHBOARD_BYTES = DASHBOARD_HTML.encode("utf-8")
_DASHBOARD_CSP = (
    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'"
)


class ExposureHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128

    def __init__(self, server_address: tuple[str, int], store: ExposureStore):
        self.store = store
        super().__init__(server_address, ExposureHandler)


def _validate_idempotency_key(headers: Any) -> str:
    values = headers.get_all("Idempotency-Key")
    if not values or len(values) != 1:
        raise ValidationError("Idempotency-Key header is required")
    key = values[0]
    if not (1 <= len(key) <= 200) or not key.strip():
        raise ValidationError("Idempotency-Key must be 1 to 200 characters")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in key):
        raise ValidationError("Idempotency-Key contains control characters")
    return key


def _extract_bearer_token(headers: Any) -> str:
    values = headers.get_all("Authorization")
    if not values or len(values) != 1:
        raise ApiError(401, "unauthenticated", "missing or invalid Authorization header")
    raw = values[0]
    parts = raw.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise ApiError(401, "unauthenticated", "expected Bearer token")
    token = parts[1]
    if not token or not token.strip():
        raise ApiError(401, "unauthenticated", "empty Bearer token")
    return token


def _validate_tokens_body(body: Any) -> dict[str, Any]:
    obj = require_subset_keys(body, {"day", "token", "role", "team_id"}, "body")
    if "day" not in obj or "token" not in obj:
        raise ValidationError("body must include day and token")
    has_role = "role" in obj
    has_team = "team_id" in obj
    if has_role == has_team:
        raise ValidationError("body must specify exactly one of role or team_id")
    out: dict[str, Any] = {
        "day": require_int_range(obj["day"], "day", 0),
        "token": require_token(obj["token"], "token"),
    }
    if has_role:
        role = obj["role"]
        if not isinstance(role, str) or role not in ("feed", "scanner"):
            raise ValidationError("role must be 'feed' or 'scanner'")
        out["role"] = role
    else:
        out["team_id"] = require_id(obj["team_id"], "team_id")
    return out


def _validate_release_body(body: Any) -> dict[str, Any]:
    obj = require_subset_keys(
        body, {"ecosystem", "package", "version", "day", "requires"}, "body"
    )
    if not {"package", "version", "day"}.issubset(obj.keys()):
        raise ValidationError("body must include package, version, and day")
    eco = require_ecosystem(obj["ecosystem"], "ecosystem") if "ecosystem" in obj else "plain"
    pkg = require_package(obj["package"], "package")
    ver = require_version(obj["version"], eco, "version")
    day = require_int_range(obj["day"], "day", 0)
    reqs = (
        require_requires(obj["requires"], eco, pkg, "requires")
        if "requires" in obj
        else []
    )
    return {
        "ecosystem": eco,
        "package": pkg,
        "version": ver,
        "day": day,
        "requires": reqs,
    }


def _validate_yank_body(body: Any) -> dict[str, Any]:
    obj = require_subset_keys(body, {"ecosystem", "package", "version", "day"}, "body")
    if not {"package", "version", "day"}.issubset(obj.keys()):
        raise ValidationError("body must include package, version, and day")
    eco = require_ecosystem(obj["ecosystem"], "ecosystem") if "ecosystem" in obj else "plain"
    return {
        "ecosystem": eco,
        "package": require_package(obj["package"], "package"),
        "version": require_version(obj["version"], eco, "version"),
        "day": require_int_range(obj["day"], "day", 0),
    }


def _validate_freeze_body(body: Any) -> dict[str, Any]:
    obj = require_exact_keys(body, {"deployment_id", "from", "until", "day"}, "body")
    dep_id = require_id(obj["deployment_id"], "deployment_id")
    day = require_int_range(obj["day"], "day", 0)
    from_day = require_int_range(obj["from"], "from", day)
    until_day = require_int_range(obj["until"], "until", from_day)
    return {
        "deployment_id": dep_id,
        "from": from_day,
        "until": until_day,
        "day": day,
    }


def _validate_advisory_body(body: Any) -> dict[str, Any]:
    obj = require_subset_keys(
        body,
        {"advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood", "day"},
        "body",
    )
    required = {"advisory_id", "package", "ranges", "severity", "likelihood", "day"}
    if not required.issubset(obj.keys()):
        raise ValidationError("body missing required advisory fields")
    eco = require_ecosystem(obj["ecosystem"], "ecosystem") if "ecosystem" in obj else "plain"
    return {
        "advisory_id": require_id(obj["advisory_id"], "advisory_id"),
        "ecosystem": eco,
        "package": require_package(obj["package"], "package"),
        "ranges": require_ranges(obj["ranges"], eco, "ranges"),
        "severity": require_int_range(obj["severity"], "severity", 0, 100),
        "likelihood": require_int_range(obj["likelihood"], "likelihood", 0, 1000),
        "day": require_int_range(obj["day"], "day", 0),
    }


def _validate_exploited_body(body: Any) -> dict[str, Any]:
    obj = require_subset_keys(body, {"day", "since"}, "body")
    if "day" not in obj:
        raise ValidationError("body must include day")
    day = require_int_range(obj["day"], "day", 0)
    out: dict[str, Any] = {"day": day}
    if "since" in obj:
        out["since"] = require_int_range(obj["since"], "since", 0, day)
    return out


def _validate_amendment_body(body: Any, ecosystem: str) -> dict[str, Any]:
    obj = require_subset_keys(body, {"day", "ranges", "severity"}, "body")
    if "day" not in obj:
        raise ValidationError("body must include day")
    if "ranges" not in obj and "severity" not in obj:
        raise ValidationError("amendment must include ranges and/or severity")
    out: dict[str, Any] = {"day": require_int_range(obj["day"], "day", 0)}
    if "ranges" in obj:
        out["ranges"] = require_ranges(obj["ranges"], ecosystem, "ranges")
    if "severity" in obj:
        out["severity"] = require_int_range(obj["severity"], "severity", 0, 100)
    return out


def _validate_withdrawal_body(body: Any) -> dict[str, Any]:
    obj = require_exact_keys(body, {"day"}, "body")
    return {"day": require_int_range(obj["day"], "day", 0)}


def _validate_acceptance_body(body: Any) -> dict[str, Any]:
    obj = require_exact_keys(body, {"deployment_id", "advisory_id", "until", "day"}, "body")
    dep_id = require_id(obj["deployment_id"], "deployment_id")
    adv_id = require_id(obj["advisory_id"], "advisory_id")
    day = require_int_range(obj["day"], "day", 0)
    until = require_int_range(obj["until"], "until", day)
    return {
        "deployment_id": dep_id,
        "advisory_id": adv_id,
        "until": until,
        "day": day,
    }


def _validate_scan_body(body: Any) -> dict[str, Any]:
    obj = require_exact_keys(body, {"day", "packages"}, "body")
    day = require_int_range(obj["day"], "day", 0)
    raw_pkgs = obj["packages"]
    if not isinstance(raw_pkgs, list):
        raise ValidationError("packages must be a list")
    seen: set[tuple[str, str]] = set()
    pkgs: list[dict[str, str]] = []
    for idx, item in enumerate(raw_pkgs):
        entry = require_subset_keys(
            item, {"ecosystem", "package", "version"}, f"packages[{idx}]"
        )
        if "package" not in entry or "version" not in entry:
            raise ValidationError(f"packages[{idx}] must include package and version")
        eco = (
            require_ecosystem(entry["ecosystem"], f"packages[{idx}].ecosystem")
            if "ecosystem" in entry
            else "plain"
        )
        pkg = require_package(entry["package"], f"packages[{idx}].package")
        ver = require_version(entry["version"], eco, f"packages[{idx}].version")
        pk = (eco, pkg)
        if pk in seen:
            raise ValidationError(f"duplicate package in scan: {eco}/{pkg}")
        seen.add(pk)
        pkgs.append({"ecosystem": eco, "package": pkg, "version": ver})
    return {"day": day, "packages": pkgs}


def _validate_change_body(body: Any) -> dict[str, Any]:
    obj = require_subset_keys(body, {"day", "criticality", "windows"}, "body")
    if "day" not in obj:
        raise ValidationError("body must include day")
    if "criticality" not in obj and "windows" not in obj:
        raise ValidationError("change must include criticality and/or windows")
    out: dict[str, Any] = {"day": require_int_range(obj["day"], "day", 0)}
    if "criticality" in obj:
        out["criticality"] = require_int_range(obj["criticality"], "criticality", 1, 5)
    if "windows" in obj:
        out["windows"] = require_windows(obj["windows"], "windows")
    return out


def _validate_plan_body(body: Any) -> dict[str, Any]:
    obj = require_exact_keys(body, {"day", "slots"}, "body")
    return {
        "day": require_int_range(obj["day"], "day", 0),
        "slots": require_int_range(obj["slots"], "slots", 0, 1000),
    }


def _parse_as_of_value(raw_val: str, store: ExposureStore) -> int:
    if not _DIGITS_RE.fullmatch(raw_val):
        raise ValidationError("as_of must be a non-negative integer")
    val = int(raw_val)
    store.validate_as_of(val)
    return val


def _parse_known_value(raw_val: str, as_of: int | None, store: ExposureStore) -> int:
    if as_of is None:
        raise ValidationError("known requires as_of")
    if not _DIGITS_RE.fullmatch(raw_val):
        raise ValidationError("known must be a non-negative integer")
    val = int(raw_val)
    store.validate_known(as_of, val)
    return val


def _parse_as_of_only_query(query: str, store: ExposureStore) -> int | None:
    if not query:
        return None
    params = parse_qs(query, keep_blank_values=True, strict_parsing=False)
    extra = sorted(set(params.keys()) - {"as_of"})
    if extra:
        raise ValidationError(f"unexpected query parameters: {extra}")
    vals = params.get("as_of")
    if vals is None:
        return None
    if len(vals) != 1:
        raise ValidationError("duplicate query parameter: as_of")
    return _parse_as_of_value(vals[0], store)


def _parse_as_of_known_query(query: str, store: ExposureStore) -> tuple[int | None, int | None]:
    if not query:
        return (None, None)
    params = parse_qs(query, keep_blank_values=True, strict_parsing=False)
    extra = sorted(set(params.keys()) - {"as_of", "known"})
    if extra:
        raise ValidationError(f"unexpected query parameters: {extra}")
    for name, vals in params.items():
        if len(vals) != 1:
            raise ValidationError(f"duplicate query parameter: {name}")
    as_of: int | None = None
    if "as_of" in params:
        as_of = _parse_as_of_value(params["as_of"][0], store)
    known: int | None = None
    if "known" in params:
        known = _parse_known_value(params["known"][0], as_of, store)
    return (as_of, known)


def _parse_exposures_query(
    query: str,
    store: ExposureStore,
    role: str,
    team_id: str | None,
) -> tuple[str | None, str | None, int, tuple[str, str] | None, int | None, int | None]:
    if not query:
        return (None, None, 100, None, None, None)
    params = parse_qs(query, keep_blank_values=True, strict_parsing=False)
    allowed = {"deployment_id", "ecosystem", "limit", "after", "as_of", "known"}
    extra = sorted(set(params.keys()) - allowed)
    if extra:
        raise ValidationError(f"unexpected query parameters: {extra}")
    for name, vals in params.items():
        if len(vals) != 1:
            raise ValidationError(f"duplicate query parameter: {name}")

    ecosystem: str | None = None
    if "ecosystem" in params:
        ecosystem = require_ecosystem(params["ecosystem"][0], "ecosystem")

    dep_id: str | None = None
    if "deployment_id" in params:
        dep_id = params["deployment_id"][0]
        if store.get_deployment(dep_id, role, team_id) is None:
            raise ApiError(404, "not_found", "unknown deployment_id")

    limit = 100
    if "limit" in params:
        raw_limit = params["limit"][0]
        if not _DIGITS_RE.fullmatch(raw_limit):
            raise ValidationError("limit must be an integer from 1 to 500")
        limit = int(raw_limit)
        if not (1 <= limit <= 500):
            raise ValidationError("limit must be an integer from 1 to 500")

    after: tuple[str, str] | None = None
    if "after" in params:
        raw_after = params["after"][0]
        parts = raw_after.split("/")
        if len(parts) != 2:
            raise ValidationError("after must be <deployment_id>/<advisory_id>")
        a_dep = require_id(parts[0], "after.deployment_id")
        a_adv = require_id(parts[1], "after.advisory_id")
        after = (a_dep, a_adv)

    # Spec stage 3 & 4: check as_of AFTER limit and after; check known AFTER as_of.
    as_of: int | None = None
    if "as_of" in params:
        as_of = _parse_as_of_value(params["as_of"][0], store)

    known: int | None = None
    if "known" in params:
        known = _parse_known_value(params["known"][0], as_of, store)

    return (dep_id, ecosystem, limit, after, as_of, known)


class ExposureHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True
    server: ExposureHTTPServer
    _body_consumed: bool = False

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _has_unread_body(self) -> bool:
        if self._body_consumed:
            return False
        if self.headers.get_all("Transfer-Encoding"):
            return True
        cl_values = self.headers.get_all("Content-Length")
        if not cl_values:
            return False
        if len(cl_values) != 1:
            return True
        raw_cl = cl_values[0].strip()
        if raw_cl == "0":
            return False
        try:
            return int(raw_cl) != 0
        except ValueError:
            return True

    def _send_json(self, status: int, json_text: str) -> None:
        if self._has_unread_body():
            self.close_connection = True
        data = json_text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)

    def _send_html(self, status: int, body: bytes) -> None:
        if self._has_unread_body():
            self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Security-Policy", _DASHBOARD_CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _send_empty(self, status: int) -> None:
        if self._has_unread_body():
            self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Length", "0")
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()

    def _send_error(self, status: int, code: str, message: str) -> None:
        self._send_json(
            status,
            canonical_json({"error": {"code": code, "message": message}}),
        )

    def _read_body_bytes(self) -> bytes:
        te_values = self.headers.get_all("Transfer-Encoding")
        if te_values:
            if len(te_values) != 1 or te_values[0].strip().lower() != "chunked":
                raise ValidationError("unsupported Transfer-Encoding")
            chunks: list[bytes] = []
            total = 0
            while True:
                line = self.rfile.readline(65536)
                if not line:
                    raise ValidationError("incomplete chunked body")
                size_str = line.split(b";", 1)[0].strip()
                try:
                    size = int(size_str, 16)
                except ValueError as exc:
                    raise ValidationError("invalid chunk size") from exc
                if size < 0:
                    raise ValidationError("negative chunk size")
                if size == 0:
                    while True:
                        trailer = self.rfile.readline(65536)
                        if trailer in (b"\r\n", b"\n", b""):
                            break
                    break
                total += size
                if total > _MAX_BODY_BYTES:
                    raise ValidationError("request body too large")
                data = self.rfile.read(size)
                if len(data) != size:
                    raise ValidationError("truncated chunk data")
                chunks.append(data)
                crlf = self.rfile.readline(4)
                if crlf not in (b"\r\n", b"\n"):
                    raise ValidationError("malformed chunk terminator")
            self._body_consumed = True
            return b"".join(chunks)

        cl_values = self.headers.get_all("Content-Length")
        if not cl_values:
            self._body_consumed = True
            return b""
        if len(cl_values) != 1:
            raise ValidationError("duplicate Content-Length header")
        try:
            length = int(cl_values[0].strip())
        except ValueError as exc:
            raise ValidationError("invalid Content-Length header") from exc
        if length < 0 or length > _MAX_BODY_BYTES:
            raise ValidationError("invalid Content-Length value")
        if length == 0:
            self._body_consumed = True
            return b""
        data = self.rfile.read(length)
        if len(data) != length:
            raise ValidationError("truncated request body")
        self._body_consumed = True
        return data

    def _authenticate(self) -> tuple[str, str, str | None]:
        try:
            token = _extract_bearer_token(self.headers)
        except ApiError:
            self.close_connection = True
            raise
        caller = self.server.store.resolve_token(token)
        if caller is None:
            self.close_connection = True
            raise ApiError(401, "unauthenticated", "unknown bearer token")
        return caller

    def _require_roles(self, role: str, allowed: tuple[str, ...]) -> None:
        if role not in allowed:
            self.close_connection = True
            raise ApiError(403, "forbidden", f"caller role {role!r} not permitted")

    def _fail_early(self, status: int, code: str, message: str) -> None:
        self.close_connection = True
        raise ApiError(status, code, message)

    def _decode_path_id(self, raw: str) -> str:
        if "%2f" in raw.lower():
            self._fail_early(404, "not_found", "unknown resource")
        return unquote(raw)

    def _handle_request(self, method: str) -> None:
        self._body_consumed = False
        try:
            split = urlsplit(self.path)
            path = split.path
            query = split.query
            store = self.server.store

            # --- Public endpoints ---
            if path == "/health":
                if method != "GET":
                    self._send_error(405, "method_not_allowed", "method not allowed")
                    return
                self._send_json(200, '{"status":"ok"}')
                return

            if path == "/dashboard":
                if method != "GET":
                    self._send_error(405, "method_not_allowed", "method not allowed")
                    return
                self._send_html(200, _DASHBOARD_BYTES)
                return

            if path == "/_test/reset":
                if method != "POST":
                    self._send_error(405, "method_not_allowed", "method not allowed")
                    return
                raw = self._read_body_bytes()
                parsed = parse_json_strict(raw)
                store.reset(parsed)
                self._send_empty(204)
                return

            if path == "/_test/export":
                if method != "GET":
                    self._send_error(405, "method_not_allowed", "method not allowed")
                    return
                self._send_json(200, store.export_state())
                return

            if path == "/_test/import":
                if method != "POST":
                    self._send_error(405, "method_not_allowed", "method not allowed")
                    return
                raw = self._read_body_bytes()
                parsed = parse_json_strict(raw)
                store.import_state(parsed)
                self._send_empty(204)
                return

            # --- Authenticated endpoints (exact §4 check order) ---
            if path == "/tokens":
                if method != "POST":
                    self.close_connection = True
                    self._send_error(405, "method_not_allowed", "method not allowed")
                    return
                caller_id, role, _ = self._authenticate()
                self._require_roles(role, ("ops",))
                raw = self._read_body_bytes()
                idem_key = _validate_idempotency_key(self.headers)
                raw_parsed = parse_json_strict(raw)
                parsed = _validate_tokens_body(raw_parsed)
                raw_canon = canonical_json(raw_parsed)
                status, resp_json = store.rotate_token(
                    caller_id, idem_key, "/tokens", parsed, raw_body=raw_canon
                )
                self._send_json(status, resp_json)
                return

            if path == "/releases":
                if method != "POST":
                    self.close_connection = True
                    self._send_error(405, "method_not_allowed", "method not allowed")
                    return
                caller_id, role, _ = self._authenticate()
                self._require_roles(role, ("feed",))
                raw = self._read_body_bytes()
                idem_key = _validate_idempotency_key(self.headers)
                raw_parsed = parse_json_strict(raw)
                parsed = _validate_release_body(raw_parsed)
                raw_canon = canonical_json(raw_parsed)
                status, resp_json = store.create_release(
                    caller_id, idem_key, "/releases", parsed, raw_body=raw_canon
                )
                self._send_json(status, resp_json)
                return

            if path == "/yanks":
                if method != "POST":
                    self.close_connection = True
                    self._send_error(405, "method_not_allowed", "method not allowed")
                    return
                caller_id, role, _ = self._authenticate()
                self._require_roles(role, ("feed",))
                raw = self._read_body_bytes()
                idem_key = _validate_idempotency_key(self.headers)
                raw_parsed = parse_json_strict(raw)
                parsed = _validate_yank_body(raw_parsed)
                raw_canon = canonical_json(raw_parsed)
                status, resp_json = store.yank_release(
                    caller_id, idem_key, "/yanks", parsed, raw_body=raw_canon
                )
                self._send_json(status, resp_json)
                return

            if path == "/freezes":
                if method != "POST":
                    self.close_connection = True
                    self._send_error(405, "method_not_allowed", "method not allowed")
                    return
                caller_id, role, team_id = self._authenticate()
                self._require_roles(role, ("team", "ops"))
                raw = self._read_body_bytes()
                idem_key = _validate_idempotency_key(self.headers)
                raw_parsed = parse_json_strict(raw)
                parsed = _validate_freeze_body(raw_parsed)
                raw_canon = canonical_json(raw_parsed)
                status, resp_json = store.create_freeze(
                    caller_id, role, team_id, idem_key, "/freezes", parsed, raw_body=raw_canon
                )
                self._send_json(status, resp_json)
                return

            if path == "/advisories":
                if method != "POST":
                    self.close_connection = True
                    self._send_error(405, "method_not_allowed", "method not allowed")
                    return
                caller_id, role, _ = self._authenticate()
                self._require_roles(role, ("feed",))
                raw = self._read_body_bytes()
                idem_key = _validate_idempotency_key(self.headers)
                raw_parsed = parse_json_strict(raw)
                parsed = _validate_advisory_body(raw_parsed)
                raw_canon = canonical_json(raw_parsed)
                status, resp_json = store.create_advisory(
                    caller_id, idem_key, "/advisories", parsed, raw_body=raw_canon
                )
                self._send_json(status, resp_json)
                return

            if path == "/acceptances":
                if method != "POST":
                    self.close_connection = True
                    self._send_error(405, "method_not_allowed", "method not allowed")
                    return
                caller_id, role, team_id = self._authenticate()
                self._require_roles(role, ("team", "ops"))
                raw = self._read_body_bytes()
                idem_key = _validate_idempotency_key(self.headers)
                raw_parsed = parse_json_strict(raw)
                parsed = _validate_acceptance_body(raw_parsed)
                raw_canon = canonical_json(raw_parsed)
                status, resp_json = store.create_acceptance(
                    caller_id, role, team_id, idem_key, "/acceptances", parsed, raw_body=raw_canon
                )
                self._send_json(status, resp_json)
                return

            m = _RE_ADVISORY_AMENDMENTS.fullmatch(path)
            if m:
                if method != "POST":
                    self.close_connection = True
                    self._send_error(405, "method_not_allowed", "method not allowed")
                    return
                caller_id, role, _ = self._authenticate()
                self._require_roles(role, ("feed",))
                adv_id = self._decode_path_id(m.group(1))
                eco = store.advisory_ecosystem(adv_id)
                if eco is None:
                    self._fail_early(404, "not_found", "unknown advisory_id")
                raw = self._read_body_bytes()
                idem_key = _validate_idempotency_key(self.headers)
                raw_parsed = parse_json_strict(raw)
                parsed = _validate_amendment_body(raw_parsed, eco)
                raw_canon = canonical_json(raw_parsed)
                canon_path = f"/advisories/{adv_id}/amendments"
                status, resp_json = store.amend_advisory(
                    caller_id, idem_key, canon_path, adv_id, parsed, raw_body=raw_canon
                )
                self._send_json(status, resp_json)
                return

            m = _RE_ADVISORY_WITHDRAWAL.fullmatch(path)
            if m:
                if method != "POST":
                    self.close_connection = True
                    self._send_error(405, "method_not_allowed", "method not allowed")
                    return
                caller_id, role, _ = self._authenticate()
                self._require_roles(role, ("feed",))
                adv_id = self._decode_path_id(m.group(1))
                if not store.advisory_exists(adv_id):
                    self._fail_early(404, "not_found", "unknown advisory_id")
                raw = self._read_body_bytes()
                idem_key = _validate_idempotency_key(self.headers)
                raw_parsed = parse_json_strict(raw)
                parsed = _validate_withdrawal_body(raw_parsed)
                raw_canon = canonical_json(raw_parsed)
                canon_path = f"/advisories/{adv_id}/withdrawal"
                status, resp_json = store.withdraw_advisory(
                    caller_id, idem_key, canon_path, adv_id, parsed, raw_body=raw_canon
                )
                self._send_json(status, resp_json)
                return

            m = _RE_ADVISORY_EXPLOITED.fullmatch(path)
            if m:
                if method != "POST":
                    self.close_connection = True
                    self._send_error(405, "method_not_allowed", "method not allowed")
                    return
                caller_id, role, _ = self._authenticate()
                self._require_roles(role, ("feed",))
                adv_id = self._decode_path_id(m.group(1))
                if not store.advisory_exists(adv_id):
                    self._fail_early(404, "not_found", "unknown advisory_id")
                raw = self._read_body_bytes()
                idem_key = _validate_idempotency_key(self.headers)
                raw_parsed = parse_json_strict(raw)
                parsed = _validate_exploited_body(raw_parsed)
                raw_canon = canonical_json(raw_parsed)
                canon_path = f"/advisories/{adv_id}/exploited"
                status, resp_json = store.flag_exploited(
                    caller_id, idem_key, canon_path, adv_id, parsed, raw_body=raw_canon
                )
                self._send_json(status, resp_json)
                return

            m = _RE_ADVISORY.fullmatch(path)
            if m:
                if method != "GET":
                    self.close_connection = True
                    self._send_error(405, "method_not_allowed", "method not allowed")
                    return
                _, role, _ = self._authenticate()
                self._require_roles(role, ("ops",))
                adv_id = self._decode_path_id(m.group(1))
                resp_json = store.get_advisory(adv_id)
                if resp_json is None:
                    raise ApiError(404, "not_found", "unknown advisory_id")
                self._send_json(200, resp_json)
                return

            m = _RE_DEPLOYMENT_SCANS.fullmatch(path)
            if m:
                if method != "POST":
                    self.close_connection = True
                    self._send_error(405, "method_not_allowed", "method not allowed")
                    return
                caller_id, role, _ = self._authenticate()
                self._require_roles(role, ("scanner",))
                dep_id = self._decode_path_id(m.group(1))
                if not store.deployment_exists(dep_id):
                    self._fail_early(404, "not_found", "unknown deployment_id")
                raw = self._read_body_bytes()
                idem_key = _validate_idempotency_key(self.headers)
                raw_parsed = parse_json_strict(raw)
                parsed = _validate_scan_body(raw_parsed)
                raw_canon = canonical_json(raw_parsed)
                canon_path = f"/deployments/{dep_id}/scans"
                status, resp_json = store.record_scan(
                    caller_id, idem_key, canon_path, dep_id, parsed, raw_body=raw_canon
                )
                self._send_json(status, resp_json)
                return

            m = _RE_DEPLOYMENT_CHANGES.fullmatch(path)
            if m:
                if method != "POST":
                    self.close_connection = True
                    self._send_error(405, "method_not_allowed", "method not allowed")
                    return
                caller_id, role, _ = self._authenticate()
                self._require_roles(role, ("ops",))
                dep_id = self._decode_path_id(m.group(1))
                if not store.deployment_exists(dep_id):
                    self._fail_early(404, "not_found", "unknown deployment_id")
                raw = self._read_body_bytes()
                idem_key = _validate_idempotency_key(self.headers)
                raw_parsed = parse_json_strict(raw)
                parsed = _validate_change_body(raw_parsed)
                raw_canon = canonical_json(raw_parsed)
                canon_path = f"/deployments/{dep_id}/changes"
                status, resp_json = store.change_deployment(
                    caller_id, idem_key, canon_path, dep_id, parsed, raw_body=raw_canon
                )
                self._send_json(status, resp_json)
                return

            m = _RE_DEPLOYMENT.fullmatch(path)
            if m:
                if method != "GET":
                    self.close_connection = True
                    self._send_error(405, "method_not_allowed", "method not allowed")
                    return
                _, role, team_id = self._authenticate()
                self._require_roles(role, ("team", "ops"))
                dep_id = self._decode_path_id(m.group(1))
                if store.get_deployment(dep_id, role, team_id) is None:
                    raise ApiError(404, "not_found", "unknown deployment_id")
                as_of = _parse_as_of_only_query(query, store)
                resp_json = store.get_deployment(dep_id, role, team_id, as_of=as_of)
                if resp_json is None:
                    raise ApiError(404, "not_found", "unknown deployment_id")
                self._send_json(200, resp_json)
                return

            if path == "/exposures":
                if method != "GET":
                    self.close_connection = True
                    self._send_error(405, "method_not_allowed", "method not allowed")
                    return
                _, role, team_id = self._authenticate()
                self._require_roles(role, ("team", "ops"))
                dep_id, ecosystem, limit, after, as_of, known = _parse_exposures_query(
                    query, store, role, team_id
                )
                resp_json = store.list_exposures(
                    role=role,
                    team_id=team_id,
                    deployment_id=dep_id,
                    ecosystem=ecosystem,
                    limit=limit,
                    after=after,
                    as_of=as_of,
                    known=known,
                )
                if resp_json is None:
                    raise ApiError(404, "not_found", "unknown deployment_id")
                self._send_json(200, resp_json)
                return

            if path == "/plans":
                if method != "POST":
                    self.close_connection = True
                    self._send_error(405, "method_not_allowed", "method not allowed")
                    return
                caller_id, role, _ = self._authenticate()
                self._require_roles(role, ("ops",))
                raw = self._read_body_bytes()
                idem_key = _validate_idempotency_key(self.headers)
                raw_parsed = parse_json_strict(raw)
                parsed = _validate_plan_body(raw_parsed)
                raw_canon = canonical_json(raw_parsed)
                status, resp_json = store.create_plan(
                    caller_id, idem_key, "/plans", parsed, raw_body=raw_canon
                )
                self._send_json(status, resp_json)
                return

            if path == "/summary":
                if method != "GET":
                    self._send_error(405, "method_not_allowed", "method not allowed")
                    return
                _, role, _ = self._authenticate()
                self._require_roles(role, ("ops",))
                as_of, known = _parse_as_of_known_query(query, store)
                self._send_json(200, store.get_summary(as_of=as_of, known=known))
                return

            self._send_error(404, "not_found", "route not found")
        except ApiError as err:
            self._send_json(err.status, err.to_json())
        except ValidationError as err:
            self._send_error(422, "validation_failed", str(err))
        except Exception as exc:  # pragma: no cover - defensive fallback
            sys.stderr.write(f"internal error: {exc!r}\n")
            self._send_error(500, "internal_error", "internal server error")

    def do_GET(self) -> None:  # noqa: N802
        self._handle_request("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._handle_request("POST")

    def do_PUT(self) -> None:  # noqa: N802
        self._handle_request("PUT")

    def do_PATCH(self) -> None:  # noqa: N802
        self._handle_request("PATCH")

    def do_DELETE(self) -> None:  # noqa: N802
        self._handle_request("DELETE")


def main() -> int:
    port = int(os.environ.get("PORT", "8080"))
    db_path = os.environ.get("EXPOSURE_DB", os.path.join("data", "exposure.db"))
    store = ExposureStore(db_path)
    server = ExposureHTTPServer(("0.0.0.0", port), store)

    def _shutdown(_signum: int, _frame: Any) -> None:
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    print(f"exposure stage-4 listening on 0.0.0.0:{port} (db={db_path})", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
