"""Stage 1 validation, strict JSON parsing, version/range rules, and risk arithmetic."""
from __future__ import annotations

import functools
import json
import re
from typing import Any

VERSION_RE = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")
PACKAGE_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")

EXPLOITED_FACTOR = 10
OVERDUE_FACTOR = 5
FIX_BY_BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))


class ValidationError(ValueError):
    """Raised when a request payload or parameter violates spec validation rules."""


def is_strict_int(value: Any) -> bool:
    """True for Python int excluding bool."""
    return isinstance(value, int) and not isinstance(value, bool)


def require_int_range(value: Any, name: str, lo: int, hi: int | None = None) -> int:
    if not is_strict_int(value):
        raise ValidationError(f"{name} must be an integer")
    if value < lo or (hi is not None and value > hi):
        bound = f"{lo}..{hi}" if hi is not None else f">= {lo}"
        raise ValidationError(f"{name} must be in {bound}")
    return value


def require_exact_keys(obj: Any, expected: set[str], label: str) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise ValidationError(f"{label} must be a JSON object")
    keys = set(obj.keys())
    if keys != expected:
        extra = sorted(keys - expected)
        missing = sorted(expected - keys)
        parts = []
        if missing:
            parts.append(f"missing {missing}")
        if extra:
            parts.append(f"unexpected {extra}")
        raise ValidationError(f"{label} invalid fields: {', '.join(parts)}")
    return obj


def require_subset_keys(obj: Any, allowed: set[str], label: str) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise ValidationError(f"{label} must be a JSON object")
    extra = sorted(set(obj.keys()) - allowed)
    if extra:
        raise ValidationError(f"{label} has unexpected fields: {extra}")
    return obj


def require_package(value: Any, label: str = "package") -> str:
    if not isinstance(value, str) or not PACKAGE_RE.fullmatch(value):
        raise ValidationError(f"{label} is not a valid package name")
    return value


def require_id(value: Any, label: str = "id") -> str:
    if not isinstance(value, str) or not ID_RE.fullmatch(value):
        raise ValidationError(f"{label} is not a valid id")
    return value


def require_token(value: Any, label: str = "token") -> str:
    if not isinstance(value, str) or not value or not value.strip():
        raise ValidationError(f"{label} must be a non-empty string")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ValidationError(f"{label} contains control characters")
    return value


def require_windows(value: Any, label: str = "windows") -> list[int]:
    if not isinstance(value, list) or not value:
        raise ValidationError(f"{label} must be a non-empty list of integers 0..6")
    seen: set[int] = set()
    out: list[int] = []
    for item in value:
        day_of_week = require_int_range(item, f"{label}[]", 0, 6)
        if day_of_week in seen:
            raise ValidationError(f"{label} must contain distinct integers")
        seen.add(day_of_week)
        out.append(day_of_week)
    return sorted(out)


@functools.lru_cache(maxsize=8192)
def parse_version(text: str) -> tuple[int, int, int]:
    """Parse MAJOR.MINOR.PATCH into comparable ints; raises ValidationError if invalid."""
    if not isinstance(text, str):
        raise ValidationError("version must be a string")
    match = VERSION_RE.fullmatch(text)
    if not match:
        raise ValidationError(f"invalid version: {text!r}")
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def require_version(value: Any, label: str = "version") -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{label} must be a string")
    parse_version(value)
    return value


def require_ranges(value: Any, label: str = "ranges") -> list[dict[str, str | None]]:
    if not isinstance(value, list) or not (1 <= len(value) <= 10):
        raise ValidationError(f"{label} must contain 1 to 10 ranges")
    out: list[dict[str, str | None]] = []
    for idx, item in enumerate(value):
        r = require_exact_keys(item, {"introduced", "fixed"}, f"{label}[{idx}]")
        intro = r["introduced"]
        fixed = r["fixed"]
        if intro is not None:
            intro = require_version(intro, f"{label}[{idx}].introduced")
        if fixed is not None:
            fixed = require_version(fixed, f"{label}[{idx}].fixed")
        if intro is not None and fixed is not None:
            if not (parse_version(intro) < parse_version(fixed)):
                raise ValidationError(
                    f"{label}[{idx}]: introduced must be older than fixed"
                )
        out.append({"introduced": intro, "fixed": fixed})
    return out


def version_in_range(ver: tuple[int, int, int], rng: dict[str, str | None]) -> bool:
    intro = rng["introduced"]
    fixed = rng["fixed"]
    if intro is not None and ver < parse_version(intro):
        return False
    if fixed is not None and ver >= parse_version(fixed):
        return False
    return True


def version_in_ranges(
    ver: tuple[int, int, int], ranges: list[dict[str, str | None]]
) -> bool:
    return any(version_in_range(ver, r) for r in ranges)


def compute_fix_by(opened_day: int, severity: int) -> int:
    for floor, days in FIX_BY_BANDS:
        if severity >= floor:
            return opened_day + days
    return opened_day + 180


def exposure_weight(
    criticality: int,
    severity: int,
    exploited_day: int | None,
    day: int,
    fix_by: int,
) -> int:
    w = criticality * severity
    if exploited_day is not None and exploited_day <= day:
        w *= EXPLOITED_FACTOR
    if day > fix_by:
        w *= OVERDUE_FACTOR
    return w


def _no_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ValidationError(f"duplicate JSON key: {key!r}")
        obj[key] = val
    return obj


def _reject_constant(token: str) -> Any:
    raise ValidationError(f"non-standard JSON constant: {token!r}")


def parse_json_strict(raw: bytes) -> Any:
    """Decode UTF-8 and parse JSON rejecting duplicate keys and NaN/Infinity."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValidationError("body must be valid UTF-8") from exc
    if not text or not text.strip():
        raise ValidationError("body must be non-empty JSON")
    try:
        return json.loads(
            text,
            object_pairs_hook=_no_duplicate_pairs,
            parse_constant=_reject_constant,
        )
    except ValidationError:
        raise
    except (ValueError, RecursionError) as exc:
        raise ValidationError("body must be valid JSON") from exc


def canonical_json(obj: Any) -> str:
    """Deterministic canonical JSON string preserving types (int vs float vs bool)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
