"""Stage 3 validation, strict JSON parsing, ecosystems, version/range/requires rules, via, and risk arithmetic."""
from __future__ import annotations

import functools
import json
import re
from typing import Any

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
ECOSYSTEM_SET = frozenset(ECOSYSTEMS)
MAX_VERSION_LEN = 64
MAX_REQUIRES = 10

_N = r"(?:0|[1-9][0-9]{0,8})"
PLAIN_RE = re.compile(rf"({_N})\.({_N})\.({_N})")
WREN_RE = re.compile(
    rf"({_N})\.({_N})\.({_N})"
    rf"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    rf"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)
HERON_RE = re.compile(
    rf"(?:({_N})!)?({_N}(?:\.{_N}){{0,4}})(?:(a|b|rc)({_N})|\.(post|dev)({_N}))?"
)
CRANE_RE = re.compile(
    rf"(?:({_N}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?"
)
_NUM_RE = re.compile(_N)
_TEN_DIGITS_RE = re.compile(r"[0-9]{10}")
_CRANE_RUN_RE = re.compile(r"([^0-9]*)([0-9]*)")
_HERON_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}
_CRANE_END = ((0,), 0)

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


def require_ecosystem(value: Any, label: str = "ecosystem") -> str:
    if not isinstance(value, str) or value not in ECOSYSTEM_SET:
        raise ValidationError(f"{label} must be one of {ECOSYSTEMS}")
    return value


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


def _parse_plain(text: str) -> tuple[int, int, int]:
    match = PLAIN_RE.fullmatch(text)
    if not match:
        raise ValidationError(f"invalid plain version: {text!r}")
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def _parse_wren(text: str) -> tuple[tuple[int, int, int], int, tuple[tuple[int, int | str], ...]]:
    match = WREN_RE.fullmatch(text)
    if not match:
        raise ValidationError(f"invalid wren version: {text!r}")
    core = (int(match.group(1)), int(match.group(2)), int(match.group(3)))
    pre = match.group(4)
    if pre is None:
        return (core, 1, ())
    ids: list[tuple[int, int | str]] = []
    for ident in pre.split("."):
        if ident.isdigit():
            if not _NUM_RE.fullmatch(ident):
                raise ValidationError(f"invalid wren pre-release number: {text!r}")
            ids.append((1, int(ident)))
        else:
            ids.append((0, ident))
    return (core, 0, tuple(ids))


def _parse_heron(text: str) -> tuple[int, tuple[int, ...], int, int]:
    match = HERON_RE.fullmatch(text)
    if not match:
        raise ValidationError(f"invalid heron version: {text!r}")
    epoch, release, pre, pre_n, other, other_n = match.groups()
    numbers = [int(n) for n in release.split(".")]
    while numbers and numbers[-1] == 0:
        numbers.pop()
    kind, num = (pre, pre_n) if pre else (other, other_n)
    return (int(epoch or 0), tuple(numbers), _HERON_RANK[kind], int(num or 0))


def _crane_weight(ch: str) -> int:
    # Spec stage 2 crane order: ~ < end of run < letters (ASCII) < . < +
    if ch == "~":
        return -1
    if ch == ".":
        return 300
    if ch == "+":
        return 301
    return ord(ch)


def _crane_part(text: str) -> tuple[tuple[tuple[int, ...], int], ...]:
    runs = [
        ((*map(_crane_weight, letters), 0), int(digits or 0))
        for letters, digits in _CRANE_RUN_RE.findall(text)
        if letters or digits
    ]
    return (*runs, _CRANE_END)


def _parse_crane(
    text: str,
) -> tuple[
    int,
    tuple[tuple[tuple[int, ...], int], ...],
    tuple[tuple[tuple[int, ...], int], ...],
]:
    match = CRANE_RE.fullmatch(text)
    if not match or _TEN_DIGITS_RE.search(text):
        raise ValidationError(f"invalid crane version: {text!r}")
    epoch, upstream, revision = match.groups()
    return (int(epoch or 0), _crane_part(upstream), _crane_part(revision or "0"))


_PARSERS = {
    "plain": _parse_plain,
    "wren": _parse_wren,
    "heron": _parse_heron,
    "crane": _parse_crane,
}


@functools.lru_cache(maxsize=32768)
def parse_version(ecosystem: str, text: str) -> tuple[Any, ...]:
    """Parse a version string in `ecosystem` into a comparable sort-key tuple."""
    if ecosystem not in _PARSERS:
        raise ValidationError(f"unknown ecosystem: {ecosystem!r}")
    if not isinstance(text, str) or not text.isascii() or len(text) > MAX_VERSION_LEN:
        raise ValidationError(f"invalid {ecosystem} version: {text!r}")
    return _PARSERS[ecosystem](text)


def require_version(value: Any, ecosystem: str = "plain", label: str = "version") -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{label} must be a string")
    parse_version(ecosystem, value)
    return value


def require_single_range(
    item: Any, ecosystem: str = "plain", label: str = "range"
) -> dict[str, str | None]:
    r = require_exact_keys(item, {"introduced", "fixed"}, label)
    intro = r["introduced"]
    fixed = r["fixed"]
    if intro is not None:
        intro = require_version(intro, ecosystem, f"{label}.introduced")
    if fixed is not None:
        fixed = require_version(fixed, ecosystem, f"{label}.fixed")
    if intro is not None and fixed is not None:
        if not (parse_version(ecosystem, intro) < parse_version(ecosystem, fixed)):
            raise ValidationError(
                f"{label}: introduced must be older than fixed"
            )
    return {"introduced": intro, "fixed": fixed}


def require_ranges(
    value: Any, ecosystem: str = "plain", label: str = "ranges"
) -> list[dict[str, str | None]]:
    if not isinstance(value, list) or not (1 <= len(value) <= 10):
        raise ValidationError(f"{label} must contain 1 to 10 ranges")
    return [
        require_single_range(item, ecosystem, f"{label}[{idx}]")
        for idx, item in enumerate(value)
    ]


def require_requires(
    value: Any,
    ecosystem: str,
    own_package: str,
    label: str = "requires",
) -> list[dict[str, Any]]:
    if not isinstance(value, list) or len(value) > MAX_REQUIRES:
        raise ValidationError(f"{label} must be a list of at most {MAX_REQUIRES} items")
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for idx, item in enumerate(value):
        entry = require_exact_keys(item, {"package", "range"}, f"{label}[{idx}]")
        pkg = require_package(entry["package"], f"{label}[{idx}].package")
        if pkg == own_package:
            raise ValidationError(f"{label}[{idx}].package cannot reference itself")
        if pkg in seen:
            raise ValidationError(f"{label}[{idx}].package duplicated: {pkg}")
        seen.add(pkg)
        rng = require_single_range(entry["range"], ecosystem, f"{label}[{idx}].range")
        out.append({"package": pkg, "range": rng})
    return out


def compute_via(
    running_pkgs: dict[tuple[str, str], str],
    get_deps: Any,
) -> dict[tuple[str, str], list[str]]:
    """Compute top-level reaching package names (`via`) for each running package.

    `get_deps(pkg_key, version_str)` yields/returns the required `(eco, req_pkg)` keys
    for that release (matching by ecosystem version equivalence).
    """
    edges: dict[tuple[str, str], list[tuple[str, str]]] = {}
    required: set[tuple[str, str]] = set()
    for pk, ver in running_pkgs.items():
        targets = [dep for dep in get_deps(pk, ver) if dep in running_pkgs]
        edges[pk] = targets
        required.update(targets)

    via: dict[tuple[str, str], set[str]] = {pk: set() for pk in running_pkgs}
    for top in sorted(pk for pk in running_pkgs if pk not in required):
        top_name = top[1]
        seen: set[tuple[str, str]] = set()
        stack = [top]
        while stack:
            cur = stack.pop()
            if cur in seen:
                continue
            seen.add(cur)
            via[cur].add(top_name)
            stack.extend(edges[cur])
    return {pk: sorted(names) for pk, names in via.items()}


def compile_single_range(
    ecosystem: str, r: dict[str, str | None]
) -> tuple[tuple[Any, ...] | None, tuple[Any, ...] | None]:
    """Pre-parse a single range dict into `(intro_key, fixed_key)`."""
    return (
        parse_version(ecosystem, r["introduced"]) if r["introduced"] is not None else None,
        parse_version(ecosystem, r["fixed"]) if r["fixed"] is not None else None,
    )


def version_in_single_range(
    ver_key: tuple[Any, ...],
    compiled: tuple[tuple[Any, ...] | None, tuple[Any, ...] | None],
) -> bool:
    intro_key, fixed_key = compiled
    if intro_key is not None and ver_key < intro_key:
        return False
    if fixed_key is not None and ver_key >= fixed_key:
        return False
    return True


def compile_ranges(
    ecosystem: str, ranges: list[dict[str, str | None]]
) -> list[tuple[tuple[Any, ...] | None, tuple[Any, ...] | None]]:
    """Pre-parse range bounds into version sort-key tuples for fast matching."""
    return [compile_single_range(ecosystem, r) for r in ranges]


def version_in_compiled_ranges(
    ver_key: tuple[Any, ...],
    compiled: list[tuple[tuple[Any, ...] | None, tuple[Any, ...] | None]],
) -> bool:
    for intro_key, fixed_key in compiled:
        if intro_key is not None and ver_key < intro_key:
            continue
        if fixed_key is not None and ver_key >= fixed_key:
            continue
        return True
    return False


def version_in_ranges(
    ver_key: tuple[Any, ...],
    ecosystem: str,
    ranges: list[dict[str, str | None]],
) -> bool:
    for r in ranges:
        intro = r["introduced"]
        if intro is not None and ver_key < parse_version(ecosystem, intro):
            continue
        fixed = r["fixed"]
        if fixed is not None and ver_key >= parse_version(ecosystem, fixed):
            continue
        return True
    return False


def plan_slot_cost(upgrades: list[dict[str, str]]) -> int:
    """Count slots used by a list of Stage 2 upgrade records."""
    shared: set[tuple[str, str, tuple[Any, ...]]] = set()
    plain_count = 0
    for u in upgrades:
        eco = u["ecosystem"]
        if eco == "plain":
            plain_count += 1
        else:
            shared.add((eco, u["package"], parse_version(eco, u["version"])))
    return len(shared) + plain_count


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
