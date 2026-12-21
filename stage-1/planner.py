"""Stage 1 patch planning policy.

Satisfies spec §1 Rules 3 & 4 strictly while minimizing expected quarter loss
using only information available to the Stage 1 service:
- Bundles multiple open exposures on the same (deployment_id, package).
- Chooses the released version v > running that closes at least one open exposure
  while minimizing expected residual risk across ALL published advisories on that
  package (including avoiding newly opened exposures), breaking ties toward
  newer versions.
- Ranks eligible (deployment_id, package) bundles by average expected daily loss
  avoided over the deployment's window gap multiplied by a mild window-scarcity
  factor (gap ** 0.3), which balances window lock-in against slot congestion
  when the backlog exceeds daily slots.
- Strictly guarantees Rule 4 by ranking net-positive upgrades before any
  net-zero/negative forced closers and filling up to `slots`.
"""
from __future__ import annotations

import math
from typing import Any

from versions import (
    EXPLOITED_FACTOR,
    OVERDUE_FACTOR,
    compute_fix_by,
    parse_version,
    version_in_ranges,
)

# Prior average days from publication to exploit when exploited (used only for
# weighting unexploited advisories by their published likelihood).
_EXPLOIT_MEAN_DAYS = 10.0
# Mild window-scarcity exponent (0 = pure daily risk rate, 1 = full gap lock-in).
_WINDOW_GAP_EXPONENT = 0.3
_GAP_FACTORS = (0.0,) + tuple(
    float(g) ** (_WINDOW_GAP_EXPONENT - 1.0) for g in range(1, 8)
)


def _window_gap(windows: list[int], day: int) -> int:
    """Days until the next maintenance window strictly after `day` (1..7)."""
    dow = day % 7
    wset = set(windows)
    for g in range(1, 8):
        if (dow + g) % 7 in wset:
            return g
    return 7


def _exploit_multipliers(
    exploited_day: int | None,
    likelihood: int,
    published_day: int,
    today: int,
    horizon: int = 8,
) -> tuple[float, ...]:
    """Expected exploit factor (1..10) for offsets 0..horizon-1 from `today`."""
    if exploited_day is not None and exploited_day <= today:
        val = float(EXPLOITED_FACTOR)
        return (val,) * horizon
    if likelihood <= 0:
        return (1.0,) * horizon
    if likelihood >= 1000:
        q_post = 1.0
    else:
        q = likelihood / 1000.0
        elapsed = max(0, today - published_day)
        surv = math.exp(-elapsed / _EXPLOIT_MEAN_DAYS)
        q_post = (q * surv) / ((1.0 - q) + q * surv)
    out = [1.0]
    for off in range(1, horizon):
        p_hit = q_post * (1.0 - math.exp(-off / _EXPLOIT_MEAN_DAYS))
        out.append(1.0 + (EXPLOITED_FACTOR - 1) * p_hit)
    return tuple(out)


def _unit_cost_over_gap(
    severity: int,
    mults: tuple[float, ...],
    fix_by: int,
    today: int,
    gap: int,
) -> float:
    """Expected severity-weighted cost (criticality=1) over today..today+gap-1."""
    if severity == 0:
        return 0.0
    total = 0.0
    for off in range(gap):
        d = today + off
        due_mult = OVERDUE_FACTOR if d > fix_by else 1.0
        total += mults[off] * due_mult
    return severity * total


def _unit_cost_on_day(
    severity: int,
    mults: tuple[float, ...],
    fix_by: int,
    today: int,
    offset: int,
) -> float:
    if severity == 0:
        return 0.0
    due_mult = OVERDUE_FACTOR if (today + offset) > fix_by else 1.0
    return severity * mults[offset] * due_mult


def build_plan(
    *,
    day: int,
    slots: int,
    deployments: dict[str, dict[str, Any]],
    advisories: dict[str, dict[str, Any]],
    advisories_by_package: dict[str, list[str]],
    releases_by_package: dict[str, set[str]],
    exposures_by_deployment: dict[str, dict[str, dict[str, Any]]],
) -> list[dict[str, str]]:
    """Compute up to `slots` upgrades for `day` strictly obeying §1 Rules 3 & 4."""
    if slots <= 0:
        return []

    dow = day % 7

    # Pre-sort released versions, advisory lists, exploit multiplier curves, and
    # version coverage bitmasks once per package per plan call.
    sorted_releases: dict[str, list[tuple[tuple[int, int, int], str]]] = {}
    pkg_advisories: dict[str, list[dict[str, Any]]] = {}
    pkg_mults: dict[str, list[tuple[float, ...]]] = {}
    pkg_new_unit_cost: dict[str, dict[int, tuple[list[float], list[float], list[int]]]] = {}
    ver_masks: dict[str, dict[str, int]] = {}
    dep_gap_cache: dict[tuple[int, ...], int] = {}

    def get_pkg_info(pkg: str):
        if pkg not in sorted_releases:
            rels = releases_by_package.get(pkg)
            sr = sorted((parse_version(v), v) for v in rels) if rels else []
            sorted_releases[pkg] = sr
            adv_ids = advisories_by_package.get(pkg, [])
            adv_list = [advisories[aid] for aid in adv_ids]
            pkg_advisories[pkg] = adv_list
            pkg_mults[pkg] = [
                _exploit_multipliers(
                    adv["exploited_day"], adv["likelihood"], adv["published_day"], day, 8
                )
                for adv in adv_list
            ]
            pkg_new_unit_cost[pkg] = {}
            masks: dict[str, int] = {}
            parsed_ranges = [adv["ranges"] for adv in adv_list]
            for pver, vstr in sr:
                mask = 0
                for idx, ranges in enumerate(parsed_ranges):
                    if version_in_ranges(pver, ranges):
                        mask |= 1 << idx
                masks[vstr] = mask
            ver_masks[pkg] = masks
        return (
            sorted_releases[pkg],
            pkg_advisories[pkg],
            pkg_mults[pkg],
            ver_masks[pkg],
        )

    def get_new_unit_costs(pkg: str, adv_list, mults, gap: int):
        cache = pkg_new_unit_cost[pkg]
        if gap not in cache:
            g_costs: list[float] = []
            n_costs: list[float] = []
            t_costs: list[int] = []
            for idx, adv in enumerate(adv_list):
                sev = adv["severity"]
                new_due = compute_fix_by(day, sev)
                m = mults[idx]
                g_costs.append(_unit_cost_over_gap(sev, m, new_due, day, gap))
                n_costs.append(_unit_cost_on_day(sev, m, new_due, day, gap))
                exp_day = adv["exploited_day"]
                tw = sev
                if exp_day is not None and exp_day <= day:
                    tw *= EXPLOITED_FACTOR
                if day > new_due:
                    tw *= OVERDUE_FACTOR
                t_costs.append(tw)
            cache[gap] = (g_costs, n_costs, t_costs)
        return cache[gap]

    # Cache per (pkg, running_ver) -> deduplicated best (mask -> (pver, vstr)).
    closer_cache: dict[tuple[str, str], dict[int, tuple[tuple[int, int, int], str]]] = {}

    candidates: list[tuple[tuple[float, float, float, int, str, str], dict[str, str]]] = []

    for dep_id in sorted(deployments.keys()):
        dep = deployments[dep_id]
        windows = dep["windows"]
        if dow not in windows:
            continue
        dep_exps = exposures_by_deployment.get(dep_id)
        if not dep_exps:
            continue
        running_pkgs = dep["packages"]
        crit = dep["criticality"]
        wkey = tuple(windows)
        gap = dep_gap_cache.get(wkey)
        if gap is None:
            gap = _window_gap(windows, day)
            dep_gap_cache[wkey] = gap

        by_pkg: dict[str, dict[str, dict[str, Any]]] = {}
        for aid, exp in dep_exps.items():
            by_pkg.setdefault(exp["package"], {})[aid] = exp

        for pkg in sorted(by_pkg.keys()):
            running_ver = running_pkgs.get(pkg)
            if running_ver is None:
                continue
            sr, adv_list, mults, masks = get_pkg_info(pkg)
            if not sr or not adv_list:
                continue

            ckey = (pkg, running_ver)
            # Only consider versions newer than running_ver, grouped by mask keeping newest.
            newer_by_mask = closer_cache.get(ckey)
            if newer_by_mask is None:
                running_parsed = parse_version(running_ver)
                newer_by_mask = {}
                for pver, vstr in sr:
                    if pver > running_parsed:
                        newer_by_mask[masks[vstr]] = (pver, vstr)
                closer_cache[ckey] = newer_by_mask
            if not newer_by_mask:
                continue

            open_map = by_pkg[pkg]
            base_g, base_n, base_t = get_new_unit_costs(pkg, adv_list, mults, gap)

            open_mask = 0
            cur_g_total = 0.0
            cur_n_total = 0.0
            cur_t_total = 0
            # Track per-index overrides only for currently open advisories.
            open_g_override: dict[int, float] = {}
            open_n_override: dict[int, float] = {}
            open_t_override: dict[int, int] = {}

            for idx, adv in enumerate(adv_list):
                aid = adv["advisory_id"]
                if aid not in open_map:
                    continue
                open_mask |= 1 << idx
                sev = adv["severity"]
                due = open_map[aid]["fix_by"]
                m = mults[idx]
                gc = _unit_cost_over_gap(sev, m, due, day, gap)
                nc = _unit_cost_on_day(sev, m, due, day, gap)
                exp_day = adv["exploited_day"]
                tw = sev
                if exp_day is not None and exp_day <= day:
                    tw *= EXPLOITED_FACTOR
                if day > due:
                    tw *= OVERDUE_FACTOR
                open_g_override[idx] = gc
                open_n_override[idx] = nc
                open_t_override[idx] = tw
                cur_g_total += gc
                cur_n_total += nc
                cur_t_total += tw

            best_key = None
            best_ver_str = ""
            best_gap_saving = 0.0
            best_next_saving = 0.0
            best_today_saving = 0.0
            best_closed_count = 0

            for tmask, (pver, vstr) in newer_by_mask.items():
                closed_mask = open_mask & ~tmask
                if closed_mask == 0:
                    continue
                new_g = 0.0
                new_n = 0.0
                new_t = 0
                tm = tmask
                while tm:
                    lsb = tm & -tm
                    i = lsb.bit_length() - 1
                    new_g += open_g_override[i] if i in open_g_override else base_g[i]
                    new_n += open_n_override[i] if i in open_n_override else base_n[i]
                    new_t += open_t_override[i] if i in open_t_override else base_t[i]
                    tm ^= lsb

                gap_saving = crit * (cur_g_total - new_g)
                next_saving = crit * (cur_n_total - new_n)
                today_saving = float(crit * (cur_t_total - new_t))
                closed_count = closed_mask.bit_count()

                choice_key = (
                    round(gap_saving, 6),
                    round(next_saving, 6),
                    today_saving,
                    closed_count,
                    pver,
                    vstr,
                )
                if best_key is None or choice_key > best_key:
                    best_key = choice_key
                    best_ver_str = vstr
                    best_gap_saving = gap_saving
                    best_next_saving = next_saving
                    best_today_saving = today_saving
                    best_closed_count = closed_count

            if best_key is None:
                continue

            is_positive = (
                1.0
                if best_gap_saving > 0
                else (0.5 if best_today_saving > 0 else 0.0)
            )
            # (gap_saving / gap) * (gap ** 0.3) == gap_saving * gap ** (0.3 - 1.0)
            priority = best_gap_saving * _GAP_FACTORS[gap] + 0.02 * best_next_saving

            sort_key = (
                is_positive,
                round(priority, 6),
                round(best_today_saving, 6),
                best_closed_count,
                dep_id,
                pkg,
            )
            candidates.append(
                (
                    sort_key,
                    {
                        "deployment_id": dep_id,
                        "package": pkg,
                        "version": best_ver_str,
                    },
                )
            )

    candidates.sort(
        key=lambda item: (
            -item[0][0],
            -item[0][1],
            -item[0][2],
            -item[0][3],
            item[0][4],
            item[0][5],
        )
    )
    return [upgrade for _, upgrade in candidates[:slots]]
