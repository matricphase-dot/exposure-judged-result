"""Stage 2 patch planning policy with ecosystem slot sharing, yanks, and freezes.

Strictly satisfies spec §1 Rules 3 & 4 (with Stage 2 slot counting):
- Excludes deployments not in their maintenance window on `day` or frozen on `day`.
- Excludes yanked releases and chooses only released non-yanked versions strictly
  newer than the running version in the package's ecosystem order.
- Emits the target version text as it was originally released.
- Shares 1 slot across all deployments upgrading the same non-`plain` package
  (`wren`, `heron`, `crane`) to the same version key; each `plain` upgrade
  takes 1 slot of its own.
- Uses marginal-gain-per-slot greedy selection over slot actions (assigning each
  coverage mask its newest non-yanked release to maximize sharing) to minimize
  expected quarter loss, followed by a deterministic saturation pass that
  guarantees Rule 4 while never adding negative-gain 0-slot upgrades once full.
"""
from __future__ import annotations

import math
from typing import Any

from versions import (
    EXPLOITED_FACTOR,
    OVERDUE_FACTOR,
    compute_fix_by,
    parse_version,
    version_in_compiled_ranges,
)

_EXPLOIT_MEAN_DAYS = 10.0
_WINDOW_GAP_EXPONENT = 0.3
_GAP_FACTORS = (0.0,) + tuple(
    float(g) ** (_WINDOW_GAP_EXPONENT - 1.0) for g in range(1, 8)
)
_EPS = 1e-9

PkgKey = tuple[str, str]
DepPkgKey = tuple[str, str, str]  # (deployment_id, ecosystem, package)
# Shared slot key: (ecosystem, package, ver_key) for non-plain;
# ("plain", package, deployment_id, ver_key) for plain.
SlotKey = tuple[Any, ...]


def _window_gap(windows: list[int], day: int) -> int:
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
    if severity == 0:
        return 0.0
    total = 0.0
    for off in range(gap):
        due_mult = OVERDUE_FACTOR if (today + off) > fix_by else 1.0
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


def _is_frozen(freezes: list[tuple[int, int, int]] | None, day: int) -> bool:
    if not freezes:
        return False
    for start, until, _ in freezes:
        if start <= day <= until:
            return True
    return False


def build_plan(
    *,
    day: int,
    slots: int,
    deployments: dict[str, dict[str, Any]],
    advisories: dict[str, dict[str, Any]],
    advisories_by_package: dict[PkgKey, list[str]],
    releases_by_package: dict[PkgKey, dict[tuple[Any, ...], str]],
    yanks_by_package: dict[PkgKey, dict[tuple[Any, ...], tuple[str, int]]],
    freezes_by_deployment: dict[str, list[tuple[int, int, int]]],
    exposures_by_deployment: dict[str, dict[str, dict[str, Any]]],
) -> list[dict[str, str]]:
    """Compute Stage 2 plan upgrades for `day` within `slots` slots."""
    if slots <= 0:
        return []

    dow = day % 7

    pkg_cache: dict[
        PkgKey,
        tuple[
            list[tuple[tuple[Any, ...], str, int]],  # (ver_key, released_str, mask) newest per mask
            list[dict[str, Any]],
            list[tuple[float, ...]],
        ],
    ] = {}
    pkg_new_unit_cost: dict[PkgKey, dict[int, tuple[list[float], list[float], list[int]]]] = {}
    dep_gap_cache: dict[tuple[int, ...], int] = {}

    def get_pkg_info(pkg_key: PkgKey):
        cached = pkg_cache.get(pkg_key)
        if cached is not None:
            return cached
        rels = releases_by_package.get(pkg_key)
        yanked = yanks_by_package.get(pkg_key)
        adv_ids = advisories_by_package.get(pkg_key, [])
        adv_list = [advisories[aid] for aid in adv_ids]
        mults = [
            _exploit_multipliers(
                adv["exploited_day"], adv["likelihood"], adv["published_day"], day, 8
            )
            for adv in adv_list
        ]
        # Keep the newest non-yanked release per distinct advisory coverage mask
        # so deployments targeting the same mask naturally share one slot.
        reps_by_mask: dict[int, tuple[tuple[Any, ...], str]] = {}
        if rels and adv_list:
            compiled = [adv["_compiled_ranges"] for adv in adv_list]
            for vkey, vstr in sorted(rels.items()):
                if yanked and vkey in yanked:
                    continue
                mask = 0
                for idx, crng in enumerate(compiled):
                    if version_in_compiled_ranges(vkey, crng):
                        mask |= 1 << idx
                reps_by_mask[mask] = (vkey, vstr)
        reps = [(vkey, vstr, mask) for mask, (vkey, vstr) in reps_by_mask.items()]
        pkg_new_unit_cost[pkg_key] = {}
        result = (reps, adv_list, mults)
        pkg_cache[pkg_key] = result
        return result

    def get_new_unit_costs(pkg_key: PkgKey, adv_list, mults, gap: int):
        cache = pkg_new_unit_cost[pkg_key]
        cached = cache.get(gap)
        if cached is not None:
            return cached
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
        result = (g_costs, n_costs, t_costs)
        cache[gap] = result
        return result

    # dp -> list of (slot_key, target_ver_str, target_ver_key, is_positive, priority, today_saving, closed_count)
    dp_options: dict[DepPkgKey, list[tuple[SlotKey, str, tuple[Any, ...], bool, float, float, int]]] = {}
    # Positive options indexed by slot_key: slot_key -> list of (dp, priority, today_saving, closed_count, target_ver_str, target_ver_key)
    pos_slot_members: dict[SlotKey, list[tuple[DepPkgKey, float, float, int, str, tuple[Any, ...]]]] = {}
    # All options (including zero/negative) indexed by slot_key for Rule 4 saturation.
    all_slot_members: dict[SlotKey, list[tuple[DepPkgKey, float, float, int, str, tuple[Any, ...]]]] = {}

    for dep_id in sorted(deployments.keys()):
        dep = deployments[dep_id]
        windows = dep["windows"]
        if dow not in windows:
            continue
        if _is_frozen(freezes_by_deployment.get(dep_id), day):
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

        by_pkg: dict[PkgKey, dict[str, dict[str, Any]]] = {}
        for aid, exp in dep_exps.items():
            by_pkg.setdefault((exp["ecosystem"], exp["package"]), {})[aid] = exp

        for pkg_key in sorted(by_pkg.keys()):
            running_ver = running_pkgs.get(pkg_key)
            if running_ver is None:
                continue
            reps, adv_list, mults = get_pkg_info(pkg_key)
            if not reps or not adv_list:
                continue

            eco, pkg = pkg_key
            running_key = parse_version(eco, running_ver)
            # Quick check: any non-yanked rep strictly newer than running?
            eligible_reps = [r for r in reps if r[0] > running_key]
            if not eligible_reps:
                continue

            open_map = by_pkg[pkg_key]
            base_g, base_n, base_t = get_new_unit_costs(pkg_key, adv_list, mults, gap)

            open_mask = 0
            cur_g_total = 0.0
            cur_n_total = 0.0
            cur_t_total = 0
            open_g_override: dict[int, float] = {}
            open_n_override: dict[int, float] = {}
            open_t_override: dict[int, int] = {}

            for idx, adv in enumerate(adv_list):
                aid = adv["advisory_id"]
                exp = open_map.get(aid)
                if exp is None:
                    continue
                open_mask |= 1 << idx
                sev = adv["severity"]
                due = exp["fix_by"]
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

            gap_factor = _GAP_FACTORS[gap]
            dp: DepPkgKey = (dep_id, eco, pkg)
            opts: list[tuple[SlotKey, str, tuple[Any, ...], bool, float, float, int]] = []
            best_plain_opt = None
            best_plain_rank = None

            for vkey, vstr, tmask in eligible_reps:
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
                priority = gap_saving * gap_factor + 0.02 * next_saving
                is_pos = (gap_saving > _EPS) or (abs(gap_saving) <= _EPS and today_saving > 0.0)

                if eco == "plain":
                    # Plain upgrades never share a slot: keep only the single best target per (dep, pkg).
                    rank = (1 if is_pos else 0, round(priority, 6), round(today_saving, 6), closed_count, vkey, vstr)
                    if best_plain_rank is None or rank > best_plain_rank:
                        best_plain_rank = rank
                        skey: SlotKey = ("plain", pkg, dep_id, vkey)
                        best_plain_opt = (skey, vstr, vkey, is_pos, priority, today_saving, closed_count)
                else:
                    skey = (eco, pkg, vkey)
                    opt = (skey, vstr, vkey, is_pos, priority, today_saving, closed_count)
                    opts.append(opt)
                    member = (dp, priority, today_saving, closed_count, vstr, vkey)
                    all_slot_members.setdefault(skey, []).append(member)
                    if is_pos and priority > _EPS:
                        pos_slot_members.setdefault(skey, []).append(member)

            if eco == "plain" and best_plain_opt is not None:
                skey, vstr, vkey, is_pos, priority, today_saving, closed_count = best_plain_opt
                opts.append(best_plain_opt)
                member = (dp, priority, today_saving, closed_count, vstr, vkey)
                all_slot_members.setdefault(skey, []).append(member)
                if is_pos and priority > _EPS:
                    pos_slot_members.setdefault(skey, []).append(member)

            if opts:
                dp_options[dp] = opts

    if not dp_options:
        return []

    # --- Phase 1: Marginal-gain greedy selection of positive-gain slots ---
    # Each non-plain dp tracks the best positive option available in already-opened
    # shared slots; plain dps are finalized immediately when their slot opens.
    open_shared: set[SlotKey] = set()
    chosen_plain: dict[DepPkgKey, tuple[SlotKey, str]] = {}
    best_free: dict[DepPkgKey, tuple[float, float, int, SlotKey, str]] = {}
    best_free_pri: dict[DepPkgKey, float] = {}

    # Track incremental marginal positive priority per unopened slot.
    slot_gain: dict[SlotKey, float] = {}
    slot_today: dict[SlotKey, float] = {}
    slot_closed: dict[SlotKey, int] = {}
    for skey, members in pos_slot_members.items():
        slot_gain[skey] = sum(m[1] for m in members)
        slot_today[skey] = sum(m[2] for m in members)
        slot_closed[skey] = sum(m[3] for m in members)

    # Reverse map for positive options only: dp -> list of (skey, pri, today, closed)
    dp_pos_opts: dict[DepPkgKey, list[tuple[SlotKey, float, float, int]]] = {}
    for skey, members in pos_slot_members.items():
        for dp, pri, today_s, closed_c, _vstr, _vkey in members:
            dp_pos_opts.setdefault(dp, []).append((skey, pri, today_s, closed_c))

    used_slots = 0
    while used_slots < slots and slot_gain:
        best_skey: SlotKey | None = None
        best_score: tuple[float, float, int, SlotKey] | None = None
        for skey, gain in slot_gain.items():
            if gain <= _EPS:
                continue
            rgain = round(gain, 6)
            rtoday = round(slot_today[skey], 6)
            rclosed = slot_closed[skey]
            if best_score is None:
                best_score = (rgain, rtoday, rclosed, skey)
                best_skey = skey
            else:
                bg, bt, bc, bs = best_score
                if (rgain, rtoday, rclosed) > (bg, bt, bc) or (
                    (rgain, rtoday, rclosed) == (bg, bt, bc) and str(skey) < str(bs)
                ):
                    best_score = (rgain, rtoday, rclosed, skey)
                    best_skey = skey
        if best_skey is None:
            break

        del slot_gain[best_skey]
        del slot_today[best_skey]
        del slot_closed[best_skey]
        used_slots += 1

        if best_skey[0] == "plain":
            member = pos_slot_members[best_skey][0]
            dp, _pri, _ts, _cc, vstr, _vkey = member
            chosen_plain[dp] = (best_skey, vstr)
            continue

        open_shared.add(best_skey)
        for dp, pri, today_s, closed_c, vstr, _vkey in pos_slot_members[best_skey]:
            old_pri = best_free_pri.get(dp, 0.0)
            if pri > old_pri + _EPS:
                best_free_pri[dp] = pri
                best_free[dp] = (pri, today_s, closed_c, best_skey, vstr)
                # Update marginal gain of other unopened slots containing `dp`.
                for o_skey, o_pri, _ot, _oc in dp_pos_opts[dp]:
                    if o_skey in slot_gain:
                        old_c = o_pri - old_pri if o_pri > old_pri else 0.0
                        new_c = o_pri - pri if o_pri > pri else 0.0
                        diff = old_c - new_c
                        if diff > 0.0:
                            rem = slot_gain[o_skey] - diff
                            slot_gain[o_skey] = rem if rem > _EPS else 0.0

    # --- Phase 2: Finalize chosen upgrades and reclaim any emptied shared slots ---
    chosen: dict[DepPkgKey, tuple[SlotKey, str]] = dict(chosen_plain)
    for dp, (_pri, _ts, _cc, skey, vstr) in best_free.items():
        chosen[dp] = (skey, vstr)

    active_shared: set[SlotKey] = {
        skey for (dep_id, eco, pkg), (skey, _vstr) in chosen.items() if eco != "plain"
    }
    plain_used = sum(1 for (_d, eco, _p) in chosen if eco == "plain")
    used_slots = len(active_shared) + plain_used

    # --- Phase 3: Rule 4 saturation (never add negative 0-slot upgrades once full) ---
    if used_slots < slots:
        remaining_dps = [dp for dp in dp_options if dp not in chosen]

        # First absorb any remaining dp that can share an already-open slot for 0 extra slots
        # (preferring highest priority).
        def absorb_shared() -> None:
            nonlocal remaining_dps
            still: list[DepPkgKey] = []
            for dp in remaining_dps:
                if dp[1] == "plain":
                    still.append(dp)
                    continue
                best_opt = None
                best_rank = None
                for skey, vstr, vkey, is_pos, pri, ts, cc in dp_options[dp]:
                    if skey in active_shared:
                        rank = (1 if is_pos else 0, round(pri, 6), round(ts, 6), cc, vkey, vstr)
                        if best_rank is None or rank > best_rank:
                            best_rank = rank
                            best_opt = (skey, vstr)
                if best_opt is not None:
                    chosen[dp] = best_opt
                else:
                    still.append(dp)
            remaining_dps = still

        absorb_shared()

        while used_slots < slots and remaining_dps:
            rem_set = set(remaining_dps)
            best_skey = None
            best_srank = None
            for skey, members in all_slot_members.items():
                if skey in active_shared:
                    continue
                if skey[0] == "plain":
                    dp, pri, ts, cc, _vstr, _vkey = members[0]
                    if dp not in rem_set:
                        continue
                    s_pri = pri
                    s_ts = ts
                    s_cc = cc
                    s_pos = 1 if pri > _EPS else 0
                else:
                    cnt = 0
                    s_pri = 0.0
                    s_ts = 0.0
                    s_cc = 0
                    for dp, pri, ts, cc, _vstr, _vkey in members:
                        if dp in rem_set:
                            cnt += 1
                            s_pri += pri
                            s_ts += ts
                            s_cc += cc
                    if cnt == 0:
                        continue
                    s_pos = 1 if s_pri > _EPS else 0
                srank = (s_pos, round(s_pri, 6), round(s_ts, 6), s_cc)
                if best_srank is None or srank > best_srank or (
                    srank == best_srank and str(skey) < str(best_skey)
                ):
                    best_srank = srank
                    best_skey = skey

            if best_skey is None:
                break

            used_slots += 1
            if best_skey[0] == "plain":
                dp, _pri, _ts, _cc, vstr, _vkey = all_slot_members[best_skey][0]
                chosen[dp] = (best_skey, vstr)
                remaining_dps = [d for d in remaining_dps if d != dp]
            else:
                active_shared.add(best_skey)
                candidates_in_slot = [
                    m for m in all_slot_members[best_skey] if m[0] in rem_set
                ]
                pos_in_slot = [m for m in candidates_in_slot if m[1] > _EPS]
                if pos_in_slot:
                    for dp, _pri, _ts, _cc, vstr, _vkey in pos_in_slot:
                        chosen[dp] = (best_skey, vstr)
                elif candidates_in_slot:
                    # Pure Rule 4 forced closer: pick only the single least-bad member.
                    best_member = max(
                        candidates_in_slot,
                        key=lambda m: (round(m[1], 6), round(m[2], 6), m[3], m[0]),
                    )
                    chosen[best_member[0]] = (best_skey, best_member[4])
                remaining_dps = [d for d in remaining_dps if d not in chosen]
                absorb_shared()

    upgrades = [
        {
            "deployment_id": dep_id,
            "ecosystem": eco,
            "package": pkg,
            "version": vstr,
        }
        for (dep_id, eco, pkg), (_skey, vstr) in sorted(chosen.items())
    ]
    return upgrades
