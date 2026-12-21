"""Stage 3 patch planning policy with requirements (Rule 3), bundles (Rule 4), slot sharing, yanks, and freezes.

Strictly satisfies spec §1 Rules 3 & 4 with Stage 2 slot counting and Stage 3 requirements:
- Excludes deployments not in their maintenance window on `day` or frozen on `day`.
- Excludes yanked releases and chooses only released non-yanked versions strictly
  newer than the running version in the package's ecosystem order.
- Emits target version text as it was originally released.
- Shares 1 slot across all deployments upgrading the same non-`plain` package
  (`wren`, `heron`, `crane`) to the same version key; each `plain` upgrade
  takes 1 slot of its own.
- Rule 3 (Stage 3): After a deployment's upgrades in a plan are carried out
  together, every requirement of an upgraded package holds, and every
  requirement on an upgraded package holds. Pre-existing broken requirements
  between two untouched packages are allowed.
- Rule 4 (Stage 3): A plan's upgrades take fewer than `slots` slots only when
  no set of upgrades of one deployment that Rule 3 allows to be added to the
  plan together would close an open exposure.
- Uses bundle-aware marginal-gain-per-slot greedy selection (aggregating
  shared multi-package bundle slot signatures across deployments) followed by
  an exact MRV/unit-propagation saturation pass enforcing Rule 4 while never
  adding negative-gain 0-slot upgrades once full.
"""
from __future__ import annotations

import bisect
import math
from typing import Any

from versions import (
    EXPLOITED_FACTOR,
    OVERDUE_FACTOR,
    compute_fix_by,
    parse_version,
    version_in_compiled_ranges,
    version_in_single_range,
)

_EXPLOIT_MEAN_DAYS = 10.0
_WINDOW_GAP_EXPONENT = 0.3
_GAP_FACTORS = (0.0,) + tuple(
    float(g) ** (_WINDOW_GAP_EXPONENT - 1.0) for g in range(1, 8)
)
_EPS = 1e-9

PkgKey = tuple[str, str]
VerKey = tuple[Any, ...]
CompiledSingleRange = tuple[VerKey | None, VerKey | None]
ReqTuple = tuple[PkgKey, CompiledSingleRange]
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


def _slot_key(dep_id: str, pk: PkgKey, vk: VerKey) -> SlotKey:
    eco, pkg = pk
    if eco == "plain":
        return ("plain", pkg, dep_id, vk)
    return (eco, pkg, vk)


def _extra_slot_cost(
    dep_id: str,
    extra: dict[PkgKey, VerKey],
    open_shared: set[SlotKey],
) -> tuple[int, set[SlotKey]]:
    new_shared: set[SlotKey] = set()
    plain_count = 0
    for pk, vk in extra.items():
        if pk[0] == "plain":
            plain_count += 1
        else:
            sk = (pk[0], pk[1], vk)
            if sk not in open_shared:
                new_shared.add(sk)
    return len(new_shared) + plain_count, new_shared


class _DepState:
    """Precomputed per-deployment dependency & target information for one plan day."""

    __slots__ = (
        "dep_id",
        "crit",
        "gap",
        "gap_factor",
        "running_vkeys",
        "holders_of",
        "open_by_pkg",
        "_raw_targets",
        "_filtered_targets",
        "chosen",
        "chosen_ver",
        "_reqs_by_rel",
    )

    def __init__(
        self,
        dep_id: str,
        crit: int,
        gap: int,
        running_vkeys: dict[PkgKey, VerKey],
        holders_of: dict[PkgKey, list[tuple[PkgKey, CompiledSingleRange]]],
        open_by_pkg: dict[PkgKey, dict[str, dict[str, Any]]],
        raw_targets_fn: Any,
        reqs_by_rel: dict[PkgKey, dict[VerKey, list[ReqTuple]]],
    ):
        self.dep_id = dep_id
        self.crit = crit
        self.gap = gap
        self.gap_factor = _GAP_FACTORS[gap]
        self.running_vkeys = running_vkeys
        self.holders_of = holders_of
        self.open_by_pkg = open_by_pkg
        self._raw_targets = raw_targets_fn
        self._filtered_targets: dict[PkgKey, list[VerKey]] = {}
        self.chosen: dict[PkgKey, VerKey] = {}
        self.chosen_ver = 0
        self._reqs_by_rel = reqs_by_rel

    def targets(self, pk: PkgKey) -> list[VerKey]:
        """Strictly newer non-yanked releases of `pk` that are locally feasible on this deployment."""
        cached = self._filtered_targets.get(pk)
        if cached is not None:
            return cached
        rv = self.running_vkeys.get(pk)
        if rv is None:
            self._filtered_targets[pk] = []
            return []
        raw = self._raw_targets(pk, rv)
        if not raw:
            self._filtered_targets[pk] = []
            return []
        running = self.running_vkeys
        pm = self._reqs_by_rel.get(pk)
        if not pm:
            self._filtered_targets[pk] = raw
            return raw
        feasible: list[VerKey] = []
        raw_targets = self._raw_targets
        for vk in raw:
            reqs = pm.get(vk)
            if not reqs:
                feasible.append(vk)
                continue
            ok = True
            for dep_pk, (intro_k, fixed_k) in reqs:
                dep_rv = running.get(dep_pk)
                if dep_rv is None:
                    ok = False
                    break
                if (intro_k is None or dep_rv >= intro_k) and (fixed_k is None or dep_rv < fixed_k):
                    continue
                dep_ok = False
                for cand_vk in raw_targets(dep_pk, dep_rv):
                    if (intro_k is None or cand_vk >= intro_k) and (fixed_k is None or cand_vk < fixed_k):
                        dep_ok = True
                        break
                if not dep_ok:
                    ok = False
                    break
            if ok:
                feasible.append(vk)
        self._filtered_targets[pk] = feasible
        return feasible

    def has_broken_reqs(self, combined: dict[PkgKey, VerKey]) -> bool:
        """Fast boolean check: True iff any requirement of or on `combined` fails."""
        running = self.running_vkeys
        reqs_by_rel = self._reqs_by_rel
        for holder_pk, holder_vk in combined.items():
            pm = reqs_by_rel.get(holder_pk)
            if pm is None:
                continue
            reqs = pm.get(holder_vk)
            if not reqs:
                continue
            for dep_pk, (intro_k, fixed_k) in reqs:
                dep_vk = combined.get(dep_pk)
                if dep_vk is None:
                    dep_vk = running.get(dep_pk)
                    if dep_vk is None:
                        return True
                if intro_k is not None and dep_vk < intro_k:
                    return True
                if fixed_k is not None and dep_vk >= fixed_k:
                    return True
        holders_of = self.holders_of
        for dep_pk, dep_vk in combined.items():
            hlist = holders_of.get(dep_pk)
            if not hlist:
                continue
            for holder_pk, (intro_k, fixed_k) in hlist:
                if holder_pk in combined:
                    continue
                if intro_k is not None and dep_vk < intro_k:
                    return True
                if fixed_k is not None and dep_vk >= fixed_k:
                    return True
        return False

    def broken_reqs(
        self,
        combined: dict[PkgKey, VerKey],
    ) -> list[tuple[PkgKey, PkgKey, CompiledSingleRange]]:
        """All requirements of or on any package in `combined` that do not hold."""
        running = self.running_vkeys
        reqs_by_rel = self._reqs_by_rel
        broken: list[tuple[PkgKey, PkgKey, CompiledSingleRange]] = []
        for holder_pk, holder_vk in combined.items():
            pm = reqs_by_rel.get(holder_pk)
            if pm is None:
                continue
            reqs = pm.get(holder_vk)
            if not reqs:
                continue
            for dep_pk, crng in reqs:
                dep_vk = combined.get(dep_pk)
                if dep_vk is None:
                    dep_vk = running.get(dep_pk)
                if dep_vk is None:
                    broken.append((holder_pk, dep_pk, crng))
                    continue
                intro_k, fixed_k = crng
                if (intro_k is not None and dep_vk < intro_k) or (
                    fixed_k is not None and dep_vk >= fixed_k
                ):
                    broken.append((holder_pk, dep_pk, crng))
        holders_of = self.holders_of
        for dep_pk, dep_vk in combined.items():
            hlist = holders_of.get(dep_pk)
            if not hlist:
                continue
            for holder_pk, crng in hlist:
                if holder_pk in combined:
                    continue
                intro_k, fixed_k = crng
                if (intro_k is not None and dep_vk < intro_k) or (
                    fixed_k is not None and dep_vk >= fixed_k
                ):
                    broken.append((holder_pk, dep_pk, crng))
        return broken

    def rule3_ok_with(self, extra: dict[PkgKey, VerKey]) -> bool:
        """True iff `self.chosen | extra` has no duplicate package and satisfies Rule 3."""
        chosen = self.chosen
        if chosen:
            for pk in extra:
                if pk in chosen:
                    return False
            combined = {**chosen, **extra}
        else:
            combined = extra
        return not self.has_broken_reqs(combined)


class _BundleAction:
    __slots__ = (
        "dep_id",
        "bundle",
        "sig",
        "plain_count",
        "priority",
        "today_saving",
        "closed_count",
        "valid_at_ver",
        "valid_cached",
    )

    def __init__(
        self,
        dep_id: str,
        bundle: dict[PkgKey, VerKey],
        sig: frozenset[SlotKey],
        plain_count: int,
        priority: float,
        today_saving: float,
        closed_count: int,
    ):
        self.dep_id = dep_id
        self.bundle = bundle
        self.sig = sig
        self.plain_count = plain_count
        self.priority = priority
        self.today_saving = today_saving
        self.closed_count = closed_count
        # All Phase 1 actions are pre-verified valid at chosen_ver == 0.
        self.valid_at_ver = 0
        self.valid_cached = True


def build_plan(
    *,
    day: int,
    slots: int,
    deployments: dict[str, dict[str, Any]],
    advisories: dict[str, dict[str, Any]],
    advisories_by_package: dict[PkgKey, list[str]],
    releases_by_package: dict[PkgKey, dict[VerKey, str]],
    requires_by_release: dict[PkgKey, dict[VerKey, list[ReqTuple]]],
    yanks_by_package: dict[PkgKey, dict[VerKey, tuple[str, int]]],
    freezes_by_deployment: dict[str, list[tuple[int, int, int]]],
    exposures_by_deployment: dict[str, dict[str, dict[str, Any]]],
) -> list[dict[str, str]]:
    """Compute Stage 3 plan upgrades for `day` within `slots` slots."""
    if slots <= 0:
        return []

    dow = day % 7

    # Sorted non-yanked release lists & version->mask info per package.
    pkg_sorted_rels: dict[PkgKey, list[tuple[VerKey, str, int]]] = {}
    pkg_sorted_vkeys: dict[PkgKey, list[VerKey]] = {}
    pkg_rel_mask: dict[PkgKey, dict[VerKey, int]] = {}
    pkg_adv_info: dict[PkgKey, tuple[list[dict[str, Any]], list[tuple[float, ...]]]] = {}
    pkg_new_unit_cost: dict[PkgKey, dict[int, tuple[list[float], list[float], list[int]]]] = {}
    dep_gap_cache: dict[tuple[int, ...], int] = {}
    raw_targets_cache: dict[tuple[PkgKey, VerKey], list[VerKey]] = {}

    empty_reqs: list[ReqTuple] = []

    def reqs_of(pk: PkgKey, vk: VerKey) -> list[ReqTuple]:
        pm = requires_by_release.get(pk)
        if not pm:
            return empty_reqs
        return pm.get(vk, empty_reqs)

    def get_pkg_adv(pk: PkgKey) -> tuple[list[dict[str, Any]], list[tuple[float, ...]]]:
        cached = pkg_adv_info.get(pk)
        if cached is not None:
            return cached
        adv_ids = advisories_by_package.get(pk, [])
        adv_list = [advisories[aid] for aid in adv_ids]
        mults = [
            _exploit_multipliers(
                adv["exploited_day"], adv["likelihood"], adv["published_day"], day, 8
            )
            for adv in adv_list
        ]
        res = (adv_list, mults)
        pkg_adv_info[pk] = res
        pkg_new_unit_cost[pk] = {}
        return res

    def get_pkg_rels(pk: PkgKey) -> tuple[list[tuple[VerKey, str, int]], dict[VerKey, int]]:
        cached = pkg_sorted_rels.get(pk)
        if cached is not None:
            return cached, pkg_rel_mask[pk]
        rels = releases_by_package.get(pk)
        yanked = yanks_by_package.get(pk)
        adv_list, _ = get_pkg_adv(pk)
        compiled = [adv["_compiled_ranges"] for adv in adv_list]
        entries: list[tuple[VerKey, str, int]] = []
        rmap: dict[VerKey, int] = {}
        if rels:
            for vkey, vstr in sorted(rels.items()):
                if yanked and vkey in yanked:
                    continue
                mask = 0
                for idx, crng in enumerate(compiled):
                    if version_in_compiled_ranges(vkey, crng):
                        mask |= 1 << idx
                entries.append((vkey, vstr, mask))
                rmap[vkey] = mask
        pkg_sorted_rels[pk] = entries
        pkg_sorted_vkeys[pk] = [e[0] for e in entries]
        pkg_rel_mask[pk] = rmap
        return entries, rmap

    def raw_targets(pk: PkgKey, running_vk: VerKey) -> list[VerKey]:
        rk = (pk, running_vk)
        cached = raw_targets_cache.get(rk)
        if cached is not None:
            return cached
        vkeys = pkg_sorted_vkeys.get(pk)
        if vkeys is None:
            get_pkg_rels(pk)
            vkeys = pkg_sorted_vkeys[pk]
        if not vkeys:
            raw_targets_cache[rk] = []
            return []
        idx = bisect.bisect_right(vkeys, running_vk)
        out = vkeys[idx:] if idx < len(vkeys) else []
        raw_targets_cache[rk] = out
        return out

    def get_new_unit_costs(pk: PkgKey, gap: int) -> tuple[list[float], list[float], list[int]]:
        adv_list, mults = get_pkg_adv(pk)
        cache = pkg_new_unit_cost[pk]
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

    # Per-(dep, pk) current advisory costs cache.
    dep_pkg_cur_cost: dict[
        tuple[str, PkgKey],
        tuple[int, float, float, int, dict[int, float], dict[int, float], dict[int, int]],
    ] = {}

    def get_cur_pkg_cost(ds: _DepState, pk: PkgKey):
        ck = (ds.dep_id, pk)
        cached = dep_pkg_cur_cost.get(ck)
        if cached is not None:
            return cached
        open_map = ds.open_by_pkg.get(pk)
        if not open_map:
            res = (0, 0.0, 0.0, 0, {}, {}, {})
            dep_pkg_cur_cost[ck] = res
            return res
        adv_list, mults = get_pkg_adv(pk)
        open_mask = 0
        cur_g = 0.0
        cur_n = 0.0
        cur_t = 0
        og: dict[int, float] = {}
        on: dict[int, float] = {}
        ot: dict[int, int] = {}
        gap = ds.gap
        for idx, adv in enumerate(adv_list):
            exp = open_map.get(adv["advisory_id"])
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
            og[idx] = gc
            on[idx] = nc
            ot[idx] = tw
            cur_g += gc
            cur_n += nc
            cur_t += tw
        res = (open_mask, cur_g, cur_n, cur_t, og, on, ot)
        dep_pkg_cur_cost[ck] = res
        return res

    def bundle_gain(ds: _DepState, bundle: dict[PkgKey, VerKey]) -> tuple[float, float, int]:
        """Return (priority, today_saving, closed_count) across all packages in `bundle`."""
        total_gap_s = 0.0
        total_next_s = 0.0
        total_today_s = 0.0
        total_closed = 0
        crit = ds.crit
        for pk, vk in bundle.items():
            open_mask, cur_g, cur_n, cur_t, og, on, ot = get_cur_pkg_cost(ds, pk)
            _, rmap = get_pkg_rels(pk)
            tmask = rmap.get(vk, 0)
            if open_mask == 0 and tmask == 0:
                continue
            base_g, base_n, base_t = get_new_unit_costs(pk, ds.gap)
            new_g = 0.0
            new_n = 0.0
            new_t = 0
            tm = tmask
            while tm:
                lsb = tm & -tm
                i = lsb.bit_length() - 1
                new_g += og[i] if i in og else base_g[i]
                new_n += on[i] if i in on else base_n[i]
                new_t += ot[i] if i in ot else base_t[i]
                tm ^= lsb
            total_gap_s += crit * (cur_g - new_g)
            total_next_s += crit * (cur_n - new_n)
            total_today_s += float(crit * (cur_t - new_t))
            total_closed += (open_mask & ~tmask).bit_count()
        priority = total_gap_s * ds.gap_factor + 0.02 * total_next_s
        return priority, total_today_s, total_closed

    def solve_bundle(
        ds: _DepState,
        seed_extra: dict[PkgKey, VerKey],
        open_shared: set[SlotKey],
        max_extra_slots: int,
        *,
        prefer_newest: bool = True,
        node_limit: int | None = None,
        slot_limited_out: list[bool] | None = None,
    ) -> dict[PkgKey, VerKey] | None:
        """Find a Rule 3-valid upgrade set extending `ds.chosen` and containing `seed_extra`
        using at most `max_extra_slots` additional slots. Exact when `node_limit is None`."""
        chosen = ds.chosen
        for pk in seed_extra:
            if pk in chosen:
                return None
        base_cost, _ = _extra_slot_cost(ds.dep_id, seed_extra, open_shared)
        if base_cost > max_extra_slots:
            if slot_limited_out is not None:
                slot_limited_out[0] = True
            return None

        running = ds.running_vkeys
        seen: set[frozenset[tuple[PkgKey, VerKey]]] = set()
        nodes = 0
        slot_hit = False

        def valid_repair_targets(
            pk: PkgKey,
            crng: CompiledSingleRange | None,
            combined: dict[PkgKey, VerKey],
            cur_new_shared: set[SlotKey],
            cur_plain: int,
            out: list[tuple[int, int, PkgKey, VerKey]],
        ) -> None:
            nonlocal slot_hit
            if pk not in running or pk in combined:
                return
            cands = ds.targets(pk)
            if not cands:
                return
            is_plain = pk[0] == "plain"
            used = len(cur_new_shared) + cur_plain
            if is_plain and used >= max_extra_slots:
                slot_hit = True
                return
            eco, pname = pk
            pm_pk = requires_by_release.get(pk)
            c_i, c_f = crng if crng is not None else (None, None)
            for idx, vk in enumerate(cands):
                if c_i is not None and vk < c_i:
                    continue
                if c_f is not None and vk >= c_f:
                    continue
                if is_plain:
                    inc = 1
                else:
                    sk = (eco, pname, vk)
                    inc = 0 if (sk in open_shared or sk in cur_new_shared) else 1
                if used + inc > max_extra_slots:
                    slot_hit = True
                    continue
                if pm_pk is not None:
                    reqs_vk = pm_pk.get(vk)
                    if reqs_vk:
                        compat = True
                        for dep_pk, (d_i, d_f) in reqs_vk:
                            d_vk = combined.get(dep_pk)
                            if d_vk is not None and (
                                (d_i is not None and d_vk < d_i)
                                or (d_f is not None and d_vk >= d_f)
                            ):
                                compat = False
                                break
                        if not compat:
                            continue
                out.append((inc, -idx if prefer_newest else idx, pk, vk))

        def search(
            extra: dict[PkgKey, VerKey],
            cur_new_shared: set[SlotKey],
            cur_plain: int,
        ) -> dict[PkgKey, VerKey] | None:
            nonlocal nodes
            if node_limit is not None:
                if nodes >= node_limit:
                    return None
                nodes += 1
            if len(extra) > 1:
                state_key = frozenset(extra.items())
                if state_key in seen:
                    return None
                seen.add(state_key)

            combined = {**chosen, **extra} if chosen else extra
            broken = ds.broken_reqs(combined)
            if not broken:
                return extra

            # MRV: pick the broken requirement with the fewest valid repair options.
            best_options: list[tuple[int, int, PkgKey, VerKey]] | None = None
            for holder_pk, dep_pk, crng in broken:
                opts: list[tuple[int, int, PkgKey, VerKey]] = []
                valid_repair_targets(
                    dep_pk, crng, combined, cur_new_shared, cur_plain, opts
                )
                valid_repair_targets(
                    holder_pk, None, combined, cur_new_shared, cur_plain, opts
                )
                if not opts:
                    return None
                if best_options is None or len(opts) < len(best_options):
                    best_options = opts
                    if len(best_options) == 1:
                        break

            assert best_options is not None
            if len(best_options) > 1:
                best_options.sort()
            for _inc, _oi, r_pk, r_vk in best_options:
                nxt_extra = {**extra, r_pk: r_vk}
                if r_pk[0] == "plain":
                    found = search(nxt_extra, cur_new_shared, cur_plain + 1)
                else:
                    sk = (r_pk[0], r_pk[1], r_vk)
                    if sk in open_shared or sk in cur_new_shared:
                        found = search(nxt_extra, cur_new_shared, cur_plain)
                    else:
                        found = search(nxt_extra, cur_new_shared | {sk}, cur_plain)
                if found is not None:
                    return found
            return None

        init_new_shared: set[SlotKey] = set()
        init_plain = 0
        for pk, vk in seed_extra.items():
            if pk[0] == "plain":
                init_plain += 1
            else:
                sk = (pk[0], pk[1], vk)
                if sk not in open_shared:
                    init_new_shared.add(sk)
        result = search(seed_extra, init_new_shared, init_plain)
        if result is None and slot_limited_out is not None and slot_hit:
            slot_limited_out[0] = True
        return result

    # --- Build per-deployment state for eligible deployments ---
    dep_states: dict[str, _DepState] = {}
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
        running_vkeys: dict[PkgKey, VerKey] = {
            pk: parse_version(pk[0], ver) for pk, ver in running_pkgs.items()
        }
        holders_of: dict[PkgKey, list[tuple[PkgKey, CompiledSingleRange]]] = {}
        for holder_pk, holder_vk in running_vkeys.items():
            for dep_pk, crng in reqs_of(holder_pk, holder_vk):
                if dep_pk in running_vkeys:
                    holders_of.setdefault(dep_pk, []).append((holder_pk, crng))

        open_by_pkg: dict[PkgKey, dict[str, dict[str, Any]]] = {}
        for aid, exp in dep_exps.items():
            open_by_pkg.setdefault((exp["ecosystem"], exp["package"]), {})[aid] = exp

        wkey = tuple(windows)
        gap = dep_gap_cache.get(wkey)
        if gap is None:
            gap = _window_gap(windows, day)
            dep_gap_cache[wkey] = gap

        dep_states[dep_id] = _DepState(
            dep_id=dep_id,
            crit=dep["criticality"],
            gap=gap,
            running_vkeys=running_vkeys,
            holders_of=holders_of,
            open_by_pkg=open_by_pkg,
            raw_targets_fn=raw_targets,
            reqs_by_rel=requires_by_release,
        )

    if not dep_states:
        return []

    # --- Phase 1: Discover candidate direct upgrades & multi-package bundles ---
    # Store all positive candidate actions so Phase 2 can dynamically recompute
    # marginal slot cost as slots open.
    actions: list[_BundleAction] = []
    seen_dep_bundles: set[tuple[str, frozenset[tuple[PkgKey, VerKey]]]] = set()
    p1_bundle_cache: dict[
        tuple[PkgKey, VerKey, int, int, frozenset[tuple[PkgKey, VerKey | None]]],
        dict[PkgKey, VerKey] | None,
    ] = {}
    out_deps_cache: dict[tuple[PkgKey, VerKey], frozenset[PkgKey]] = {}
    _empty_frozenset: frozenset[PkgKey] = frozenset()

    def all_out_deps(pk: PkgKey, rv: VerKey) -> frozenset[PkgKey]:
        ok = (pk, rv)
        cached = out_deps_cache.get(ok)
        if cached is not None:
            return cached
        pm = requires_by_release.get(pk)
        if not pm:
            out_deps_cache[ok] = _empty_frozenset
            return _empty_frozenset
        deps_set: set[PkgKey] = set()
        r_reqs = pm.get(rv)
        if r_reqs:
            for dpk, _cr in r_reqs:
                deps_set.add(dpk)
        for tv in raw_targets(pk, rv):
            t_reqs = pm.get(tv)
            if t_reqs:
                for dpk, _cr in t_reqs:
                    deps_set.add(dpk)
        res = frozenset(deps_set) if deps_set else _empty_frozenset
        out_deps_cache[ok] = res
        return res

    def dead_holder_blocks(ds: _DepState, pk: PkgKey, vk: VerKey) -> bool:
        hlist = ds.holders_of.get(pk)
        if not hlist:
            return False
        for holder_pk, (i_k, f_k) in hlist:
            if (i_k is not None and vk < i_k) or (f_k is not None and vk >= f_k):
                if not ds.targets(holder_pk):
                    return True
        return False

    def solve_p1_cached(
        ds: _DepState, pk: PkgKey, vk: VerKey, max_k: int, node_lim: int
    ) -> dict[PkgKey, VerKey] | None:
        if dead_holder_blocks(ds, pk, vk):
            return None
        running = ds.running_vkeys
        holders_of = ds.holders_of
        visited: set[PkgKey] = {pk}
        stack: list[PkgKey] = [pk]
        comp_items: list[tuple[PkgKey, VerKey | None]] = []
        too_big = False
        while stack:
            u = stack.pop()
            uv = running.get(u)
            if uv is None:
                comp_items.append((u, None))
                continue
            comp_items.append((u, uv))
            if len(visited) > 16:
                too_big = True
                break
            hlist = holders_of.get(u)
            if hlist:
                for h_pk, _cr in hlist:
                    if h_pk not in visited:
                        visited.add(h_pk)
                        stack.append(h_pk)
            for d_pk in all_out_deps(u, uv):
                if d_pk not in visited:
                    visited.add(d_pk)
                    stack.append(d_pk)
        if too_big:
            return solve_bundle(
                ds, {pk: vk}, set(), max_k, prefer_newest=True, node_limit=node_lim
            )
        ck = (pk, vk, max_k, node_lim, frozenset(comp_items))
        if ck in p1_bundle_cache:
            return p1_bundle_cache[ck]
        sol = solve_bundle(
            ds, {pk: vk}, set(), max_k, prefer_newest=True, node_limit=node_lim
        )
        p1_bundle_cache[ck] = sol
        return sol

    def register_action(ds: _DepState, bundle: dict[PkgKey, VerKey]) -> None:
        bkey = (ds.dep_id, frozenset(bundle.items()))
        if bkey in seen_dep_bundles:
            return
        seen_dep_bundles.add(bkey)
        pri, ts, cc = bundle_gain(ds, bundle)
        if pri <= _EPS and ts <= 0.0:
            return
        sig_set: set[SlotKey] = set()
        plain_cnt = 0
        for pk, vk in bundle.items():
            if pk[0] == "plain":
                plain_cnt += 1
            else:
                sig_set.add((pk[0], pk[1], vk))
        if len(sig_set) + plain_cnt > slots:
            return
        actions.append(
            _BundleAction(
                dep_id=ds.dep_id,
                bundle=bundle,
                sig=frozenset(sig_set),
                plain_count=plain_cnt,
                priority=pri,
                today_saving=ts,
                closed_count=cc,
            )
        )

    for dep_id, ds in dep_states.items():
        for pk in sorted(ds.open_by_pkg.keys()):
            if pk not in ds.running_vkeys:
                continue
            cands = ds.targets(pk)
            if not cands:
                continue
            open_mask, *_ = get_cur_pkg_cost(ds, pk)
            if open_mask == 0:
                continue
            _, rmap = get_pkg_rels(pk)

            # Group closing targets by coverage mask, ordered newest first.
            closing_by_mask: dict[int, list[VerKey]] = {}
            for vk in reversed(cands):
                tmask = rmap.get(vk, 0)
                if (open_mask & ~tmask) == 0:
                    continue
                closing_by_mask.setdefault(tmask, []).append(vk)

            for tmask, vlist in closing_by_mask.items():
                # 1. Record direct (1-upgrade) valid versions (newest first).
                found_direct = False
                for vk in vlist:
                    single = {pk: vk}
                    if not ds.has_broken_reqs(single):
                        register_action(ds, single)
                        found_direct = True
                        break

                # 2. Bundle upgrade when no direct version exists, or newest is blocked.
                if not found_direct:
                    probe = vlist if len(vlist) <= 6 else (vlist[:3] + vlist[-3:])
                    tried = 0
                    found_any_bundle = False
                    for vk in probe:
                        tried += 1
                        if found_any_bundle and tried > 3:
                            break
                        sol = solve_p1_cached(ds, pk, vk, min(slots, 5), 150)
                        if sol is not None:
                            register_action(ds, sol)
                            found_any_bundle = True
                            if pk[0] == "plain" or len(sol) == 1:
                                break
                elif pk[0] != "plain":
                    newest_vk = vlist[0]
                    if ds.has_broken_reqs({pk: newest_vk}):
                        sol = solve_p1_cached(ds, pk, newest_vk, min(slots, 4), 60)
                        if sol is not None:
                            register_action(ds, sol)

    # --- Phase 2: Bundle-aware marginal-gain-per-slot greedy selection ---
    open_shared: set[SlotKey] = set()
    plain_used = 0
    sig_tie_cache: dict[frozenset[SlotKey], str] = {}

    def action_valid(act: _BundleAction) -> bool:
        ds = dep_states[act.dep_id]
        ver = ds.chosen_ver
        if act.valid_at_ver == ver:
            return act.valid_cached
        ok = ds.rule3_ok_with(act.bundle)
        act.valid_at_ver = ver
        act.valid_cached = ok
        return ok

    def apply_action(act: _BundleAction) -> None:
        nonlocal plain_used
        ds = dep_states[act.dep_id]
        for pk, vk in act.bundle.items():
            ds.chosen[pk] = vk
            if pk[0] == "plain":
                plain_used += 1
            else:
                open_shared.add((pk[0], pk[1], vk))
        ds.chosen_ver += 1

    active_actions = list(actions)
    while active_actions:
        rem_slots = slots - (len(open_shared) + plain_used)

        # Filter to still-valid actions fitting in remaining slots, and also
        # opportunistically absorb any 0-slot positive action immediately.
        best_free: _BundleAction | None = None
        best_free_rank: tuple[float, float, int, str] | None = None
        still: list[_BundleAction] = []

        # Track groups by unopened slot signature (shared non-plain slots only, plus single plain).
        sig_groups: dict[frozenset[SlotKey], dict[str, _BundleAction]] = {}
        plain_best: list[tuple[tuple[float, float, int, str], _BundleAction]] = []

        for act in active_actions:
            ds = dep_states[act.dep_id]
            # Fast overlap check before Rule 3 check.
            chosen = ds.chosen
            if chosen:
                overlap = False
                for pk in act.bundle:
                    if pk in chosen:
                        overlap = True
                        break
                if overlap:
                    continue
            new_sig = act.sig - open_shared
            cost = len(new_sig) + act.plain_count
            if cost > rem_slots:
                continue
            still.append(act)
            if cost == 0:
                if not action_valid(act):
                    continue
                rank = (act.priority, act.today_saving, act.closed_count, act.dep_id)
                if best_free_rank is None or rank > best_free_rank:
                    best_free_rank = rank
                    best_free = act
            elif act.plain_count > 0 and len(new_sig) == 0:
                ratio = act.priority / cost
                rank = (ratio, act.today_saving, act.closed_count, act.dep_id)
                plain_best.append((rank, act))
            elif act.plain_count == 0:
                grp = sig_groups.get(new_sig)
                if grp is None:
                    sig_groups[new_sig] = {act.dep_id: act}
                else:
                    prev = grp.get(act.dep_id)
                    if prev is None or (act.priority, act.today_saving, act.closed_count) > (
                        prev.priority,
                        prev.today_saving,
                        prev.closed_count,
                    ):
                        grp[act.dep_id] = act
            else:
                ratio = act.priority / cost
                rank = (ratio, act.today_saving, act.closed_count, act.dep_id)
                plain_best.append((rank, act))

        active_actions = still

        # Apply best 0-slot positive freebie first!
        if best_free is not None:
            apply_action(best_free)
            continue

        if rem_slots <= 0:
            break

        best_choice_kind: str | None = None
        best_choice_score: tuple[float, float, int, str] | None = None
        best_sig: frozenset[SlotKey] | None = None
        best_plain_act: _BundleAction | None = None

        single_slot_groups: dict[SlotKey, dict[str, _BundleAction]] = {}
        for sig, grp in sig_groups.items():
            if len(sig) == 1:
                single_slot_groups[next(iter(sig))] = grp

        for sig, grp in sig_groups.items():
            cost = len(sig)
            if cost > rem_slots:
                continue
            merged = grp
            if cost > 1:
                merged = dict(grp)
                for sk in sig:
                    sgrp = single_slot_groups.get(sk)
                    if not sgrp:
                        continue
                    for did, sact in sgrp.items():
                        prev = merged.get(did)
                        if prev is None or (sact.priority, sact.today_saving, sact.closed_count) > (
                            prev.priority,
                            prev.today_saving,
                            prev.closed_count,
                        ):
                            merged[did] = sact

            tot_pri = 0.0
            tot_ts = 0.0
            tot_cc = 0
            for act in merged.values():
                if not action_valid(act):
                    continue
                tot_pri += act.priority
                tot_ts += act.today_saving
                tot_cc += act.closed_count
            if tot_pri <= _EPS:
                continue
            inv = 1.0 / cost
            ratio_pri = tot_pri * inv
            ratio_ts = tot_ts * inv
            if best_choice_score is not None and ratio_pri < best_choice_score[0] - 1e-12:
                continue
            tie = sig_tie_cache.get(sig)
            if tie is None:
                tie = str(sorted(str(s) for s in sig))
                sig_tie_cache[sig] = tie
            score = (ratio_pri, ratio_ts, tot_cc, tie)
            if best_choice_score is None or score > best_choice_score:
                best_choice_score = score
                best_choice_kind = "sig"
                best_sig = sig

        for pscore, pact in plain_best:
            if not action_valid(pact):
                continue
            if best_choice_score is None or pscore > best_choice_score:
                best_choice_score = pscore
                best_choice_kind = "plain"
                best_plain_act = pact

        if best_choice_kind is None:
            break

        if best_choice_kind == "plain":
            assert best_plain_act is not None
            apply_action(best_plain_act)
        else:
            assert best_sig is not None
            # Apply every valid action from the winning signature (largest gain first per dep).
            grp = dict(sig_groups[best_sig])
            if len(best_sig) > 1:
                for sk in best_sig:
                    sgrp = single_slot_groups.get(sk)
                    if not sgrp:
                        continue
                    for did, sact in sgrp.items():
                        prev = grp.get(did)
                        if prev is None or (sact.priority, sact.today_saving, sact.closed_count) > (
                            prev.priority,
                            prev.today_saving,
                            prev.closed_count,
                        ):
                            grp[did] = sact
            applied_any = False
            for did in sorted(grp.keys()):
                act = grp[did]
                if action_valid(act):
                    apply_action(act)
                    applied_any = True
            if not applied_any:
                # Defensive: avoid infinite loop if group had stale actions.
                active_actions = [a for a in active_actions if (a.sig - open_shared) != best_sig]

    # --- Phase 3: Exact Rule 4 saturation (never add negative 0-slot upgrades once full) ---
    used_slots = len(open_shared) + plain_used
    dead_sat: set[tuple[str, PkgKey, VerKey, int]] = set()
    while used_slots < slots:
        rem_slots = slots - used_slots
        best_sat_rank: tuple[int, int, float, float, int, str, str] | None = None
        best_sat: tuple[_DepState, dict[PkgKey, VerKey]] | None = None
        for dep_id in sorted(dep_states.keys()):
            ds = dep_states[dep_id]
            cver = ds.chosen_ver
            for pk in sorted(ds.open_by_pkg.keys()):
                if pk in ds.chosen or pk not in ds.running_vkeys:
                    continue
                cands = ds.targets(pk)
                if not cands:
                    continue
                open_mask, *_ = get_cur_pkg_cost(ds, pk)
                if open_mask == 0:
                    continue
                _, rmap = get_pkg_rels(pk)
                closing = [
                    vk
                    for vk in reversed(cands)
                    if (open_mask & ~rmap.get(vk, 0)) != 0
                    and (dep_id, pk, vk, cver) not in dead_sat
                ]
                if not closing:
                    continue

                # Iterative deepening on extra slot cost: 0, 1, 2, 3, then rem_slots.
                limits: list[int] = []
                for lim in (0, 1, 2, 3, rem_slots):
                    if lim <= rem_slots and lim not in limits:
                        limits.append(lim)

                found_for_dp: dict[PkgKey, VerKey] | None = None
                dead_this_vk: set[VerKey] = set()
                for lim in limits:
                    slot_flag = [False]
                    for vk in closing:
                        if vk in dead_this_vk:
                            continue
                        slot_flag[0] = False
                        sol = solve_bundle(
                            ds,
                            {pk: vk},
                            open_shared,
                            lim,
                            prefer_newest=True,
                            node_limit=None,
                            slot_limited_out=slot_flag,
                        )
                        if sol is not None:
                            found_for_dp = sol
                            break
                        if not slot_flag[0]:
                            # Unsatisfiable purely due to Rule 3 -> dead regardless of slots.
                            dead_this_vk.add(vk)
                            dead_sat.add((dep_id, pk, vk, cver))
                    if found_for_dp is not None:
                        break

                if found_for_dp is None:
                    continue

                extra_cost, _ = _extra_slot_cost(dep_id, found_for_dp, open_shared)
                pri, ts, cc = bundle_gain(ds, found_for_dp)
                is_pos = 1 if pri > _EPS else 0
                srank = (
                    is_pos,
                    -extra_cost,
                    pri,
                    ts,
                    cc,
                    dep_id,
                    pk[1],
                )
                if best_sat_rank is None or srank > best_sat_rank:
                    best_sat_rank = srank
                    best_sat = (ds, found_for_dp)
                    if is_pos == 1 and extra_cost == 0:
                        break
            if best_sat_rank is not None and best_sat_rank[0] == 1 and best_sat_rank[1] == 0:
                break

        if best_sat is None:
            break

        sat_ds, sat_bundle = best_sat
        for pk, vk in sat_bundle.items():
            sat_ds.chosen[pk] = vk
            if pk[0] == "plain":
                plain_used += 1
            else:
                open_shared.add((pk[0], pk[1], vk))
        sat_ds.chosen_ver += 1
        used_slots = len(open_shared) + plain_used

    # --- Final pass: absorb any remaining strictly positive 0-slot direct upgrades ---
    # (Safe at full capacity: adds 0 slots and only strictly improves expected loss.)
    if used_slots == slots:
        changed = True
        while changed:
            changed = False
            for dep_id in sorted(dep_states.keys()):
                ds = dep_states[dep_id]
                for pk in sorted(ds.open_by_pkg.keys()):
                    if pk in ds.chosen or pk[0] == "plain" or pk not in ds.running_vkeys:
                        continue
                    eco, pname = pk
                    for vk in reversed(ds.targets(pk)):
                        if (eco, pname, vk) not in open_shared:
                            continue
                        single = {pk: vk}
                        if not ds.rule3_ok_with(single):
                            continue
                        pri, ts, cc = bundle_gain(ds, single)
                        if cc > 0 and pri > _EPS:
                            ds.chosen[pk] = vk
                            changed = True
                            break

    # Emit upgrades in deterministic order using exact originally released spellings.
    upgrades: list[dict[str, str]] = []
    for dep_id in sorted(dep_states.keys()):
        ds = dep_states[dep_id]
        for (eco, pkg), vk in sorted(ds.chosen.items()):
            vstr = releases_by_package[(eco, pkg)][vk]
            upgrades.append(
                {
                    "deployment_id": dep_id,
                    "ecosystem": eco,
                    "package": pkg,
                    "version": vstr,
                }
            )
    return upgrades
