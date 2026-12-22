"""Stage 4 patch planning policy with revisions, accepted risk, requirements (Rule 3), bundles (Rule 4), slot sharing, yanks, and freezes.

Strictly satisfies spec §1 Rules 3 & 4 with Stage 2 slot counting, Stage 3 requirements,
and Stage 4 accepted risk and advisory revisions/withdrawals:
- Excludes deployments not in their maintenance window on `day` or frozen on `day`.
- Excludes yanked releases and chooses only released non-yanked versions strictly
  newer than the running version in the package's ecosystem order.
- Emits target version text as it was originally released.
- Shares 1 slot across all deployments upgrading the same non-`plain` package
  (`wren`, `heron`, `crane`) to the same version key; each `plain` upgrade
  takes 1 slot of its own.
- Excludes withdrawn advisories from matching and cost calculations.
- Excludes open exposures accepted on `day` (`from <= day <= until`) from Rule 4
  and gives them 0 weight on days `<= accepted_until`.
- Uses each advisory's current severity on `day` for Rule 5 (`fix_by`).
- Rule 3 (Stage 3): After a deployment's upgrades in a plan are carried out
  together, every requirement of an upgraded package holds, and every
  requirement on an upgraded package holds. Pre-existing broken requirements
  between two untouched packages are allowed.
- Rule 4 (Stage 3/4): A plan's upgrades take fewer than `slots` slots only when
  no set of upgrades of one deployment that Rule 3 allows to be added to the
  plan together would close an unaccepted open exposure.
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
FlatReq = tuple[PkgKey, VerKey | None, VerKey | None]
# (idx, vk, reqs_flat, reqs_fs, bucket, dead_holder)
TargetInfo = tuple[int, VerKey, tuple[FlatReq, ...], frozenset[FlatReq], int, bool]
# Shared slot key: (ecosystem, package, ver_key) for non-plain;
# ("plain", package, deployment_id, ver_key) for plain.
SlotKey = tuple[Any, ...]

_EMPTY_FLAT_REQS: tuple[FlatReq, ...] = ()
_EMPTY_FS: frozenset[FlatReq] = frozenset()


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
    accepted_until: int | None = None,
) -> float:
    if severity == 0:
        return 0.0
    total = 0.0
    for off in range(gap):
        d = today + off
        if accepted_until is not None and d <= accepted_until:
            continue
        due_mult = OVERDUE_FACTOR if d > fix_by else 1.0
        total += mults[off] * due_mult
    return severity * total


def _unit_cost_on_day(
    severity: int,
    mults: tuple[float, ...],
    fix_by: int,
    today: int,
    offset: int,
    accepted_until: int | None = None,
) -> float:
    if severity == 0:
        return 0.0
    d = today + offset
    if accepted_until is not None and d <= accepted_until:
        return 0.0
    due_mult = OVERDUE_FACTOR if d > fix_by else 1.0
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
        "_target_info_cache",
        "_eq_targets_cache",
        "_eq_targets_asc_cache",
        "chosen",
        "chosen_ver",
        "_reqs_by_rel",
        "_reqs_flat_fn",
        "_bucket_fn",
    )

    def __init__(
        self,
        dep_id: str,
        crit: int,
        gap: int,
        running_vkeys: dict[PkgKey, VerKey],
        holders_of: dict[PkgKey, list[FlatReq]],
        open_by_pkg: dict[PkgKey, dict[str, dict[str, Any]]],
        raw_targets_fn: Any,
        reqs_by_rel: dict[PkgKey, dict[VerKey, list[ReqTuple]]],
        reqs_flat_fn: Any,
        bucket_fn: Any,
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
        self._target_info_cache: dict[PkgKey, list[TargetInfo]] = {}
        self._eq_targets_cache: dict[PkgKey, list[TargetInfo]] = {}
        self._eq_targets_asc_cache: dict[PkgKey, list[TargetInfo]] = {}
        self.chosen: dict[PkgKey, VerKey] = {}
        self.chosen_ver = 0
        self._reqs_by_rel = reqs_by_rel
        self._reqs_flat_fn = reqs_flat_fn
        self._bucket_fn = bucket_fn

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

    def target_infos(self, pk: PkgKey) -> list[TargetInfo]:
        """Cached per-target metadata ordered oldest->newest."""
        cached = self._target_info_cache.get(pk)
        if cached is not None:
            return cached
        cands = self.targets(pk)
        if not cands:
            self._target_info_cache[pk] = []
            return []
        hlist = self.holders_of.get(pk)
        dead_holders: list[tuple[VerKey | None, VerKey | None]] | None = None
        if hlist:
            dh: list[tuple[VerKey | None, VerKey | None]] = []
            for h_pk, i_k, f_k in hlist:
                if not self.targets(h_pk):
                    dh.append((i_k, f_k))
            if dh:
                dead_holders = dh
        reqs_flat_fn = self._reqs_flat_fn
        bucket_fn = self._bucket_fn
        infos: list[TargetInfo] = []
        for idx, vk in enumerate(cands):
            rf, rfs = reqs_flat_fn(pk, vk)
            bkt = bucket_fn(pk, vk)
            dead = False
            if dead_holders is not None:
                for i_k, f_k in dead_holders:
                    if (i_k is not None and vk < i_k) or (f_k is not None and vk >= f_k):
                        dead = True
                        break
            infos.append((idx, vk, rf, rfs, bkt, dead))
        self._target_info_cache[pk] = infos
        return infos

    def eq_targets(self, pk: PkgKey, prefer_newest: bool = True) -> list[TargetInfo]:
        """Dead-holder-pruned targets collapsed by exact (bucket, outgoing_reqs) equivalence.
        Safe when `open_shared` is empty (every version has identical slot cost)."""
        cache = self._eq_targets_cache if prefer_newest else self._eq_targets_asc_cache
        cached = cache.get(pk)
        if cached is not None:
            return cached
        infos = self.target_infos(pk)
        if not infos:
            cache[pk] = []
            return []
        seen_cls: set[tuple[int, frozenset[FlatReq]]] = set()
        out: list[TargetInfo] = []
        it = reversed(infos) if prefer_newest else iter(infos)
        for info in it:
            if info[5]:  # dead_holder
                continue
            cls = (info[4], info[3])
            if cls in seen_cls:
                continue
            seen_cls.add(cls)
            out.append(info)
        cache[pk] = out
        return out

    def has_broken_reqs(self, combined: dict[PkgKey, VerKey]) -> bool:
        """Fast boolean check: True iff any requirement of or on `combined` fails."""
        running = self.running_vkeys
        reqs_flat_fn = self._reqs_flat_fn
        for holder_pk, holder_vk in combined.items():
            rf = reqs_flat_fn(holder_pk, holder_vk)[0]
            if not rf:
                continue
            for dep_pk, intro_k, fixed_k in rf:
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
            for holder_pk, intro_k, fixed_k in hlist:
                if holder_pk in combined:
                    continue
                if intro_k is not None and dep_vk < intro_k:
                    return True
                if fixed_k is not None and dep_vk >= fixed_k:
                    return True
        return False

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
        "dep_state",
        "bundle",
        "sig",
        "rem_sig",
        "rem_sig_ver",
        "is_plain_only",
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
        dep_state: _DepState,
        bundle: dict[PkgKey, VerKey],
        sig: frozenset[SlotKey],
        plain_count: int,
        priority: float,
        today_saving: float,
        closed_count: int,
    ):
        self.dep_id = dep_id
        self.dep_state = dep_state
        self.bundle = bundle
        self.sig = sig
        self.rem_sig = sig
        self.rem_sig_ver = 0
        self.is_plain_only = not sig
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
    accepted_until_by_pair: dict[tuple[str, str], int] | None = None,
) -> list[dict[str, str]]:
    """Compute Stage 4 plan upgrades for `day` within `slots` slots."""
    if slots <= 0:
        return []
    acc_map = accepted_until_by_pair or {}

    dow = day % 7

    # Sorted non-yanked release lists & version->mask info per package.
    pkg_sorted_rels: dict[PkgKey, list[tuple[VerKey, str, int]]] = {}
    pkg_sorted_vkeys: dict[PkgKey, list[VerKey]] = {}
    pkg_rel_mask: dict[PkgKey, dict[VerKey, int]] = {}
    pkg_adv_info: dict[PkgKey, tuple[list[dict[str, Any]], list[tuple[float, ...]]]] = {}
    pkg_new_unit_cost: dict[PkgKey, dict[int, tuple[list[float], list[float], list[int]]]] = {}
    dep_gap_cache: dict[tuple[int, ...], int] = {}
    raw_targets_cache: dict[tuple[PkgKey, VerKey], list[VerKey]] = {}
    reqs_flat_cache: dict[tuple[PkgKey, VerKey], tuple[tuple[FlatReq, ...], frozenset[FlatReq]]] = {}
    bucket_cache: dict[tuple[PkgKey, VerKey], int] = {}

    # Precompute global sorted requirement boundary keys per target package.
    # Two versions of `pk` with the same bisect_right(bounds, vk) satisfy the exact
    # same subset of ALL requirements in `requires_by_release`.
    _bounds_sets: dict[PkgKey, set[VerKey]] = {}
    for _pm in requires_by_release.values():
        for _rlist in _pm.values():
            for _dpk, (_ik, _fk) in _rlist:
                if _ik is not None or _fk is not None:
                    _bs = _bounds_sets.get(_dpk)
                    if _bs is None:
                        _bs = set()
                        _bounds_sets[_dpk] = _bs
                    if _ik is not None:
                        _bs.add(_ik)
                    if _fk is not None:
                        _bs.add(_fk)
    req_bounds: dict[PkgKey, list[VerKey]] = {
        _pk: sorted(_bs) for _pk, _bs in _bounds_sets.items()
    }
    _empty_flat_pair = (_EMPTY_FLAT_REQS, _EMPTY_FS)
    _bisect_right = bisect.bisect_right

    def reqs_flat(pk: PkgKey, vk: VerKey) -> tuple[tuple[FlatReq, ...], frozenset[FlatReq]]:
        ck = (pk, vk)
        cached = reqs_flat_cache.get(ck)
        if cached is not None:
            return cached
        pm = requires_by_release.get(pk)
        if not pm:
            reqs_flat_cache[ck] = _empty_flat_pair
            return _empty_flat_pair
        rlist = pm.get(vk)
        if not rlist:
            reqs_flat_cache[ck] = _empty_flat_pair
            return _empty_flat_pair
        tup = tuple((dpk, ik, fk) for dpk, (ik, fk) in rlist)
        pair = (tup, frozenset(tup))
        reqs_flat_cache[ck] = pair
        return pair

    def ver_bucket(pk: PkgKey, vk: VerKey) -> int:
        ck = (pk, vk)
        cached = bucket_cache.get(ck)
        if cached is not None:
            return cached
        bounds = req_bounds.get(pk)
        b = _bisect_right(bounds, vk) if bounds else 0
        bucket_cache[ck] = b
        return b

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
        # Exclude withdrawn advisories so upgrades never treat them as active exposures.
        adv_list = [
            advisories[aid]
            for aid in adv_ids
            if advisories[aid].get("withdrawn_day") is None
        ]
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

    # Fast set of non-yanked released version keys per package (for cross-dep warm starts).
    pkg_nonyanked_set: dict[PkgKey, set[VerKey]] = {}
    global_p1_sols: dict[tuple[PkgKey, VerKey], list[dict[PkgKey, VerKey]]] = {}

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
        nyset: set[VerKey] = set()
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
                nyset.add(vkey)
        pkg_sorted_rels[pk] = entries
        pkg_sorted_vkeys[pk] = [e[0] for e in entries]
        pkg_rel_mask[pk] = rmap
        pkg_nonyanked_set[pk] = nyset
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
        dep_all_exps = exposures_by_deployment.get(ds.dep_id)
        open_map = ds.open_by_pkg.get(pk)
        if not open_map and not dep_all_exps:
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
        dep_id = ds.dep_id
        for idx, adv in enumerate(adv_list):
            aid = adv["advisory_id"]
            exp = open_map.get(aid) if open_map else None
            if exp is None:
                # If this exposure is open but accepted on `day`, keep its accepted
                # weight (0 on days <= acc_until) if the target still matches it.
                if dep_all_exps is not None:
                    acc_exp = dep_all_exps.get(aid)
                    if acc_exp is not None:
                        acc_until = acc_map.get((dep_id, aid))
                        if acc_until is not None:
                            sev = adv["severity"]
                            due = compute_fix_by(acc_exp["opened_day"], sev)
                            m = mults[idx]
                            gc_acc = _unit_cost_over_gap(sev, m, due, day, gap, acc_until)
                            nc_acc = _unit_cost_on_day(sev, m, due, day, gap, acc_until)
                            og[idx] = gc_acc
                            on[idx] = nc_acc
                            ot[idx] = 0
                            cur_g += gc_acc
                            cur_n += nc_acc
                continue
            open_mask |= 1 << idx
            sev = adv["severity"]
            due = compute_fix_by(exp["opened_day"], sev)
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

    dep_pkg_mask_gain: dict[tuple[str, PkgKey, int], tuple[float, float, float, int]] = {}

    def bundle_gain(ds: _DepState, bundle: dict[PkgKey, VerKey]) -> tuple[float, float, int]:
        """Return (priority, today_saving, closed_count) across all packages in `bundle`."""
        total_gap_s = 0.0
        total_next_s = 0.0
        total_today_s = 0.0
        total_closed = 0
        crit = ds.crit
        dep_id = ds.dep_id
        for pk, vk in bundle.items():
            _, rmap = get_pkg_rels(pk)
            tmask = rmap.get(vk, 0)
            mgk = (dep_id, pk, tmask)
            cached_mg = dep_pkg_mask_gain.get(mgk)
            if cached_mg is not None:
                gs, ns, ts, cc = cached_mg
                total_gap_s += gs
                total_next_s += ns
                total_today_s += ts
                total_closed += cc
                continue
            open_mask, cur_g, cur_n, cur_t, og, on, ot = get_cur_pkg_cost(ds, pk)
            if open_mask == 0 and tmask == 0:
                dep_pkg_mask_gain[mgk] = (0.0, 0.0, 0.0, 0)
                continue
            base_g, base_n, base_t = get_new_unit_costs(pk, ds.gap)
            new_g = 0.0
            new_n = 0.0
            new_t = 0
            tm = tmask
            while tm:
                lsb = tm & -tm
                i = lsb.bit_length() - 1
                if i in og:
                    new_g += og[i]
                    new_n += on[i]
                    new_t += ot[i]
                else:
                    new_g += base_g[i]
                    new_n += base_n[i]
                    new_t += base_t[i]
                tm ^= lsb
            gs = crit * (cur_g - new_g)
            ns = crit * (cur_n - new_n)
            ts = float(crit * (cur_t - new_t))
            cc = (open_mask & ~tmask).bit_count()
            dep_pkg_mask_gain[mgk] = (gs, ns, ts, cc)
            total_gap_s += gs
            total_next_s += ns
            total_today_s += ts
            total_closed += cc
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
        holders_of = ds.holders_of
        tcache = ds._filtered_targets
        no_open_shared = not open_shared
        seen: set[frozenset[tuple[PkgKey, VerKey]]] = set()
        nodes = 0
        slot_hit = False

        # Mutable working state with push/pop undo to eliminate per-node dict copies.
        extra: dict[PkgKey, VerKey] = dict(seed_extra)
        combined: dict[PkgKey, VerKey] = {**chosen, **seed_extra} if chosen else dict(seed_extra)
        comb_reqs: dict[PkgKey, tuple[FlatReq, ...]] = {
            pk: reqs_flat(pk, vk)[0] for pk, vk in combined.items()
        }
        # Map dep_pk -> list of (holder_pk, intro_k, fixed_k) required by upgraded packages in `combined`.
        comb_incoming: dict[PkgKey, list[FlatReq]] = {}
        for h_pk, rf in comb_reqs.items():
            for d_pk, d_i, d_f in rf:
                lst = comb_incoming.get(d_pk)
                if lst is None:
                    comb_incoming[d_pk] = [(h_pk, d_i, d_f)]
                else:
                    lst.append((h_pk, d_i, d_f))

        init_new_shared: set[SlotKey] = set()
        init_plain = 0
        for pk, vk in seed_extra.items():
            if pk[0] == "plain":
                init_plain += 1
            else:
                sk = (pk[0], pk[1], vk)
                if sk not in open_shared:
                    init_new_shared.add(sk)

        def collect_repair_options(
            pk: PkgKey,
            c_i: VerKey | None,
            c_f: VerKey | None,
            used: int,
            cur_new_shared: set[SlotKey],
            out: list[tuple[int, int, PkgKey, VerKey, tuple[FlatReq, ...]]],
        ) -> None:
            nonlocal slot_hit
            if pk not in running or pk in combined:
                return
            is_plain = pk[0] == "plain"
            if is_plain and used >= max_extra_slots:
                # Only count as slot-limited if at least one Rule 3-viable target exists.
                if ds.eq_targets(pk, prefer_newest):
                    slot_hit = True
                return
            inc_reqs = comb_incoming.get(pk)
            if no_open_shared:
                infos = ds.eq_targets(pk, prefer_newest)
                eco, pname = pk
                for idx, vk, rf, _rfs, _bkt, _dead in infos:
                    if c_i is not None and vk < c_i:
                        continue
                    if c_f is not None and vk >= c_f:
                        continue
                    if used + 1 > max_extra_slots:
                        slot_hit = True
                        continue
                    if inc_reqs:
                        compat = True
                        for _h_pk, h_i, h_f in inc_reqs:
                            if (h_i is not None and vk < h_i) or (h_f is not None and vk >= h_f):
                                compat = False
                                break
                        if not compat:
                            continue
                    if rf:
                        compat = True
                        for dep_pk, d_i, d_f in rf:
                            d_vk = combined.get(dep_pk)
                            if d_vk is not None and (
                                (d_i is not None and d_vk < d_i)
                                or (d_f is not None and d_vk >= d_f)
                            ):
                                compat = False
                                break
                        if not compat:
                            continue
                    out.append((1, -idx if prefer_newest else idx, pk, vk, rf))
            else:
                infos = ds.target_infos(pk)
                if not infos:
                    return
                eco, pname = pk
                seen_cls: set[tuple[int, int, frozenset[FlatReq]]] = set()
                it = reversed(infos) if prefer_newest else iter(infos)
                for idx, vk, rf, rfs, bkt, dead in it:
                    if dead:
                        continue
                    if c_i is not None and vk < c_i:
                        continue
                    if c_f is not None and vk >= c_f:
                        continue
                    if is_plain:
                        inc = 1
                    else:
                        sk = (eco, pname, vk)
                        inc = 0 if (sk in open_shared or sk in cur_new_shared) else 1
                    cls = (inc, bkt, rfs)
                    if cls in seen_cls:
                        continue
                    if used + inc > max_extra_slots:
                        slot_hit = True
                        continue
                    if inc_reqs:
                        compat = True
                        for _h_pk, h_i, h_f in inc_reqs:
                            if (h_i is not None and vk < h_i) or (h_f is not None and vk >= h_f):
                                compat = False
                                break
                        if not compat:
                            seen_cls.add(cls)
                            continue
                    if rf:
                        compat = True
                        for dep_pk, d_i, d_f in rf:
                            d_vk = combined.get(dep_pk)
                            if d_vk is not None and (
                                (d_i is not None and d_vk < d_i)
                                or (d_f is not None and d_vk >= d_f)
                            ):
                                compat = False
                                break
                        if not compat:
                            seen_cls.add(cls)
                            continue
                    seen_cls.add(cls)
                    out.append((inc, -idx if prefer_newest else idx, pk, vk, rf))

        def search(
            cur_new_shared: set[SlotKey],
            cur_plain: int,
        ) -> dict[PkgKey, VerKey] | None:
            nonlocal nodes, slot_hit
            if node_limit is not None:
                if nodes >= node_limit:
                    return None
                nodes += 1
            if len(extra) > 1:
                state_key = frozenset(extra.items())
                if state_key in seen:
                    return None
                seen.add(state_key)

            # Inline broken-reqs scan with instant double-fixed / dead-holder / forced-slot UNSAT exits.
            broken: list[tuple[PkgKey, PkgKey, VerKey | None, VerKey | None]] | None = None
            forced_slots = 0
            forced_pkgs: set[PkgKey] | None = None
            forced_bounds: dict[PkgKey, list[Any]] | None = None
            used = len(cur_new_shared) + cur_plain
            rem = max_extra_slots - used

            for holder_pk, rf in comb_reqs.items():
                if not rf:
                    continue
                for dep_pk, intro_k, fixed_k in rf:
                    dep_vk = combined.get(dep_pk)
                    if dep_vk is not None:
                        if (intro_k is not None and dep_vk < intro_k) or (
                            fixed_k is not None and dep_vk >= fixed_k
                        ):
                            return None  # Both holder_pk and dep_pk are already fixed.
                        continue
                    dep_vk = running.get(dep_pk)
                    if dep_vk is None:
                        return None  # Missing target and holder_pk is already fixed.
                    if (intro_k is not None and dep_vk < intro_k) or (
                        fixed_k is not None and dep_vk >= fixed_k
                    ):
                        # holder_pk is fixed -> dep_pk is FORCED to be upgraded.
                        dtargs = tcache.get(dep_pk)
                        if dtargs is None:
                            dtargs = ds.targets(dep_pk)
                        if not dtargs:
                            return None
                        if forced_pkgs is None:
                            forced_pkgs = set()
                            forced_bounds = {}
                        if dep_pk not in forced_pkgs:
                            forced_pkgs.add(dep_pk)
                            if no_open_shared or dep_pk[0] == "plain":
                                forced_slots += 1
                                if forced_slots > rem:
                                    slot_hit = True
                                    return None
                            else:
                                # Sound lower bound: count 1 iff no target in open_shared satisfies [intro_k, fixed_k).
                                eco_d, pkg_d = dep_pk
                                has_free = False
                                for _tvk in dtargs:
                                    if (eco_d, pkg_d, _tvk) in open_shared:
                                        if (intro_k is None or _tvk >= intro_k) and (
                                            fixed_k is None or _tvk < fixed_k
                                        ):
                                            has_free = True
                                            break
                                if not has_free:
                                    forced_slots += 1
                                    if forced_slots > rem:
                                        slot_hit = True
                                        return None
                        # Check intersection conflict of required bounds on forced dep_pk.
                        assert forced_bounds is not None
                        fb = forced_bounds.get(dep_pk)
                        if fb is None:
                            forced_bounds[dep_pk] = [intro_k, fixed_k]
                        else:
                            if intro_k is not None and (fb[0] is None or intro_k > fb[0]):
                                fb[0] = intro_k
                            if fixed_k is not None and (fb[1] is None or fixed_k < fb[1]):
                                fb[1] = fixed_k
                            if fb[0] is not None and fb[1] is not None and fb[0] >= fb[1]:
                                return None
                        if broken is None:
                            broken = [(holder_pk, dep_pk, intro_k, fixed_k)]
                        else:
                            broken.append((holder_pk, dep_pk, intro_k, fixed_k))

            for dep_pk, dep_vk in combined.items():
                hlist = holders_of.get(dep_pk)
                if not hlist:
                    continue
                for holder_pk, intro_k, fixed_k in hlist:
                    if holder_pk in combined:
                        continue
                    if (intro_k is not None and dep_vk < intro_k) or (
                        fixed_k is not None and dep_vk >= fixed_k
                    ):
                        # dep_pk is fixed -> holder_pk is FORCED to be upgraded.
                        htargs = tcache.get(holder_pk)
                        if htargs is None:
                            htargs = ds.targets(holder_pk)
                        if not htargs:
                            return None  # dep_pk fixed, holder_pk cannot be upgraded.
                        if forced_pkgs is None:
                            forced_pkgs = set()
                            forced_bounds = {}
                        if holder_pk not in forced_pkgs:
                            forced_pkgs.add(holder_pk)
                            if no_open_shared or holder_pk[0] == "plain":
                                forced_slots += 1
                                if forced_slots > rem:
                                    slot_hit = True
                                    return None
                            else:
                                eco_h, pkg_h = holder_pk
                                has_free = False
                                for _tvk in htargs:
                                    if (eco_h, pkg_h, _tvk) in open_shared:
                                        has_free = True
                                        break
                                if not has_free:
                                    forced_slots += 1
                                    if forced_slots > rem:
                                        slot_hit = True
                                        return None
                        if broken is None:
                            broken = [(holder_pk, dep_pk, intro_k, fixed_k)]
                        else:
                            broken.append((holder_pk, dep_pk, intro_k, fixed_k))

            if broken is None:
                return dict(extra)

            # MRV: pick the broken requirement with the fewest valid repair options.
            best_options: list[tuple[int, int, PkgKey, VerKey, tuple[FlatReq, ...]]] | None = None
            for holder_pk, dep_pk, i_k, f_k in broken:
                if forced_bounds is not None:
                    fb = forced_bounds.get(dep_pk)
                    if fb is not None:
                        di_k, df_k = fb[0], fb[1]
                    else:
                        di_k, df_k = i_k, f_k
                else:
                    di_k, df_k = i_k, f_k
                opts: list[tuple[int, int, PkgKey, VerKey, tuple[FlatReq, ...]]] = []
                collect_repair_options(dep_pk, di_k, df_k, used, cur_new_shared, opts)
                collect_repair_options(holder_pk, None, None, used, cur_new_shared, opts)
                if not opts:
                    return None
                if best_options is None or len(opts) < len(best_options):
                    best_options = opts
                    if len(best_options) == 1:
                        break

            assert best_options is not None
            if len(best_options) > 1:
                best_options.sort()
            for _inc, _oi, r_pk, r_vk, r_rf in best_options:
                extra[r_pk] = r_vk
                combined[r_pk] = r_vk
                comb_reqs[r_pk] = r_rf
                if r_rf:
                    for d_pk, d_i, d_f in r_rf:
                        lst = comb_incoming.get(d_pk)
                        if lst is None:
                            comb_incoming[d_pk] = [(r_pk, d_i, d_f)]
                        else:
                            lst.append((r_pk, d_i, d_f))
                try:
                    if r_pk[0] == "plain":
                        found = search(cur_new_shared, cur_plain + 1)
                    else:
                        sk = (r_pk[0], r_pk[1], r_vk)
                        if sk in open_shared or sk in cur_new_shared:
                            found = search(cur_new_shared, cur_plain)
                        else:
                            cur_new_shared.add(sk)
                            try:
                                found = search(cur_new_shared, cur_plain)
                            finally:
                                cur_new_shared.remove(sk)
                    if found is not None:
                        return found
                finally:
                    if r_rf:
                        for d_pk, _d_i, _d_f in r_rf:
                            comb_incoming[d_pk].pop()
                    del comb_reqs[r_pk]
                    del combined[r_pk]
                    del extra[r_pk]
            return None

        result = search(init_new_shared, init_plain)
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
        holders_of: dict[PkgKey, list[FlatReq]] = {}
        for holder_pk, holder_vk in running_vkeys.items():
            for dep_pk, i_k, f_k in reqs_flat(holder_pk, holder_vk)[0]:
                if dep_pk in running_vkeys:
                    hlist = holders_of.get(dep_pk)
                    if hlist is None:
                        holders_of[dep_pk] = [(holder_pk, i_k, f_k)]
                    else:
                        hlist.append((holder_pk, i_k, f_k))

        open_by_pkg: dict[PkgKey, dict[str, dict[str, Any]]] = {}
        for aid, exp in dep_exps.items():
            # Stage 4: Rule 4 does not count exposures accepted on the plan's day.
            if (dep_id, aid) in acc_map:
                continue
            if advisories[aid].get("withdrawn_day") is not None:
                continue
            open_by_pkg.setdefault((exp["ecosystem"], exp["package"]), {})[aid] = exp
        if not open_by_pkg:
            continue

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
            reqs_flat_fn=reqs_flat,
            bucket_fn=ver_bucket,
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
        for holder_pk, i_k, f_k in hlist:
            if (i_k is not None and vk < i_k) or (f_k is not None and vk >= f_k):
                if not ds.targets(holder_pk):
                    return True
        return False

    dep_comp_cache: dict[tuple[str, PkgKey], tuple[bool, Any]] = {}

    def solve_p1_cached(
        ds: _DepState, pk: PkgKey, vk: VerKey, max_k: int, node_lim: int
    ) -> dict[PkgKey, VerKey] | None:
        if dead_holder_blocks(ds, pk, vk):
            return None
        dck = (ds.dep_id, pk)
        cached_comp = dep_comp_cache.get(dck)
        if cached_comp is None:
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
                    for h_pk, _ik, _fk in hlist:
                        if h_pk not in visited:
                            visited.add(h_pk)
                            stack.append(h_pk)
                for d_pk in all_out_deps(u, uv):
                    if d_pk not in visited:
                        visited.add(d_pk)
                        stack.append(d_pk)
            cached_comp = (too_big, None if too_big else frozenset(comp_items))
            dep_comp_cache[dck] = cached_comp
        too_big, comp_fs = cached_comp
        if too_big:
            return solve_bundle(
                ds, {pk: vk}, set(), max_k, prefer_newest=True, node_limit=node_lim
            )
        ck = (pk, vk, max_k, node_lim, comp_fs)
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
                dep_state=ds,
                bundle=bundle,
                sig=frozenset(sig_set),
                plain_count=plain_cnt,
                priority=pri,
                today_saving=ts,
                closed_count=cc,
            )
        )

    def try_global_warm_start(ds: _DepState, pk: PkgKey, vk: VerKey) -> dict[PkgKey, VerKey] | None:
        cands = global_p1_sols.get((pk, vk))
        if not cands:
            return None
        running = ds.running_vkeys
        for prev_sol in cands:
            if len(prev_sol) > slots:
                continue
            ok = True
            for spk, svk in prev_sol.items():
                rv = running.get(spk)
                if rv is None or svk <= rv:
                    ok = False
                    break
                nyset = pkg_nonyanked_set.get(spk)
                if nyset is None:
                    get_pkg_rels(spk)
                    nyset = pkg_nonyanked_set[spk]
                if svk not in nyset:
                    ok = False
                    break
            if ok and not ds.has_broken_reqs(prev_sol):
                return prev_sol
        return None

    def record_global_sol(pk: PkgKey, vk: VerKey, sol: dict[PkgKey, VerKey]) -> None:
        gk = (pk, vk)
        lst = global_p1_sols.get(gk)
        if lst is None:
            global_p1_sols[gk] = [sol]
        elif len(lst) < 4 and sol not in lst:
            lst.append(sol)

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

            # Track exact (bucket, reqs_fs) equivalence classes across ALL tmasks for (ds, pk)
            # so we never solve an equivalent target version twice on the same deployment.
            is_plain = pk[0] == "plain"
            pcls_sol_cache: dict[
                tuple[int, frozenset[FlatReq], int, int], dict[PkgKey, VerKey] | None
            ] = {}
            dp_sol_cache: list[dict[PkgKey, VerKey]] = []
            dp_failed_cls = 0
            # Order closing masks by most exposures closed first, then newest candidate.
            ordered_masks = sorted(
                closing_by_mask.items(),
                key=lambda kv: ((open_mask & ~kv[0]).bit_count(), kv[1][0]),
                reverse=True,
            )

            for tmask, vlist in ordered_masks:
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
                        # Fast warm-start check: reuse an earlier repair companion for this (ds, pk).
                        if dp_sol_cache:
                            ws_sol: dict[PkgKey, VerKey] | None = None
                            for prev_sol in dp_sol_cache:
                                cand_b = dict(prev_sol)
                                cand_b[pk] = vk
                                if len(cand_b) <= slots and not ds.has_broken_reqs(cand_b):
                                    ws_sol = cand_b
                                    break
                            if ws_sol is not None:
                                register_action(ds, ws_sol)
                                found_any_bundle = True
                                tried += 1
                                if is_plain or len(ws_sol) == 1 or tried >= 3:
                                    break
                                continue
                        # Fast cross-deployment warm start (also improves slot sharing).
                        gws = try_global_warm_start(ds, pk, vk)
                        if gws is not None:
                            dp_sol_cache.append(gws)
                            register_action(ds, gws)
                            found_any_bundle = True
                            tried += 1
                            if is_plain or len(gws) == 1 or tried >= 3:
                                break
                            continue
                        p1_max_k = min(slots, 5)
                        p1_node_lim = 60
                        pcls = (ver_bucket(pk, vk), reqs_flat(pk, vk)[1], p1_max_k, p1_node_lim)
                        if pcls in pcls_sol_cache:
                            prev_c = pcls_sol_cache[pcls]
                            if prev_c is not None:
                                cand_b = dict(prev_c)
                                cand_b[pk] = vk
                                register_action(ds, cand_b)
                                found_any_bundle = True
                                tried += 1
                                if is_plain or len(cand_b) == 1 or tried >= 3:
                                    break
                            continue
                        if found_any_bundle and tried >= 3:
                            break
                        if dp_failed_cls >= 2 and found_any_bundle:
                            break
                        if dp_failed_cls >= 3:
                            break
                        tried += 1
                        sol = solve_p1_cached(ds, pk, vk, p1_max_k, p1_node_lim)
                        pcls_sol_cache[pcls] = sol
                        if sol is not None:
                            dp_sol_cache.append(sol)
                            record_global_sol(pk, vk, sol)
                            register_action(ds, sol)
                            found_any_bundle = True
                            if is_plain or len(sol) == 1:
                                break
                        else:
                            dp_failed_cls += 1
                elif not is_plain:
                    newest_vk = vlist[0]
                    if ds.has_broken_reqs({pk: newest_vk}):
                        gws = try_global_warm_start(ds, pk, newest_vk)
                        if gws is not None:
                            dp_sol_cache.append(gws)
                            register_action(ds, gws)
                            continue
                        p1_max_k = min(slots, 4)
                        p1_node_lim = 30
                        pcls = (ver_bucket(pk, newest_vk), reqs_flat(pk, newest_vk)[1], p1_max_k, p1_node_lim)
                        if pcls in pcls_sol_cache:
                            prev_c = pcls_sol_cache[pcls]
                            if prev_c is not None:
                                cand_b = dict(prev_c)
                                cand_b[pk] = newest_vk
                                register_action(ds, cand_b)
                        elif dp_failed_cls < 3:
                            sol = solve_p1_cached(ds, pk, newest_vk, p1_max_k, p1_node_lim)
                            pcls_sol_cache[pcls] = sol
                            if sol is not None:
                                dp_sol_cache.append(sol)
                                record_global_sol(pk, newest_vk, sol)
                                register_action(ds, sol)
                            else:
                                dp_failed_cls += 1

    # --- Phase 2: Bundle-aware marginal-gain-per-slot greedy selection ---
    open_shared: set[SlotKey] = set()
    open_shared_ver = 0
    plain_used = 0
    sig_tie_cache: dict[frozenset[SlotKey], str] = {}
    _empty_sig: frozenset[SlotKey] = frozenset()

    def apply_action(act: _BundleAction) -> None:
        nonlocal plain_used, open_shared_ver
        ds = act.dep_state
        added_shared = False
        for pk, vk in act.bundle.items():
            ds.chosen[pk] = vk
            if pk[0] == "plain":
                plain_used += 1
            else:
                sk = (pk[0], pk[1], vk)
                if sk not in open_shared:
                    open_shared.add(sk)
                    added_shared = True
        if added_shared:
            open_shared_ver += 1
        ds.chosen_ver += 1

    active_actions = list(actions)
    while active_actions:
        rem_slots = slots - (len(open_shared) + plain_used)

        # Filter to still-valid actions fitting in remaining slots, and also
        # opportunistically absorb the best 0-slot positive action per deployment
        # (0-slot actions do not change open_shared/rem_slots or other deployments).
        best_free_by_dep: dict[str, tuple[tuple[float, float, int, str], _BundleAction]] = {}
        still: list[_BundleAction] = []

        # Track groups by unopened slot signature (shared non-plain slots only, plus single plain).
        sig_groups: dict[frozenset[SlotKey], dict[str, _BundleAction]] = {}
        plain_best: list[tuple[tuple[float, float, int, str], _BundleAction]] = []
        osv = open_shared_ver

        for act in active_actions:
            ds = act.dep_state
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
            if act.is_plain_only:
                new_sig = _empty_sig
                cost = act.plain_count
            else:
                if act.rem_sig_ver != osv:
                    act.rem_sig = act.rem_sig - open_shared if act.rem_sig else _empty_sig
                    act.rem_sig_ver = osv
                    if not act.rem_sig:
                        act.is_plain_only = True
                new_sig = act.rem_sig
                cost = len(new_sig) + act.plain_count
            if cost > rem_slots:
                continue
            still.append(act)
            if cost == 0:
                rank = (act.priority, act.today_saving, act.closed_count, act.dep_id)
                prev_bf = best_free_by_dep.get(act.dep_id)
                if prev_bf is not None and rank <= prev_bf[0]:
                    continue
                ver = ds.chosen_ver
                if act.valid_at_ver != ver:
                    act.valid_cached = ds.rule3_ok_with(act.bundle)
                    act.valid_at_ver = ver
                if not act.valid_cached:
                    continue
                best_free_by_dep[act.dep_id] = (rank, act)
            elif act.plain_count > 0:
                ratio = act.priority / cost
                rank = (ratio, act.today_saving, act.closed_count, act.dep_id)
                plain_best.append((rank, act))
            else:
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

        active_actions = still

        # Apply best 0-slot positive freebie for every eligible deployment in one pass.
        if best_free_by_dep:
            for did in sorted(best_free_by_dep.keys()):
                apply_action(best_free_by_dep[did][1])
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

            inv = 1.0 / cost
            if best_choice_score is not None:
                ub_pri = 0.0
                for act in merged.values():
                    if act.priority > 0.0:
                        ub_pri += act.priority
                if ub_pri * inv < best_choice_score[0] - 1e-12:
                    continue

            tot_pri = 0.0
            tot_ts = 0.0
            tot_cc = 0
            for act in merged.values():
                ds = act.dep_state
                ver = ds.chosen_ver
                if act.valid_at_ver != ver:
                    act.valid_cached = ds.rule3_ok_with(act.bundle)
                    act.valid_at_ver = ver
                if not act.valid_cached:
                    continue
                tot_pri += act.priority
                tot_ts += act.today_saving
                tot_cc += act.closed_count
            if tot_pri <= _EPS:
                continue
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
            if best_choice_score is not None and pscore <= best_choice_score:
                continue
            ds = pact.dep_state
            ver = ds.chosen_ver
            if pact.valid_at_ver != ver:
                pact.valid_cached = ds.rule3_ok_with(pact.bundle)
                pact.valid_at_ver = ver
            if not pact.valid_cached:
                continue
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
                ds = act.dep_state
                ver = ds.chosen_ver
                if act.valid_at_ver != ver:
                    act.valid_cached = ds.rule3_ok_with(act.bundle)
                    act.valid_at_ver = ver
                if act.valid_cached:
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
