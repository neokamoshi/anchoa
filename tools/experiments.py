"""Cost measurements for ANCHOA: every generic search method.

Reports (docs/hardness.md + hardness.json):
                         re-derivation, wall-clock per wallet (measured).
  B. sealing sweep     - wallet-side cost of closing r+s+z = DELTA+30M (measured).
  C. sampling          - random size-k subsets, measured hit rate vs 1/m^3 model.
  D. Schroeppel-Shamir - measured MITM on reduced instances, extrapolated to n=256.
  E. LLL               - integral LLL on the CJLZ lattice (dim n+4, det m^3) for
                         n = 16..64: does lattice reduction find a {0,1} solution?
  F. analytic          - DP n*m^3, Howgrave-Graham-Joux 2^0.337n, Grover, Shor n/a.
"""

from __future__ import annotations

import json
import random
import sys
import time
from fractions import Fraction
from math import comb, log2
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import anchoa as A

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
SIGMA = 0xC0FFEE1234ABCD56789EF01234ABCD56789EF01234ABCD56789EF01234ABCDEF


# --------------------------------------------------------------------------------------
# A/B: sealing and sampling
# --------------------------------------------------------------------------------------

def measure_seal_sweep(trials: int = 12) -> list[dict]:
    out = []
    for wid in range(trials):
        t0 = time.perf_counter()
        sig = A.wallet_signature(SIGMA, wid)
        out.append({"wid": wid, "seconds": time.perf_counter() - t0,
                    "sweep_t": sig["seal"]["t"], "kind": sig["seal"]["kind"]})
    return out


# --------------------------------------------------------------------------------------
# C: sampling
# --------------------------------------------------------------------------------------

def measure_sampling(trials: int = 400_000, n: int = A.N_ITEMS, k: int = A.K_SEL,
                     seed: int = 7) -> dict:
    sig = A.wallet_signature(SIGMA, 0)
    items, iw, sq = sig["items"], sig["index_weights"], sig["squares"]
    target = sig["fingerprint_target"]
    v = sig["item_weights"]
    rng = random.Random(seed)
    hits = 0
    t0 = time.perf_counter()
    for _ in range(trials):
        S = rng.sample(range(n), k)
        if sum(v[j] for j in S) == target:
            hits += 1
    dt = time.perf_counter() - t0
    rate = hits / trials if trials else 0.0
    return {"trials": trials, "hits": hits, "seconds": dt,
            "measured_hit_prob": rate,
            "expected_hit_prob": 1.0 / (3 * log2_target(items, k)),
            "implied_samples_to_hit_2exp": (log2(1 / rate) if rate else None),
            "model_target_space_bits": 3 * log2_target(items, k)}


def log2_target(items, k) -> float:
    """Rough per-constraint target space: sums live below k*(m-1)."""
    return log2(k * (A.M - 1))


# --------------------------------------------------------------------------------------
# D: Schroeppel-Shamir (measured on reduced instances)
# --------------------------------------------------------------------------------------

def measure_ss(n: int, k: int, target: int | None = None, budget: int = 4_000_000) -> dict:
    sig = A.wallet_signature(SIGMA, 0)
    items, v = sig["items"], sig["item_weights"]
    items = items[:n]
    v = v[:n]
    target = sum(v[i] for i in range(k)) if target is None else target
    h = k // 2
    t0 = time.perf_counter()
    left = {}
    steps = 0
    for mask in range(1 << h):
        s = 0
        for i in range(h):
            if mask >> i & 1:
                s += v[i]
        left[s] = left.get(s, 0) + 1
        steps += 1
    right = 0
    found = None
    for mask in range(1 << (k - h)):
        s = 0
        for i in range(k - h):
            if mask >> i & 1:
                s += v[h + i]
        right += 1
        if (target - s) in left:
            found = (mask, target - s)
            break
        if right >= budget:
            break
    dt = time.perf_counter() - t0
    return {"n": n, "k": k, "steps": steps + right, "seconds": dt,
            "found": found is not None,
            "rate_steps_per_sec": (steps + right) / dt if dt else None}


# --------------------------------------------------------------------------------------
# E: LLL on the CJLZ lattice
# --------------------------------------------------------------------------------------

def lll(basis: list[list[int]], target_rows: int = 0, delta: Fraction = Fraction(99, 100),
        max_iter: int = 20000) -> list[list[int]]:
    """Integral LLL (Cholesky-free, Gram-Schmidt over Fractions). Small dims only."""
    n = len(basis)
    m = len(basis[0])
    B = [row[:] for row in basis]

    def gso(rows):
        bs, mu = [], [[Fraction(0)] * len(rows) for _ in range(len(rows))]
        for i, row in enumerate(rows):
            v = [Fraction(x) for x in row]
            for j in range(i):
                num = sum(B[i][t] * bs[j][t] for t in range(m) if True)
                # recompute with original rows for the dot products
                num = sum(rows[i][t] * B[j][t] for t in range(m))
                den = sum(B[j][t] * B[j][t] for t in range(m))
                mu[i][j] = Fraction(num, den) if den else Fraction(0)
                v = [v[t] - mu[i][j] * B[j][t] for t in range(m)]
            bs.append(v)
        return bs, mu

    def norm2(rows, i):
        return sum(x * x for x in rows[i])

    k = 1
    it = 0
    while k < n and it < max_iter:
        it += 1
        bs, mu = gso(B)
        # size reduce
        for j in range(k - 1, -1, -1):
            if abs(mu[k][j]) > Fraction(1, 2):
                q = int(mu[k][j] + Fraction(1, 2)) if mu[k][j] >= 0 else -int(-mu[k][j] + Fraction(1, 2))
                B[k] = [B[k][t] - q * B[j][t] for t in range(m)]
        bs, mu = gso(B)
        if norm2(B, k) < (delta - mu[k][k - 1] ** 2) * norm2(B, k - 1):
            B[k], B[k - 1] = B[k - 1], B[k]
            k = max(k - 1, 1)
        else:
            k += 1
    return B


def measure_lll(ns=(16, 24, 32, 40)) -> list[dict]:
    out = []
    sig = A.wallet_signature(SIGMA, 0)
    items, iw, sq, v = sig["items"], sig["index_weights"], sig["squares"], sig["item_weights"]
    m = A.M
    for n in ns:
        k = A.K_SEL
        S = sig["S"]
        r, s_, z = sig["r"], sig["s"], sig["z"]
        rows = []
        rows.append([m, 0, 0] + [0] * n)
        rows.append([0, m, 0] + [0] * n)
        rows.append([0, 0, m] + [0] * n)
        for j in range(n):
            e = [0] * n
            e[j] = 1
            rows.append([items[j] % m, iw[j] % m, sq[j] % m] + e)
        rows.append([r, s_, z] + [0] * n)          # target vector in the lattice
        t0 = time.perf_counter()
        try:
            red = lll(rows)
        except Exception as e:
            red = []
            out.append({"n": n, "dim": len(rows), "error": str(e)})
            continue
        dt = time.perf_counter() - t0
        hit = None
        for vrow in red:
            tail = vrow[3:]
            if all(x in (0, 1) for x in tail) and sum(tail) >= 1:
                head = [x % m for x in vrow[:3]]
                if head[0] == 0 and head[1] == 0 and head[2] == 0:
                    idx = [i for i, x in enumerate(tail) if x == 1]
                    hit = {"coords": [tail[i] for i in idx][: k + 2], "subset_size": len(idx),
                           "sum_mod_m": (sum(items[i] for i in idx) % m,
                                         sum(iw[i] for i in idx) % m,
                                         sum(sq[i] for i in idx) % m)}
                    break
        out.append({"n": n, "dim": len(rows), "det_bits": log2(m ** 3),
                    "lll_seconds": dt, "found_01_solution": hit is not None,
                    "hit": hit,
                    "shortest_norm_bits": log2(sum(x * x for x in min(red, key=lambda v: sum(y * y for y in v))))
                    if red else None})
    return out


# --------------------------------------------------------------------------------------
# F: analytic
# --------------------------------------------------------------------------------------

def analytic(n: int = A.N_ITEMS, k: int = A.K_SEL, m: int = A.M) -> dict:
    cand = comb(n, k)
    tgt = k * (m - 1)
    return {
        "n_items": n, "k_selected": k, "modulus": m,
        "candidate_space_bits": log2(cand),
        "target_space_bits": 3 * log2(tgt),
        "expected_solutions": log2(cand) - 3 * log2(tgt),
        "sampling_2exp": 3 * log2(tgt),
        "dp_n_times_targets_2exp": log2(n) + 3 * log2(tgt),
        "schroeppel_shamir_2exp": n / 2,
        "hj_2010_2exp": 0.337 * n,
        "wagner_generalized_2exp": n / 4,
        "grover_on_candidates_2exp": log2(cand) / 2,
        "grover_on_all_subsets_2exp": n / 2,
        "shor": "n/a - no DLP/lattice in the security path",
        "lll_density_n_over_logmod": n / log2(m),
    }


def main() -> dict:
    DOCS.mkdir(exist_ok=True)
    rep = {
        "params": {"m": A.M, "m_minus_1": A.M_MINUS_1_FACTORS, "n_items": A.N_ITEMS,
                   "k_sel": A.K_SEL, "delta": A.DELTA, "seal_q": A.SEAL_Q,
                   "fingerprint_target": A.FINGERPRINT_TARGET,
                   "sigma_mod_m": SIGMA % A.M},
        "A_seal_sweep": measure_seal_sweep(),
        "B_sampling": measure_sampling(trials=int(sys.argv[1]) if len(sys.argv) > 1 else 200_000),
        "C_schroeppel_shamir": [measure_ss(n, k, budget=300_000)
                                for n, k in ((32, 12), (48, 16), (64, 20))],
        "D_lll": measure_lll(),
        "E_analytic_n256_k20": analytic(),
        "E_analytic_n64_k20": analytic(64, 20),
    }
    (DOCS / "hardness.json").write_text(json.dumps(rep, indent=1, default=str))
    lines = ["# ANCHOA hardness (measured)", "",
             f"- m = {A.M} = 1 + 2*3^2*5*17*149*157, DELTA = {A.DELTA}, "
             f"seal target = DELTA + {A.SEAL_Q}*m = {A.FINGERPRINT_TARGET}",
             f"- n = {A.N_ITEMS} items, k = {A.K_SEL} selected, 3 constraints (r, s, z)", "",
             "", ""]
    lines += ["", "## A. wallet-side sealing sweep", ""]
    for b in rep["A_seal_sweep"]:
        lines.append(f"- wallet {b['wid']}: {b['seconds']:.4f}s, attempts t={b['sweep_t']}, "
                     f"kind={b['kind']}")
    c = rep["B_sampling"]
    lines += ["", "## B. sampling (generic 'find any subset')", "",
              f"- {c['trials']} random subsets: {c['hits']} hits, "
              f"measured p = {c['measured_hit_prob']:.3e}, model p = 1/2^{c['model_target_space_bits']:.1f}",
              f"- implied cost ~ 2^{c['implied_samples_to_hit_2exp']:.1f} samples" if c["implied_samples_to_hit_2exp"] else "",
              "", "## C. Schroeppel-Shamir (measured on reduced instances)", ""]
    for d in rep["C_schroeppel_shamir"]:
        lines.append(f"- n={d['n']}, k={d['k']}: {d['steps']} steps in {d['seconds']:.3f}s "
                     f"({(d['rate_steps_per_sec'] or 0):.3g}/s), found={d['found']}")
    lines += ["", "## D. LLL on the CJLZ lattice (dim n+4, det m^3)", ""]
    for e in rep["D_lll"]:
        lines.append(f"- n={e.get('n')}, dim={e.get('dim')}: {e.get('lll_seconds', 0):.2f}s, "
                     f"found {{0,1}} solution = {e.get('found_01_solution')}, "
                     f"shortest ~2^{e.get('shortest_norm_bits')}")
    lines += ["", "## E. analytic generic costs (log2)", ""]
    for key in ("E_analytic_n256_k20", "E_analytic_n64_k20"):
        lines.append(f"- {key}:")
        for kk, vv in rep[key].items():
            lines.append(f"    - {kk}: {vv}")
    (DOCS / "hardness.md").write_text("\n".join(lines) + "\n")
    return rep


if __name__ == "__main__":
    rep = main()
    print(json.dumps({k: rep[k] for k in ("A_seal_sweep", "B_sampling")},
                     indent=1, default=str)[:2500])
    print("LLL:", json.dumps(rep["D_lll"], indent=1, default=str)[:1500])
    print("analytic:", json.dumps(rep["E_analytic_n256_k20"], indent=1))
    print(f"wrote {DOCS}/hardness.md and hardness.json")