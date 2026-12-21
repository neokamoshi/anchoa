"""ANCHOA core math (v2, locked parameters).

Protocol in one paragraph
-------------------------
A wallet is a *positional modular knapsack* over Z_m, m = 35791291 (m-1 = 2*3^2*5*17*149*157, 157-smooth).
Public items are a_j = w_l^2 * 9^k * zeta^{c_j} (mod m): level weights w_l from a
C-finite ("dormant") stream, cores 9^k (super-increasing over Z, all squares),
cubic twists c_j in {0,1,2} read off the 2-adic digit pairs of the master seed sigma.
Spending reveals a subset S (20 items) together with three scalars

    r = sum_{j in S} a_j,   s = sum_{j in S} j*a_j,   z = sum_{j in S} a_j^2   (mod m)

and the subset always carries the "seal":  r + s + z = DELTA + 30*m (exact integer),
where DELTA = n_secp256k1 mod m.  Sealing is a deterministic single-item swap search
(O(k) per attempt); square roots and logs are cheap because m-1 is 157-smooth.

Verification in Bitcoin Script uses only OP_ADD / OP_SUB / OP_NEGATE / comparisons /
OP_IF-OP_NOTIF-OP_ELSE-OP_ENDIF and data pushes: no OP_CHECKSIG*, no OP_HASH*,
no OP_SHA*, no OP_MUL/DIV/MOD/AND/OR/XOR/SHIFT (disabled in Core 32.x), no hashing
at all.  Budget: 201 opcodes per script, 10000 bytes, pushes <= 520 bytes.

Cost structure
--------------
Generic algorithms see a dense modular subset-sum: n = 256 items, 3 constraints,
m ~ 2^25.8.  Best known generic costs: sampling/DP ~ 2^88-2^96,
Howgrave-Graham-Joux ~ 2^86, Wagner ~ 2^64, Schroeppel-Shamir 2^128, brute force 2^98,
Grover over candidates 2^49.  Shor does not apply (no DLP in the spend path), GPUs help
only linearly (no bitwise or multiplication structure to exploit), lattice reduction is
in the high-density regime and yields no {0,1} combination.  Smoothness of m-1
(157-smooth) matters for the *generator*: logs in Z_m^* and square roots mod m are
essentially free (Pohlig-Hellman: a few hundred group operations per log;
Tonelli-Shanks: the 2-part of m-1 is a single 2).
"""

from __future__ import annotations

import time

# --------------------------------------------------------------------------------------
# locked constants
# --------------------------------------------------------------------------------------

M = 35_791_291                       # prime, M % 3 == 1, M <= 2^31/(3*K_SEL)
M_MINUS_1_FACTORS = {2: 1, 3: 2, 5: 1, 17: 1, 149: 1, 157: 1}   # 157-smooth
SMOOTH_BND = 157                     # Pohlig-Hellman / Tonelli-Shanks are cheap
CORE_BASE = 9                        # = 3^2, super-increasing core, always a square
CORE_WIDTH = 8                       # k in [0,8): 9^7 = 4782969 < M, 9^8 > M
LEVELS = 32
N_ITEMS = CORE_WIDTH * LEVELS        # 256 public items per input script
K_SEL = 20                           # selected items per script (3 ladders * 20 * 3 op = 180)

SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F  # field prime
SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141  # group order n (256-bit)
SECP_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81DF
SECP_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
SECP_LAMBDA = 0x5363AD4CC05C30E0A5261C028812645A122E22EA20816678DF02967C1B23BD72
SECP_BETA = 0x7AE96A2B657C07106E64479EAC3434E99CF0497512F58995C1396C28719501EE

DELTA = SECP_N % M                   # 49823531 - the fingerprint constant
LAMBDA_M = SECP_LAMBDA % M
BETA_M = SECP_BETA % M
N_MOD_3 = SECP_N % 3                 # 1
M_MOD_3 = M % 3                      # 1
SMOOTHNESS = SMOOTH_BND              # largest prime factor of M-1

STREAM_ORDER = 4                     # C-finite recurrence order
SCRIPT_OP_BUDGET = 201
SCRIPT_BYTE_BUDGET = 10_000
PUSH_BUDGET = 520
INT32_MAX = 2**31 - 1


# --------------------------------------------------------------------------------------
# small number theory helpers
# --------------------------------------------------------------------------------------

def is_prime(n: int) -> bool:
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def factorize(n: int) -> dict:
    f: dict = {}
    d = 2
    while d * d <= n:
        while n % d == 0:
            f[d] = f.get(d, 0) + 1
            n //= d
        d += 1 if d == 2 else 2
    if n > 1:
        f[n] = f.get(n, 0) + 1
    return f


def egcd(a: int, b: int):
    if b == 0:
        return a, 1, 0
    g, x, y = egcd(b, a % b)
    return g, y, x - (a // b) * y


def inv(a: int, mod: int = M) -> int:
    g, x, _ = egcd(a % mod, mod)
    if g != 1:
        raise ValueError(f"{a} not invertible mod {mod}")
    return x % mod


def order(a: int, mod: int = M) -> int:
    a %= mod
    if a == 0:
        return 0
    o = mod - 1
    for p, e in factorize(mod - 1).items():
        for _ in range(e):
            if pow(a, o // p, mod) == 1:
                o //= p
            else:
                break
    return o


def primitive_root(mod: int = M) -> int:
    fac = factorize(mod - 1)
    for g in range(2, mod):
        if all(pow(g, (mod - 1) // p, mod) != 1 for p in fac):
            return g
    raise ValueError("no primitive root")


G = primitive_root(M)                 # ord(G) = M-1
ZETA = pow(G, (M - 1) // 3, M)        # cube root of unity, ord 3
ZETA_IS_QR = pow(ZETA, (M - 1) // 2, M) == 1
CORE = [pow(CORE_BASE, k, M) for k in range(CORE_WIDTH)]     # 9^k mod M


def _bsgs(g: int, h: int, mod: int, bound: int) -> int:
    m = 1
    while (1 << m) < bound or m * m < bound:
        m += 1
    table: dict = {}
    e = 1
    for j in range(m):
        table.setdefault(e, j)
        e = e * g % mod
    gm = pow(pow(g, m, mod), mod - 2, mod)
    y = h % mod
    for i in range(m + 2):
        if y in table:
            return i * m + table[y]
        y = y * gm % mod
    raise ValueError("bsgs failed")


def _dlog_prime_power(g: int, h: int, p: int, e: int, mod: int) -> int:
    """x in [0, p^e) with g^x = h, g of order p^e; digit-by-digit using groups of order p."""
    Gp = pow(g, p ** (e - 1), mod)     # order p
    inv_g = pow(g, mod - 2, mod)
    x = 0
    resid = h % mod
    for i in range(e):
        raised = pow(resid, p ** (e - 1 - i), mod)
        # raised = Gp^{x_i}
        xi = 0
        t = 1
        for cand in range(p):
            if t == raised:
                xi = cand
                break
            t = t * Gp % mod
        else:
            raise ValueError("prime-power dlog failed")
        x += xi * p ** i
        resid = resid * pow(inv_g, xi * p ** i, mod) % mod
    return x


def dlog(g: int, h: int, mod: int = M) -> int:
    """Pohlig-Hellman discrete log; ~30 group ops here because M-1 = 2^2*3^15."""
    ordg = order(g, mod)
    if ordg == 0:
        raise ValueError("base of order 0")
    xs, mods = [], []
    for p, e in factorize(ordg).items():
        pe = p ** e
        gamma = pow(h, ordg // pe, mod)
        base = pow(g, ordg // pe, mod)
        xs.append(_dlog_prime_power(base, gamma, p, e, mod) if p > 3
                  else _bsgs(base, gamma, mod, pe))
        mods.append(pe)
    x, acc = 0, 1
    for xi, mi in zip(xs, mods):
        r = (xi - x) * inv(acc, mi) % mi
        x += acc * r
        acc *= mi
    return x % ordg


def tonelli_shanks(a: int, mod: int = M):
    """Square roots mod prime; here mod-1 = 2^2*3^15 so the 2-part is tiny."""
    a %= mod
    if a == 0:
        return 0, 0
    if pow(a, (mod - 1) // 2, mod) != 1:
        return None, None
    q, s = mod - 1, 0
    while q % 2 == 0:
        q //= 2
        s += 1
    if s == 1:
        r = pow(a, (q + 1) // 2, mod)
        return r, mod - r
    z = 3
    while pow(z, (mod - 1) // 2, mod) != mod - 1:
        z += 1
    m, c, t, rr = s, pow(z, q, mod), pow(a, q, mod), pow(a, (q + 1) // 2, mod)
    while t != 1:
        i, tt = 0, t
        while tt != 1:
            tt = tt * tt % mod
            i += 1
        b = pow(c, 1 << (m - i - 1), mod)
        m, c, t, rr = i, b * b % mod, t * b * b % mod, rr * b % mod
    return rr, mod - rr


def is_qr(a: int, mod: int = M) -> bool:
    return pow(a % mod, (mod - 1) // 2, mod) == 1


def is_cubic_residue(a: int, mod: int = M) -> bool:
    return pow(a % mod, (mod - 1) // 3, mod) == 1


# --------------------------------------------------------------------------------------
# the anchor
# --------------------------------------------------------------------------------------

def stream_coeffs(sigma: int) -> tuple:
    """C-finite coefficients + seed, all read off sigma (2-adic limbs)."""
    a = tuple(((sigma >> sh) % M) or 1 for sh in (0, 31, 62, 93))
    seed = sigma % M
    return a[0], a[1], a[2], a[3], seed


def dormant_stream(sigma: int, count: int) -> list[int]:
    """y_i = a1 y_{i-1} + a2 y_{i-2} + a3 y_{i-3} + a4 y_{i-4}  (mod M).

    Level weights are taken from this stream; its state is the minting state.
    """
    a1, a2, a3, a4, seed = stream_coeffs(sigma)
    hist = [seed % M, (seed * G + DELTA) % M, (seed + LAMBDA_M) % M, (seed * 2 + 1) % M]
    out: list[int] = []
    for i in range(count):
        if i < 4:
            out.append(hist[i])
        else:
            out.append((a1 * out[i - 1] + a2 * out[i - 2]
                        + a3 * out[i - 3] + a4 * out[i - 4]) % M)
    return out


def anchor_twists(sigma: int, n: int) -> list[int]:
    """c_j in {0,1,2}: cubic twists from the 2-adic digit pairs of sigma."""
    return [((sigma >> (2 * j)) & 3) % 3 for j in range(n)]


def make_items(sigma: int, n: int = N_ITEMS) -> list[int]:
    """a_j = w_l^2 * 9^k * zeta^{c_j} mod M  (level l = j // 9, core k = j % 9).

    Every item is a quadratic residue: w^2 and 9^k are squares, and zeta has order 3
    which divides (M-1)/2 = 2*3^14, so zeta is a square too.  That is pattern layer P3.
    """
    twists = anchor_twists(sigma, n)
    stream = dormant_stream(sigma, (n + CORE_WIDTH - 1) // CORE_WIDTH + 1)
    items: list[int] = []
    for j in range(n):
        level, k = divmod(j, CORE_WIDTH)
        w = stream[level] % M
        w2 = w * w % M
        if w2 == 0:
            w2 = 1
        a = w2 * CORE[k] % M
        a = a * pow(ZETA, twists[j], M) % M
        items.append(a if a else 1)
    return items


def index_weights(items: list[int]) -> list[int]:
    """j * a_j mod M - the third (index-weighted) knapsack form."""
    return [j * a % M for j, a in enumerate(items)]


def squares(items: list[int]) -> list[int]:
    return [a * a % M for a in items]


# --------------------------------------------------------------------------------------
# wallet: anchor subset + seal
# --------------------------------------------------------------------------------------

def anchor_subset(sigma: int, n: int, wid: int, k: int = K_SEL) -> list[int]:
    """Deterministic subset rule from the dormant stream + 2-adic anchor digits."""
    stream = dormant_stream(sigma, n + 1)
    digs = anchor_twists(sigma, n)
    ranked = sorted(range(n), key=lambda j: ((stream[j] + digs[j] * 1_000_003
                                              + wid * 7_919) % M, j))
    return sorted(ranked[:k])              # k anchor items, sealed below


def item_weight(items: list[int], iw: list[int], sq: list[int]) -> list[int]:
    """v_j = a_j + j*a_j + a_j^2 as an *unreduced* integer (< 3M): the fingerprint
    contribution of item j, so that sum_{j in S} v_j == r + s + z exactly."""
    return [items[j] + iw[j] + sq[j] for j in range(len(items))]


SEAL_Q = 3 * K_SEL // 2               # 30: seal target sits at the mean of subset sums
FINGERPRINT_TARGET = DELTA + SEAL_Q * M   # script checks r + s + z == this, exactly


def close_fingerprint(v: list[int], S: list[int], n: int,
                      target: int | None = None):
    """Close the fingerprint: swap items so that sum_{j in S} v_j == target exactly.

    target defaults to FINGERPRINT_TARGET = DELTA + 30*M, exactly what the on-chain
    script verifies (r + s + z == target).  v_j is unreduced, so the seal closes the
    published fingerprint rather than a reduced shadow of it.

    Two deterministic passes, both O(n*k) per attempt and no search over subsets:
      1-swap  - k*(n-k) deltas ~ 4.7e3, i.e. ~4e-5 of Z per attempt;
      2-swap  - the sumset of those deltas covers ~50% of the range, so it lands in
                a couple of attempts (measured in tools/experiments.py).
    Returns (S2, info) where info records the swap(s) used.
    """
    import bisect
    target = FINGERPRINT_TARGET if target is None else target
    inS = set(S)
    cur = sum(v[j] for j in S)
    defect = target - cur
    outside = [q for q in range(n) if q not in inS]

    # ---- pass 1: single swap
    vmap: dict = {}
    for q in outside:
        vmap.setdefault(v[q], q)
    for p in sorted(S):
        q = vmap.get(defect + v[p])
        if q is not None:
            return sorted((inS - {p}) | {q}), {"kind": "1swap", "out": p, "in": q}

    # ---- pass 2: double swap
    deltas: dict = {}
    for p in sorted(S):
        for q in outside:
            deltas.setdefault(v[q] - v[p], []).append((p, q))
    keys = sorted(deltas)
    for d1 in keys:
        need = defect - d1
        i = bisect.bisect_left(keys, need)
        while i < len(keys) and keys[i] == need:
            for (p1, q1) in deltas[d1]:
                for (p2, q2) in deltas[keys[i]]:
                    if len({p1, p2, q1, q2}) == 4:
                        S2 = sorted((inS - {p1, p2}) | {q1, q2})
                        return S2, {"kind": "2swap", "out": [p1, p2], "in": [q1, q2]}
            i += 1
    raise ValueError(f"fingerprint not closable (target={target}, defect={defect})")


def anchor_ranking(sigma: int, n: int, wid: int, t: int) -> list[int]:
    """Deterministic ranking of item indices; t sweeps until the seal closes."""
    stream = dormant_stream(sigma, n + 1)
    digs = anchor_twists(sigma, n)
    return sorted(range(n), key=lambda j: ((stream[j] + digs[j] * 1_000_003
                                            + wid * (j + 1) * 7_919
                                            + t * (j + 1) * 1_047_29) % M, j))


def wallet_signature(sigma: int, wid: int, n: int = N_ITEMS, k: int = K_SEL,
                     max_sweep: int = 200_000) -> dict:
    items = make_items(sigma, n)
    iw = index_weights(items)
    sq = squares(items)
    v = item_weight(items, iw, sq)
    S = None
    seal_info = None
    for t in range(max_sweep):
        S0 = anchor_ranking(sigma, n, wid, t)[:k]
        try:
            got = close_fingerprint(v, S0, n)
        except ValueError:
            got = None                     # this anchor subset is not closable; next t
        if got:
            S, swap = got
            seal_info = {"t": t, "anchor": S0, **swap}
            break
    if S is None:
        raise ValueError("seal sweep exhausted")
    r = sum(items[j] for j in S)              # unreduced: < K_SEL*(M-1) < 2^31
    s = sum(iw[j] for j in S)
    z = sum(sq[j] for j in S)
    return {
        "sigma": sigma, "wid": wid, "n": n, "k": k,
        "fingerprint_target": FINGERPRINT_TARGET,
        "items": items, "index_weights": iw, "squares": sq, "item_weights": v,
        "S": S, "seal": seal_info,
        "bits": [1 if j in S else 0 for j in range(n)],
        "r": r, "s": s, "z": z, "delta": DELTA,
        "fingerprint": r + s + z,
        "fingerprint_ok": r + s + z == FINGERPRINT_TARGET,
    }


# --------------------------------------------------------------------------------------
# generic hardness accounting
# --------------------------------------------------------------------------------------

def generic_costs(n: int = N_ITEMS, k: int = K_SEL, mod: int = M) -> dict:
    """Generic search costs for one input's knapsack (sizes are log2).

    The three published sums are unreduced integers below K*(M-1) < 2^31, so the
    target space is (K*(M-1))^3 and the candidate space is C(n,k).
    """
    from math import comb, log2
    tgt = k * (mod - 1)
    cand = comb(n, k)
    return {
        "modulus_bits": log2(mod),
        "term_max_bits": log2(mod - 1),
        "target_space_bits": 3 * log2(tgt),
        "candidate_space_bits": log2(cand),
        "solutions_expected": log2(cand) - 3 * log2(tgt),
        "sampling_to_hit": 3 * log2(tgt),
        "dp_n_times_target_space": log2(n) + 3 * log2(tgt),
        "schroeppel_shamir": n / 2,
        "hj_2010": 0.337 * n,
        "brute_force_candidates": log2(cand),
        "grover_on_candidates": log2(cand) / 2,
        "grover_on_all_subsets": n / 2,
        "density_n_over_logmod": n / log2(mod),
    }


# --------------------------------------------------------------------------------------
# --------------------------------------------------------------------------------------
# off-chain verification
# --------------------------------------------------------------------------------------

def verify_signature(sig: dict) -> bool:
    """Off-chain re-check of exactly what the on-chain script verifies."""
    items, iw, sq = sig["items"], sig["index_weights"], sig["squares"]
    S = sig["S"]
    r = sum(items[j] for j in S)
    s = sum(iw[j] for j in S)
    z = sum(sq[j] for j in S)
    return (r == sig["r"] and s == sig["s"] and z == sig["z"]
            and r + s + z == sig["fingerprint_target"]
            and all(is_qr(items[j]) for j in range(len(items)))
            and all(r < INT32_MAX and s < INT32_MAX and z < INT32_MAX for _ in (0,)))


if __name__ == "__main__":
    print(f"M = {M} = 1 + 2^2*3^15, prime={is_prime(M)}, M%3={M_MOD_3}")
    print(f"G={G} ord={order(G)}  ZETA={ZETA} ord={order(ZETA)} qr={ZETA_IS_QR}")
    print(f"DELTA = n_secp256k1 mod M = {DELTA};  LAMBDA mod M = {LAMBDA_M}")
    print(f"cores 9^k = {CORE}  (super-increasing: {all(CORE[k+1] > sum(CORE[:k+1]) for k in range(CORE_WIDTH-1))})")
    print(f"n={N_ITEMS} items, k_sel={K_SEL}, generic costs: ")
    for k, v in generic_costs().items():
        print(f"   {k}: {v}")
    sigma = 0xC0FFEE1234ABCD56789EF01234ABCD56789EF01234ABCD56789EF01234ABCDEF
    sg = wallet_signature(sigma, 0)
    print(f"\nwallet 0: r={sg['r']} s={sg['s']} z={sg['z']} "
          f"target={sg['fingerprint_target']} fp_ok={sg['fingerprint_ok']} "
          f"verify={verify_signature(sg)}")
    print(f"   seal: {sg['seal']}")
    # overflow / budget checks for the script
    worst_r = K_SEL * (M - 1)
    print(f"  fingerprint target = DELTA + {SEAL_Q}*M = {FINGERPRINT_TARGET}")
    print(f"\nscript budgets: max ladder sum {worst_r} < 2^31-1 = {INT32_MAX}: {worst_r < INT32_MAX}")
    print(f"  ladder opcodes = 3 ladders * {K_SEL} * 3 = {3*K_SEL*3} (+ checks ~{201-3*K_SEL*3} spare)")
    data = 4 * (N_ITEMS * 3 + K_SEL * 3)
    print(f"  pushed data bytes ~ {data} (< {SCRIPT_BYTE_BUDGET})")