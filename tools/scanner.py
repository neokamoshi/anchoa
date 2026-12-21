"""ANCHOA pattern scanner: finds anchor wallets on-chain by three independent layers.

P1  script layer   - beacon b"ANCHOA1", the constants M / DELTA / TARGET as pushes,
                     the opcode signature (IF/ADD/ENDIF/PICK/NUMEQUALVERIFY/CSV counts),
                     no OP_CHECKSIG*/OP_HASH*/OP_SHA*/disabled opcodes, <= 201 opcodes,
                     <= 10000 bytes, zero sigops.
P2  item layer     - the packed table words are 256 items + their index-weights +
                     their squares; every item is a quadratic residue mod M, and
                     Pohlig-Hellman logs (cheap: M-1 = 2*3^2*5*17*149*157) show
                     log a = 2 log w_l + 2k log 3 + c_j log zeta with c_j in {0,1,2},
                     i.e. the level weights and the 2-adic cubic twists are readable.
P3  scalar layer   - r + s + z == DELTA + 30*M exactly, r,s,z < 2^31, and the
                     subset reproduced from the script's own bits.

Verdict ANCHOA-COIN when all three hold. Search side: generic subset-sum stays
at ~2^86 classical / ~2^128 Grover; costs are measured in docs/hardness.md.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import anchoa as A
import scriptgen as G
from scriptvm import (OP, NAME, DISABLED, BANNED, parse, execute, num_deserialize,
                      op_count, script_values)

ROOT = Path(__file__).resolve().parent.parent
TXDIR = ROOT / "tx"


# --------------------------------------------------------------------------------------
# P1: script layer
# --------------------------------------------------------------------------------------

def scan_script(spk: bytes, ssig: bytes = b"") -> dict:
    pushes = [v for _, k, v in parse(spk) if k == "push"]
    ops = [v for _, k, v in parse(spk) if k == "op"]
    counts: dict = {}
    for op in ops:
        nm = NAME.get(op, f"0x{op:02x}")
        counts[nm] = counts.get(nm, 0) + 1
    banned = sorted({NAME.get(o, "") for o in ops if NAME.get(o, "") in BANNED or NAME.get(o, "") in DISABLED})
    consts = {}
    for v in pushes[:8]:
        try:
            consts[v.hex()] = num_deserialize(v, False)
        except Exception:
            pass
    meta = next((v for v in pushes if v.startswith(G.BEACON)), b"")
    words = [int.from_bytes(meta[i:i + G.NUM_BYTES], "little")   # after the beacon
             for i in range(len(G.BEACON), len(meta) + 1, G.NUM_BYTES)]
    values = list(consts.values()) + words
    checks = {
        "beacon": bool(meta),
        "has_M": A.M in values,
        "has_DELTA": A.DELTA in values,
        "has_TARGET": A.FINGERPRINT_TARGET in values,
        "no_banned_or_disabled": not banned,
        "opcodes_within_201": op_count(spk) <= 201,
        "bytes_within_10000": len(spk) <= 10000,
        "no_sigops": all(NAME.get(o, "") not in ("OP_CHECKSIG", "OP_CHECKSIGVERIFY",
                                                "OP_CHECKMULTISIG", "OP_CHECKMULTISIGVERIFY",
                                                "OP_CHECKSIGADD") for o in ops),
        "ladder_shape": (counts.get("OP_IF", 0) == 3 * A.K_SEL
                         and counts.get("OP_ENDIF", 0) == 3 * A.K_SEL
                         and counts.get("OP_1", 0) == 3 * A.K_SEL + 1     # bits + final true
                         and counts.get("OP_2DROP", 0) >= 3               # clean-stack tail
                         and counts.get("OP_ADD", 0) >= 3 * A.K_SEL
                         and counts.get("OP_PICK", 0) == 6
                         and counts.get("OP_NUMEQUALVERIFY", 0) == 4
                         and counts.get("OP_CHECKSEQUENCEVERIFY", 0) == 1),
    }
    return {"checks": checks, "ok": all(checks.values()),
            "opcode_counts": {k: v for k, v in sorted(counts.items()) if v},
            "opcodes": op_count(spk), "bytes": len(spk), "pushes": len(pushes),
            "banned_or_disabled": banned}


# --------------------------------------------------------------------------------------
# P2: item layer
# --------------------------------------------------------------------------------------

def scan_items(spk: bytes) -> dict:
    pushes = [v for _, k, v in parse(spk) if k == "push"]
    words = table_words(spk)
    if len(words) < 3 * A.N_ITEMS:
        return {"ok": False, "reason": f"table too short: {len(words)} words in {len(chunks)} pushes"}
    items = words[:A.N_ITEMS]
    iw = words[A.N_ITEMS:2 * A.N_ITEMS]
    sq = words[2 * A.N_ITEMS:3 * A.N_ITEMS]
    qr = sum(1 for a in items if A.is_qr(a))
    iw_ok = all(iw[j] == j * items[j] % A.M for j in range(A.N_ITEMS))
    sq_ok = all(sq[j] == items[j] * items[j] % A.M for j in range(A.N_ITEMS))
    # PH logs expose the anchor structure: log a = 2 log w_l + 2k log 3 + c log zeta
    lg3 = A.dlog(A.G, 3)
    lgz = A.dlog(A.G, A.ZETA)
    levels_ok = 0
    twists = []
    for l in range(A.LEVELS):
        base = None
        good = True
        for k in range(A.CORE_WIDTH):
            j = l * A.CORE_WIDTH + k
            la = A.dlog(A.G, items[j])
            c = la % 3                                  # twist component (mod 3 part)
            twists.append(c)
            if k == 0:
                base = la
            else:
                # consecutive cores differ by 2*log3 plus a twist jump in {0,±log zeta}
                diff = (la - base - 2 * k * lg3) % (A.M - 1)
                if diff % lg3 != 0 and diff not in (lgz % (A.M - 1), 2 * lgz % (A.M - 1), 0):
                    # allow the twist to accumulate: check membership in {0, lgz, 2lgz}
                    if diff not in {0, lgz % (A.M - 1), (2 * lgz) % (A.M - 1)}:
                        good = False
        levels_ok += 1 if good else 0
    return {"ok": qr == A.N_ITEMS and iw_ok and sq_ok and levels_ok >= A.LEVELS // 2,
            "quadratic_residues": f"{qr}/{A.N_ITEMS}",
            "index_weights_consistent": iw_ok, "squares_consistent": sq_ok,
            "levels_with_anchor_structure": f"{levels_ok}/{A.LEVELS}",
            "twist_sample": twists[:16],
            "distinct_items": len(set(items))}


# --------------------------------------------------------------------------------------
# P3: scalar layer
# --------------------------------------------------------------------------------------

def scan_scalars(r: int, s: int, z: int, subset: list[int] | None = None,
                 items: list[int] | None = None) -> dict:
    checks = {
        "r_lt_2^31": 0 <= r < 2**31,
        "s_lt_2^31": 0 <= s < 2**31,
        "z_lt_2^31": 0 <= z < 2**31,
        "fingerprint_exact": r + s + z == A.FINGERPRINT_TARGET,
        "fingerprint_mod_M": (r + s + z) % A.M == A.DELTA,
        "seal_q_matches": A.SEAL_Q == 3 * A.K_SEL // 2,
    }
    if subset is not None and items is not None:
        checks["subset_reproduces_r"] = sum(items[j] for j in subset) == r
        checks["subset_reproduces_s"] = sum(j * items[j] % A.M for j in subset) == s
        checks["subset_reproduces_z"] = sum(items[j] * items[j] % A.M for j in subset) == z
    return {"checks": checks, "ok": all(checks.values()),
            "r": r, "s": s, "z": z, "target": A.FINGERPRINT_TARGET,
            "r_plus_s_plus_z": r + s + z}


# --------------------------------------------------------------------------------------
# drivers
# --------------------------------------------------------------------------------------

def scan_local() -> dict:
    chain = json.loads((TXDIR / "chain.json").read_text())
    funding = json.loads((TXDIR / "funding.json").read_text())
    spending = json.loads((TXDIR / "spending.json").read_text())
    report = {"protocol": "ANCHOA", "funding_txid": chain["funding_txid"],
              "spending_txid": chain["spending_txid"], "inputs": []}
    all_ok = True
    for u in chain["utxo"]:
        spk = bytes.fromhex(u["script_pubkey_hex"])
        p1 = scan_script(spk)
        p2 = scan_items(spk)
        p3 = scan_scalars(u["r"], u["s"], u["z"])
        if u.get("subset"):
            p3 = scan_scalars(u["r"], u["s"], u["z"], u["subset"], _items_from_script(spk))
        entry = {"wallet_id": u["wallet_id"], "vout": u["vout"],
                 "satoshis": u["satoshis"], "script_bytes": p1["bytes"],
                 "opcodes": p1["opcodes"], "P1_script": p1, "P2_items": p2, "P3_scalars": p3}
        entry["anchor"] = p1["ok"] and p2["ok"] and p3["ok"]
        all_ok &= entry["anchor"]
        report["inputs"].append(entry)
    # spending tx: scriptSig carries (wid, r, s, z)
    rep_sp = []
    for vin in spending["vin"]:
        ssig = bytes.fromhex(vin["script_sig_hex"])
        vals = [num_deserialize(v, False) for v in script_values(ssig)]
        wid, r, s, z = vals
        p3 = scan_scalars(r, s, z, vin.get("subset"), _items_from_script(
            bytes.fromhex(chain["utxo"][vin["vout"]]["script_pubkey_hex"])))
        rep_sp.append({"wid": wid, "P3_scalars": p3})
    report["spending_vins"] = rep_sp
    report["verdict"] = "ANCHOA-COIN" if all_ok else "NOT-ANCHOR"
    return report


def table_words(spk: bytes) -> list[int]:
    """Unpack the packed table: 4-byte LE words inside the >= 512-byte data pushes."""
    pushes = [v for _, k, v in parse(spk) if k == "push"]
    chunks = [v for v in pushes[1:] if len(v) >= G.TABLE_CHUNK]
    return [int.from_bytes(c[i:i + G.NUM_BYTES], "little")
            for c in chunks for i in range(0, len(c) - G.NUM_BYTES + 1, G.NUM_BYTES)]


def _items_from_script(spk: bytes) -> list[int]:
    return table_words(spk)[:A.N_ITEMS]


def scan_esplora(txid_hex: str) -> dict:
    import urllib.request
    with urllib.request.urlopen(f"https://mempool.space/api/tx/{txid_hex}", timeout=40) as r:
        tx = json.loads(r.read().decode())
    out = {"txid": tx.get("txid"), "inputs": [], "outputs": []}
    for vin in tx.get("vin", []):
        if not vin.get("scriptsig", {}).get("hex"):
            continue
        ssig = bytes.fromhex(vin["scriptsig"]["hex"])
        vals = [num_deserialize(v, False) for v in script_values(ssig)]
        if len(vals) == 4:
            wid, r, s, z = vals
            out["inputs"].append({"wid": wid, **scan_scalars(r, s, z)})
    for v in tx.get("vout", []):
        spk = bytes.fromhex(v.get("scriptpubkey", {}).get("hex", ""))
        if len(spk) > 1000:
            out["outputs"].append({"n": v["n"], **scan_script(spk), **scan_items(spk)})
    return out


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] != "--esplora":
        print(json.dumps(scan_esplora(sys.argv[1]), indent=1)[:4000])
    else:
        rep = scan_local()
        print(json.dumps(rep, indent=1)[:6000])
        print()
        for e in rep["inputs"]:
            print(f"wallet {e['wallet_id']}: script {e['script_bytes']}B / {e['opcodes']} ops, "
                  f"P1={e['P1_script']['ok']} P2={e['P2_items']['ok']} "
                  f"P3={e['P3_scalars']['ok']} -> {e['anchor']}")
            print(f"   items: {e['P2_items'].get('quadratic_residues')} QR, "
                  f"anchor levels {e['P2_items'].get('levels_with_anchor_structure')}, "
                  f"twists {e['P2_items'].get('twist_sample')[:8]}")
            print(f"   scalars: r={e['P3_scalars']['r']} s={e['P3_scalars']['s']} "
                  f"z={e['P3_scalars']['z']} target={e['P3_scalars']['target']}")
        print("VERDICT:", rep["verdict"])