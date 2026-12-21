"""ANCHOA transaction builder: funding tx (4 bare-script UTXOs) + spending tx.

Everything is legacy (non-segwit) on purpose:
  * P2SH would need OP_HASH160 and P2WSH/P2TR would need OP_SHA256 or a 520-byte
    witness element - all excluded - so anchor scripts go into bare scriptPubKeys
    (consensus-valid, <= 10000 bytes, zero sigops, relayed by bitcoin/bitcoin#37309).
  * sequence = 32 on the spending inputs so OP_CHECKSEQUENCEVERIFY(8) passes:
    Core 32.x masks the sequence with SEQUENCE_LOCKTIME_TYPE_FLAG|MASK, requires
    tx version >= 2 and the MSB clear, and compares masked values.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import anchoa as A
import scriptgen as G
from scriptvm import to_asm

ROOT = Path(__file__).resolve().parent.parent
TXDIR = ROOT / "tx"

VERSION = 2
SEQUENCE = 32                     # >= CSV anchor 8, MSB clear, block-height type
LOCKTIME = 0
DEFAULT_SIGMA = 0xC0FFEE1234ABCD56789EF01234ABCD56789EF01234ABCD56789EF01234ABCDEF


def u16(v: int) -> bytes:
    return (v & 0xFFFF).to_bytes(2, "little")


def u32(v: int) -> bytes:
    return (v & 0xFFFFFFFF).to_bytes(4, "little")


def u64(v: int) -> bytes:
    return (v & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little")


def varint(v: int) -> bytes:
    if v < 0xFD:
        return bytes([v])
    if v <= 0xFFFF:
        return b"\xfd" + u16(v)
    if v <= 0xFFFFFFFF:
        return b"\xfe" + u32(v)
    return b"\xff" + u64(v)


def script_bytes(s: bytes) -> bytes:
    return varint(len(s)) + s


def txid(tx: bytes) -> str:
    return hashlib.sha256(hashlib.sha256(tx).digest()).digest()[::-1].hex()


def hash160(b: bytes) -> bytes:
    s = hashlib.sha256(b).digest()
    try:
        r = hashlib.new("ripemd160", s).digest()
    except ValueError:
        r = hashlib.sha256(s).digest()[:20]
    return r


def change_script(sigma: int) -> bytes:
    """P2(W)PKH-style change address derived from sigma (hashes computed off-chain)."""
    pub = u64(sigma) + u32(A.M) + u32(A.DELTA)
    return b"\x00\x14" + hash160(pub)


def build_funding_tx(sigs: list[dict], sats_each: int, parent_txid: str,
                     parent_vout: int = 0, sequence: int = 0xFFFFFFFF) -> dict:
    raw = bytearray(u32(VERSION))
    raw += varint(1)
    raw += bytes.fromhex(parent_txid)[::-1] + u32(parent_vout) + b"\x00" + u32(sequence)
    vouts = []
    raw += varint(len(sigs) + 1)
    for i, sig in enumerate(sigs):
        spk = G.build_script_pubkey(sig)
        raw += u64(sats_each) + script_bytes(spk)
        vouts.append({"n": i, "satoshis": sats_each, "wallet_id": sig["wid"],
                      "script_pubkey_hex": spk.hex(), "script_pubkey_asm": to_asm(spk),
                      "script_bytes": len(spk), "script_opcodes": G.op_count(spk),
                      "r": sig["r"], "s": sig["s"], "z": sig["z"], "subset": sig["S"]})
    raw += u64(0) + script_bytes(b"\x6a" + G.BEACON + u32(A.M))      # OP_RETURN annex
    vouts.append({"n": len(sigs), "satoshis": 0, "script_pubkey_hex": "6a" + G.BEACON.hex()
                  + u32(A.M).hex(), "role": "beacon annex", "satoshis_note": "unspendable"})
    raw += u32(LOCKTIME)
    tx = bytes(raw)
    return {"txid": txid(tx), "hex": tx.hex(), "version": VERSION, "locktime": LOCKTIME,
            "vin": [{"txid": parent_txid, "vout": parent_vout, "sequence": sequence,
                     "script_sig_hex": "", "note": "parent supplied by the caller"}],
            "vout": vouts, "size": len(tx), "weight": len(tx) * 4,
            "sigops": 0}


def build_spending_tx(funding_txid: str, sigs: list[dict], sigma: int,
                      fee_sat: int = 2000, parent_value: int = 0) -> dict:
    raw = bytearray(u32(VERSION))
    raw += varint(len(sigs))
    vins = []
    for i, sig in enumerate(sigs):
        ssig = G.build_script_sig(sig)
        raw += bytes.fromhex(funding_txid)[::-1] + u32(i)
        raw += script_bytes(ssig) + u32(SEQUENCE)
        vins.append({"txid": funding_txid, "vout": i, "sequence": SEQUENCE,
                     "script_sig_hex": ssig.hex(), "script_sig_asm": to_asm(ssig),
                     "wid": sig["wid"], "r": sig["r"], "s": sig["s"], "z": sig["z"],
                     "subset": sig["S"]})
    total_in = parent_value if parent_value else sum(s["r"] for s in sigs) // 1000
    raw += varint(2)
    raw += u64(0) + script_bytes(b"\x6a" + G.BEACON + u32(A.M))
    raw += u64(max(total_in - fee_sat, 0)) + script_bytes(change_script(sigma))
    raw += u32(LOCKTIME)
    tx = bytes(raw)
    return {"txid": txid(tx), "hex": tx.hex(), "version": VERSION, "locktime": LOCKTIME,
            "vin": vins,
            "vout": [{"n": 0, "satoshis": 0, "role": "beacon annex"},
                     {"n": 1, "satoshis": max(total_in - fee_sat, 0),
                      "script_pubkey_hex": change_script(sigma).hex(), "role": "change"}],
            "size": len(tx), "weight": len(tx) * 4, "fee_sat": fee_sat, "sigops": 0}


def build_all(sigma: int = DEFAULT_SIGMA, wids=(0, 1, 2, 3), sats_each: int = 100_000,
              parent_txid: str = "00" * 32, broadcast: bool = False) -> dict:
    sigs = [A.wallet_signature(sigma, w) for w in wids]
    funding = build_funding_tx(sigs, sats_each, parent_txid)
    spending = build_spending_tx(funding["txid"], sigs, sigma,
                                 parent_value=sats_each * len(sigs))
    TXDIR.mkdir(exist_ok=True)
    for name, obj in (("funding", funding), ("spending", spending)):
        (TXDIR / f"{name}.hex").write_text(obj["hex"] + "\n")
        (TXDIR / f"{name}.json").write_text(json.dumps(obj, indent=1))
    (TXDIR / "chain.json").write_text(json.dumps({
        "protocol": "ANCHOA", "modulus": A.M, "delta": A.DELTA,
        "fingerprint_target": A.FINGERPRINT_TARGET, "seal_q": A.SEAL_Q,
        "sigma_mod_m": sigma % A.M, "n_items": A.N_ITEMS, "k_sel": A.K_SEL,
        "funding_txid": funding["txid"], "spending_txid": spending["txid"],
        "utxo": [{"txid": funding["txid"], "vout": v["n"], "satoshis": v["satoshis"],
                  "wallet_id": v.get("wallet_id"), "script_pubkey_hex": v["script_pubkey_hex"],
                  "r": v.get("r"), "s": v.get("s"), "z": v.get("z"), "subset": v.get("subset")}
                 for v in funding["vout"] if v.get("wallet_id") is not None],
    }, indent=1))
    for s in sigs:
        (TXDIR / f"wallet{s['wid']}.json").write_text(json.dumps({
            "wid": s["wid"], "r": s["r"], "s": s["s"], "z": s["z"],
            "fingerprint_target": s["fingerprint_target"], "subset": s["S"],
            "seal": s["seal"], "sigma_mod_m": s["sigma"] % A.M,
        }, indent=1))
    res = {"funding_txid": funding["txid"], "spending_txid": spending["txid"],
           "wallets": [{"wid": s["wid"], "r": s["r"], "s": s["s"], "z": s["z"],
                        "fp": s["fingerprint"], "ok": s["fingerprint_ok"]} for s in sigs]}
    if broadcast:
        res["broadcast"] = [push(funding["hex"]), push(spending["hex"])]
    return res


def push(raw_hex: str) -> dict:
    import urllib.request
    req = urllib.request.Request("https://mempool.space/api/tx", data=raw_hex.encode(),
                                 method="POST", headers={"Content-Type": "text/plain"})
    try:
        with urllib.request.urlopen(req, timeout=40) as r:
            return {"http": r.status, "txid": r.read().decode().strip()}
    except Exception as e:
        body = ""
        try:
            body = e.read().decode()[:300]           # type: ignore[attr-defined]
        except Exception:
            pass
        return {"error": f"{type(e).__name__}: {e}", "body": body}


if __name__ == "__main__":
    sigma = int(sys.argv[1], 0) if len(sys.argv) > 1 and not sys.argv[1].startswith("-") else DEFAULT_SIGMA
    res = build_all(sigma, broadcast="--broadcast" in sys.argv)
    print(json.dumps(res, indent=1))
    print(f"wrote {TXDIR}/funding.hex|json, spending.hex|json, chain.json, walletN.json")