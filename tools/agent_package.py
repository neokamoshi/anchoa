"""Rebuild the reviewing-agent package: raw transactions, anchor scripts, meta.json.

Deterministic: everything is derived from the reference sigma, so re-running after a
change to tools/ keeps tx/agent/ (and the copy under review/) in sync.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import anchoa as A
import scriptgen as G
import txbuild as T
from scriptvm import to_asm

ROOT = Path(__file__).resolve().parent.parent
AGENT = ROOT / "tx" / "agent"
SCRIPT = ROOT / "script"
WIDS = (0, 1, 2, 3)


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def main(sigma: int = T.DEFAULT_SIGMA) -> dict:
    AGENT.mkdir(parents=True, exist_ok=True)
    SCRIPT.mkdir(parents=True, exist_ok=True)
    sigs = [A.wallet_signature(sigma, w) for w in WIDS]
    funding = T.build_funding_tx(sigs, 100_000, "00" * 32)
    spending = T.build_spending_tx(funding["txid"], sigs, sigma, parent_value=100_000 * len(sigs))
    key = json.loads((ROOT / "node" / "signet_key.json").read_text())

    (AGENT / "funding_synthetic.hex").write_text(funding["hex"] + "\n")
    (AGENT / "funding_synthetic.json").write_text(json.dumps(funding, indent=1))
    (AGENT / "spending.hex").write_text(spending["hex"] + "\n")
    (AGENT / "spending.json").write_text(json.dumps(spending, indent=1))
    shas: dict[str, str] = {}
    for s in sigs:
        spk = G.build_script_pubkey(s)
        ssig = G.build_script_sig(s)
        (AGENT / f"script_w{s['wid']}.hex").write_text(spk.hex() + "\n")
        (AGENT / f"script_w{s['wid']}.asm").write_text(to_asm(spk) + "\n")
        (AGENT / f"scriptsig_w{s['wid']}.hex").write_text(ssig.hex() + "\n")
        shas[f"script_w{s['wid']}"] = sha256(spk)
    shas["funding_synthetic"] = sha256(bytes.fromhex(funding["hex"]))
    shas["spending"] = sha256(bytes.fromhex(spending["hex"]))
    (SCRIPT / "input0.hex").write_text(G.build_script_pubkey(sigs[0]).hex() + "\n")
    (SCRIPT / "input0.asm").write_text(to_asm(G.build_script_pubkey(sigs[0])) + "\n")
    (SCRIPT / "scriptsig0.hex").write_text(G.build_script_sig(sigs[0]).hex() + "\n")

    meta = {
        "network": "signet",
        "address": key["p2wpkh_bech32"],
        "sigma_mod_m": sigma % A.M,
        "m": A.M,
        "delta": A.DELTA,
        "target": A.FINGERPRINT_TARGET,
        "n_items": A.N_ITEMS,
        "k_sel": A.K_SEL,
        "wallets": [{"wid": s["wid"], "r": s["r"], "s": s["s"], "z": s["z"],
                     "target": s["fingerprint_target"], "subset": s["S"], "seal": s["seal"]}
                    for s in sigs],
        "funding_synthetic_txid": funding["txid"],
        "spending_txid": spending["txid"],
        "files": {
            "funding_synthetic.hex": "tx/funding.hex (4 bare anchor outputs, synthetic parent 00..00)",
            "spending.hex": "tx/spending.hex (4 inputs, scriptSig = wid,r,s,z; no signatures)",
            "script_wN.hex/asm": "anchor scriptPubKey per wallet",
            "scriptsig_wN.hex": "scriptSig per wallet",
        },
        "sha256": shas,
    }
    (AGENT / "meta.json").write_text(json.dumps(meta, indent=1))
    return {"funding_txid": funding["txid"], "spending_txid": spending["txid"],
            "sizes": [len(G.build_script_pubkey(s)) for s in sigs],
            "funding_bytes": funding["size"], "spending_bytes": spending["size"],
            "sha256": shas}


if __name__ == "__main__":
    print(json.dumps(main(int(sys.argv[1], 0) if len(sys.argv) > 1 else T.DEFAULT_SIGMA), indent=1))
