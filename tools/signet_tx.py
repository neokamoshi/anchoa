"""ANCHOA on signet: fund the anchor scripts, spend them, publish and confirm.

Uses bitcoinlib (Network('signet'), Key, Input/Output/Transaction, Service) for the
wallet plumbing and tools/anchoa.py + tools/scriptgen.py for the anchor construction,
tools/scriptvm.py for re-verification before publishing, and tools/esplora.py for
mempool.space/signet lookups.

    python3 tools/signet_tx.py                 # build + push + confirm (waits for coins)
    python3 tools/signet_tx.py --sats-each 10000 --fee-rate 1.0 --wait 600
    python3 tools/signet_tx.py --dry-run       # build only, print sizes/fees/txids
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import anchoa as A
import esplora as E
import scriptgen as G
import scriptvm as V
from bitcoinlib.keys import Key
from bitcoinlib.networks import Network
from bitcoinlib.services.services import Service
from bitcoinlib.transactions import Input, Output, Transaction

ROOT = Path(__file__).resolve().parent.parent
TXDIR = ROOT / "tx"
NODE = ROOT / "node"
NETWORK = "signet"


def load_key():
    info = json.loads((NODE / "signet_key.json").read_text())
    net = Network(NETWORK)
    key = Key(import_key=info["wif"], network=net)
    return net, key, info


def anchor_scripts(sigma: int, wids):
    sigs = [A.wallet_signature(sigma, w) for w in wids]
    return sigs


def build_funding(net, key, sigs, sats_each, parent_utxos, fee_rate):
    """Parent input (P2WPKH, signed) -> 4 bare anchor outputs + OP_RETURN annex + change."""
    total_in = sum(u["value"] for u in parent_utxos)
    vin = []
    for u in parent_utxos:
        vin.append(Input(prev_txid=u["txid"], output_n=u["vout"], keys=[key],
                         locking_script=bytes.fromhex("0014" + key.hash160.hex()),
                         witness_type="segwit", network=net, value=u["value"]))
    vout = []
    for sig in sigs:
        vout.append(Output(value=sats_each, lock_script=G.build_script_pubkey(sig),
                           network=net, witness_type="legacy"))
    vout.append(Output(value=0, lock_script=b"\x6a\x07" + G.BEACON, network=net,
                       witness_type="legacy"))
    # fee estimate from the serialized weight of the (huge) anchor outputs
    weight_est = sum(4 * (len(o.lock_script) + 9) for o in vout) + 4 * (len(vin[0].locking_script) + 60) + 400
    fee = max(1000, int(weight_est * fee_rate / 1000))
    change = total_in - sats_each * len(sigs) - fee
    if change < 546:
        raise SystemExit(f"not enough coins: in={total_in} need>={sats_each*len(sigs)+fee+546}")
    vout.append(Output(value=change, address=key.address(encoding="bech32",
                                                         script_type="p2wpkh", prefix="tb"),
                       network=net, witness_type="segwit"))
    tx = Transaction(inputs=vin, outputs=vout, version=2, locktime=0, network=net)
    tx.sign(keys=[key])
    return tx, {"total_in": total_in, "fee_est": fee, "change": change,
                "weight_est": weight_est, "sats_each": sats_each}


def build_spending(net, sigs, funding_txid, sats_each, fee_rate, change_addr):
    """4 bare-script inputs, scriptSig = (wid, r, s, z), no signatures at all."""
    vin = []
    for i, sig in enumerate(sigs):
        spk = G.build_script_pubkey(sig)
        ssig = G.build_script_sig(sig)
        # re-verify with the simulator before publishing
        res = V.execute(spk, stack_in=V.script_values(ssig), sigversion="BASE",
                        flags=G.VM_FLAGS, tx_sequence=G.SEQUENCE if hasattr(G, "SEQUENCE") else 32,
                        tx_version=2)
        if not res.ok:
            raise SystemExit(f"wallet {sig['wid']}: script failed in VM ({res.code})")
        vin.append(Input(prev_txid=funding_txid, output_n=i, unlocking_script=ssig,
                         locking_script=spk, sequence=32, witness_type="legacy",
                         network=net, value=sats_each))
    vout = [Output(value=0, lock_script=b"\x6a\x07" + G.BEACON, network=net,
                   witness_type="legacy"),
            Output(value=sats_each * len(sigs) - fee_rate * 20, address=change_addr,
                   network=net, witness_type="segwit")]
    tx = Transaction(inputs=vin, outputs=vout, version=2, locktime=0, network=net)
    return tx, {"inputs": len(vin), "sigops": 0,
                "script_bytes": [len(v.locking_script) for v in vin],
                "scriptsig_bytes": [len(v.unlocking_script) for v in vin],
                "vm_ok": [True] * len(vin)}


def push(net, tx):
    svc = Service(network=net)
    raw = tx.as_hex()
    txid = svc.sendrawtransaction(raw)
    return txid, raw


def status(txid):
    try:
        return E.get(NETWORK, f"/tx/{txid}")
    except Exception as e:
        return {"error": str(e)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sats-each", type=int, default=10_000)
    ap.add_argument("--fee-rate", type=float, default=1.0, help="sat per vByte")
    ap.add_argument("--wids", default="0,1,2,3")
    ap.add_argument("--wait", type=int, default=900, help="seconds to wait for coins")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    net, key, info = load_key()
    sigma = int(info["sigma"], 16)
    wids = [int(x) for x in args.wids.split(",")]
    addr = info["p2wpkh_bech32"]
    print(f"signet address {addr}  (WIF {info['wif'][:12]}...)")

    svc = Service(network=net)

    def norm(x):
        txid = x.get("txid") or x.get("txid_hex") or ""
        vn = x.get("vout", x.get("output_n", x.get("index_n", 0)))
        val = x.get("value", x.get("satoshis", x.get("value_int", 0)))
        return {"txid": txid, "vout": int(vn), "value": int(val)}

    utxos, deadline = [], time.time() + args.wait
    while not utxos and time.time() < deadline:
        try:
            raw_u = svc.getutxos(addr) or []
            utxos = [norm(x) for x in raw_u if x.get("txid")]
        except Exception as e:
            print("  getutxos:", type(e).__name__, str(e)[:80])
        if not utxos:
            try:
                utxos = [norm(x) for x in E.address_utxo(NETWORK, addr)]
            except Exception:
                pass
        if not utxos:
            print(f"  waiting for coins on signet ... ({int(deadline-time.time())}s left)")
            time.sleep(10)
    if not utxos:
        raise SystemExit(f"no UTXOs for {addr} yet")
    print(f"UTXOs: {utxos}")

    sigs = anchor_scripts(sigma, wids)
    fund, fmeta = build_funding(net, key, sigs, args.sats_each, utxos, args.fee_rate)
    print(f"funding: in={fmeta['total_in']} fee_est={fmeta['fee_est']} change={fmeta['change']} "
          f"weight_est={fmeta['weight_est']} outputs={[len(o.lock_script) for o in fund.outputs]}")
    spend, smeta = build_spending(net, sigs, "0" * 64, args.sats_each, args.fee_rate, addr)
    print(f"spending: {smeta}")

    TXDIR.mkdir(exist_ok=True)
    (TXDIR / "signet_funding.hex").write_text(fund.as_hex() + "\n")
    (TXDIR / "signet_spending.hex").write_text(spend.as_hex() + "\n")
    (TXDIR / "signet_wallets.json").write_text(json.dumps(
        [{"wid": s["wid"], "r": s["r"], "s": s["s"], "z": s["z"],
          "target": s["fingerprint_target"], "subset": s["S"], "seal": s["seal"]} for s in sigs],
        indent=1))

    if args.dry_run:
        print("dry run: txids not published")
        print("funding tx hex sha:", __import__("hashlib").sha256(fund.as_hex().encode()).hexdigest()[:32])
        return

    f_txid, f_raw = push(net, fund)
    print(f"funding pushed: {f_txid}  (raw {len(f_raw)} hex chars)")
    # the spending tx must reference the funding txid
    spend2, _ = build_spending(net, sigs, f_txid, args.sats_each, args.fee_rate, addr)
    s_txid, s_raw = push(net, spend2)
    print(f"spending pushed: {s_txid}  (raw {len(s_raw)} hex chars)")

    for label, txid in (("funding", f_txid), ("spending", s_txid)):
        for _ in range(30):
            st = status(txid)
            if st.get("status", {}).get("confirmed") or st.get("block_height"):
                print(f"{label}: confirmed in block {st.get('status',{}).get('block_height')} "
                      f"{st.get('status',{}).get('block_hash','')[:16]}")
                break
            time.sleep(5)
        else:
            print(f"{label}: {st.get('status')}")

    (TXDIR / "signet_chain.json").write_text(json.dumps({
        "network": NETWORK, "address": addr, "sigma_mod_m": sigma % A.M,
        "funding_txid": f_txid, "spending_txid": s_txid,
        "funding_meta": fmeta, "spending_meta": smeta,
        "wallets": [{"wid": s["wid"], "r": s["r"], "s": s["s"], "z": s["z"],
                     "fingerprint": s["fingerprint"], "target": s["fingerprint_target"],
                     "subset": s["S"]} for s in sigs],
        "utxo": [{"txid": f_txid, "vout": i, "satoshis": args.sats_each} for i in range(len(sigs))],
    }, indent=1))
    print(f"wrote {TXDIR}/signet_*.hex|json")


if __name__ == "__main__":
    main()