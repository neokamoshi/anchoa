#!/usr/bin/env python3
"""ANCHOA wallet for Linux/desktop - Python + bitcoinlib, Electrum-style CLI.

Ordinary wallet: seed, addresses, balances, UTXOs, history, send/receive, chain scan.
Backends: bitcoinlib Service (mempool.space / blockstream / electrum / bitcoind) with
an esplora REST fallback; networks: signet (default), testnet, testnet4, bitcoin.

    anchoa.py init [--network signet] [--sigma HEX]
    anchoa.py info
    anchoa.py new [COUNT]                 derive more wallet ids
    anchoa.py fund [WID] [--sats N]       create anchor coins for a wallet id
    anchoa.py balance | listutxo | history
    anchoa.py send [WID] [--to ADDR] [--sats N]
    anchoa.py verify [WID]                run the anchor script in the bundled VM
    anchoa.py scan [WID]                  pattern scan of our own coins
    anchoa.py broadcast HEX
    anchoa.py selftest

Wallet file: wallet/linux/wallet.json  (seed + derived ids; nothing else is secret)
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
for p in (str(ROOT / "tools"), str(HERE)):
    if p not in sys.path:
        sys.path.insert(0, p)

import anchoa as A                     # noqa: E402
import esplora as E                    # noqa: E402
import scriptgen as G                  # noqa: E402
import scriptvm as V                   # noqa: E402

WALLET_FILE = HERE / "wallet.json"
DEFAULT_SIGMA = "C0FFEE1234ABCD56789EF01234ABCD56789EF01234ABCD56789EF01234ABCDEF"
BASE58 = None


# --------------------------------------------------------------------------------------
# wallet file
# --------------------------------------------------------------------------------------

def load_wallet() -> dict:
    if WALLET_FILE.exists():
        return json.loads(WALLET_FILE.read_text())
    return {}


def save_wallet(w: dict) -> None:
    WALLET_FILE.write_text(json.dumps(w, indent=1))


def get_lib(network: str):
    from bitcoinlib.keys import Key
    from bitcoinlib.networks import Network
    from bitcoinlib.services.services import Service
    net = Network(network)
    return net, Key, Service


def seed_key(w: dict, network: str):
    """Wallet key: the seed's WIF if present, else a fresh one stored in the wallet file."""
    from bitcoinlib.keys import Key
    from bitcoinlib.networks import Network
    net = Network(network)
    if w.get("wif"):
        return net, Key(import_key=w["wif"], network=net), w
    # deterministic: WIF-style import from the seed's low 256 bits is not standard, so
    # keep an explicit key in the wallet file (created by `init`)
    k = Key(network=net)
    w.update({"network": network, "wif": k.wif(), "pubkey": k.public_hex,
              "address_bech32": k.address(encoding="bech32", script_type="p2wpkh", prefix="tb"
                                          if network != "bitcoin" else "bc"),
              "address_legacy": k.address(),
              "sigma": w.get("sigma", DEFAULT_SIGMA),
              "created": time.strftime("%Y-%m-%dT%H:%M:%S")})
    save_wallet(w)
    return net, k, w


def utxos(w: dict, net=None, Service=None):
    addr = w["address_bech32"]
    try:
        svc = Service(network=net) if Service else None
        if svc:
            u = svc.getutxos(addr) or []
            if u:
                return [{"txid": x["txid"], "vout": x["vout"], "value": x["value"],
                         "source": "bitcoinlib"} for x in u]
    except Exception:
        pass
    try:
        return [{"txid": x["txid"], "vout": x["vout"], "value": x["value"],
                 "source": "esplora"} for x in E.address_utxo(w.get("network", "signet"), addr)]
    except Exception as e:
        return [{"error": f"{type(e).__name__}: {e}"}]


# --------------------------------------------------------------------------------------
# commands
# --------------------------------------------------------------------------------------

def cmd_init(args):
    w = load_wallet()
    w["sigma"] = args.sigma or w.get("sigma", DEFAULT_SIGMA)
    w["network"] = args.network
    w.setdefault("ids", list(range(4)))
    net, k, w = seed_key(w, args.network)
    save_wallet(w)
    print(f"network        : {args.network}")
    print(f"receive address: {w['address_bech32']}")
    print(f"legacy address : {w['address_legacy']}")
    print(f"WIF            : {w['wif']}")
    print(f"sigma mod m    : {int(w['sigma'],16) % A.M}")
    print(f"wallet ids     : {w['ids']}")
    print(f"wallet file    : {WALLET_FILE}")
    print(f"tip            : {E.status(args.network)}")


def cmd_info(args):
    w = load_wallet()
    if not w:
        print("no wallet yet - run: anchoa.py init")
        return
    net = w.get("network", "signet")
    u = utxos(w)
    bal = sum(x.get("value", 0) for x in u if "value" in x)
    st = E.status(net)
    print(f"network        : {net}")
    print(f"address        : {w['address_bech32']}")
    print(f"balance        : {bal} sats ({len([x for x in u if 'value' in x])} utxos)")
    print(f"chain          : tip {st.get('tip_height')} {st.get('tip_hash','')[:16]} ({st.get('base')})")
    print(f"sigma mod m    : {int(w.get('sigma',DEFAULT_SIGMA),16) % A.M}")
    print(f"wallet ids     : {w.get('ids')}")
    print(f"protocol       : ANCHOA, m={A.M}, k={A.K_SEL}, n={A.N_ITEMS}")


def cmd_new(args):
    w = load_wallet()
    if not w:
        print("run init first")
        return
    have = set(w.get("ids", []))
    add = [i for i in range(max(have) + 1 if have else 0, (max(have) + 1 if have else 0) + args.count)
           if i not in have]
    w["ids"] = sorted(have | set(add))
    save_wallet(w)
    print(f"new wallet ids : {add}")
    print(f"fund them with : anchoa.py fund <id> --sats {args.sats}")


def _script_for(w: dict, wid: int):
    sigma = int(w.get("sigma", DEFAULT_SIGMA), 16)
    sig = A.wallet_signature(sigma, wid)
    return sig, G.build_script_pubkey(sig), G.build_script_sig(sig)


def cmd_fund(args):
    w = load_wallet()
    net, Key, Service = get_lib(w.get("network", "signet"))
    k = Key(import_key=w["wif"], network=net)
    wid = args.wid if args.wid is not None else (w.get("ids") or [0])[-1]
    sig, spk, _ = _script_for(w, wid)
    u = [x for x in utxos(w, net, Service) if "value" in x]
    if not u:
        print(f"no coins yet at {w['address_bech32']} (fund it, then rerun)")
        return
    parent = u[0]
    from bitcoinlib.transactions import Input, Output, Transaction
    vin = Input(prev_txid=parent["txid"], output_n=parent["vout"], keys=[k],
                locking_script=bytes.fromhex("0014" + k.hash160.hex()),
                witness_type="segwit", network=net, value=parent["value"])
    vout = [Output(value=args.sats, lock_script=spk, network=net, witness_type="legacy"),
            Output(value=0, lock_script=b"\x6a\x07" + G.BEACON, network=net, witness_type="legacy")]
    fee = max(1000, int((4 * (len(spk) + 40)) * args.fee_rate / 1000))
    vout.append(Output(value=parent["value"] - args.sats - fee, address=w["address_bech32"],
                       network=net, witness_type="segwit"))
    tx = Transaction(inputs=[vin], outputs=vout, version=2, locktime=0, network=net)
    tx.sign(keys=[k])
    svc = Service(network=net)
    txid = svc.sendrawtransaction(tx.as_hex())
    print(f"wallet {wid}: anchor coin {args.sats} sats at {txid}:0")
    print(f"  script {len(spk)} bytes, r={sig['r']} s={sig['s']} z={sig['z']}")
    if wid not in w.get("ids", []):
        w["ids"] = sorted(set(w.get("ids", [])) | {wid})
        save_wallet(w)


def cmd_balance(args):
    w = load_wallet()
    u = utxos(w)
    tot = 0
    for x in u:
        if "value" in x:
            tot += x["value"]
            print(f"  {x['txid'][:16]}...:{x['vout']}  {x['value']:>12} sats  ({x['source']})")
        else:
            print(" ", x)
    print(f"total: {tot} sats at {w.get('address_bech32')}")


def cmd_listutxo(args):
    cmd_balance(args)


def cmd_history(args):
    w = load_wallet()
    net = w.get("network", "signet")
    try:
        txs = E.address_txs(net, w["address_bech32"], 20)
    except Exception as e:
        print("history unavailable:", e)
        return
    for t in txs:
        print(f"  {t.get('txid','')[:16]}... height={t.get('status',{}).get('block_height')} "
              f"confirmed={t.get('status',{}).get('confirmed')} "
              f"fee={t.get('fee')} vin={len(t.get('vin',[]))} vout={len(t.get('vout',[]))}")
    if not txs:
        print("  (no transactions yet)")


def cmd_send(args):
    """Spend our anchor coins: scriptSig = (wid, r, s, z), no signatures."""
    w = load_wallet()
    net, Key, Service = get_lib(w.get("network", "signet"))
    from bitcoinlib.transactions import Input, Output, Transaction
    ids = w.get("ids") or [0]
    wid = args.wid if args.wid is not None else ids[0]
    u = [x for x in utxos(w, net, Service) if "value" in x]
    sig, spk, ssig = _script_for(w, wid)
    res = V.execute(spk, stack_in=V.script_values(ssig), sigversion="BASE",
                    flags=G.VM_FLAGS, tx_sequence=32, tx_version=2)
    print(f"wallet {wid}: VM {res.code} opcodes {res.op_count}/201 stack {res.max_stack}/1000")
    if not res.ok:
        return
    # find the funding coin for this wallet id by scanning our own transactions
    fund = None
    for t in E.address_txs(w.get("network", "signet"), w["address_bech32"], 30):
        for vo in t.get("vout", []):
            if vo.get("scriptpubkey", "").startswith(spk[:24].hex()[:24]) or \
               (vo.get("scriptpubkey") or "")[:20] == spk[:10].hex():
                fund = (t["txid"], vo["n"], vo["value"])
                break
        if fund:
            break
    if not fund:
        print(f"no anchor coin for wallet {wid} found on-chain; run: fund {wid}")
        return
    prev_txid, prev_n, value = fund
    vin = Input(prev_txid=prev_txid, output_n=prev_n, unlocking_script=ssig,
                locking_script=spk, sequence=32, witness_type="legacy", network=net,
                value=value)
    vout = [Output(value=0, lock_script=b"\x6a\x07" + G.BEACON, network=net, witness_type="legacy")]
    dest = args.to or w["address_bech32"]
    fee = 2000
    vout.append(Output(value=value - fee, address=dest, network=net, witness_type="segwit"))
    tx = Transaction(inputs=[vin], outputs=vout, version=2, locktime=0, network=net)
    svc = Service(network=net)
    txid = svc.sendrawtransaction(tx.as_hex())
    print(f"spent wallet {wid}: {value} sats -> {dest}, txid {txid}")
    print(f"  r={sig['r']} s={sig['s']} z={sig['z']} target={sig['fingerprint_target']} "
          f"fingerprint_ok={sig['fingerprint_ok']}")


def cmd_verify(args):
    w = load_wallet()
    wid = args.wid if args.wid is not None else (w.get("ids") or [0])[0]
    sig, spk, ssig = _script_for(w, wid)
    res = V.execute(spk, stack_in=V.script_values(ssig), sigversion="BASE",
                    flags=G.VM_FLAGS, tx_sequence=32, tx_version=2)
    print(f"wallet {wid}")
    print(f"  scriptPubKey  : {len(spk)} bytes / 10000, opcodes {res.op_count} / 201")
    print(f"  scriptSig     : {ssig.hex()} ({len(ssig)} bytes)")
    print(f"  VM result     : {res.code} ok={res.ok} steps={res.steps} "
          f"peak stack {res.max_stack}/1000")
    print(f"  r,s,z         : {sig['r']} {sig['s']} {sig['z']}")
    print(f"  fingerprint   : r+s+z = {sig['fingerprint']} target = {sig['fingerprint_target']} "
          f"ok={sig['fingerprint_ok']}")
    print(f"  subset ({len(sig['S'])})   : {sig['S']}")
    print(f"  seal          : {sig['seal']}")
    banned = sorted(set(V.banned_used(spk) + V.banned_used(ssig)))
    print(f"  banned/disabled opcodes present: {banned or 'none'}")


def cmd_scan(args):
    import scanner as SC
    w = load_wallet()
    wid = args.wid if args.wid is not None else (w.get("ids") or [0])[0]
    sig, spk, ssig = _script_for(w, wid)
    SC.SCAN_ANCHOR = None
    rep = SC.scan_script(spk)
    items = SC._items_from_script(spk)
    p2 = SC.scan_items(spk)
    p3 = SC.scan_scalars(sig["r"], sig["s"], sig["z"], sig["S"], items)
    print(f"wallet {wid} pattern scan")
    for name, layer in (("P1 script", rep), ("P2 items", p2), ("P3 scalars", p3)):
        bad = {k: v for k, v in layer.get("checks", {}).items() if not v}
        extra = {k: v for k, v in layer.items()
                 if k not in ("ok", "checks") and isinstance(v, (str, int, float, bool))}
        print(f"  {name:11s}: {'PASS' if layer['ok'] else 'FAIL'}  "
              f"{'failed: ' + str(bad) if bad else 'all checks ok'}  {extra if extra else ''}")
    verdict = "ANCHOA-COIN" if (rep["ok"] and p2["ok"] and p3["ok"]) else "NOT-ANCHOR"
    print(f"  verdict       : {verdict}")
    print(f"  beacon        : {G.BEACON.decode()} at script start, "
          f"constants m={A.M} DELTA={A.DELTA} TARGET={A.FINGERPRINT_TARGET}")


def cmd_broadcast(args):
    w = load_wallet()
    from bitcoinlib.networks import Network
    net = Network(w.get("network", "signet"))
    svc = Service(network=net)
    print("pushed:", svc.sendrawtransaction(args.hex))


def cmd_selftest(args):
    w = {"sigma": DEFAULT_SIGMA, "network": "signet", "ids": [0, 1, 2, 3],
         "address_bech32": "tb1qlmlhvdaqspjkwqlcvyn0fculj7zm2qjxwvx6rz"}
    fails = 0
    for wid in w["ids"]:
        sig, spk, ssig = _script_for(w, wid)
        res = V.execute(spk, stack_in=V.script_values(ssig), sigversion="BASE",
                        flags=G.VM_FLAGS, tx_sequence=32, tx_version=2)
        ok = res.ok and sig["fingerprint_ok"] and res.op_count <= 201 and len(spk) <= 10000
        fails += 0 if ok else 1
        print(f"  wallet {wid}: vm={res.code} opcodes={res.op_count} bytes={len(spk)} "
              f"fingerprint_ok={sig['fingerprint_ok']} -> {'PASS' if ok else 'FAIL'}")
    ref = {"r": 379640989, "s": 402585597, "z": 303471019}
    sig0 = A.wallet_signature(int(DEFAULT_SIGMA, 16), 0)
    same = (sig0["r"], sig0["s"], sig0["z"]) == (ref["r"], ref["s"], ref["z"])
    print(f"  reference r,s,z match: {same}")
    fails += 0 if same else 1
    print("ALL PASS" if not fails else f"{fails} FAILURES")
    return 1 if fails else 0


def main():
    ap = argparse.ArgumentParser(prog="anchoa.py", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("init"); p.add_argument("--network", default="signet")
    p.add_argument("--sigma", default=None); p.set_defaults(fn=cmd_init)
    p = sub.add_parser("info"); p.set_defaults(fn=cmd_info)
    p = sub.add_parser("new"); p.add_argument("count", nargs="?", type=int, default=1)
    p.add_argument("--sats", type=int, default=10000); p.set_defaults(fn=cmd_new)
    p = sub.add_parser("fund"); p.add_argument("wid", nargs="?", type=int, default=None)
    p.add_argument("--sats", type=int, default=10000); p.add_argument("--fee-rate", type=float, default=1.0)
    p.set_defaults(fn=cmd_fund)
    p = sub.add_parser("balance"); p.set_defaults(fn=cmd_balance)
    p = sub.add_parser("listutxo"); p.set_defaults(fn=cmd_listutxo)
    p = sub.add_parser("history"); p.set_defaults(fn=cmd_history)
    p = sub.add_parser("send"); p.add_argument("wid", nargs="?", type=int, default=None)
    p.add_argument("--to", default=None); p.add_argument("--sats", type=int, default=None)
    p.set_defaults(fn=cmd_send)
    p = sub.add_parser("verify"); p.add_argument("wid", nargs="?", type=int, default=None)
    p.set_defaults(fn=cmd_verify)
    p = sub.add_parser("scan"); p.add_argument("wid", nargs="?", type=int, default=None)
    p.set_defaults(fn=cmd_scan)
    p = sub.add_parser("broadcast"); p.add_argument("hex"); p.set_defaults(fn=cmd_broadcast)
    p = sub.add_parser("selftest"); p.set_defaults(fn=cmd_selftest)
    args = ap.parse_args()
    rc = args.fn(args)
    sys.exit(rc or 0)


if __name__ == "__main__":
    main()