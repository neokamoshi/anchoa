"""Run the ANCHOA coin family on a local chain and let Bitcoin Core validate it.

Public signet relays only standard outputs, and a bare 4.25 KB scriptPubKey is
never standard, so the anchors are published on a local regtest chain instead
(bitcoind 27.1, -acceptnonstdtxn=1).  Core then does the real work: it runs the
anchor script in its own interpreter, enforces the 201-opcode budget, the 10 KB
script size, the 1000-item stack, CScriptNum ranges and OP_CHECKSEQUENCEVERIFY.

    python3 tools/local_chain.py                 # mine, fund, spend, confirm
    python3 tools/local_chain.py --sats-each 20000 --conf node/bitcoin_rt.conf
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import anchoa as A
import scriptgen as G
import scriptvm as V
import txbuild as T

ROOT = Path(__file__).resolve().parent.parent
TXDIR = ROOT / "tx"
def _find_bitcoind() -> Path:
    """Locate bitcoind/bitcoin-cli: $BITCOIND_DIR, then the usual places, then PATH."""
    import os, shutil
    for cand in (os.environ.get("BITCOIND_DIR"), os.environ.get("BITCOIN_DIR"),
                 "/home/z0r0/btcpay_research/tools/bitcoin-27.1/bin",
                 "/usr/local/bin", "/usr/bin", "/opt/homebrew/bin"):
        if cand and (Path(cand) / "bitcoind").exists():
            return Path(cand)
    found = shutil.which("bitcoind")
    if found:
        return Path(found).parent
    raise SystemExit("bitcoind not found: set BITCOIND_DIR or put bitcoind on PATH")


BITCOIND = _find_bitcoind()
DEFAULT_CONF = Path(os.environ.get("ANCHOA_RT_CONF", ROOT / "node" / "bitcoin_rt.conf"))
WIDS = (0, 1, 2, 3)
SCRIPT_FLAGS = G.VM_FLAGS           # same flag set the desktop wallet verifies with
TX_SEQUENCE = 32


DATADIR = Path(os.environ.get("ANCHOA_RT_DATADIR", ROOT / "node" / "data_rt"))
RPC_FLAGS = ["-regtest", f"-datadir={DATADIR}", "-rpcport=18543",
             "-rpcuser=anchoa", "-rpcpassword=anchoa"]


def cli(conf: Path, *args: str) -> str:
    cmd = [str(BITCOIND / "bitcoin-cli")] + RPC_FLAGS + [str(x) for x in args]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    if p.returncode != 0:
        raise RuntimeError(f"bitcoin-cli {' '.join(args[:2])}: {p.stderr.strip()[:400]}")
    return p.stdout.strip()


def cli_json(conf: Path, *args: str):
    return json.loads(cli(conf, *args))


def start(conf: Path) -> None:
    try:
        cli_json(conf, "getblockchaininfo")
        return
    except Exception:
        pass
    subprocess.run([str(BITCOIND / "bitcoind"), "-regtest",
                    f"-datadir={DATADIR}", "-dbcache=64", "-dnsseed=0",
                    "-listen=0", "-rpcport=18543", "-rpcuser=anchoa", "-rpcpassword=anchoa",
                    "-acceptnonstdtxn=1", "-daemon"],
                   capture_output=True, text=True, timeout=120)
    for _ in range(60):
        time.sleep(1)
        try:
            cli_json(conf, "getblockchaininfo")
            return
        except Exception:
            continue
    raise RuntimeError("bitcoind did not come up")


def u32(v: int) -> bytes:
    return (v & 0xFFFFFFFF).to_bytes(4, "little")


def u64(v: int) -> bytes:
    return (v & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little")


def varint(v: int) -> bytes:
    if v < 0xFD:
        return bytes([v])
    if v <= 0xFFFF:
        return b"\xfd" + (v & 0xFFFF).to_bytes(2, "little")
    return b"\xfe" + u32(v)


def script_bytes(s: bytes) -> bytes:
    return varint(len(s)) + s


def raw_tx(vin: list[dict], vout: list[tuple[int, bytes]], version: int = 2,
           locktime: int = 0) -> str:
    """Legacy serialisation: CTxIn{prevout,vout,scriptSig,sequence}, CTxOut{amount,script}."""
    raw = bytearray(u32(version)) + varint(len(vin))
    for i in vin:
        raw += bytes.fromhex(i["txid"])[::-1] + u32(i["vout"]) + \
               script_bytes(bytes.fromhex(i.get("script", ""))) + u32(i.get("sequence", 0xFFFFFFFF))
    raw += varint(len(vout))
    for amount, script in vout:
        raw += u64(amount) + script_bytes(script)
    raw += u32(locktime)
    return raw.hex()


def _spk_hex(v) -> str:
    spk = v.get("scriptpubkey") or v.get("scriptPubKey") or {}
    return spk.get("hex", "") if isinstance(spk, dict) else str(spk)


def txid_of(raw_hex: str) -> str:
    import hashlib
    return hashlib.sha256(hashlib.sha256(bytes.fromhex(raw_hex)).digest()).digest()[::-1].hex()


def main() -> dict:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sats-each", type=int, default=20_000)
    ap.add_argument("--fee-sat", type=int, default=2_000)
    ap.add_argument("--conf", default=str(DEFAULT_CONF))
    ap.add_argument("--wids", default="0,1,2,3")
    a = ap.parse_args()
    conf = Path(a.conf)
    wids = [int(x) for x in a.wids.split(",")]
    start(conf)

    try:
        cli_json(conf, "createwallet", "anchoa4")
    except Exception:
        pass                                        # wallet already there

    sigma = T.DEFAULT_SIGMA
    sigs = [A.wallet_signature(sigma, w) for w in wids]
    spk = [G.build_script_pubkey(s) for s in sigs]
    ssig = [G.build_script_sig(s) for s in sigs]
    for pp, ss in zip(spk, ssig):
        r = V.execute(pp, stack_in=V.script_values(ss), sigversion="BASE", flags=SCRIPT_FLAGS, tx_sequence=TX_SEQUENCE, tx_version=2)
        assert r.ok, (r.error, r.opcodes)

    addr = cli(conf, "getnewaddress")
    key = json.loads((ROOT / "node" / "signet_key.json").read_text())
    our_spk = bytes.fromhex("0014" + key["hash160"])
    height0 = cli_json(conf, "getblockchaininfo")["blocks"]
    if height0 < 105:
        cli_json(conf, "generatetoaddress", str(105 - height0), addr)

    utxos = cli_json(conf, "listunspent", 0, 9999999)
    need = a.sats_each * len(sigs) + a.fee_sat
    picked, total = [], 0
    for u in sorted(utxos, key=lambda u: -u["amount"]):
        if total >= need:
            break
        picked.append(u); total += int(round(u["amount"] * 1e8))
    assert total >= need, f"need {need} sats, have {total}"
    ins = [{"txid": u["txid"], "vout": u["vout"]} for u in picked]
    anchors = a.sats_each * len(sigs)
    fee = a.fee_sat
    for _ in range(4):                      # regtest relay floor is 1 sat/vByte
        vouts = [(a.sats_each, spk[i]) for i in range(len(sigs))] + [(total - anchors - fee, our_spk)]
        raw = raw_tx(ins, vouts)
        want = len(bytes.fromhex(raw)) + 500
        if want <= fee:
            break
        fee = want
    need = anchors + fee
    signed = cli_json(conf, "signrawtransactionwithwallet", raw)
    assert signed["complete"], signed.get("errors")
    f_txid = cli(conf, "sendrawtransaction", signed["hex"])
    blocks_f = cli_json(conf, "generatetoaddress", "1", addr)
    bh_f = blocks_f[0]
    blk_f = cli_json(conf, "getblock", bh_f, "2")
    assert f_txid in [x["txid"] for x in blk_f["tx"]], "funding tx not in the mined block"
    height_f = blk_f["height"]
    fund = cli_json(conf, "getrawtransaction", f_txid, "1", bh_f)
    print(f"[local] funding {f_txid} in block {height_f} ({bh_f[:16]})", flush=True)

    annex = b"\x6a" + G.BEACON + u32(A.M)
    # sequence 32 (>= the script's OP_CHECKSEQUENCEVERIFY anchor of 8); with the
    # BIP68 type bit clear this is a HEIGHT lock: final 32 blocks after funding
    seq = 32
    ins2 = [{"txid": f_txid, "vout": i, "sequence": seq, "script": ssig[i].hex()}
            for i in range(len(sigs))]
    fee2 = max(a.fee_sat, len(bytes.fromhex(raw_tx(ins2, [(0, annex), (0, our_spk)]))) + 500)
    raw2 = raw_tx(ins2, [(0, annex), (anchors - fee2, our_spk)])
    assert raw2[:8] == "02000000", raw2[:8]
    s_txid = None
    for attempt in range(4):                            # BIP68 needs 32 blocks of depth
        cli_json(conf, "generatetoaddress", "33", addr)
        try:
            accept = cli_json(conf, "testmempoolaccept", json.dumps([raw2]))
            s_txid = cli(conf, "sendrawtransaction", raw2)
            break
        except RuntimeError as e:
            print(f"[local] spending attempt {attempt}: {str(e)[-120:]}", flush=True)
    assert s_txid, "spending tx never accepted"
    blocks_s = cli_json(conf, "generatetoaddress", "1", addr)
    print(f"[local] spending {s_txid}", flush=True)
    time.sleep(1)
    bh_s = blocks_s[0]
    height_s = cli_json(conf, "getblockheader", bh_s)["height"]
    spent = cli_json(conf, "getrawtransaction", s_txid, "1", bh_s)
    fund = cli_json(conf, "getrawtransaction", f_txid, "1", bh_f)
    info = cli_json(conf, "getblockchaininfo")
    res = {
        "chain": info["chain"],
        "core": "bitcoin-core 27.1",
        "address": addr,
        "sigma_mod_m": sigma % A.M,
        "wallets": [{"wid": s["wid"], "r": s["r"], "s": s["s"], "z": s["z"],
                     "script_bytes": len(p), "opcodes": G.op_count(p),
                     "scriptsig": ss.hex(),
                     "vm": V.execute(p, stack_in=V.script_values(ss), sigversion="BASE", flags=SCRIPT_FLAGS | {"CLEANSTACK"}, tx_sequence=TX_SEQUENCE, tx_version=2).ok}
                    for i, (s, p, ss) in enumerate(zip(sigs, spk, ssig))],
        "funding_txid": f_txid,
        "funding_block": height_f, "funding_block_hash": bh_f,
        "funding_size": fund["size"],
        "our_change_script": our_spk.hex(),
        "funding_vout_scripts": [len(bytes.fromhex(_spk_hex(v))) for v in fund["vout"]],
        "spending_txid": s_txid,
        "spending_block": height_s, "spending_block_hash": bh_s,
        "spending_size": spent["size"],
        "mempool_accept": accept[0],
        "inputs": [{"txid": u["txid"], "vout": u["vout"], "sats": int(round(u["amount"] * 1e8))}
                   for u in picked],
        "coinbase_height": height0,
        "fee_sat": fee, "fee_sat_spending": fee2,
    }
    TXDIR.mkdir(exist_ok=True)
    (TXDIR / "local_funding.hex").write_text(fund["hex"] + "\n")
    (TXDIR / "local_spending.hex").write_text(spent["hex"] + "\n")
    (TXDIR / "local_chain.json").write_text(json.dumps(res, indent=1))
    print(json.dumps(res, indent=1))
    return res




def A_u32(v: int) -> bytes:
    return (v & 0xFFFFFFFF).to_bytes(4, "little")


if __name__ == "__main__":
    main()