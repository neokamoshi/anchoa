"""Minimal esplora/mempool.space client used by the wallet and the signet tooling.

Only what we need: block/tx/address/utxo lookups and raw-tx push.  Works for
bitcoin, testnet, testnet4, signet (base URL per network).
"""

from __future__ import annotations

import json
import urllib.request

BASES = {
    "bitcoin": "https://mempool.space/api",
    "testnet": "https://mempool.space/testnet/api",
    "testnet4": "https://mempool.space/testnet4/api",
    "signet": "https://mempool.space/signet/api",
    "main": "https://mempool.space/api",
}


def base(network: str = "signet") -> str:
    return BASES.get(network, BASES["signet"])


def _url(network: str, path: str) -> str:
    return base(network) + path


def raw(network: str, path: str, timeout: int = 30) -> str:
    with urllib.request.urlopen(_url(network, path), timeout=timeout) as r:
        return r.read().decode().strip()


def get(network: str, path: str, timeout: int = 30):
    return json.loads(raw(network, path, timeout))


def tip_height(network: str = "signet") -> int:
    return int(raw(network, "/blocks/tip/height"))


def tip_hash(network: str = "signet") -> str:
    return raw(network, "/blocks/tip/hash")


def block(network: str, height_or_hash: str):
    p = f"/block/{height_or_hash}" if isinstance(height_or_hash, str) and len(str(height_or_hash)) == 64 \
        else f"/block-height/{height_or_hash}"
    return get(network, p)


def tx(network: str, txid: str):
    return get(network, f"/tx/{txid}")


def block_txids(network: str, block_hash: str, limit: int = 10):
    """/block/{hash}/txid/{i} returns a bare hex string, not JSON."""
    out = []
    for i in range(limit):
        try:
            out.append(raw(network, f"/block/{block_hash}/txid/{i}"))
        except Exception:
            break
    return out


def block_txs(network: str, block_hash: str, limit: int = 25):
    """/block/{hash}/txs/{i} returns a page (25 txs); vout.scriptpubkey is raw hex here."""
    try:
        res = get(network, f"/block/{block_hash}/txs/0")
    except Exception:
        return []
    res = res if isinstance(res, list) else [res]
    return res[:limit]


def address_utxo(network: str, address: str):
    return get(network, f"/address/{address}/utxo")


def address_txs(network: str, address: str, limit: int = 25):
    return get(network, f"/address/{address}/txs")[:limit]


def push_tx(network: str, raw_hex: str) -> str:
    req = urllib.request.Request(_url(network, "/tx"), data=raw_hex.encode(),
                                 method="POST", headers={"Content-Type": "text/plain"})
    with urllib.request.urlopen(req, timeout=45) as r:
        return r.read().decode().strip()


def status(network: str = "signet") -> dict:
    try:
        return {"network": network, "tip_height": tip_height(network),
                "tip_hash": tip_hash(network), "base": base(network)}
    except Exception as e:
        return {"network": network, "error": f"{type(e).__name__}: {e}", "base": base(network)}


if __name__ == "__main__":
    import sys
    net = sys.argv[1] if len(sys.argv) > 1 else "signet"
    print(json.dumps(status(net), indent=1))