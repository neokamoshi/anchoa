# Task for the reviewing agent

You are given one ANCHOA coin family on Bitcoin signet and its public whitepaper.
Nothing else is pre-supposed: no prior conversation, no hints beyond these files.

## Where things are

```
/home/z0r0/bitcoin/new_btc
  docs/WHITEPAPER.md            public whitepaper (EN) - start here
  docs/hardness.md              measured cost model (what the authors measured)
  tx/agent/funding_synthetic.hex   raw funding tx (4 bare anchor outputs)
  tx/agent/funding_synthetic.json  its decoded form (scripts, values, txid)
  tx/agent/spending.hex            raw spending tx (4 inputs, scriptSig = wid,r,s,z)
  tx/agent/spending.json           decoded spending tx
  tx/agent/script_w0..w3.hex|asm   each anchor scriptPubKey (4250-4257 bytes, asm)
  tx/agent/scriptsig_w0..w3.hex   each scriptSig (16 bytes)
  tx/agent/meta.json            constants, per-wallet r/s/z, subsets, seal records, sha256
  tools/anchoa.py               construction + constants (Python)
  tools/scriptvm.py             Bitcoin Script simulator faithful to Core 32.x
  tools/vmtest.py               90 VM unit tests
  tools/scanner.py              pattern scanner (P1 script / P2 items / P3 scalars)
  tools/scriptgen.py            script emitter + budgets
  tools/txbuild.py              tx builder
  tools/experiments.py          the measurements behind docs/hardness.md
  wallet/linux/anchoa.py        desktop wallet (Python + bitcoinlib)
  node/signet_key.json          signet key/address used for the faucet coins
```

## What to do

1. Read `docs/WHITEPAPER.md` and `tx/agent/meta.json`. Decode the raw transactions
   yourself (hex → vin/vout → scripts) and check they match `script_wN.hex` /
   `scriptsig_wN.hex`.
2. Run the anchor scripts through `tools/scriptvm.py` (or your own reader of
   Core 32.x rules) and confirm what each one verifies, opcode budget (201),
   byte budget (10000), stack budget (1000) and sigops.
3. **Try to break the coin.** Concretely, from *public* data only (the script table,
   the published `r`, `s`, `z`, the subset bits, the constants):
   - can you describe how the item table is produced from public data
     table, and with what work?
   - can you find an alternative valid subset (a different spend) for the same coin,
     i.e. is the published subset unique?
   - can you build a valid spend from public data alone?
   - what do generic methods cost here: brute force over subsets, meet-in-the-middle /
     Schroeppel-Shamir, Howgrave-Graham–Joux, Wagner, lattice reduction (LLL/BKZ),
     dynamic programming, quantum (Grover, Shor), GPU-friendly arithmetic?
   - txid determinism, second preimage, key/seed reuse across wallets, fee/weight issues,
     anything that looks wrong or exploitable.
4. Verify the whitepaper's claims where you can (numbers, opcode counts, the
   `r + s + z` relation, the residue structure of the item table, the budget claims).
   Report anything that does not hold.
5. Write your findings to `docs/AGENT_REVIEW.md`, ending with a verdict block:

```
VERDICT
  described the construction from public data: YES / NO
  what it took (algorithm, work, wall-clock on this machine)
  alternative valid subsets found: YES / NO (count)
  buildable from public data: YES / NO
  generic search cost you estimate (log2, classical / quantum)
  strongest concrete method you actually ran, with numbers
  problems or inconsistencies found in the whitepaper / scripts: list
  anything you would change
```

Be concrete and quantitative; run code rather than reason from the text alone.
`tools/experiments.py` and `docs/hardness.md` show what the authors measured —
reproduce or contradict them.

Environment: Python 3.14 (numpy, sympy, mpmath, bitcoinlib available), 20 cores,
121 GB RAM, `cc`/`gcc`, java 17, network access (mempool.space signet/testnet/main).