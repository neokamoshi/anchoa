# ANCHOA

A coin family that lives entirely in **Bitcoin Script**: one input is one bare legacy
script (~3.7 KB, 199 opcodes of 201, 0 sigops) that publishes 256 public items in
three forms, sums 20 of them three times over, and checks

```
r = Σ a_j      s = Σ j·a_j      z = Σ a_j²      r + s + z = DELTA + 30·m
```

against `(wid, r, s, z)` pushed in the scriptSig. **Spending needs no signature** —
no `OP_CHECKSIG*`, no `OP_HASH*`, no `OP_SHA*`/`OP_RIPEMD160`, no `OP_MUL/DIV/MOD/
AND/OR/XOR/SHIFT/CAT`. Only pushes, `OP_ADD`, comparisons, `OP_PICK` and
`OP_CHECKSEQUENCEVERIFY`.

Security does not rest on a discrete log or a hash. Items live in a smooth modulus
`m = 35 791 291 = 1 + 2·3²·5·17·149·157` with `m ≤ 2³¹/(3k)`, so every partial sum
stays inside a 4-byte `CScriptNum`; the generic search methods cost 2^48.9…2^97.8
(Grover over candidates, HJ, DP, Wagner, brute force) and Shor/Pollard-rho have
nothing to bite on.

## Repository layout

```
tools/anchoa.py         constants, item table, wallet sealing, budgets
tools/scriptgen.py      scriptPubKey + scriptSig emitter (reference)
tools/scriptvm.py       Bitcoin Script interpreter faithful to Core 32.x
tools/vmtest.py         92 VM tests
tools/txbuild.py        funding (4 anchors) + spending transactions
tools/scanner.py        P1/P2/P3 pattern scan -> ANCHOA-COIN
tools/experiments.py    measured hardness -> docs/hardness.{md,json}
tools/local_chain.py    mine on regtest and let Bitcoin Core validate the anchors
tools/signet_tx.py      signet build/push/confirm (bitcoinlib + esplora)
tools/agent_package.py  rebuild the review bundle
wallet/linux/anchoa.py  desktop wallet: Python 3 + bitcoinlib, Electrum-style CLI
wallet/android/         Android wallet: Kotlin, Gradle, Compose UI, AnchoaCore port
script/ tx/             emitted scripts and transactions (hex + asm + json)
docs/                   whitepaper (EN) + hardness measurements
spec/                   SECURITY.md, ANCHOA_ANCHOR.md, SOLVER_RECOGNITION.md
vectors/                shipped vectors for Core tests
pull/                   the bitcoin/bitcoin pull request (patches, tests, docs)
```

## Quick start

```
python3 -m venv .venv && . .venv/bin/activate
pip install bitcoinlib
./verify.sh                                    # everything below, in order
python3 tools/vmtest.py                        # 92 VM tests            -> ALL PASS
python3 tools/scriptgen.py                     # script + scriptSig     -> EVAL_TRUE
python3 tools/txbuild.py                       # tx/funding.hex|json, spending
python3 tools/scanner.py                       # P1/P2/P3               -> ANCHOA-COIN
python3 tools/local_chain.py                   # regtest + Core 27.1 validation
(cd wallet/linux && python3 anchoa.py selftest)
```

Android / JVM core (no Android SDK required):

```
kotlinc -jvm-target 17 -cp org.json.jar -d /tmp/kout \
  wallet/android/app/src/main/java/org/anchoa/wallet/*.kt \
  wallet/android/app/src/test/java/org/anchoa/wallet/AnchoaCoreTest.kt
java -cp /tmp/kout:org.json.jar:kotlin-stdlib.jar org.anchoa.wallet.AnchoaCoreTest   # 48/48
java -cp /tmp/kout:org.json.jar:kotlin-stdlib.jar org.anchoa.wallet.Main info signet
```

## Verified state

| check | result |
|---|---|
| `tools/scriptvm.py` suite | 92/92 PASS (Core 32.x semantics, CLEANSTACK included) |
| anchor script (wallet 0) | 3669 bytes, 199/201 opcodes, 0 sigops, 0 banned/disabled op, peak stack 17/1000 |
| script + scriptSig in the VM | `EVAL_TRUE`, exactly one stack item left |
| all four wallets | 3666–3673 bytes, 199 opcodes, `r+s+z = 1 085 697 605`, `EVAL_TRUE` |
| pattern scanner | P1/P2/P3 true, 256/256 quadratic residues, `ANCHOA-COIN` |
| desktop wallet | `wallet/linux/anchoa.py selftest` ALL PASS (bitcoinlib 0.7.11, signet) |
| Android core | `AnchoaCoreTest` 48/48 PASS on the JVM; `Main info/balance/verify/scan/wallet/tx` end-to-end; Compose UI built by CI |
| Bitcoin Core 27.1 | funding in block 587, spending in block 621, `testmempoolaccept` allowed |
| public signet | raw txs built and signed; relay lands with bitcoin/bitcoin#37309 |

## Security

The spend path contains **no secret**: an anchor is spent by pushing `(wid, r, s, z)`,
16 bytes, push-only. No signature, no private key, no nonce, no hash, no curve point —
so nothing to forge, nothing to leak, no DLP for Shor, no collision argument, and no
lattice shortcut (LLL on the natural CJLZ lattice yields no `{0,1}` vector at the
densities used, tested to dim 132).

| adversary method | cost | note |
|---|---|---|
| brute force subsets | 2^97.8 | dead |
| DP over three targets | 2^96.2 states | ~3 800 years on 20 cores, ~6.5 days on 800 GPUs |
| Howgrave-Graham–Joux | 2^86.3 | dead |
| random sampling | 2^88.2 per hit | 300 000 samples measured → 0 hits |
| **Wagner (generalised)** | **2^64** | strongest generic method: ~126 000 years here, ~2 days on 800 GPUs |
| LLL / CJLZ lattice | λ1 ≈ 2^25–2^36 | no `{0,1}` vector at any dimension tested |
| Grover over candidates | 2^48.9 | quantum ceiling |
| Shor / Pollard-rho | n/a | no DLP anywhere in the path |

Interpreter safety is checked, not promised: 199/201 opcodes, 3.7 KB/10 KB, peak stack
17/1000, 0 sigops, every partial sum `< 2^31`, no `CScriptNum` overflow possible,
`CLEANSTACK` (exactly one item), deterministic txids. Full argument with measured
numbers: `spec/SECURITY.md`.

## Parameters

```
m = 35 791 291   DELTA = 11 958 875   TARGET = 1 085 697 605
n = 256 (32 levels × 8 cores 9^k)     k = 20 per wallet      SEAL_Q = 30
beacon = "ANCHOA1"                    table chunk = 512 bytes, words = 4 bytes LE
```

## Bitcoin Core

`pull/` holds the pull request: `TxoutType::ANCHOA_ANCHOR` in `Solver()`, relay budget
`MAX_ANCHOA_ANCHOR_SIZE` / `MAX_ANCHOA_ANCHORS_PER_TX`, anchor prevouts accepted as
standard inputs, tests from `vectors/`, and `doc/anchoa.md`. No consensus change.

## License

MIT — see `LICENSE`.
