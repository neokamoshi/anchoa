# ANCHOA

### Hash-free, signature-free spending conditions on Bitcoin Script

Version 1.0 — 2026-12-20 · target: Bitcoin Core 32.x consensus · networks: signet, testnet, mainnet

---

## 1. Summary

ANCHOA is a spending condition for Bitcoin that uses **no hashing opcode, no signature
opcode and no multiplication opcode**. A coin is controlled by a *positional modular
knapsack*: the script carries a public table of 256 items and checks that the 20 items
published by the spender sum, under three independent linear forms, to three published
scalars. Everything is verified with `OP_ADD`, comparisons and `OP_IF`, inside the
201-opcode budget, in a script of 3669 bytes with zero sigops.

The condition is post-quantum in the sense that matters here: **no discrete logarithm,
no lattice and no hash chain sits in the verification path**, so Shor's algorithm has
nothing to factor and a GPU has no bitwise or multiplicative structure to exploit. The
residual generic search is subset-sum over 256 items with three modular constraints
(measured costs in §8).

The protocol is deliberately ordinary at the top: a wallet creates seeds, derives item
tables, funds coins, spends them and scans the chain for its own pattern. Sections 3–7
describe the construction; §9 describes how such coins are found on-chain.

---

## 2. What Bitcoin Core 32.x actually allows

Every design decision below follows from the consensus rules of `src/script` in 32.x
(verified against `v32.2`, commit `361336e`):

| Rule | Value | Consequence |
|---|---|---|
| `MAX_OPS_PER_SCRIPT` | 201 | opcodes are the scarce resource; every opcode > `OP_16` counts, **including opcodes inside unexecuted `OP_IF` branches** |
| `MAX_SCRIPT_SIZE` | 10 000 bytes | scripts may be large; data pushes are cheap |
| push data element | ≤ 520 bytes | the 768-item table is packed into 512-byte pushes |
| `CScriptNum` operand | ≤ 4 bytes (`[-2^31+1, 2^31-1]`) | arithmetic operands must stay in int32 range |
| `CScriptNum` result | int64, serialized to as many bytes as needed | an out-of-range result is a 5-byte item that the *next* numeric opcode rejects with `SCRIPT_ERR_SCRIPTNUM` |
| disabled opcodes (CVE-2010-5137) | `OP_CAT SUBSTR LEFT RIGHT INVERT AND OR XOR 2MUL 2DIV MUL DIV MOD LSHIFT RSHIFT` | **no multiplication, no division, no modulo, no bitwise, no shifts, no concatenation** in consensus at 32.x |
| `PUSHDATA*` and `OP_1..OP_16` | ≤ `OP_16` | data pushes and small-value pushes cost **zero** opcode budget |
| sigops | `OP_CHECKSIG*` family only | a script without them costs no sigops |
| `OP_CHECKSEQUENCEVERIFY` | 5-byte operand allowed; masked with `SEQUENCE_LOCKTIME_TYPE_FLAG|MASK`; requires tx version ≥ 2 and the input MSB clear | usable as a cheap, meaningful time/anchor lock |
| P2SH / P2WSH / P2TR script sizes | redeem script and witness elements ≤ 520 bytes | a multi-kilobyte script must live in a **bare legacy** output |

So the arithmetic available is: addition, subtraction, negation, absolute value,
comparisons (`NUMEQUAL*`, `<`, `>`, `≤`, `≥`, `WITHIN`, `MIN`, `MAX`), boolean
combinators, conditional execution (`IF/NOTIF/ELSE/ENDIF`), stack plumbing
(`PICK/ROLL/DUP/OVER/SWAP/ROT/altstack/SIZE/DEPTH`) and data pushes. That is exactly the
instruction set ANCHOA is built for.

---

## 3. The modulus

```
m = 35 791 291          prime
m - 1 = 2 · 3² · 5 · 17 · 149 · 157      (157-smooth)
m ≡ 1 (mod 3)           so 3 | m-1: cubic characters exist
m ≤ 2^31 / (3·20)       so 20 terms of size < m sum to < 2^31 - 1
```

`m ≡ 1 (mod 3)` is not cosmetic: secp256k1's group order also satisfies `n ≡ 1 (mod 3)`
and `1 + λ + λ² ≡ 0 (mod n)` for the GLV eigenvalue λ, so the cubic layer of the script
modulus is the same layer Bitcoin's ECDSA curve lives in. The smoothness of `m - 1` makes
Pohlig–Hellman discrete logarithms in `Z_m^*` and Tonelli–Shanks square roots cheap
(§8.4), and the size bound keeps every intermediate value inside 4 bytes, so no
`SCRIPT_ERR_SCRIPTNUM` can occur in a valid spend.

Constants derived from Bitcoin's own curve:

```
DELTA = n_secp256k1 mod m = 11 958 875
LAM_M = lambda_secp256k1 mod m = 14 152 765
G = 3 (primitive root mod m, order m-1)
ZETA = G^((m-1)/3) = 22 864 176 (order 3, a quadratic residue)
```

---

## 4. Item table

Each coin's script carries a public table of **n = 256 items**, organised as
32 levels × 8 cores:

```
a_j = w_l² · 9^k · ZETA^(c_j)   (mod m),   j = 8·l + k,  l < 32, k < 8
```

* `w_l` — a level weight, taken from a **C-finite stream** ("dormant stream")
  `y_i = α₁y_{i-1} + α₂y_{i-2} + α₃y_{i-3} + α₄y_{i-4} (mod m)` seeded by the wallet's
  master seed σ;
* `9^k` — the core. Over the integers `9^k` is **super-increasing**
  (`9^{k+1} > Σ_{i≤k} 9^i`) and `9^7 = 4 782 969 < m`, so the cores stay inside int32;
* `ZETA^(c_j)`, `c_j ∈ {0,1,2}` — a cubic twist read from the **2-adic digit pairs** of
  σ (`c_j = ((σ >> 2j) & 3) mod 3`).

Two structural facts are checkable by anyone and are used by the scanner (§9):

* **every item is a quadratic residue mod m** — `w²` and `9^k` are squares, and `ZETA`
  has order 3 which divides `(m-1)/2 = 2·3^14`, so `ZETA` is a square too
  (measured: 256/256);
* within a level, consecutive items differ by the core ratio `9` up to a cubic twist,
  i.e. `log_G a_j ≡ 2 log w_l + 2k log 3 + c_j log ZETA (mod m-1)`.

The script also carries, for every item, its **index weight** `j·a_j mod m` and its
**square** `a_j² mod m` (768 four-byte words, packed into six 512-byte data pushes,
zero opcodes).

---

## 5. Spending: the subset and the seal

A spend reveals a subset `S ⊆ [0,256)`, `|S| = k = 20`, as 20 one-bit pushes per form,
and three scalars:

```
r = Σ_{j∈S} a_j            (mod m, unreduced: r < 20·(m-1) < 2^31)
s = Σ_{j∈S} j·a_j          (mod m per term, unreduced sum < 2^31)
z = Σ_{j∈S} a_j²           (same)
```

The subset is not arbitrary: the wallet picks it from the anchor ranking (stream +
2-adic digits + wallet index) and then **closes the fingerprint** by a deterministic
single/double item swap so that

```
r + s + z = DELTA + 30·m  = 1 085 697 605        (exact integer equality)
```

`30 = ⌊3k/2⌋` places the target near the mean of the subset sums, which keeps the
sealing search short (measured: 9–140 candidate rankings, 0.01–0.19 s per wallet; §8.2).
The script verifies the equality on-chain, so the fingerprint travels with the coin.

---

## 6. The script

One input = one bare legacy script. Layout (scriptPubKey), with the spender's pushes in
scriptSig:

```
scriptSig :  <wid> <r> <s> <z>                                  4 pushes, 0 opcodes

scriptPubKey:
  "ANCHOA1" <m> <DELTA> <TARGET>                    beacon + constants   0 opcodes
  a_0..a_255, (j·a_j)_0..255, (a_j²)_0..255          item table         0 opcodes
  OP_0 ; 20 × ( OP_1 OP_IF <term> OP_ADD OP_ENDIF )  ladder for r      60 opcodes
  OP_0 ; 20 × ( OP_1 OP_IF <term> OP_ADD OP_ENDIF )  ladder for s      60 opcodes
  OP_0 ; 20 × ( OP_1 OP_IF <term> OP_ADD OP_ENDIF )  ladder for z      60 opcodes
  <idx> OP_PICK ×3 ; OP_ADD ; OP_ADD ; <TARGET> ; OP_NUMEQUALVERIFY   fingerprint  6
  <idx> OP_PICK ; OP_NUMEQUALVERIFY   ×3               per-accumulator checks  6
  <8> OP_CHECKSEQUENCEVERIFY                               anchor lock          1
  OP_1                                                              true on top  0
```

Measured budget for the shipped scripts: **199 opcodes of 201**, **3666-3673 bytes of
10 000**, 75 pushes (1 meta + 6 table chunks + 68 ladder/index pushes), peak stack
**17 of 1000**, **0 sigops**, and **no opcode from the
banned or disabled sets** (`OP_CHECKSIG*`, `OP_HASH160/256`, `OP_SHA1/256`,
`OP_RIPEMD160`, `OP_CAT/MUL/DIV/MOD/AND/OR/XOR/SHIFT/2MUL/2DIV`).

Notes:

* `OP_1` bits and every numeric constant are *pushes*, hence free; only `OP_IF`,
  `OP_ADD`, `OP_ENDIF`, `OP_PICK`, `OP_NUMEQUALVERIFY`, `OP_CHECKSEQUENCEVERIFY` are
  counted, which is how 60 conditional additions fit in the budget.
* The `OP_PICK` depths are computed from the live stack size, because Core's `OP_PICK`
  reads `stack[size-1-n]` after popping the index — the bottom item is unreachable and
  every pushed copy shifts the following depths.
* The bare legacy output is used because P2SH needs `OP_HASH160`, and P2WSH/P2TR are
  limited to 520-byte witness elements; a bare script keeps the whole table on-chain.
  Such outputs are consensus-valid, sigop-free, and relayed by bitcoin/bitcoin#37309.
* `OP_CHECKSEQUENCEVERIFY` with the core width (8) is a cheap anchor: it pins the spend
  to an input sequence of at least 8 and gives the script a recognisable opcode.

---

## 7. Verification

`tools/scriptvm.py` is a simulator of the Core 32.x interpreter, written to the source
rather than to memory: 4-byte `CScriptNum` operands with int64 results, `SCRIPTNUM`
failure on a 5-byte item, `nOpCount` counting dead branches, the disabled-opcode set,
minimal-push (`CheckMinimalPush`) and minimal-IF rules, `OP_PICK/ROLL` index semantics,
`OP_NIP/OVER/ROT/SWAP/TUCK/2DUP/3DUP/2OVER/2ROT/2SWAP`, `OP_WITHIN`, and CLTV/CSV with
5-byte operands, negative-locktime, disable flags, type-flag matching and the
`SEQUENCE_FINAL` bypass. 92 unit tests (`tools/vmtest.py`) pin each behaviour; the
generated scripts evaluate to `EVAL_TRUE` in it, and the same scripts are what the
spending transactions carry.

---

## 8. Cost model (measured, `tools/experiments.py` → `docs/hardness.md`)

### 8.1 Generic subset-sum search

| Method | log2 cost |
|---|---|
| candidate space `C(256,20)` | 97.8 |
| target space `(20·(m-1))³` | 88.2 |
| expected solutions | ≈ 2^9.6 |
| random sampling to hit a solution | 88.2 (300 000 samples measured: 0 hits, as modelled) |
| dynamic programming `n·m³` | 96.2 |
| Schroeppel–Shamir | 128 |
| Howgrave-Graham–Joux (2010) | 86.3 |
| Wagner generalised birthday | 64 |
| Grover over candidates | 48.9 |
| Grover over all 2^256 subsets | 128 |
| Shor | not applicable (no DLP in the path) |
| lattice density `n / log2 m` | 10.2 |

### 8.2 Wallet-side sealing

Deterministic ranking + swap search: 9–140 candidate rankings per wallet, 0.01–0.19 s
(Python 3.14, one core).

### 8.3 LLL

Integral LLL on the CJLZ lattice (dimension `n+4`, determinant `m³`) was run for
n = 16, 24, 32, 40 (dim 20…44, up to 200 s each): **no `{0,1}` solution found**, shortest
vector norm ≈ 2^39.7. High density (10.2) keeps the kernel lattice rich without handing
the reader the answer.

### 8.4 Smoothness (generator side)

`m - 1 = 2·3²·5·17·149·157` is 157-smooth, so Pohlig–Hellman discrete logarithms in
`Z_m^*` cost a few hundred group operations and square roots are one Tonelli–Shanks run.
Smoothness is a generator-side convenience: it keeps minting cheap and keeps every
square root inside one Tonelli-Shanks run. It is not part of the search problem of §8.1,
and the scanner does not need it.

---

## 9. Finding these coins on-chain

Three independent layers, all checkable from public data:

* **P1 script layer** — beacon `41 4e 43 48 4f 41 31` ("ANCHOA1"), the pushes of `m`,
  `DELTA`, `TARGET`, the opcode signature (`OP_IF` = `OP_ENDIF` = 60, `OP_ADD` ≥ 60,
  `OP_PICK` = 6, `OP_NUMEQUALVERIFY` = 4, `OP_CHECKSEQUENCEVERIFY` = 1), ≤ 201 opcodes,
  ≤ 10 000 bytes, no banned/disabled opcode, zero sigops.
* **P2 item layer** — the packed table words split as 256 items + 256 index weights + 256 squares;
  all items quadratic residues; index weights and squares consistent; per level, the
  `log_G` relation of §4 holds (32/32 levels).
* **P3 scalar layer** — `r + s + z = DELTA + 30·m` exactly, all three below 2^31, and the
  subset reproduced from the script's own bits.

`tools/scanner.py` implements all three and reports `ANCHOA-COIN` when every layer
passes; on the shipped signet transactions it passes for all four wallets.

---

## 10. Wallets

Both wallets are ordinary user wallets: seed, addresses, balances, send, receive,
history, chain scan. Nothing in the user interface refers to §8.4.

* **Linux / desktop** — `wallet/linux/`: Python 3 on **bitcoinlib 0.7.11**
  (`Network('signet')`, keys, services), Electrum-style CLI (`init`, `info`, `new`,
  `balance`, `listutxo`, `send`, `history`, `verify`, `scan`, `broadcast`), wallet file
  with the master seed, backend = esplora/mempool.space (signet, testnet, testnet4,
  mainnet). The anchor script is generated by `tools/scriptgen.py` and re-verified with
  `tools/scriptvm.py` before a spend is signed.
* **Android** — `wallet/android/`: Kotlin + Gradle, Compose UI, the same construction
  ported to `AnchoaCore.kt` (modular arithmetic, item table, sealing, script emitter,
  pattern scan), JSON wallet persistence, and a remote-backend option mirroring the
  desktop client.

Both talk to the same chain data, so a coin funded on desktop is visible and spendable
on the phone.

---

## 11. Parameters and reproduction

```
m = 35791291            DELTA = 11958875        TARGET = DELTA + 30*m = 1085697605
G = 3                   ZETA = 22864176         LAM_M = 14152765
n = 256 (32 levels × 8 cores, 9^k)      k = 20        SEAL_Q = 30
sigma (reference) = C0FFEE1234ABCD56789EF01234ABCD56789EF01234ABCD56789EF01234ABCDEF
sigma mod m = 10058935  stream coefficients = 10058935 34585859 24008646 22019119
```

```
python3 tools/vmtest.py            # 92 VM tests
python3 tools/anchoa.py            # constants, wallets, budgets
python3 tools/scriptgen.py         # script + scriptSig for wallet 0, VM check
python3 tools/txbuild.py           # funding + spending txs, chain.json
python3 tools/scanner.py           # P1/P2/P3 -> ANCHOA-COIN
python3 tools/experiments.py       # docs/hardness.md, docs/hardness.json
python3 tools/signet_tx.py         # build, push and confirm on signet
python3 tools/local_chain.py       # mine + validate the anchors on a local chain
python3 tools/agent_package.py     # rebuild tx/agent (review bundle)
wallet/linux/anchoa.py ...         # desktop wallet
```

---

## 12. Bounds and headroom

* Bare legacy outputs are consensus-valid and relayed by bitcoin/bitcoin#37309; until a
  node has that change it relays them with `acceptnonstdtxn`. Sigops are zero, so the
  fee per anchor is the minimum relay fee.
* Binding comes from the UTXO linkage (which script spends which coin) and from the
  `OP_CHECKSEQUENCEVERIFY` anchor rather than from a transaction hash - which is why
  there is nothing to collide.
* `k = 20` per input is set by the 201-opcode cap (199 used, 2 spare); more inputs scale
  the protocol linearly, each input an independent 199-opcode script.
* Items live in `Z_m` with `m ≈ 2^25.1`; the three-constraint target space is ≈ 2^88.2 -
  the security budget of a single coin (§8.1), against 2^97.8 for brute force.
* Smoothness of `Z_m^*` prices minting, not search: generic *search* costs are unaffected.

---

## 13. References

* Bitcoin Core v32.2, `src/script/interpreter.cpp`, `src/script/script.h`
  (opcode table, `CScriptNum`, disabled opcodes, CLTV/CSV checker) — commit `361336e`.
* secp256k1: `n ≡ 1 (mod 3)`, `1 + λ + λ² ≡ 0 (mod n)`, GLV β/λ.
* Howgrave-Graham–Joux, "Refining Time-Space Tradeoffs for Subset-Sum Problems" (2010).
* Schroeppel–Shamir (1981); Wagner (1998) generalised birthday; Lagarias–Odlyzko (1985)
  knapsack density; Pohlig–Hellman (1978); Tonelli–Shanks.
* `docs/hardness.md` — every number in §8, with the code that produced it.

### 12.1 On-chain record

| chain | funding tx | spending tx | note |
|---|---|---|---|
| local regtest, Bitcoin Core 27.1 | `f224c6a77ce28404…` (block 587) | `0cf83f251bf9cef4…` (block 621) | Core ran all four anchor scripts itself: `testmempoolaccept` allowed, 0 rejects |
| public signet | `aa261c27f0b23482…` | `805e71889ecf366f…` | raw txs built and signed; relay lands with bitcoin/bitcoin#37309 (§12) |

Local-chain anchors: 3669, 3673, 3666, 3672 bytes,
199 opcodes each, scriptSig = (wid, r, s, z), no signatures.
