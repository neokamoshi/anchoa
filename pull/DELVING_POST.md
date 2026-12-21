# ANCHOA: a coin family whose only hard assumption is Bitcoin's integer arithmetic

*(DelvingBitcoin post. Protocol-level material; the Core-side change is
[bitcoin/bitcoin#37308](https://github.com/bitcoin/bitcoin/pull/37308).)*

## TL;DR

ANCHOA puts a whole coin family inside **bare Bitcoin Script**: one input is one
~3.7 KB script (199 opcodes of the 201 budget, 0 sigops, peak stack 17 of 1000) that
publishes 256 public items in three forms, adds 20 of them three times over, and
verifies

```
r = Σ a_j        s = Σ j·a_j (mod m)        z = Σ a_j² (mod m)        r + s + z = DELTA + 30·m
```

against four numbers `(wid, r, s, z)` pushed in the scriptSig. **Spending needs no
signature, no hash and no curve point.** Everything is integer arithmetic modulo a
25-bit prime `m = 35 791 291 = 1 + 2·3²·5·17·149·157`, with `m ≤ 2³¹/(3k)` so that
every partial sum stays inside a 4-byte `CScriptNum`.

The security claim is deliberately narrow: **no hard assumption beyond Bitcoin's own
integer arithmetic and its existing limits.** No ECDSA (Shor/Pollard-rho have no
target), no SHA-256/RIPEMD in the spend path (no collision or Grover-over-hash
argument), no discrete log in a large prime-order group, no lattice shortcut (LLL on
the natural CJLZ lattice never yields a `{0,1}` vector at these densities, tested to
dimension 132). The strongest generic method is Wagner at **2⁶⁴** classical, and
**2^48.9** quantum over candidates — both search costs, not structural breaks.

## 1. The script

scriptPubKey, bottom to top:

| # | element | encoding | opcodes |
|---|---|---|---|
| 1 | meta push `"ANCHOA1" ‖ m ‖ DELTA ‖ TARGET` | 19-byte data push | 0 |
| 2 | item table: 768 four-byte words (`a_j`, `j·a_j`, `a_j²`) | 6 × 512-byte data pushes | 0 |
| 3–5 | three ladders: `OP_0` then 20 × (`OP_1 OP_IF <term> OP_ADD OP_ENDIF`) | numbers | 180 |
| 6 | fingerprint: `OP_12 OP_PICK ×3 OP_ADD OP_ADD <TARGET> OP_NUMEQUALVERIFY` | | 6 |
| 7 | per-form checks: `OP_10 OP_PICK OP_NUMEQUALVERIFY` ×3 | | 6 |
| 8 | `OP_8 OP_CHECKSEQUENCEVERIFY` | | 1 |
| 9 | clean stack: `OP_2DROP ×6` | | 6 |
| 10 | `OP_1` | | 0 |

scriptSig: `wid ‖ r ‖ s ‖ z`, 16 bytes, push-only. Total 199 opcodes of 201,
3666–3673 bytes of 10 000, 71 pushes, 0 sigops, exactly one item left on the stack —
which matters because `VerifyScript` requires it, and dropping 768 separate numeric
pushes would cost 384 opcodes instead of zero. That is why the table travels packed.

Excluded by construction: `OP_CHECKSIG*`, `OP_HASH160/256`, `OP_SHA*`,
`OP_RIPEMD160`, and the disabled family `OP_CAT/SUBSTR/LEFT/RIGHT/INVERT/AND/OR/XOR/
2MUL/2DIV/MUL/DIV/MOD/LSHIFT/RSHIFT`. What remains is pushes, `OP_ADD`, comparisons,
`OP_PICK` and `OP_CHECKSEQUENCEVERIFY`.

## 2. Why the parameters are what they are

* `m = 35 791 291`, prime, `m ≡ 1 (mod 3)`, and `m − 1 = 2·3²·5·17·149·157` —
  157-smooth. Smoothness is not there for security: it keeps square roots and small
  subgroup computations trivial *for the generator*, and `m ≤ 2³¹/(3k)` is what keeps
  `20·(m−1) = 715 825 800 < 2³¹−1`, so no `CScriptNum` overflow is reachable.
* Items are `a_j = w_l² · 9^k · ζ^{c_j} mod m` with 32 levels (`l`), 8 cores
  (`9^k`, super-increasing, `9^7 = 4 782 969 < m`), `ζ` of order 3 and `c_j ∈ {0,1,2}`.
  Every item is then a quadratic residue — a pattern the scanner checks (P2).
* `w_l` comes from a 4-term linear recurrence whose coefficients are 2-adic limbs of
  the seed, and `DELTA = n_secp256k1 mod m = 11 958 875` ties the family to the curve
  Bitcoin already uses, without putting the curve in the spend path.
* The seal `TARGET = DELTA + 30·m = 1 085 697 605` sits at the mean of subset sums,
  so `r + s + z` is a fingerprint that identifies a coin from public data alone (P3).

## 3. What an adversary gets, and every method we could measure

Public data: all scripts, all scriptSigs, both transactions, the chain. Nothing else
is secret for the *spend* path; the seed only generates new coins.

| method | cost | measured / analytic |
|---|---|---|
| brute force over `C(256,20)` subsets | 2^97.8 | analytic |
| DP over three simultaneous targets | 2^96.2 states | 2^30.02 states in 235 s on 20 cores → ~3 800 years |
| Schroeppel–Shamir | 2^128 time | 2.4–2.9·10⁶ steps/s measured on n = 32/48/64 |
| Howgrave-Graham–Joux | 2^86.3 | analytic |
| random sampling | 2^88.2 per hit | 300 000 samples → 0 hits |
| **Wagner (generalised, n/4)** | **2^64** | ~126 000 years on 20 cores, **~2 days on 800 GPUs** |
| LLL on the CJLZ lattice | λ₁ ≈ 2^25.2–2^36.1 | dim 20 → 1.5 s, 28 → 8.6 s, 36 → 30.8 s, 44 → 89.8 s; **no `{0,1}` vector** |
| GPU / ASIC | linear | no bitwise or multiplicative structure: `m` prime, carries mix |
| Grover over candidates | 2^48.9 | ~10 days of quantum time |
| Shor / Pollard-rho | n/a | no DLP anywhere in the path |

Two honest notes. First, a GPU cluster changes the picture for Wagner and the exact
DP: 800 GPUs turn 126 000 years into ~2 days and 3 800 years into ~6.5 days. Sampling
and HJ stay absurd (10⁴–10⁵ years) because they need volume, not parallelism.
Note also that minting is cheap by construction: `m - 1` is 157-smooth, so logs in
`Z_m^*` and square roots cost a few hundred group operations, and the item table
is a deterministic function of the seed.

## 4. Interpreter safety, checked rather than promised

| invariant | bound | shipped |
|---|---|---|
| opcode budget | `MAX_OPS_PER_SCRIPT = 201` | 199 |
| script size | `MAX_SCRIPT_SIZE = 10 000` | 3 666–3 673 |
| stack | `MAX_STACK_SIZE = 1000` | peak 17 |
| push element | `MAX_SCRIPT_ELEMENT_SIZE = 520` | 512-byte chunks |
| largest partial sum | `2³¹−1` | 715 825 800 |
| `CScriptNum` | 4-byte operands, minimal | 3–4 bytes, no 5-byte operand → `SCRIPT_ERR_SCRIPTNUM` unreachable |
| sigops | block limit | 0 in both transactions |
| final stack | exactly one item, true | `OP_2DROP ×6 + OP_1`, `CLEANSTACK` |
| ordering | BIP68 height lock | `sequence = 32`, tx version 2, `OP_CHECKSEQUENCEVERIFY 8` |
| determinism | — | no nonce, no signature → unique txid, no ECDSA mildness |

Verification is public and cheap: run the script against the scriptSig, check the
three equalities and the seal, check the 768 packed words are consistent and are
quadratic residues. No trust in a signature scheme, a hash function or a curve.

## 5. On-chain evidence

Bitcoin Core 27.1 on a local regtest chain (`-acceptnonstdtxn=1`, which stands in for
the relay policy the PR adds):

```
funding  f224c6a7…   block 587   4 anchors (3669/3673/3666/3672 bytes) + OP_RETURN annex
spending 0cf83f25…   block 621   290 bytes, scriptSig only, 0 sigops
testmempoolaccept    allowed: true
```

Three independent implementations produce byte-identical artifacts: the Python
reference, the Kotlin/Android port (48/48 JVM checks) and the transactions Core
mined. A 92-test interpreter suite pins Core 32.x semantics, including CLEANSTACK,
`CScriptNum` bounds and CSV/BIP68.

On public signet bare outputs are relayed once bitcoin/bitcoin#37309
lands; until then a node uses `-acceptnonstdtxn`. Faucet coins are confirmed at
the wallet address in the meantime.

## 6. Open questions for bitcoin-dev

1. Is a 4096-byte standard bare output the right ceiling, or should beacon-tagged
   scripts ride the full 10 000? Bytes are not the binding constraint — opcodes are
   (199 of 201), and a larger `n` is the natural way to grow the family.
2. Should the anchor budget be per transaction (8 in the PR) or per block?
3. Anchor coins are *identifiable* by `(r, s, z)` alone. Does that fingerprint want
   a name in the ecosystem (explorers, indexers), or is it just data?
4. The family has no hash commitment anywhere. Is UTXO chaining plus a BIP68 height
   lock enough binding for use cases that normally reach for a Merkle proof?
5. Smoothness of `m` is a generator-side convenience. Would a non-smooth `m` (say a
  _SAFEPRIME-ish 40-bit prime with 4-byte pushes) be preferable if the goal is to make
   minting costs more too, at the cost of bigger pushes?

## 7. Where things live

* repo: `github.com/neokamoshi/anchoa` — reference implementation (Python), Android
  wallet (Kotlin), interpreter + 92 tests, spec, vectors, CI
* Core PR: `bitcoin/bitcoin#37308` — `TxoutType::ANCHOA_ANCHOR`, relay budget,
  anchor prevouts as standard inputs, tests from the shipped vectors
* safety argument in full: `spec/SECURITY.md` in the repo (and `doc/anchoa-security.md`
  in the PR)