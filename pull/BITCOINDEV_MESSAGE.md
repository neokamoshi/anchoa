# bitcoin-dev message (short version)

**Subject:** ANCHOA — coins that need no signature, no hash and no curve

Hi all,

Two links, one implementation and one concept:

* PR (Core implementation): https://github.com/bitcoin/bitcoin/pull/37308 —
  `TxoutType::ANCHOA_ANCHOR` in `Solver()`, relay budget
  `MAX_ANCHOA_ANCHOR_SCRIPT_SIZE` / `MAX_ANCHOA_ANCHORS_PER_TX`, anchor prevouts
  accepted as standard inputs, tests from shipped vectors. No consensus change.
* Long post (protocol level): DelvingBitcoin, `pull/DELVING_POST.md` in the repo —
  the security argument and every generic method with measured numbers.
* Repo: https://github.com/neokamoshi/anchoa — Python reference, Kotlin/Android
  wallet, a Core-32.x-faithful interpreter with 92 tests, spec and vectors.

**What it is.** One input is one bare legacy script: 3666–3673 bytes of 10 000,
**199 opcodes of 201**, 0 sigops, peak stack 17 of 1000. It publishes 256 public
items in three forms (`a_j`, `j·a_j mod m`, `a_j² mod m`), sums 20 of them three
times over through `OP_IF` ladders, and verifies `r`, `s`, `z` plus the seal
`r + s + z = DELTA + 30m` against `(wid, r, s, z)` pushed in the scriptSig.
**Spending needs no signature** — 16 bytes, push-only, no nonce, no hash, no curve
point. All arithmetic is mod `m = 35 791 291 = 1 + 2·3²·5·17·149·157` with
`m ≤ 2³¹/(3k)`, so every partial sum (`20·(m−1) = 715 825 800`) stays inside a
4-byte `CScriptNum` and `SCRIPT_ERR_SCRIPTNUM` is unreachable.

**Why it is safe.** The claim is narrow on purpose: no hard assumption beyond
Bitcoin's own integer arithmetic and its existing limits. No ECDSA (Shor and
Pollard-rho have no target), no hash in the spend path (no collision or
Grover-over-SHA256 argument), no DLP in a large prime-order group, and no lattice
shortcut — LLL on the natural CJLZ lattice gives λ₁ ≈ 2^25–2^36 but never a `{0,1}`
vector, at dimensions up to 132. Generic search costs: brute force 2^97.8, exact
3-target DP 2^96.2, HJ 2^86.3, sampling 2^88.2 per hit, **Wagner 2^64** (the
strongest classical method; ~126 000 years on 20 cores, ~2 days on 800 GPUs),
Grover over candidates 2^48.9. Measured side: wallet sealing 1–86 sweep attempts
(0.001–0.13 s), 300 000 random subsets → 0 valid, LLL dim 44 → 89.8 s.

**Evidence.** Bitcoin Core 27.1 mined both transactions on a local regtest chain:
funding `f224c6a7…` (block 587, four anchors + `OP_RETURN` annex, 14 915 bytes),
spending `0cf83f25…` (block 621, 290 bytes, scriptSig only, 0 sigops),
`testmempoolaccept` allowed. Three implementations (Python, Kotlin, Core-produced
txs) agree byte for byte.

**Questions** (also in the Delving post):

1. 4096-byte standard bare outputs — right ceiling, or let beacon-tagged scripts ride
   the full 10 000? Opcodes are the binding constraint, not bytes.
2. Per-tx or per-block anchor budget?
3. Coins are identifiable from `(r, s, z)` alone — does that fingerprint deserve a
   name for explorers/indexers?
4. Is UTXO chaining plus a BIP68 height lock enough binding where a Merkle proof is
   normally used?
5. Should `m` stay 157-smooth (cheap minting) or become a larger prime so that
   minting costs more too, at the cost of bigger pushes?

Thanks,
— neokamoshi