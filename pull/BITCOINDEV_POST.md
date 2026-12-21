Subject: ANCHOA — coins that need no signature, no hash and no curve

Hi all,

Links first, then the substance.

- Core PR (implementation): https://github.com/bitcoin/bitcoin/pull/37309
  `TxoutType::ANCHOA_ANCHOR` in `Solver()`, relay budget
  `MAX_ANCHOA_ANCHOR_SCRIPT_SIZE` / `MAX_ANCHOA_ANCHORS_PER_TX`, anchor prevouts
  accepted as standard inputs, tests built from shipped vectors. No consensus change.
- Repository (reference implementation, wallets, spec, vectors, CI):
  https://github.com/neokamoshi/anchoa

WHAT IT IS

One input is one bare legacy Bitcoin Script:

  - 3666-3673 bytes of the 10 000-byte `MAX_SCRIPT_SIZE`
  - 199 opcodes of the 201 `MAX_OPS_PER_SCRIPT` budget
  - 0 sigops, peak stack 17 of 1000, 71 pushes
  - exactly one item left on the stack (which `VerifyScript` requires)

That script publishes 256 public items in three forms (`a_j`, `j*a_j mod m`,
`a_j^2 mod m`), adds 20 of them three times over through `OP_IF` ladders, and
verifies

    r = sum a_j          s = sum j*a_j (mod m)          z = sum a_j^2 (mod m)
    r + s + z = DELTA + 30*m

against four numbers `(wid, r, s, z)` pushed in the scriptSig. Spending needs
**no signature**: 16 bytes, push-only, no nonce, no hash, no curve point. The
funding tx is 4 anchors plus an `OP_RETURN` annex (14 796 bytes, 0 sigops); the
spending tx is 290 bytes with `(wid, r, s, z)` and nothing else.

Everything is integer arithmetic modulo `m = 35 791 291 = 1 + 2*3^2*5*17*149*157`,
with `m <= 2^31/(3k)` so that the largest ladder partial sum is
`20*(m-1) = 715 825 800 < 2^31 - 1`: every operand stays a 4-byte `CScriptNum`
and `SCRIPT_ERR_SCRIPTNUM` is unreachable.

Excluded by construction: `OP_CHECKSIG*`, `OP_HASH160/256`, `OP_SHA*`,
`OP_RIPEMD160`, and the disabled family `OP_CAT/SUBSTR/LEFT/RIGHT/INVERT/AND/OR/
XOR/2MUL/2DIV/MUL/DIV/MOD/LSHIFT/RSHIFT`. What is left is pushes, `OP_ADD`,
comparisons, `OP_PICK` and `OP_CHECKSEQUENCEVERIFY`.

WHY IT IS SAFE (the claim is deliberately narrow)

No hard assumption beyond Bitcoin's own integer arithmetic and its existing limits.

  - No ECDSA in the spend path: Shor and Pollard-rho have no target.
  - No hash in the spend path: no collision, no second preimage, no
    Grover-over-SHA-256 argument (2^128 -> 2^85).
  - No discrete log in a large prime-order group: everything is mod a 25-bit prime.
  - No lattice shortcut: LLL on the natural CJLZ lattice gives lambda_1 about
    2^36.1 at *every* dimension measured (20/28/36/44, taking 1.5/8.7/31.0/89.8 s)
    and never a {0,1} vector.
  - Deterministic: no nonce and no signature, so txids are unique and ECDSA
    mildness does not apply.

Search costs for "find the 20 selected items" / "predict a future wallet", all
measured or analytic on a 20-core x86 machine (docs/hardness.md ships the code):

  - brute force over C(256,20):                2^97.8
  - exact DP over three simultaneous targets:  2^96.2 states
        (measured 2^30.02 states in 235 s -> ~3 800 years at that rate)
  - random sampling:                           2^88.2 per hit
        (200 000 samples measured -> 0 valid subsets)
  - Howgrave-Graham-Joux:                      2^86.3
  - Schroeppel-Shamir:                          2^128 time
        (2.8-3.1e6 steps/s measured on n = 32/48/64 instances)
  - Wagner, generalised (n/4):                 2^64   <-- strongest classical method
        (~126 000 years on 20 cores; ~2 days on 800 GPUs)
  - Grover over candidates:                    2^48.9  <-- quantum ceiling
  - Shor / Pollard-rho:                        n/a

A GPU cluster changes Wagner and the exact DP from fantasy to practical (~2 days
and ~6.5 days at 800 GPUs) but not sampling/HJ/brute force, which need volume
rather than parallelism.

INTERPRETER SAFETY: CHECKED, NOT PROMISED

  - opcode budget 199/201, script size 3.7 KB/10 KB, stack peak 17/1000
  - push elements 512 bytes of the 520 limit (the table travels packed as
    4-byte little-endian words inside six 512-byte pushes; dropping 768 separate
    numeric pushes would cost 384 opcodes instead of zero)
  - `CScriptNum`: 3-4 byte minimal operands, no 5-byte operand anywhere
  - final stack: `OP_2DROP x6` + `OP_1`, i.e. CLEANSTACK satisfied
  - ordering: BIP68 height lock, `sequence = 32`, tx version 2,
    `OP_CHECKSEQUENCEVERIFY 8`
  - three independent implementations agree byte for byte: the Python reference,
    the Kotlin/Android port (48/48 JVM checks), and the transactions Core mined
  - a 92-check interpreter suite pins Core 32.x semantics (CLEANSTACK,
    CScriptNum bounds, CSV/BIP68, push minimality)
  - the PR itself builds and passes on `master`:
    `test_bitcoin --run_test=anchoa_tests` -> 5 cases, `*** No errors detected`,
    four of them running the shipped anchor scripts and scriptSigs

ON-CHAIN EVIDENCE

Bitcoin Core 27.1 on a local regtest chain (`-acceptnonstdtxn=1`, standing in for
the relay policy the PR adds):

    funding   f224c6a7...   block 587   4 anchors (3669/3673/3666/3672 bytes) + annex
    spending  0cf83f25...   block 621   290 bytes, scriptSig only, 0 sigops
    testmempoolaccept       allowed: true

On public signet bare outputs relay once #37309 lands; until then a node uses
`-acceptnonstdtxn`. Faucet coins are confirmed at the wallet address meanwhile.

QUESTIONS

1. Is a 4096-byte standard bare output the right ceiling, or should beacon-tagged
   scripts ride the full 10 000? Bytes are not the binding constraint - opcodes
   are (199 of 201) - and growing `n` is the natural way to extend the family.
2. Should the anchor budget be per transaction (8 in the PR) or per block?
3. Coins are identifiable from `(r, s, z)` alone. Does that fingerprint deserve a
   name for explorers and indexers, or is it just data?
4. There is no hash commitment anywhere: UTXO chaining plus a BIP68 height lock.
   Is that enough binding for use cases that normally reach for a Merkle proof?
5. Should `m` stay 157-smooth (cheap minting) or become a larger prime so that
   minting costs more too, at the cost of bigger pushes?

Thanks for reading.

— neokamoshi