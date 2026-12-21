# PR — `script/policy`: ANCHOA anchors (beacon-tagged bare scripts)

**Base:** `bitcoin/bitcoin` `master` · **Scope:** script classification + relay policy
+ tests + docs · **Consensus:** unchanged

> Conceptual and protocol-level discussion lives on bitcoin-dev / DelvingBitcoin
> (`pull/BITCOINDEV_MESSAGE.md`, `pull/DELVING_POST.md`); this PR is the Core-side
> implementation and its tests. Safety argument with measured numbers:
> `spec/SECURITY.md` (= `doc/anchoa-security.md` here).

## What this PR does

ANCHOA anchors are bare legacy scriptPubKeys (~3.7 KB, 199 opcodes of 201, 0 sigops,
peak stack 17 of 1000) whose script publishes a 256-item public table, sums a
wallet-selected subset three ways and verifies `r`, `s`, `z` plus the seal
`r + s + z = DELTA + 30m` against `(wid, r, s, z)` in the scriptSig — **no signature
anywhere**. They are consensus-valid today (Core 27.1 mined them: funding
`f224c6a7…` block 587, spending `0cf83f25…` block 621, `testmempoolaccept` allowed).
What they lack is *relay*: `Solver()` says `NONSTANDARD`, so `IsStandardTx()` rejects
them with `reason="scriptpubkey"`.

| file | change |
|---|---|
| `src/script/solver.h` | `TxoutType::ANCHOA_ANCHOR` + `"anchoa_anchor"` name |
| `src/script/sign.cpp`, `src/addresstype.cpp`, `src/wallet/scriptpubkeyman.cpp`, `src/rpc/rawtransaction.cpp` | the new enum value handled in every `switch` over `TxoutType` (no signature to create, no address, not key-attributable, not wrappable) |
| `src/script/solver.cpp` | `MatchAnchoaAnchor()`: one 19-byte meta push (`ANCHOA1` + `m ‖ DELTA ‖ TARGET` as LE 32-bit words), `OP_CHECKSEQUENCEVERIFY` present, final opcode `OP_1`, `MAX_OPS_PER_SCRIPT` gate; called before the `NONSTANDARD` fallback; `vSolutions` empty |
| `src/policy/policy.h` | `MAX_ANCHOA_ANCHOR_SCRIPT_SIZE = 4096`, `MAX_ANCHOA_ANCHORS_PER_TX = 8` |
| `src/policy/policy.cpp` | `IsStandardTx()`: anchor outputs under that size on their own budget (`MAX_OP_RETURN_RELAY` stays for `NULL_DATA`); input-side check accepts anchor prevouts |
| `src/test/anchoa_tests.cpp`, `src/test/data/anchor_vectors.json` | 5 cases: recognition, budget constants, the four shipped scripts, signature-free scriptSigs, both transactions |
| `doc/anchoa.md`, `doc/anchoa-security.md`, `doc/release-notes-anchoa.md` | design note, safety argument, release note |

Recognition is syntactic and cheap (two `GetOp` calls plus a tail check); it runs per
output in `IsStandardTx()` and never evaluates a script.

## Why this needs a Core change at all

Anchors are consensus-valid **today** (Core 27.1 mined them: funding `f224c6a7…` in
block 587, spending `0cf83f25…` in block 621, `testmempoolaccept` allowed). What they
lack is *relay*: `Solver()` classifies them `NONSTANDARD`, so `IsStandardTx()` rejects
them with `reason="scriptpubkey"` and the mempool will not hold them. This PR gives
them a type and a budget.

## Safety properties that are checked, not promised

| property | value | where checked |
|---|---|---|
| opcode budget | 199 / 201 | `GetOpCount`-style walk in the tests, `verifychain` |
| script size | 3666–3673 / 10 000 | tests, `MAX_SCRIPT_SIZE` |
| largest ladder partial sum | 715 825 800 < 2^31−1 | `tools/scanner.py`, spec §4 |
| `CScriptNum` | 3–4-byte minimal pushes, no 5-byte operand | interpreter, `SCRIPT_ERR_SCRIPTNUM` unreachable |
| stack | peak 17 / 1000, exactly one item left (`CLEANSTACK`) | `tools/scriptvm.py` (92 tests) |
| sigops | 0 in funding and spending | `GetTotalTransactionSigOpsCost` in the tests |
| banned/disabled opcodes | none (`OP_CHECKSIG*`, `OP_HASH*`, `OP_SHA*`, `OP_MUL/DIV/MOD/AND/OR/XOR/SHIFT/CAT`) | scanner P1 |
| ordering | BIP68 height lock, `sequence = 32`, tx version 2 | tests, `tools/local_chain.py` |
| determinism | no nonce, no signature → unique txid, no ECDSA mildness | both raw txs |
| cross-implementation agreement | Python, Kotlin and Core-produced txs byte-identical | `AnchoaCoreTest` 48/48 |

## Test plan

* `test/anchoa_tests.cpp`: beacon present/absent, wrong constant width or values,
  tail variants (`OP_0` on top, missing `OP_CHECKSEQUENCEVERIFY`), 4096/4097-byte and
  8/9-anchor boundaries, `MAX_OPS_PER_SCRIPT` gate, P2PKH/P2WPKH controls, scriptSig
  push-only + `r+s+z` seal, funding/spending vector shapes.
* Functional: fund 4 anchors, spend all four with `(wid, r, s, z)` only, mine, and
  check `verifychain` plus the pattern scan.
* Already measured on Core 27.1 (regtest, `-acceptnonstdtxn=1` standing in for the
  policy change): `pull/vectors/vectors.json → local_chain`.
* **Compiled and run on `master` + this patch** (Core 27-era tree, cmake/ninja,
  `-DWITH_BDB=OFF`): `test_bitcoin --run_test=anchoa_tests` →
  `Running 5 test cases... *** No errors detected`. Four of those cases run the
  *shipped* anchor scripts and scriptSigs, so recognition is checked against real
  bytes, not only synthetic ones.

## Compatibility

* Relay-only; non-upgraded nodes keep working (`-acceptnonstdtxn=1`).
* No new opcode, no script-version flag, no descriptor/wallet/file change.
* Existing limits untouched: `MAX_STANDARD_TX_WEIGHT` 400 000 (our 4-anchor funding
  tx is 59 184 weight units), dust, datacarrier, sigop caps.
* `decodescript` / `gettxout` start reporting `anchoa_anchor` instead of `nonstandard`.

## Reviewer questions

1. `MAX_ANCHOA_ANCHOR_SIZE = 4096` — right cap, or let anchors ride the full
   `MAX_SCRIPT_SIZE = 10 000`? Bytes are not the binding constraint; opcodes are
   (199 of 201).
2. Per-tx anchor budget (8 here) or per-block?
3. Naming: `ANCHOA_ANCHOR` / `"anchoa_anchor"` vs a sub-kind of the existing `ANCHOR`.
4. Gate behind a policy flag (`-anchorrelay`) for the first release, or unconditional?

## References

* `spec/SECURITY.md` — the safety argument, every number measured or analytic
* `spec/ANCHOA_ANCHOR.md` — layout, budgets, pattern layers, shipped vectors
* `spec/SOLVER_RECOGNITION.md` — recognition rule, pseudocode, edge cases
* `pull/vectors/` — real scripts, scriptSigs, txids, Core-mined block record
* Standalone repository: `pull/repo/` (reference implementation, wallets, CI)