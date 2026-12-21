# `pull/` — everything needed to open the Bitcoin pull requests

Two deliverables live here, both in English and independent of each other:

| path | what it is | target |
|---|---|---|
| `PULL_REQUEST.md` + `patch/` + `tests/` + `doc/` + `spec/` | the change to **bitcoin/bitcoin** (Core): recognise and relay ANCHOA anchor outputs | `bitcoin/bitcoin`, base `master` |
| `repo/` | the **standalone ANCHOA repository** skeleton: README, LICENSE, CI, `verify.sh`, docs, spec, vectors | a new repo, e.g. `anchoa/anchoa` |
| `repo/IMPORT.md` | how to materialise the full repo from the working tree (copy list) | — |

`vectors/` is shared by both: the real scripts, scriptSigs, transactions and the
Core-validated local-chain record.

## Contents

```
pull/README.md                    this file
pull/PULL_REQUEST.md              the PR body for bitcoin/bitcoin (copy-paste ready)
pull/spec/ANCHOA_ANCHOR.md        script layout, budgets, verification, pattern layers
pull/spec/SOLVER_RECOGNITION.md   exact recognition rule + pseudocode + edge cases
pull/patch/                       unified diffs against master, per file
pull/patch/README.md              how to apply (git am / git apply), base commit
pull/tests/anchoa_tests.cpp       Boost.Test file for test/
pull/tests/CMakeLists.snippet     test registration
pull/doc/anchoa.md                design doc for doc/
pull/doc/release-notes.md         release note text
pull/vectors/vectors.json         parameters, 4 wallets (r,s,z,subset,seal), txids
pull/vectors/script_wN.hex|asm    the four anchor scriptPubKeys (real bytes)
pull/vectors/scriptsig_wN.hex     the four scriptSigs (wid,r,s,z)
pull/vectors/funding_synthetic.*  4-anchor funding tx (raw + decoded)
pull/vectors/spending.*           signature-free spending tx
pull/repo/                        standalone repo skeleton (README, LICENSE, CI, verify.sh)
```

## Reproduce the numbers behind the PR

From the repository root (`/home/z0r0/bitcoin/new_btc`):

```
python3 tools/vmtest.py                 # 92 VM tests, Core 32.x semantics -> ALL PASS
python3 tools/scriptgen.py              # emit wallet-0 script + scriptSig, VM check
python3 tools/txbuild.py                # funding + spending txs
python3 tools/scanner.py                # P1/P2/P3 -> ANCHOA-COIN
python3 tools/local_chain.py            # mine on regtest, let Core 27.1 validate
```

`pull/vectors/local_chain` (inside `vectors.json`) is the output of the last command:
funding in block 587, spending in block 621, `testmempoolaccept` allowed.

## Status of the patch

The C++ diffs in `pull/patch/` are written against `master` and reviewed by hand
against the sources fetched from GitHub (`src/script/solver.h`, `src/script/solver.cpp`,
`src/policy/policy.h`, `src/policy/policy.cpp`). **Core has not been compiled with them
here** — no source tree on this machine. What *is* verified on real Core 27.1: the four
anchor scripts and both transactions are consensus-valid and minable, with
`-acceptnonstdtxn=1` standing in for the policy change the patch makes permanent.