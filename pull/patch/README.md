# Applying the patches

Base: `bitcoin/bitcoin` `master` (fetched 2026-12-21; `src/script/solver.h`,
`src/script/solver.cpp`, `src/policy/policy.h`, `src/policy/policy.cpp` read from
GitHub at that point).

```
git clone https://github.com/bitcoin/bitcoin && cd bitcoin
git checkout -b anchoa-anchor master
git am ../pull/patch/0001-script-solver-anchor-script.patch \
        ../pull/patch/0002-policy-anchor-budget.patch \
        ../pull/patch/0003-tests-docs.patch      # or: git apply -3
ninja -C build/src/bitcoin-src bitcoind test_bitcoin
build/src/test/foundation/test_bitcoin --run_test=anchoa_tests
```

## Notes for whoever applies them

* The hunks carry real context but **approximate line numbers**; the files are small
  enough that `git apply -3` (or `patch -l`) resolves them. Core has not been
  compiled with these diffs on this machine — no source tree here.
* `0001` needs `<algorithm>` (`std::equal`), `<cstdint>` and a `ReadLE32` helper
  (`<util/strencodings.h>` / `littleendian.h` already provide `ReadLE32` in Core).
* `0002` also touches the input-side check in `ConnectTx`/`ContextualCheckTransaction`;
  the `ANCHOA_ANCHOR` branch is deliberately empty (nothing to verify: the spend is
  four pushes and Core's `VerifyScript` already enforces "exactly one item").
* `0003` uses a small vector-reading helper (`Vectors::ReadFile`) — in-tree it can read
  from `test/data/anchoa_anchor_wN.hex`; the four files are in `pull/vectors/`.
* What is already proven on real Core 27.1 without any of this: the four anchor
  scripts and both transactions are consensus-valid and minable
  (`pull/vectors/vectors.json → local_chain`: funding block 587, spending block 621,
  `testmempoolaccept` allowed) with `-acceptnonstdtxn=1` standing in for `0002`.