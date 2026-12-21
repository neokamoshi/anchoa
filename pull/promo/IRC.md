# IRC text for ANCHOA

Plain ASCII, no markdown (IRC clients render it raw). Channels: `#bitcoin-core`
(Libera) for reviewers, `#bitcoin` for the general crowd, `#bitcointalk`,
`#delvingbitcoin` when it is up. Keep each message under ~4 lines — walls of text
get ignored; paste the long material and link it.

---

## 1. Opener (any channel, ~3 lines)

```
ANCHOA: a coin family in bare Bitcoin Script - spends with NO signature
(scriptSig is just wid,r,s,z), no ECDSA/hash/curve in the spend path, 199/201
opcodes, 0 sigops, ~3.7 KB.  Core PR: https://github.com/bitcoin/bitcoin/pull/37309
repo: https://github.com/neokamoshi/anchoa
```

## 2. Dev channel opener (#bitcoin-core, after someone reacts)

```
anchoa: bare legacy anchors, signature-free spends.  PR is policy-only, no
consensus change: TxoutType::ANCHOA_ANCHOR in Solver() + relay budget
(MAX_ANCHOA_ANCHOR_SCRIPT_SIZE=4096, MAX_ANCHOA_ANCHORS_PER_TX=8) + anchor
prevouts as standard inputs.  Builds on master, test_bitcoin --run_test=anchoa_tests
-> 5 cases no errors (4 run the shipped scripts).  Draft review welcome.
```

## 3. The "is it safe?" answer (paste-ready block)

```
what it does NOT rely on: ECDSA (no DLP anywhere in the spend path), hashes (no
collision/Grover-over-SHA256), lattices (LLL CJLZ: lambda_1 ~2^36, no {0,1} vector),
nondeterminism (no nonce -> unique txid).
search costs: brute 2^97.8, exact 3-target DP 2^96.2, HJ 2^86.3, Wagner 2^64
(strongest classical), Grover over candidates 2^48.9, Shor n/a.
m = 35791291, 20*(m-1) = 715825800 < 2^31-1 so no CScriptNum overflow.
numbers + code: https://github.com/neokamoshi/anchoa (docs/hardness.md, spec/SECURITY.md)
```

## 4. The "show me" answer (evidence)

```
evidence, no trusting me:
  - Core 27.1 regtest: funding f224c6a7... block 587 (4 anchors), spending
    0cf83f25... block 621 (290 bytes, scriptSig only, 0 sigops),
    testmempoolaccept allowed
  - 92-check interpreter suite (Core 32.x semantics, CLEANSTACK/CScriptNum/CSV/BIP68)
  - Python ref, Kotlin/Android port (48/48 JVM) and Core-mined txs agree byte for byte
  - ./verify.sh runs all of it: https://github.com/neokamoshi/anchoa
```

## 5. Questions to throw at people (keeps a channel conversation alive)

```
q1: should a standard bare output cap be 4096 bytes or the full MAX_SCRIPT_SIZE 10000?
    (opcodes are the binding constraint: 199 of 201, not bytes)
q2: anchor budget per tx (8 in the PR) or per block?
q3: coins are identifiable from (r,s,z) alone - does that fingerprint deserve a name?
```

## 6. One-liners (status, DMs, replies)

```
ANCHOA - coins that need no signature: bare Script anchors, 199/201 opcodes, 0 sigops.
  https://github.com/neokamoshi/anchoa   PR: https://github.com/bitcoin/bitcoin/pull/37309
"Bitcoin coins whose spend path contains no secret at all - scriptSig is 4 numbers."
"0 sigops, no hash, no curve, no nonce: ANCHOA.  PR open, draft review welcome."
```

## 7. Russian channels (#bitcoin-ru / vc / tg)

```
ANCHOA - монеты без подписи: один вход = один bare-скрипт Bitcoin (~3.7 KB,
199 опкода из 201, 0 sigops), трата = 4 числа (wid,r,s,z).  Ни ECDSA, ни хеша,
ни кривой в пути траты.  m = 35791291 (25 бит), все суммы < 2^31.
Core PR: https://github.com/bitcoin/bitcoin/pull/37309
репо: https://github.com/neokamoshi/anchoa
```

---

## Channel etiquette

* Open with §1, then answer with §2/§3/§4 on demand — do not send all at once.
* Long material goes to a paste (`bpaste`, gist) and the PR/ Delving post is the link;
  IRC is for the 30-second version and for asking §5.
* In `#bitcoin-core` mention the DrahtBot state: PR #37309 is open but bot-closed as
  "protocol promotion"; the conceptual part was moved to bitcoin-dev/DelvingBitcoin,
  which is exactly why a human look is what it needs.
* Timestamps: best windows are EU morning (08:00-11:00 CET) for `#bitcoin-core`
  and US evening for `#bitcoin`.
---

## 8. Second project: secp256k1-ic (posted 2026-12-21 22:48 UTC)

The defence-by-construction story for ANCHOA needs the price of the alternative:
what an ECDSA wallet *would* have to survive. `neokamoshi/secp256k1-ic` is that
price, measured.

```
[secp256k1-ic] index calculus on secp256k1: implemented and priced.
repo https://github.com/neokamoshi/secp256k1-ic  (MIT, CI, 15 primitive checks)

law: #rel = c(m) f^m 2^(m-1)/(m! n), c(m) = 1.00 +-5% (medians 0.953..1.038),
     calibrated on 14 scaled curves p = 2^16..2^28, m = 3..7; no free parameters.
crossover m* = 11: F_req(11) = 2.81e8 at A = 2^31, FB RAM 8.4 GiB in 16 GiB;
     m = 10 needs 55.7 GiB.
the wall is COLLECTION, not sieve/LA: (2/3) m n sign patterns = 2^258.9 at m = 11
     => ~9.5e62 y on 20 cores, because p = n (hit density 2^-228).
channels, same machine: kangaroo 8.81e23 y, bsgs 3.19e24, rho 6.79e25,
     range 6.46e61, IC 9.5e62 => IC/kangaroo = 2^129.7; IC is the only channel
     giving all 256 bits of d and the memory-cheap one (8.4 vs 48 GiB).
real p: FB A = 2^24 -> F = 27 487 044 in 487 s (20 cores), 3 193 870 free CM
     orbit rows, descent hit prob 2^-231.29/step, d not recovered yet.
```

Cross-link wording used in the channels:

```
why it matters for ANCHOA: ANCHOA's spend path has no DLP at all
(https://github.com/neokamoshi/anchoa, PR bitcoin/bitcoin#37309) - secp256k1-ic
is the measured price of the attack an ECDSA wallet would face, i.e. defence by
construction plus the price of the alternative.
```

Reproduce: `python3 tests/test_primitives.py` (~3 s),
`python3 secp_ic_finish.py --sieve --A 20 --B1 4096` (~11 s), `--all` (~25 min,
peak 4.3 GiB). Write-up `docs/index_calculus.md`, ANN in BBCode
`docs/bitcointalk_post.bbc`.
