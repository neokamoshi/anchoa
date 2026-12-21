[b]ANCHOA — coins that need no signature, no hash and no curve[/b]

A coin family that lives entirely inside [b]bare Bitcoin Script[/b]. One input is one
legacy script of ~3.7 KB. Spending it needs [b]no signature at all[/b]: no ECDSA, no
private key, no nonce, no hash, no curve point. The scriptSig is four numbers.

[i]Repo:[/i] [url=https://github.com/neokamoshi/anchoa]github.com/neokamoshi/anchoa[/url]
[i]Bitcoin Core PR:[/i] [url=https://github.com/bitcoin/bitcoin/pull/37309]bitcoin/bitcoin#37309[/url]
[i]awesome-bitcoin PR:[/i] [url=https://github.com/igorbarinov/awesome-bitcoin/pull/340]igorbarinov/awesome-bitcoin#340[/url]


[b]1. What one coin is[/b]

Each ANCHOA coin is one bare legacy output:

[*]3666-3673 bytes of the 10 000-byte [code]MAX_SCRIPT_SIZE[/code]
[*]199 opcodes of the 201 [code]MAX_OPS_PER_SCRIPT[/code] budget
[*]0 sigops
[*]peak stack 17 of 1000
[*]71 pushes, and exactly one item left on the stack (what [code]VerifyScript[/code] requires)

Inside the script:

[*]a public table of 256 items in three forms: [code]a_j[/code], [code]j*a_j mod m[/code],
  [code]a_j^2 mod m[/code] (packed as 4-byte words inside six 512-byte pushes)
[*]three [code]OP_IF[/code] ladders that sum 20 selected items in each of the three forms
[*]three equalities plus one seal:

[code]
r = sum a_j            s = sum j*a_j (mod m)            z = sum a_j^2 (mod m)
r + s + z = DELTA + 30*m
[/code]

checked against four numbers pushed in the scriptSig: [code](wid, r, s, z)[/code],
16 bytes, push-only. [b]That is the whole spend.[/b] No signature is created, verified
or cached — the script contains no [code]OP_CHECKSIG[/code], no [code]OP_HASH160/256[/code],
no [code]OP_SHA*[/code], no [code]OP_RIPEMD160[/code] and none of the disabled family
([code]OP_CAT/SUBSTR/LEFT/RIGHT/INVERT/AND/OR/XOR/2MUL/2DIV/MUL/DIV/MOD/LSHIFT/RSHIFT[/code]).
What remains is pushes, [code]OP_ADD[/code], comparisons, [code]OP_PICK[/code] and
[code]OP_CHECKSEQUENCEVERIFY[/code].

Transactions: funding = 4 anchors + [code]OP_RETURN[/code] annex (14 796 bytes, 0 sigops);
spending = 290 bytes, scriptSig only.


[b]2. The arithmetic, and why it cannot overflow[/b]

Everything is integer arithmetic modulo a 25-bit prime:

[code]
m       = 35 791 291 = 1 + 2*3^2*5*17*149*157
DELTA   = n_secp256k1 mod m = 11 958 875
TARGET  = DELTA + 30*m = 1 085 697 605
n       = 256 items (32 levels x 8 cores 9^k),  k = 20 selected per coin
[/code]

The bound [code]m <= 2^31/(3k)[/code] makes the largest ladder partial sum
[code]20*(m-1) = 715 825 800 < 2^31 - 1[/code], so every operand stays a 4-byte
[code]CScriptNum[/code] and [code]SCRIPT_ERR_SCRIPTNUM[/code] is unreachable. Ordering is a
BIP68 height lock ([code]sequence = 32[/code], tx version 2) with
[code]OP_CHECKSEQUENCEVERIFY 8[/code] in the script.


[b]3. Security: what it does NOT rely on[/b]

The claim is deliberately narrow: [b]no hard assumption beyond Bitcoin's own integer
arithmetic and its existing limits.[/b]

[*][b]No ECDSA in the spend path[/b] — Shor and Pollard-rho have no target.
[*][b]No hash in the spend path[/b] — no collision, no second preimage, no
  Grover-over-SHA-256 argument (2^128 -> 2^85).
[*][b]No discrete log in a large prime-order group[/b] — everything is mod a 25-bit prime.
[*][b]No lattice shortcut[/b] — LLL on the natural CJLZ lattice gives lambda_1 about
  2^36.1 at every dimension measured (20/28/36/44: 1.5/8.7/31.0/89.8 s) and never a
  [code]{0,1}[/code] vector.
[*][b]Deterministic[/b] — no nonce and no signature, so txids are unique and ECDSA
  mildness does not apply.

Search costs for "find the 20 selected items" / "predict a future coin", measured or
analytic on a 20-core x86 machine (the repo ships the code that produced them):

[code]
brute force over C(256,20)          2^97.8
exact DP over 3 targets             2^96.2 states   (2^30.02 states in 235 s -> ~3800 years)
random sampling                     2^88.2 per hit  (200 000 samples -> 0 valid subsets)
Howgrave-Graham-Joux                2^86.3
Schroeppel-Shamir                   2^128 time      (2.8-3.1e6 steps/s measured)
Wagner generalised (n/4)            2^64            <-- strongest classical method
                                    (~126 000 years on 20 cores, ~2 days on 800 GPUs)
Grover over candidates              2^48.9          <-- quantum ceiling
Shor / Pollard-rho                  n/a
[/code]

A GPU cluster makes Wagner and the exact DP practical (~2 days and ~6.5 days at 800
GPUs) but not sampling/HJ/brute force, which need volume rather than parallelism.
Minting stays cheap by construction: [code]m-1[/code] is 157-smooth, so logarithms in
[code]Z_m^*[/code] and square roots are a few hundred group operations.


[b]4. Checked, not promised[/b]

[*]a 92-check interpreter suite pins Core 32.x semantics ([code]CLEANSTACK[/code],
  [code]CScriptNum[/code] bounds, CSV/BIP68, push minimality)
[*]Bitcoin Core 27.1 mined the family on a local chain:

[code]
funding   f224c6a7...   block 587   4 anchors (3669/3673/3666/3672 bytes) + annex
spending  0cf83f25...   block 621   290 bytes, scriptSig only, 0 sigops
testmempoolaccept       allowed: true
[/code]

[*]the Core PR builds and passes on master:
  [code]test_bitcoin --run_test=anchoa_tests[/code] -> 5 cases, [b]no errors[/b], four of
  them running the shipped anchor scripts and scriptSigs
[*]three implementations agree byte for byte: the Python reference, the Kotlin/Android
  wallet (48/48 JVM checks) and the transactions Core mined


[b]5. Wallets[/b]

[*][b]Linux[/b] — Python 3 on [url=https://github.com/knieschel/bitcoinlib]bitcoinlib[/url],
  Electrum-style CLI: [code]init, info, new, balance, listutxo, send, history, verify,
  scan, broadcast[/code]. Self-test passes end to end.
[*][b]Android[/b] — Kotlin + Gradle + Compose UI, the same construction ported to
  [code]AnchoaCore.kt[/code] (modular arithmetic, item table, sealing, script emitter,
  pattern scan), JSON wallet persistence, remote-backend option. Core suite runs on a
  plain JVM (48/48) and the UI builds in CI.

Both wallets are ordinary: seed, address, balance, UTXOs, history, send/receive,
verify, scan. Nothing in the UI is protocol-specific.


[b]6. Status on chains[/b]

[*][b]local chain (Bitcoin Core 27.1)[/b] — funded, spent, confirmed (blocks 587/621 above)
[*][b]public signet[/b] — transactions built and signed, faucet coins confirmed; bare
  outputs relay once [url=https://github.com/bitcoin/bitcoin/pull/37309]#37309[/url] lands,
  until then a node uses [code]-acceptnonstdtxn[/code]
[*][b]mainnet[/b] — nothing mined yet; the family needs no upgrade to validate, only the
  relay change to be carried by the mempool


[b]7. Links[/b]

[*]repository (reference implementation, wallets, spec, vectors, CI):
  [url=https://github.com/neokamoshi/anchoa]github.com/neokamoshi/anchoa[/url]
[*]Bitcoin Core PR (Solver + relay policy + tests):
  [url=https://github.com/bitcoin/bitcoin/pull/37309]bitcoin/bitcoin#37309[/url]
[*]awesome-bitcoin entry:
  [url=https://github.com/igorbarinov/awesome-bitcoin/pull/340]igorbarinov/awesome-bitcoin#340[/url]
[*]whitepaper (EN), spec, recognition rule, security note, measured costs: [code]docs/[/code]
  and [code]spec/[/code] in the repo
[*]long-form protocol post: DelvingBitcoin / bitcoin-dev (text in [code]pull/[/code])


[b]8. FAQ[/b]

[b]Is it post-quantum?[/b] The spend path has no DLP and no hash, so Shor/Grover have
nothing structural to attack. The remaining search problem is 2^48.9 for Grover over
candidates and 2^64 for the strongest classical method (Wagner).

[b]Why no signature?[/b] The proof is three integer equalities plus a seal. A signature
would add ECDSA (a curve, a nonce, mildness) without adding anything the equalities do
not already pin.

[b]What is the catch?[/b] Bare legacy outputs are non-standard for relay today, so the
mempool refuses them until #37309 lands; and there is no hash anywhere, so binding
comes from UTXO chaining plus the BIP68 height lock rather than a Merkle proof.

[b]Can coins be forged or duplicated?[/b] The scriptSig is deterministic and push-only,
so the txid is unique; [code]wid[/code] plus the seal identify a coin from
[code](r, s, z)[/code] alone.

[b]How big is a coin?[/b] ~3.7 KB of script, 290-byte spend, 0 sigops — so the fee per
anchor is the minimum relay fee.

[b]How do I try it?[/b] [code]git clone[/code] the repo, then [code]./verify.sh[/code] —
it runs the 92 interpreter checks, the emitter, the scanner, the tx builder, the
wallet self-tests and (if bitcoind is present) the local-chain validation.


[i]Questions welcome, especially on the two open policy choices: the 4096-byte cap for
standard bare outputs, and whether the anchor budget should be per transaction or per
block.[/i]