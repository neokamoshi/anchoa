# ANCHOA anchor script specification

Version 1. Everything below is measured on the shipped emitter
(`tools/scriptgen.py`, mirrored byte-for-byte by `wallet/android/.../AnchoaCore.kt`).

## 1. Parameters

| symbol | value | note |
|---|---|---|
| `m` | 35 791 291 | prime, `m − 1 = 2·3²·5·17·149·157` (157-smooth), `m ≡ 1 (mod 3)` |
| `G` | 3 | primitive root mod `m` |
| `ZETA` | 22 864 176 | `G^((m−1)/3)`, order 3, a quadratic residue |
| `DELTA` | 11 958 875 | `n_secp256k1 mod m` |
| `LAM_M` | 14 152 765 | GLV λ mod `m` |
| `TARGET` | 1 085 697 605 | `DELTA + 30·m` — the seal |
| `n` | 256 | public items = 32 levels × 8 cores |
| cores | `9^k`, `k < 8` | super-increasing, `9^7 = 4 782 969 < m` |
| `k_sel` | 20 | selected items per wallet |
| `SEAL_Q` | 30 | `TARGET = DELTA + SEAL_Q·m` |
| beacon | `41 4e 43 48 4f 41 31` | `"ANCHOA1"` |
| item encoding | 4-byte little-endian | every item/weight/square `< 2³¹` |
| table chunk | 512 bytes | `MAX_SCRIPT_ELEMENT_SIZE − 8` |

Items are `a_j = w_l² · 9^k · ZETA^{c_j} mod m` with level `l = j/8`, core `k = j mod 8`;
`w_l` comes from a 4-term linear recurrence (`y_i = a₁y_{i−1} + … + a₄y_{i−4} mod m`)
whose coefficients are 2-adic limbs of the seed, and `c_j ∈ {0,1,2}` are 2-adic digit
pairs of the seed. All 256 items are quadratic residues (that is pattern layer P2).

## 2. scriptPubKey layout (bottom → top of the stack after execution)

| # | element | encoding | opcodes |
|---|---|---|---|
| 1 | meta push: `"ANCHOA1" ‖ m ‖ DELTA ‖ TARGET` | 19-byte data push | 0 |
| 2 | table: 768 four-byte words (`items`, `index_weights`, `squares`) | 6 × 512-byte data pushes | 0 |
| 3 | ladder for form 1: `OP_0` then 20 × (`OP_1 OP_IF <a_j> OP_ADD OP_ENDIF`) | numbers | 60 |
| 4 | ladder for form 2: same with `j·a_j mod m` | numbers | 60 |
| 5 | ladder for form 3: same with `a_j² mod m` | numbers | 60 |
| 6 | fingerprint: `OP_12 OP_PICK ×3 OP_ADD OP_ADD <TARGET> OP_NUMEQUALVERIFY` | | 6 |
| 7 | per-form checks: `OP_10 OP_PICK OP_NUMEQUALVERIFY` ×3 | | 6 |
| 8 | anchor: `<8> OP_CHECKSEQUENCEVERIFY` | | 1 |
| 9 | clean stack: `OP_2DROP ×6` | | 6 |
| 10 | `OP_1` | | 0 |

Totals: **3666–3673 bytes**, **199 opcodes of 201**, **71 pushes**, **0 sigops**,
**peak stack 17 of 1000**, no opcode from the banned/disabled list. The size varies
per wallet because the 20 ladder terms are `CScriptNum`-minimal (3 or 4 bytes).

Why the table is packed: Core requires `VerifyScript` to leave **exactly one** stack
item. Dropping 768 separate numeric pushes would cost 384 opcodes; six 512-byte pushes
cost zero and carry the same 3072 bytes of information.

## 3. scriptSig

`wid ‖ r ‖ s ‖ z`, four `CScriptNum` pushes, 16 bytes, push-only, no signature.
`OP_PICK` indices in §2.6/§2.7 read `r`, `s`, `z` from below the accumulators, so
`wid` sits at the very bottom on purpose (Core's `OP_PICK` cannot reach the bottom item).

## 4. What the script proves

```
ACC_r = Σ_{j∈S} a_j          = r
ACC_s = Σ_{j∈S} j·a_j mod m  = s
ACC_z = Σ_{j∈S} a_j² mod m   = z
r + s + z                     = DELTA + 30·m        (exact, not mod m)
OP_CHECKSEQUENCEVERIFY 8      with input sequence ≥ 8, tx version ≥ 2, MSB clear
```

Unreduced partial sums are bounded by `20·(m−1) < 2³¹`, so every stack item stays a
4-byte `CScriptNum` and no `SCRIPT_ERR_SCRIPTNUM` can occur.

## 5. Transactions

* **Funding**: 1 input (any), 4 anchor outputs of 100 000 sats each + one
  `OP_RETURN "ANCHOA1" ‖ m` annex (unspendable). 14 796 bytes, 59 184 weight units,
  0 sigops. `txid aa261c27f0b23482…` for the reference seed.
* **Spending**: 4 inputs (the anchors), scriptSig only, `sequence = 32`
  (height lock, BIP68 → 32 blocks of depth), outputs = annex + change. 290 bytes,
  0 sigops, no signature anywhere. `txid 805e71889ecf366f…`.

## 6. Pattern layers (what makes a coin recognisable)

* **P1 script layer** — beacon push first, constants `m/DELTA/TARGET` in it,
  60 `OP_IF` / 60 `OP_ENDIF` ladder pairs, `OP_CHECKSEQUENCEVERIFY 8`, `OP_2DROP`
  tail, `OP_1` on top, 0 sigops, ≤ 201 opcodes, ≤ 10 000 bytes.
* **P2 item layer** — the 768 packed words split as items / index-weights / squares;
  every item is a QR mod `m`; the level structure `w_l²·9^k·ζ^{c_j}` is readable.
* **P3 scalars** — `r, s, z < 2³¹`, four-byte encodings, and
  `r + s + z == DELTA + 30·m` exactly. A coin is identifiable from `(r, s, z)` alone.

## 7. Shipped vectors (reference seed)

```
sigma            = C0FFEE1234ABCD56789EF01234ABCD56789EF01234ABCD56789EF01234ABCDEF
sigma mod m      = 10058935
stream coeffs    = 10058935 34585859 24008646 22019119
wid 0  r=379640989 s=402585597 z=303471019  seal t=0  2swap out=[196,89]  in=[117,118]  3669 B
wid 1  r=359505054 s=413908056 z=312284495  seal t=68 2swap out=[253,65]  in=[203,148]  3673 B
wid 2  r=416106881 s=347557684 z=322033040  seal t=79 2swap out=[85,44]   in=[160,86]   3666 B
wid 3  r=318471062 s=344109892 z=423116651  seal t=9  2swap out=[206,235] in=[35,18]    3672 B
sha256(script_w0) = 3cc6dd44567bd8598d648d0e144307b2a08f4846c42abf400d3ff43994f66325
scriptsig_w0      = 00049ddca01604fdf7fe1704ab991612
```

Full bytes and asm in `pull/vectors/`.