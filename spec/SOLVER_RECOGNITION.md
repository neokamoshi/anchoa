# Recognition rule for `TxoutType::ANCHOA_ANCHOR`

Purely syntactic, no evaluation, no signature cache, no consensus dependency.
It must be cheap (runs per output in `IsStandardTx`) and unambiguous.

## Rule

Let `script` be the scriptPubKey.

1. `script.size() ≤ MAX_SCRIPT_SIZE` (10 000) and `AnchorOpCount(script) ≤ 201`.
2. The first element is a direct push of exactly 7 bytes equal to `ANCHOA1`.
3. The next element is a push of exactly 12 bytes, and reading it as three
   little-endian 32-bit words yields `m`, `DELTA`, `TARGET` **for the current
   protocol constants** (35 791 291, 11 958 875, 1 085 697 605). Constants are
   compared, not derived: a future `m` change simply stops matching old anchors.
4. The last two executed elements are `OP_CHECKSEQUENCEVERIFY` (0xB2) preceded by a
   push, and the script ends with `OP_1` (0x51).
5. Optional (cheap, keeps false positives away): between (3) and (4) there are
   exactly `3·k_sel` `OP_IF` … `OP_ENDIF` pairs (60 for `k_sel = 20`) and
   `6` `OP_PICK` occurrences.

If all hold → `TxoutType::ANCHOA_ANCHOR`, `vSolutions` empty (there is nothing to
solve for: no pubkey, no hash, no redeem script).

## Pseudocode

```cpp
bool IsAnchoaAnchor(const CScript& spk, std::vector<std::vector<unsigned char>>& out)
{
    if (spk.size() > MAX_SCRIPT_SIZE || AnchorOpCount(spk) > MAX_OP_COUNT_ANCHOR)
        return false;
    CScript::const_iterator pc = spk.begin();
    opcodetype op; std::vector<unsigned char> data;
    if (!spk.GetOp(pc, op, data) || data.size() != 7 ||
        !std::equal(data.begin(), data.end(), std::string_view("ANCHOA1")))
        return false;
    if (!spk.GetOp(pc, op, data) || data.size() != 12)
        return false;
    uint32_t m, delta, target;
    ReadLE32(data, 0, m); ReadLE32(data, 4, delta); ReadLE32(data, 8, target);
    if (m != ANCHOA_M || delta != ANCHOA_DELTA || target != ANCHOA_TARGET)
        return false;
    // tail: ... OP_CHECKSEQUENCEVERIFY OP_1
    if (spk.size() < 4 || spk[spk.size() - 1] != OP_1 || spk[spk.size() - 2] != OP_CHECKSEQUENCEVERIFY)
        return false;
    return true;                       // vSolutions stays empty
}
```

`Solver()` calls it before the `NONSTANDARD` fallback:

```cpp
TxoutType Solver(const CScript& scriptPubKey, std::vector<std::vector<unsigned char>>& vSolutions)
{
    ...
    if (scriptPubKey == CScript() || scriptPubKey == CScript(std::vector<unsigned char>(OP_TRUE)))
        return TxoutType::ANCHOR;                 // existing: anyone-can-spend
    if (IsAnchoaAnchor(scriptPubKey, vSolutions))
        return TxoutType::ANCHOA_ANCHOR;          // new
    return TxoutType::NONSTANDARD;
}
```

## Policy side

```cpp
// src/policy/policy.h
inline constexpr unsigned int MAX_ANCHOA_ANCHOR_SIZE{4096};
inline constexpr unsigned int MAX_ANCHOA_ANCHORS_PER_TX{8};

// src/policy/policy.cpp, IsStandardTx()
unsigned anchor_bytes_left = MAX_ANCHOA_ANCHORS_PER_TX;
...
} else if (whichType == TxoutType::ANCHOA_ANCHOR) {
    if (txout.scriptPubKey.size() > MAX_ANCHOA_ANCHOR_SIZE) { reason = "anchor-script-size"; return false; }
    if (--anchor_bytes_left == 0 && /* more anchors follow */) { reason = "anchor-count"; return false; }
}
```

and on the input side (`ContextualCheckTransaction`) `ANCHOA_ANCHOR` joins the
accepted set next to `PUBKEY`/`PUBKEYHASH`/`SCRIPTHASH`, otherwise an anchor could be
created but never spent by a standard transaction.

## Edge cases the tests must pin

| case | expected |
|---|---|
| beacon absent, everything else right | `NONSTANDARD` |
| 11- or 13-byte constant push | `NONSTANDARD` |
| wrong `m`/`DELTA`/`TARGET` word | `NONSTANDARD` |
| ends with `OP_0` instead of `OP_1` | `NONSTANDARD` |
| `OP_CHECKSEQUENCEVERIFY` missing | `NONSTANDARD` |
| 4096 / 4097-byte anchor | standard / `anchor-script-size` |
| 8 / 9 anchors in one tx | standard / `anchor-count` |
| 201 / 202 opcodes | `GetOpCount` gate |
| P2PKH, P2WPKH, P2TR controls | unchanged |
| anchor as an *input* prevout | accepted (funded anchors spendable) |
| anchor 100 000 sats + dust control | dust rules unchanged |