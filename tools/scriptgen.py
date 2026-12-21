"""ANCHOA script generator: one input = one bare legacy script (~4 KB, <= 201 opcodes).

Layout (scriptPubKey; scriptSig only pushes wid, r, s, z):

  meta              <"ANCHOA1" || M || DELTA || TARGET as 4-byte LE>    data push, 0 opcodes
  item table        256 items, 256 index-weights, 256 squares, packed as
                    4-byte LE words inside 512-byte data pushes         6 pushes, 0 opcodes
  ladder r          OP_0 ; 20 x ( <bit> OP_IF <a_j> OP_ADD OP_ENDIF )      3 opcodes/item
  ladder s          OP_0 ; 20 x ( <bit> OP_IF <j*a_j> OP_ADD OP_ENDIF )    3 opcodes/item
  ladder z          OP_0 ; 20 x ( <bit> <a_j^2> OP_ADD OP_ENDIF )          3 opcodes/item
  fingerprint       <r> OP_PICK <s> OP_PICK <z> OP_PICK OP_ADD OP_ADD
                    <TARGET> OP_NUMEQUALVERIFY                             6 opcodes
  per-form checks   <depth> OP_PICK OP_NUMEQUALVERIFY  x 3                 6 opcodes
  anchor            <8> OP_CHECKSEQUENCEVERIFY                            1 opcode
  clean stack       OP_2DROP x 6  (11 live + the CSV operand -> 0)         6 opcodes
  true              OP_1                                                   0 opcodes

The table travels as packed data, not as 768 separate numeric pushes: Core requires
the script to leave *exactly one* item on the stack, and dropping 768 table items
would cost 384 opcodes of the 201 budget.  Packed words cost the same bytes to read
and keep every ladder/verification opcode count identical.

Total 199 opcodes of 201, ~3.4 KB of 10 KB, zero sigops, no OP_CHECKSIG*,
no OP_HASH*/OP_SHA*/OP_RIPEMD*, no OP_MUL/DIV/MOD/AND/OR/XOR/SHIFT/CAT
(disabled in Core 32.x).  All arithmetic is OP_ADD/OP_SUB/NEGATE plus comparisons,
mod m = 35791291 with unreduced partial sums bounded by 20*(m-1) < 2^31 so that
every stack item stays 4 bytes and CScriptNum never overflows.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import anchoa as A
from scriptvm import OP, NAME, minimal_push, push_number, op_count, banned_used, to_asm

BEACON = b"ANCHOA1"
CSV_ANCHOR = A.CORE_WIDTH          # 8: core width of 9^k, k < 8
TABLE_CHUNK = 512                  # bytes per data push (MAX_SCRIPT_ELEMENT_SIZE = 520)
NUM_BYTES = 4                      # every item/weight/square fits in 4 bytes LE


def _push_num(n: int) -> bytes:
    return push_number(n)


def _num4(n: int) -> bytes:
    return (n & 0xFFFFFFFF).to_bytes(NUM_BYTES, "little")


def _table_pushes(forms: list[list[int]]) -> bytes:
    """Pack the three forms as 4-byte LE words inside <= 512-byte data pushes."""
    out = bytearray()
    for nums in forms:
        raw = b"".join(_num4(n) for n in nums)
        for i in range(0, len(raw), TABLE_CHUNK):
            out += minimal_push(raw[i:i + TABLE_CHUNK])
    return bytes(out)


def _meta_push() -> bytes:
    return minimal_push(BEACON + _num4(A.M) + _num4(A.DELTA) + _num4(A.FINGERPRINT_TARGET))


def _layout(n_chunks: int) -> dict:
    """Positions (0-based from the bottom) and the OP_PICK indices we need.

    bottom -> top:  wid, r, s, z | meta | table chunks | ACC_r, ACC_s, ACC_z
    Core's OP_PICK copies stack[size-1-n] after popping the index, so every pushed
    copy shifts the following indices by one - hence the running counter below.
    """
    pos = {"wid": 0, "r": 1, "s": 2, "z": 3, "meta": 4}
    for i in range(n_chunks):
        pos[f"chunk{i}"] = 5 + i
    pos["acc_r"] = 5 + n_chunks
    pos["acc_s"] = 6 + n_chunks
    pos["acc_z"] = 7 + n_chunks
    total = 8 + n_chunks                      # wid..ACC_z
    return {"pos": pos, "total": total}


def _pick_indices(layout: dict) -> tuple[list[int], list[int]]:
    """(fingerprint indices for r,s,z) and (comparison indices for ACC_z,ACC_s,ACC_r)."""
    pos, total = layout["pos"], layout["total"]
    fp, n = [], total
    for key in ("r", "s", "z"):                 # each PICK adds an item, shifting the rest
        fp.append(n - 1 - pos[key])
        n += 1
    cmp_idx, n = [], total                      # fingerprint phase restores the stack
    for acc, key in (("acc_z", "z"), ("acc_s", "s"), ("acc_r", "r")):
        cmp_idx.append(n - 1 - pos[key])        # index counted against the live stack
        n -= 1                                  # PICK copy (+1), NUMEQUALVERIFY eats 2
    return fp, cmp_idx


def n_table_pushes() -> int:
    """How many data pushes carry the table (3 forms x 1024 bytes / 512)."""
    per = (A.N_ITEMS * NUM_BYTES + TABLE_CHUNK - 1) // TABLE_CHUNK
    return 3 * per


def build_script_pubkey(sig: dict, with_table: bool = True, drops: int | None = None) -> bytes:
    items, iw, sq = sig["items"], sig["index_weights"], sig["squares"]
    S = set(sig["S"])
    n_chunks = n_table_pushes() if with_table else 0
    layout = _layout(n_chunks)
    fp_idx, cmp_idx = _pick_indices(layout)
    out = bytearray()

    # ---- meta: beacon + protocol constants, one data push (free w.r.t. opcodes)
    out += _meta_push()

    # ---- public item table: every item, its index-weight and its square, packed
    if with_table:
        out += _table_pushes([items, iw, sq])

    # ---- three ladders over the selected subset (bits embedded by the wallet)
    for terms in (items, iw, sq):
        out += bytes([OP["OP_0"]])                     # accumulator (free push)
        for j in range(A.N_ITEMS):
            if j in S:
                out += bytes([OP["OP_1"]])             # bit (free: <= OP_16)
                out += bytes([OP["OP_IF"]])
                out += _push_num(terms[j])
                out += bytes([OP["OP_ADD"]])
                out += bytes([OP["OP_ENDIF"]])

    # ---- fingerprint: r + s + z == DELTA + 30*M, from copies of the scriptSig values
    for idx in fp_idx:
        out += _push_num(idx)
        out += bytes([OP["OP_PICK"]])
    out += bytes([OP["OP_ADD"], OP["OP_ADD"]])
    out += _push_num(A.FINGERPRINT_TARGET)
    out += bytes([OP["OP_NUMEQUALVERIFY"]])

    # ---- each accumulator against its published scalar
    for idx in cmp_idx:
        out += _push_num(idx)
        out += bytes([OP["OP_PICK"], OP["OP_NUMEQUALVERIFY"]])

    # ---- anchor height lock (CSV 8); Core's CSV reads its operand, it does not pop
    out += _push_num(CSV_ANCHOR)
    out += bytes([OP["OP_CHECKSEQUENCEVERIFY"]])

    # ---- clean the stack: Core requires exactly one item left and it must be true.
    # 3 items are already gone (each per-form check nets -1), and the CSV operand is
    # still on the stack, so live + 1 items go.
    n_drop = (layout["total"] - 3) + 1
    for _ in range(n_drop // 2):
        out += bytes([OP["OP_2DROP"]])
    if n_drop % 2:
        out += bytes([OP["OP_DROP"]])
    out += bytes([OP["OP_1"]])
    return bytes(out)


def build_script_sig(sig: dict, extra: list[bytes] | None = None) -> bytes:
    """scriptSig pushes, bottom -> top: wid, r, s, z (+ extras).  Pushes cost no opcodes.

    wid sits at the very bottom on purpose: Core's OP_PICK cannot reach the bottom item
    (n <= size-2 after the index is popped), and the script PICKs r/s/z from here.
    """
    out = bytearray()
    for v in (sig["wid"], sig["r"], sig["s"], sig["z"]):
        out += _push_num(v)
    for e in (extra or []):
        out += minimal_push(e)
    return bytes(out)


def build_input(sig: dict, satoshis: int, prev_txid: bytes, prev_vout: int = 0,
                with_table: bool = True) -> dict:
    spk = build_script_pubkey(sig, with_table)
    ssig = build_script_sig(sig)
    return {
        "wid": sig["wid"],
        "sigma": sig["sigma"],
        "satoshis": satoshis,
        "prev_txid": prev_txid.hex(),
        "prev_vout": prev_vout,
        "script_pubkey": spk,
        "script_pubkey_hex": spk.hex(),
        "script_pubkey_asm": to_asm(spk),
        "script_sig": ssig,
        "script_sig_hex": ssig.hex(),
        "script_sig_asm": to_asm(ssig),
        "r": sig["r"], "s": sig["s"], "z": sig["z"],
        "subset": sig["S"],
        "fingerprint_target": sig["fingerprint_target"],
        "opcodes": op_count(spk) + op_count(ssig),
        "bytes": len(spk) + len(ssig),
        "banned_or_disabled": sorted(set(banned_used(spk) + banned_used(ssig))),
    }


VM_FLAGS = {"MINIMALDATA", "CHECKSEQUENCEVERIFY", "SIGPUSHONLY", "DERSIG",
            "LOW_S", "NULLDUMMY", "STRICTENC", "P2SH", "WITNESS"}


def verify_in_vm(inp: dict, tx_sequence: int = 32, tx_version: int = 2) -> dict:
    """Run the generated script through the simulator exactly as Core 32.x would:
    scriptSig pushes load the stack, then scriptPubKey is evaluated (SigVersion::BASE,
    which is also where the 201-opcode counter applies)."""
    from scriptvm import execute, script_values
    spk = bytes.fromhex(inp["script_pubkey_hex"])
    ssig = bytes.fromhex(inp["script_sig_hex"])
    pre = script_values(ssig)
    try:
        res = execute(spk, stack_in=pre, sigversion="BASE", flags=VM_FLAGS,
                      tx_sequence=tx_sequence, tx_version=tx_version)
        return {"ok": res.ok, "code": res.code, "opcodes_counted": res.op_count,
                "ops_executed": res.ops_used, "steps": res.steps,
                "max_stack": res.max_stack, "stack_left": len(res.stack),
                "script_bytes": len(spk), "sig_bytes": len(ssig),
                "sig_items": len(pre),
                "banned_or_disabled": sorted(set(banned_used(spk) + banned_used(ssig)))}
    except Exception as e:
        return {"ok": False, "code": getattr(e, "code", type(e).__name__),
                "detail": str(e), "script_bytes": len(spk), "sig_items": len(pre)}


def budget_report(inp: dict) -> dict:
    from scriptvm import MAX_OPS_PER_SCRIPT, MAX_SCRIPT_SIZE, MAX_STACK_SIZE
    return {
        "opcodes_used": inp["opcodes"],
        "opcodes_left": MAX_OPS_PER_SCRIPT - inp["opcodes"],
        "script_bytes": len(bytes.fromhex(inp["script_pubkey_hex"])),
        "script_bytes_limit": MAX_SCRIPT_SIZE,
        "sig_bytes": len(bytes.fromhex(inp["script_sig_hex"])),
        "stack_high_water_estimate": _layout(3 * A.N_ITEMS)["total"] + 4,
        "stack_limit": MAX_STACK_SIZE,
        "banned_or_disabled_ops": inp["banned_or_disabled"],
    }


if __name__ == "__main__":
    sigma = int(sys.argv[1], 0) if len(sys.argv) > 1 else \
        0xC0FFEE1234ABCD56789EF01234ABCD56789EF01234ABCD56789EF01234ABCDEF
    wid = int(sys.argv[2], 0) if len(sys.argv) > 2 else 0
    sig = A.wallet_signature(sigma, wid)
    inp = build_input(sig, 50_000, bytes.fromhex("00" * 32))
    print(f"wallet {wid}: r={inp['r']} s={inp['s']} z={inp['z']}")
    print(f"target  ={inp['fingerprint_target']}  subset={inp['subset']}")
    for k, v in budget_report(inp).items():
        print(f"  {k}: {v}")
    print("  VM run:")
    for k, v in verify_in_vm(inp).items():
        print(f"    {k}: {v}")
    out = Path(__file__).resolve().parent.parent / "script"
    out.mkdir(exist_ok=True)
    (out / f"input{wid}.hex").write_text(inp["script_pubkey_hex"] + "\n")
    (out / f"input{wid}.asm").write_text(inp["script_pubkey_asm"] + "\n")
    (out / f"scriptsig{wid}.hex").write_text(inp["script_sig_hex"] + "\n")
    print(f"wrote {out}/input{wid}.hex, input{wid}.asm, scriptSig{wid}.hex")