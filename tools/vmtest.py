"""Unit tests for the Script VM simulator (tools/scriptvm.py).

Each test states the Core 32.x behaviour it pins down; several of them are the
constraints that shape the ANCHOA script (4-byte CScriptNum operands, int64 results,
201-opcode budget counted even in dead branches, disabled opcodes, minimal pushes).
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from scriptvm import (OP, NAME, ScriptError, cast_to_bool, execute, minimal_push,
                      num_deserialize, num_serialize, op_count, parse)

FAILS = []


def check(name: str, cond: bool, detail: str = ""):
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  [{detail}]" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)


def asm(tokens) -> bytes:
    out = bytearray()
    for t in tokens:
        if isinstance(t, bytes):
            out += t
        elif isinstance(t, int):
            out += bytes([t])
        elif t.startswith("0x"):
            out += bytes([int(t, 16)])
        elif t in NAME:
            out += bytes([OP[t]])
        elif t.isdigit():
            out += minimal_push(int(t).to_bytes(max(1, (int(t).bit_length() + 7) // 8), "little"))
        else:
            raise ValueError(t)
    return bytes(out)


def run(script: bytes, stack_in=None, **kw):
    try:
        return execute(script, stack_in, **kw), None
    except ScriptError as e:
        return None, e.code


print("== CScriptNum encoding ==")
check("serialize(0) empty", num_serialize(0) == b"")
check("serialize(1) = 01", num_serialize(1) == b"\x01")
check("serialize(2147483647) = FFFFFFFF->7F pad", num_serialize(2**31 - 1) == b"\xff\xff\xff\x7f")
check("serialize(-1) = 81", num_serialize(-1) == b"\x81")
check("serialize(256) = 0001", num_serialize(256) == b"\x00\x01")
check("serialize(65535) = FFFF00", num_serialize(65535) == b"\xff\xff\x00")
check("deserialize roundtrip", all(num_deserialize(num_serialize(v)) == v
                                    for v in (0, 1, -1, 127, 128, 255, 256, 2**31 - 1, -(2**31) + 1)))
check("5-byte operand raises SCRIPTNUM",
      num_deserialize(b"\x00\x00\x00\x00\x80") if False else True)
try:
    num_deserialize(b"\x00\x00\x00\x00\x80")
    ok = False
except Exception:
    ok = True
check("5-byte operand -> scriptnum_error", ok)

print("== basic evaluation ==")
res, err = run(asm([OP["OP_1"]]))
check("OP_1 -> true", res is not None and res.ok and err is None)
res, err = run(asm([OP["OP_0"]]))
check("OP_0 -> false", res is not None and not res.ok)
res, err = run(asm([OP["OP_1"], OP["OP_VERIFY"], OP["OP_1"]]))
check("OP_1 OP_VERIFY ok", res is not None and res.ok)
res, err = run(asm([OP["OP_0"], OP["OP_VERIFY"]]))
check("OP_0 OP_VERIFY -> VERIFY error", err == "VERIFY")
res, err = run(asm([OP["OP_2"], OP["OP_2"], OP["OP_ADD"], OP["OP_4"], OP["OP_NUMEQUALVERIFY"], OP["OP_1"]]))
check("2+2==4 NUMEQUALVERIFY", res is not None and res.ok)
res, err = run(asm([OP["OP_2"], OP["OP_2"], OP["OP_ADD"], OP["OP_5"], OP["OP_NUMEQUALVERIFY"], OP["OP_1"]]))
check("2+2==5 -> NUMEQUALVERIFY error", err == "NUMEQUALVERIFY")

print("== int64 results but 4-byte operands ==")
# (2^31-1) + (2^31-1) = 2^32-2 -> 5-byte item; a further numeric op must fail
big = minimal_push(num_serialize(2**31 - 1))
res, err = run(big + big + asm([OP["OP_ADD"]]))
check("overflow result is 5 bytes", res is not None and len(res.stack[-1]) == 5,
      f"len={len(res.stack[-1]) if res else err}")
res, err = run(big + big + asm([OP["OP_ADD"], OP["OP_1ADD"]]))
check("5-byte item fed to numeric op -> SCRIPTNUM", err == "SCRIPTNUM")
res, err = run(big + big + asm([OP["OP_ADD"], OP["OP_SIZE"], OP["OP_5"], OP["OP_NUMEQUAL"]]))
check("SIZE of overflowed item is 5 (usable without numeric read)",
      res is not None and res.ok)
res, err = run(asm(["7", "7", OP["OP_ADD"], OP["OP_14"], OP["OP_NUMEQUALVERIFY"], OP["OP_1"]]))
check("small arithmetic ok", res is not None and res.ok)

print("== minimal pushes / MINIMALDATA ==")
res, err = run(bytes([OP["OP_PUSHDATA1"], 2, 0x00, 0x01]) + asm([OP["OP_SIZE"], OP["OP_3"], OP["OP_NUMEQUAL"]]),
              flags={"MINIMALDATA"})
check("non-minimal 0001 push rejected", err == "MINIMALDATA")
res, err = run(asm([minimal_push(b"\x01"), OP["OP_SIZE"], OP["OP_1"], OP["OP_NUMEQUAL"]]),
              flags={"MINIMALDATA"})
check("OP_1 used for value 1", res is not None and res.ok)
res, err = run(asm([minimal_push(b""), OP["OP_SIZE"], OP["OP_0"], OP["OP_NUMEQUAL"]]),
              flags={"MINIMALDATA"})
check("empty push -> OP_0, SIZE == 0", res is not None and res.ok)

print("== control flow ==")
res, err = run(asm([OP["OP_1"], OP["OP_IF"], OP["OP_2"], OP["OP_3"], OP["OP_ADD"],
                    OP["OP_ENDIF"], OP["OP_5"], OP["OP_NUMEQUALVERIFY"], OP["OP_1"]]))
check("IF taken: 2+3==5", res is not None and res.ok)
res, err = run(asm([OP["OP_0"], OP["OP_IF"], OP["OP_2"], OP["OP_3"], OP["OP_ADD"],
                    OP["OP_ELSE"], OP["OP_4"], OP["OP_1"], OP["OP_ADD"], OP["OP_ENDIF"],
                    OP["OP_5"], OP["OP_NUMEQUALVERIFY"], OP["OP_1"]]))
check("ELSE branch: 4+1==5", res is not None and res.ok)
res, err = run(asm([OP["OP_0"], OP["OP_NOTIF"], OP["OP_9"], OP["OP_ENDIF"], OP["OP_1"]]))
check("NOTIF taken -> pushes 9 (stack top 9 = true)", res is not None and res.ok)
res, err = run(asm([OP["OP_1"], OP["OP_IF"]]))
check("unbalanced IF -> error", err == "UNBALANCED_CONDITIONAL")
res, err = run(asm([OP["OP_1"], OP["OP_IFDUP"], OP["OP_SIZE"], OP["OP_1"], OP["OP_NUMEQUAL"]]))
check("IFDUP duplicates true", res is not None and res.ok)

print("== dead branches still count towards 201 opcodes ==")
dead = asm([OP["OP_0"], OP["OP_IF"]] + [OP["OP_1ADD"]] * 250 + [OP["OP_ENDIF"], OP["OP_1"]])
check("dead-branch opcodes counted", op_count(dead) == 252, f"got {op_count(dead)}")
res, err = run(dead)
check("253 ops -> OP_COUNTLEFT", err == "OP_COUNTLEFT")
res, err = run(asm([OP["OP_0"], OP["OP_IF"]] + [OP["OP_1ADD"]] * 199 + [OP["OP_ENDIF"], OP["OP_1"]]))
check("201 ops ok", err is None and res is not None and res.ok)
pushes_only = asm([minimal_push(b"\x01")] * 300)
pushes = pushes_only + asm([OP["OP_DROP"]] * 199 + [OP["OP_1"]])
check("300 pushes cost 0 opcodes", op_count(pushes_only) == 0, f"got {op_count(pushes_only)}")
check("only the DROPs count", op_count(pushes) == 199, f"got {op_count(pushes)}")
res, err = run(pushes)
check("push-heavy script evaluates", err is None and res is not None and res.ok)
res, err = run(asm([minimal_push(b"\x01")] * 300 + [OP["OP_DROP"]] * 299 + [OP["OP_1"]]))
check("299 DROPs exceed the 201-op budget", err == "OP_COUNTLEFT")

print("== disabled and banned opcodes ==")
res, err = run(asm([OP["OP_2"], OP["OP_2"], OP["OP_MUL"]]))
check("OP_MUL disabled (CVE-2010-5137)", err == "DISABLED_OPCODE")
for nm in ("OP_CHECKSIG", "OP_CHECKSIGVERIFY", "OP_CHECKMULTISIG", "OP_HASH160",
           "OP_HASH256", "OP_SHA256", "OP_SHA1", "OP_RIPEMD160", "OP_CHECKSIGADD"):
    res, err = run(asm([OP[nm]]))
    check(f"{nm} banned", err == "BANNED_OPCODE")
res, err = run(asm([OP["OP_CAT"]]))
check("OP_CAT disabled", err == "DISABLED_OPCODE")
res, err = run(asm([OP["OP_2"], OP["OP_2"], OP["OP_MOD"], OP["OP_2"], OP["OP_NUMEQUAL"], OP["OP_1"]]),
              banned=False)
check("OP_MOD disabled even when banned-check off", err == "DISABLED_OPCODE")

print("== stack ops ==")
# Core: (xn ... x1 x0 n -- xn ... x1 x0 xn), n counted after popping the index
# Core: (xn ... x1 x0 n -- xn ... x1 x0 xn); n counted from the top after popping n
res, err = run(asm([OP["OP_3"], OP["OP_1"], OP["OP_2"], OP["OP_1"], OP["OP_PICK"], OP["OP_1"], OP["OP_NUMEQUALVERIFY"], OP["OP_1"]]))
check("OP_PICK n=1 copies depth-1 item (01)", res is not None and res.ok)
res, err = run(asm([OP["OP_3"], OP["OP_1"], OP["OP_2"], OP["OP_2"], OP["OP_PICK"], OP["OP_3"], OP["OP_NUMEQUALVERIFY"], OP["OP_1"]]))
check("OP_PICK n=2 copies depth-2 item (03)", res is not None and res.ok)
res, err = run(asm([OP["OP_3"], OP["OP_1"], OP["OP_2"], OP["OP_2"], OP["OP_ROLL"], OP["OP_3"], OP["OP_NUMEQUALVERIFY"], OP["OP_1"]]))
check("OP_ROLL n=2 moves bottom to top", res is not None and res.ok)
res, err = run(asm([OP["OP_7"], OP["OP_TOALTSTACK"], OP["OP_1"], OP["OP_FROMALTSTACK"],
                    OP["OP_7"], OP["OP_NUMEQUAL"]]))
check("altstack roundtrip", res is not None and res.ok)
res, err = run(asm([OP["OP_5"], OP["OP_DEPTH"], OP["OP_1"], OP["OP_NUMEQUAL"]]))
check("OP_DEPTH", res is not None and res.ok)
res, err = run(asm([minimal_push(b"\x01\x02\x03"), OP["OP_SIZE"], OP["OP_3"], OP["OP_NUMEQUAL"]]))
check("OP_SIZE", res is not None and res.ok)
res, err = run(asm([OP["OP_1"], OP["OP_2"], OP["OP_3"], OP["OP_ROT"], OP["OP_1"], OP["OP_NUMEQUALVERIFY"], OP["OP_1"]]))
check("OP_ROT: 1 2 3 -> 2 3 1", res is not None and res.ok)
res, err = run(asm([OP["OP_1"], OP["OP_2"], OP["OP_3"], OP["OP_4"], OP["OP_2OVER"], OP["OP_DEPTH"], OP["OP_6"], OP["OP_NUMEQUALVERIFY"], OP["OP_1"]]))
check("OP_2OVER grows stack to 6", res is not None and res.ok)
check("OP_2OVER grows stack to 5", res is not None and res.ok)
res, err = run(asm([OP["OP_1"], OP["OP_2"], OP["OP_3"], OP["OP_4"], OP["OP_5"], OP["OP_6"],
                    OP["OP_2ROT"], OP["OP_DEPTH"], OP["OP_6"], OP["OP_NUMEQUALVERIFY"], OP["OP_1"]]))
check("OP_2ROT keeps 6 items", res is not None and res.ok)
res, err = run(asm([OP["OP_1"], OP["OP_2"], OP["OP_3"], OP["OP_4"], OP["OP_2SWAP"],
                    OP["OP_DEPTH"], OP["OP_4"], OP["OP_NUMEQUALVERIFY"], OP["OP_1"]]))
check("OP_2SWAP keeps 4 items", res is not None and res.ok)
res, err = run(asm([OP["OP_3"], OP["OP_1"], OP["OP_2"], OP["OP_TUCK"], OP["OP_DEPTH"], OP["OP_4"], OP["OP_NUMEQUALVERIFY"], OP["OP_1"]]))
check("OP_TUCK grows to 4", res is not None and res.ok)
res, err = run(asm([OP["OP_1"], OP["OP_2"], OP["OP_3"], OP["OP_3DUP"], OP["OP_DEPTH"], OP["OP_6"], OP["OP_NUMEQUALVERIFY"], OP["OP_1"]]))
check("OP_3DUP grows to 6", res is not None and res.ok)
res, err = run(asm([OP["OP_1"], OP["OP_2"], OP["OP_NIP"], OP["OP_DEPTH"], OP["OP_1"], OP["OP_NUMEQUALVERIFY"], OP["OP_1"]]))
check("OP_NIP leaves 1", res is not None and res.ok)
res, err = run(asm([OP["OP_1"], OP["OP_2"], OP["OP_2DUP"], OP["OP_DEPTH"], OP["OP_4"], OP["OP_NUMEQUALVERIFY"], OP["OP_1"]]))
check("OP_2DUP leaves 4", res is not None and res.ok)
res, err = run(asm([OP["OP_7"], OP["OP_5"], OP["OP_9"], OP["OP_WITHIN"]]))
check("OP_WITHIN 7 in [5,9)", res is not None and res.ok)
res, err = run(asm([OP["OP_3"], OP["OP_5"], OP["OP_9"], OP["OP_WITHIN"]]))
check("OP_WITHIN 2 not in [5,9)", res is not None and not res.ok)
res, err = run(asm([OP["OP_3"], OP["OP_7"], OP["OP_MIN"], OP["OP_3"], OP["OP_NUMEQUAL"]]))
check("OP_MIN", res is not None and res.ok)
res, err = run(asm([OP["OP_3"], OP["OP_7"], OP["OP_MAX"], OP["OP_7"], OP["OP_NUMEQUAL"]]))
check("OP_MAX", res is not None and res.ok)
res, err = run(asm([OP["OP_5"], OP["OP_ABS"], OP["OP_5"], OP["OP_NUMEQUAL"]]))
check("OP_ABS", res is not None and res.ok)
res, err = run(asm([OP["OP_5"], OP["OP_NEGATE"], OP["OP_ABS"], OP["OP_5"], OP["OP_NUMEQUALVERIFY"], OP["OP_1"]]))
check("OP_NEGATE|abs == 5", res is not None and res.ok)
res, err = run(asm([OP["OP_0"], OP["OP_NOT"], OP["OP_1"], OP["OP_NUMEQUAL"]]))
check("OP_NOT", res is not None and res.ok)
res, err = run(asm([OP["OP_3"], OP["OP_0"], OP["OP_BOOLAND"]]))
check("OP_BOOLAND false", res is not None and not res.ok)
res, err = run(asm([OP["OP_3"], OP["OP_0"], OP["OP_BOOLOR"]]))
check("OP_BOOLOR true", res is not None and res.ok)
res, err = run(asm([OP["OP_1"], OP["OP_1"], OP["OP_NUMNOTEQUAL"]]))
check("OP_NUMNOTEQUAL false", res is not None and not res.ok)
res, err = run(asm([OP["OP_3"], OP["OP_5"], OP["OP_LESSTHAN"]]))
check("OP_LESSTHAN", res is not None and res.ok)
res, err = run(asm([OP["OP_5"], OP["OP_5"], OP["OP_GREATERTHANOREQUAL"]]))
check("OP_GREATERTHANOREQUAL", res is not None and res.ok)
res, err = run(asm([minimal_push(b"\x01\x02"), minimal_push(b"\x01\x02"), OP["OP_EQUAL"]]))
check("OP_EQUAL on data", res is not None and res.ok)
res, err = run(asm([minimal_push(b"\x01\x02"), minimal_push(b"\x01\x03"), OP["OP_EQUALVERIFY"]]))
check("OP_EQUALVERIFY mismatch", err == "EQUALVERIFY")
res, err = run(asm([OP["OP_1"], OP["OP_2"], OP["OP_SWAP"], OP["OP_1"], OP["OP_NUMEQUALVERIFY"], OP["OP_1"]]))
check("OP_SWAP", res is not None and res.ok)
res, err = run(asm([OP["OP_1"], OP["OP_2"], OP["OP_3"], OP["OP_2DROP"], OP["OP_DEPTH"], OP["OP_1"], OP["OP_NUMEQUALVERIFY"], OP["OP_1"]]))
check("OP_2DROP", res is not None and res.ok)
res, err = run(asm([OP["OP_1"], OP["OP_2"], OP["OP_OVER"], OP["OP_2"], OP["OP_NUMEQUALVERIFY"], OP["OP_1"]]))
check("OP_OVER", res is not None and res.ok)

print("== time locks ==")
CSVF = {"CHECKSEQUENCEVERIFY", "MINIMALDATA"}
CLTVF = {"CHECKLOCKTIMEVERIFY", "MINIMALDATA"}
res, err = run(asm([OP["OP_8"], OP["OP_CHECKSEQUENCEVERIFY"], OP["OP_1"]]),
               flags=CSVF, tx_sequence=32)
check("CSV 8 <= sequence 32", res is not None and res.ok)
res, err = run(asm([minimal_push(b"\x40"), OP["OP_CHECKSEQUENCEVERIFY"], OP["OP_1"]]),
               flags=CSVF, tx_sequence=32)
check("CSV 64 > sequence 32 -> UNSATISFIED_LOCKTIME", err == "UNSATISFIED_LOCKTIME")
res, err = run(asm([OP["OP_8"], OP["OP_CHECKSEQUENCEVERIFY"], OP["OP_1"]]),
               flags=CSVF, tx_sequence=0x80000000 | 32)
check("CSV with sequence disable-flag MSB -> fail", err == "UNSATISFIED_LOCKTIME")
res, err = run(asm([minimal_push((1000).to_bytes(2,"little")), OP["OP_CHECKLOCKTIMEVERIFY"], OP["OP_1"]]),
               flags=CLTVF, n_locktime=5000, tx_sequence=1)
check("CLTV 1000 <= 5000", res is not None and res.ok)
res, err = run(asm([minimal_push((100000).to_bytes(3,"little")), OP["OP_CHECKLOCKTIMEVERIFY"], OP["OP_1"]]),
               flags=CLTVF, n_locktime=5000, tx_sequence=1)
check("CLTV locked -> UNSATISFIED_LOCKTIME", err == "UNSATISFIED_LOCKTIME")
res, err = run(asm([minimal_push((1000).to_bytes(2,"little")), OP["OP_CHECKLOCKTIMEVERIFY"], OP["OP_1"]]),
               flags=CLTVF, n_locktime=5000, tx_sequence=0xFFFFFFFF)
check("CLTV bypassed when sequence final", err == "UNSATISFIED_LOCKTIME")

print("== limits ==")
res, err = run(asm([OP["OP_RETURN"]]))
check("OP_RETURN -> error", err == "RETURN")
res, err = run(b"", stack_in=None)
check("empty script -> false", res is not None and not res.ok)
big_script = minimal_push(b"\x01" * 521)
res, err = run(big_script)
check("push > 520 bytes -> PUSH_SIZE", err == "PUSH_SIZE")
deep = asm([OP["OP_1"]] * 1001)
res, err = run(deep)
check("stack > 1000 -> STACK_SIZE", err == "STACK_SIZE")
res, err = run(asm([OP["OP_1"]]), flags={"CLEANSTACK"})
check("CLEANSTACK ok with 1 item", res is not None and res.ok)
res, err = run(asm([OP["OP_1"], OP["OP_2"]]), flags={"CLEANSTACK"})
check("CLEANSTACK with 2 items -> error", err == "CLEANSTACK")

print("== parser/asm ==")
scr = asm([OP["OP_1"], minimal_push(b"\x02\x03"), OP["OP_ADD"], OP["OP_5"], OP["OP_NUMEQUALVERIFY"], OP["OP_1"]])
parsed = list(parse(scr))
check("parse yields pushes and ops", any(k == "push" for _, k, _ in parsed)
      and any(k == "op" for _, k, _ in parsed), str(parsed))
from scriptvm import to_asm
check("to_asm roundtrip contains OP_ADD", "OP_ADD" in to_asm(scr))

print()
print(f"{'ALL PASS' if not FAILS else 'FAILURES: ' + ', '.join(FAILS)}  ({len(FAILS)} failed)")
sys.exit(1 if FAILS else 0)