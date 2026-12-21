"""Bitcoin Script VM faithful to Bitcoin Core 32.x (src/script/interpreter.cpp).

Semantics reproduced here (and the ones that matter for our protocol):
  * stack items are byte vectors; numeric opcodes read them as CScriptNum, which
    throws scriptnum_error when the item is longer than 4 bytes -> the script dies
    with SCRIPT_ERR_SCRIPTNUM.  Arithmetic results are int64 and are serialized with
    as many bytes as needed (CScriptNum::serialize), so an out-of-range result is a
    5-byte item that the *next* numeric opcode cannot read.
  * operands must be in [-2^31+1, 2^31-1].
  * CastToBool: any nonzero byte is true.
  * nOpCount counts every opcode > OP_16 that the interpreter *reads*, including
    inside unexecuted IF branches; limit MAX_OPS_PER_SCRIPT = 201 (BASE/WITNESS_V0).
  * OP_CAT/SUBSTR/LEFT/RIGHT/INVERT/AND/OR/XOR/2MUL/2DIV/MUL/DIV/MOD/LSHIFT/RSHIFT
    are disabled (CVE-2010-5137), no flag re-enables them in 32.x.
  * MAX_SCRIPT_SIZE = 10000, MAX_SCRIPT_ELEMENT_SIZE = 520, MAX_STACK_SIZE = 1000.
"""

from __future__ import annotations

MAX_SCRIPT_SIZE = 10_000
MAX_SCRIPT_ELEMENT_SIZE = 520
MAX_OPS_PER_SCRIPT = 201
MAX_STACK_SIZE = 1000
INT32_MAX = 2**31 - 1
INT32_MIN = -(2**31) + 1

# ---------------------------------------------------------------- opcode table

OP = {
    "OP_0": 0x00, "OP_FALSE": 0x00,
    "OP_PUSHDATA1": 0x4C, "OP_PUSHDATA2": 0x4D, "OP_PUSHDATA4": 0x4E,
    "OP_1NEGATE": 0x4F, "OP_RESERVED": 0x50,
    "OP_1": 0x51, "OP_TRUE": 0x51,
    "OP_2": 0x52, "OP_3": 0x53, "OP_4": 0x54, "OP_5": 0x55, "OP_6": 0x56,
    "OP_7": 0x57, "OP_8": 0x58, "OP_9": 0x59, "OP_10": 0x5A, "OP_11": 0x5B,
    "OP_12": 0x5C, "OP_13": 0x5D, "OP_14": 0x5E, "OP_15": 0x5F, "OP_16": 0x60,
    "OP_NOP": 0x61, "OP_VER": 0x62, "OP_IF": 0x63, "OP_NOTIF": 0x64,
    "OP_VERIF": 0x65, "OP_VERNOTIF": 0x66, "OP_ELSE": 0x67, "OP_ENDIF": 0x68,
    "OP_VERIFY": 0x69, "OP_RETURN": 0x6A, "OP_TOALTSTACK": 0x6B,
    "OP_FROMALTSTACK": 0x6C, "OP_2DROP": 0x6D, "OP_2DUP": 0x6E, "OP_3DUP": 0x6F,
    "OP_2OVER": 0x70, "OP_2ROT": 0x71, "OP_2SWAP": 0x72, "OP_IFDUP": 0x73,
    "OP_DEPTH": 0x74, "OP_DROP": 0x75, "OP_DUP": 0x76, "OP_NIP": 0x77,
    "OP_OVER": 0x78, "OP_PICK": 0x79, "OP_ROLL": 0x7A, "OP_ROT": 0x7B,
    "OP_SWAP": 0x7C, "OP_TUCK": 0x7D,
    "OP_CAT": 0x7E, "OP_SUBSTR": 0x7F, "OP_LEFT": 0x80, "OP_RIGHT": 0x81,
    "OP_SIZE": 0x82,
    "OP_INVERT": 0x83, "OP_AND": 0x84, "OP_OR": 0x85, "OP_XOR": 0x86,
    "OP_EQUAL": 0x87, "OP_EQUALVERIFY": 0x88, "OP_RESERVED1": 0x89,
    "OP_RESERVED2": 0x8A,
    "OP_1ADD": 0x8B, "OP_1SUB": 0x8C, "OP_2MUL": 0x8D, "OP_2DIV": 0x8E,
    "OP_NEGATE": 0x8F, "OP_ABS": 0x90, "OP_NOT": 0x91, "OP_0NOTEQUAL": 0x92,
    "OP_ADD": 0x93, "OP_SUB": 0x94, "OP_MUL": 0x95, "OP_DIV": 0x96,
    "OP_MOD": 0x97, "OP_LSHIFT": 0x98, "OP_RSHIFT": 0x99,
    "OP_BOOLAND": 0x9A, "OP_BOOLOR": 0x9B, "OP_NUMEQUAL": 0x9C,
    "OP_NUMEQUALVERIFY": 0x9D, "OP_NUMNOTEQUAL": 0x9E, "OP_LESSTHAN": 0x9F,
    "OP_GREATERTHAN": 0xA0, "OP_LESSTHANOREQUAL": 0xA1,
    "OP_GREATERTHANOREQUAL": 0xA2, "OP_MIN": 0xA3, "OP_MAX": 0xA4,
    "OP_WITHIN": 0xA5,
    "OP_RIPEMD160": 0xA6, "OP_SHA1": 0xA7, "OP_SHA256": 0xA8,
    "OP_HASH160": 0xA9, "OP_HASH256": 0xAA, "OP_CODESEPARATOR": 0xAB,
    "OP_CHECKSIG": 0xAC, "OP_CHECKSIGVERIFY": 0xAD, "OP_CHECKMULTISIG": 0xAE,
    "OP_CHECKMULTISIGVERIFY": 0xAF,
    "OP_NOP1": 0xB0, "OP_CHECKLOCKTIMEVERIFY": 0xB1, "OP_NOP2": 0xB1,
    "OP_CHECKSEQUENCEVERIFY": 0xB2, "OP_NOP3": 0xB2,
    "OP_NOP4": 0xB3, "OP_NOP5": 0xB4, "OP_NOP6": 0xB5, "OP_NOP7": 0xB6,
    "OP_NOP8": 0xB7, "OP_NOP9": 0xB8, "OP_NOP10": 0xB9,
    "OP_CHECKSIGADD": 0xBA, "OP_INVALIDOPCODE": 0xFF,
}
# first spelling wins, so OP_CHECKSEQUENCEVERIFY/OP_CHECKLOCKTIMEVERIFY are preferred
# over their OP_NOP3/OP_NOP2 aliases
NAME: dict = {}
for _k, _v in OP.items():
    if _k.endswith(("FALSE", "TRUE")):
        continue
    NAME.setdefault(_v, _k)
DISABLED = {"OP_CAT", "OP_SUBSTR", "OP_LEFT", "OP_RIGHT", "OP_INVERT", "OP_AND",
            "OP_OR", "OP_XOR", "OP_2MUL", "OP_2DIV", "OP_MUL", "OP_DIV", "OP_MOD",
            "OP_LSHIFT", "OP_RSHIFT"}
# excluded by protocol design (user constraint): signature + hash family
BANNED = {"OP_CHECKSIG", "OP_CHECKSIGVERIFY", "OP_CHECKMULTISIG",
          "OP_CHECKMULTISIGVERIFY", "OP_CHECKSIGADD",
          "OP_RIPEMD160", "OP_SHA1", "OP_SHA256", "OP_HASH160", "OP_HASH256"}


class ScriptError(Exception):
    def __init__(self, code: str, msg: str = ""):
        super().__init__(f"{code}: {msg}" if msg else code)
        self.code = code


# ---------------------------------------------------------------- CScriptNum

class ScriptNumError(Exception):
    pass


def num_serialize(value: int) -> bytes:
    """CScriptNum::serialize - little endian, signed, minimal, sign bit padded."""
    if value == 0:
        return b""
    neg = value < 0
    out = bytearray()
    absvalue = (-value) if neg else value
    while absvalue:
        out.append(absvalue & 0xFF)
        absvalue >>= 8
    if out[-1] & 0x80:
        out.append(0x80 if neg else 0x00)
    elif neg:
        out[-1] |= 0x80
    return bytes(out)


def num_deserialize(vch: bytes, require_minimal: bool = True, max_len: int = 4) -> int:
    """CScriptNum(vch, fRequireMinimal, nDefaultMaxNumSize=4)."""
    if len(vch) > max_len:
        raise ScriptNumError("script number overflow")
    if require_minimal and vch:
        if (vch[-1] & 0x7F) == 0:
            if len(vch) <= 1 or (vch[-2] & 0x80) == 0:
                raise ScriptNumError("non-minimally encoded script number")
    if not vch:
        return 0
    res = 0
    for i, b in enumerate(vch):
        res |= b << (8 * i)
    if vch[-1] & 0x80:
        return -((res & ~(0x80 << (8 * (len(vch) - 1)))))
    return res


def cast_to_bool(vch: bytes) -> bool:
    return any(vch)


def minimal_push(vch: bytes) -> bytes:
    """Encode a data push the way CheckMinimalPush requires (used by the generator)."""
    if len(vch) == 0:
        return bytes([OP["OP_0"]])
    if len(vch) == 1 and 0x01 <= vch[0] <= 16:
        return bytes([OP["OP_1"] + vch[0] - 1])
    if len(vch) == 1 and vch[0] == 0x81:
        return bytes([OP["OP_1NEGATE"]])
    if len(vch) <= 75:
        return bytes([len(vch)]) + vch
    if len(vch) <= 255:
        return bytes([OP["OP_PUSHDATA1"], len(vch)]) + vch
    if len(vch) <= 65535:
        return bytes([OP["OP_PUSHDATA2"]]) + len(vch).to_bytes(2, "little") + vch
    return bytes([OP["OP_PUSHDATA4"]]) + len(vch).to_bytes(4, "little") + vch


def push_number(n: int) -> bytes:
    return minimal_push(num_serialize(n))


# ---------------------------------------------------------------- parser

def parse(script: bytes):
    """Yield (offset, kind, value) where kind in {'push','op'}."""
    pc = 0
    end = len(script)
    while pc < end:
        op = script[pc]
        pc += 1
        if op <= 0x4B:
            ln = op
            data = script[pc:pc + ln]
            if len(data) != ln:
                raise ScriptError("BAD_PUSHOPERAND", "truncated push")
            pc += ln
            yield pc - 1 - ln, "push", data
        elif op in (OP["OP_PUSHDATA1"], OP["OP_PUSHDATA2"], OP["OP_PUSHDATA4"]):
            wl = {OP["OP_PUSHDATA1"]: 1, OP["OP_PUSHDATA2"]: 2, OP["OP_PUSHDATA4"]: 4}[op]
            if pc + wl > end:
                raise ScriptError("PUSHONLY", "truncated length")
            ln = int.from_bytes(script[pc:pc + wl], "little")
            pc += wl
            data = script[pc:pc + ln]
            if len(data) != ln:
                raise ScriptError("BAD_PUSHOPERAND", "truncated push data")
            pc += ln
            yield pc - 1 - wl - ln, "push", data
        else:
            yield pc - 1, "op", op


# ---------------------------------------------------------------- evaluator

class Result:
    def __init__(self, ok: bool, code: str, stack: list, alt: list,
                 op_count: int, ops_used: int, steps: int, max_stack: int = 0):
        self.max_stack = max_stack
        self.ok = ok
        self.code = code
        self.stack = stack
        self.alt = alt
        self.op_count = op_count
        self.ops_used = ops_used
        self.steps = steps

    def __repr__(self):
        return (f"Result(ok={self.ok}, code={self.code}, opcount={self.op_count},"
                f" stack={[x.hex() for x in self.stack[-3:]]})")


def execute(script: bytes, stack_in: list[bytes] | None = None,
            sigversion: str = "BASE", flags: set[str] | None = None,
            n_locktime: int = 0, tx_sequence: int = 0xFFFFFFFF, tx_version: int = 2,
            banned: bool = True, trace: bool = False) -> Result:
    flags = flags or set()
    require_minimal = "MINIMALDATA" in flags
    minimal_if = "MINIMALIF" in flags
    clean_stack = "CLEANSTACK" in flags
    discourage_nops = "DISCOURAGE_UPGRADABLE_NOPS" in flags
    count_ops = sigversion in ("BASE", "WITNESS_V0")

    if len(script) > MAX_SCRIPT_SIZE:
        raise ScriptError("SCRIPTSIZE", f"{len(script)} > {MAX_SCRIPT_SIZE}")

    stack: list[bytes] = list(stack_in or [])
    alt: list[bytes] = []
    vfExec: list[bool] = []
    op_count = 0
    ops_used = 0
    steps = 0
    code_separators: list[int] = []

    def rd(vch: bytes) -> int:
        try:
            return num_deserialize(vch, require_minimal)
        except ScriptNumError as e:
            raise ScriptError("SCRIPTNUM", str(e))

    def num(idx: int) -> int:
        if len(stack) < abs(idx):
            raise ScriptError("INVALID_STACK_OPERATION", f"need {abs(idx)} items")
        return rd(stack[idx])

    def pop() -> bytes:
        if not stack:
            raise ScriptError("INVALID_STACK_OPERATION", "stack empty")
        return stack.pop()

    max_stack = 0

    def push(vch: bytes):
        nonlocal max_stack
        stack.append(vch)
        max_stack = max(max_stack, len(stack) + len(alt))
        if len(stack) + len(alt) > MAX_STACK_SIZE:
            raise ScriptError("STACK_SIZE", "stack+altstack > 1000")

    for off, kind, val in parse(script):
        steps += 1
        fExec = all(vfExec)
        if kind == "push":
            data = val
            if len(data) > MAX_SCRIPT_ELEMENT_SIZE:
                raise ScriptError("PUSH_SIZE", f"{len(data)} > 520")
            if fExec:
                if require_minimal and not _minimal_ok(data, off, script):
                    raise ScriptError("MINIMALDATA", f"non-minimal push at {off}")
                push(data)
            continue

        op = val
        name = NAME.get(op, f"0x{op:02x}")
        if count_ops and op > OP["OP_16"]:
            op_count += 1
            if op_count > MAX_OPS_PER_SCRIPT:
                raise ScriptError("OP_COUNTLEFT", f"{op_count} > 201 at {name}")
        if name in DISABLED:
            if fExec:
                raise ScriptError("DISABLED_OPCODE", name)
        if banned and name in BANNED and fExec:
            raise ScriptError("BANNED_OPCODE", name)
        if not fExec and not (OP["OP_IF"] <= op <= OP["OP_ENDIF"]):
            continue

        ops_used += 1

        # ---- push small values (Core: OP_1NEGATE, OP_1..OP_16; these do not
        #      count towards nOpCount because they are <= OP_16)
        if op == OP["OP_1NEGATE"]:
            push(b"\x81")
        elif OP["OP_1"] <= op <= OP["OP_16"]:
            push(num_serialize(op - OP["OP_1"] + 1))

        # ---- control flow
        elif op == OP["OP_IF"] or op == OP["OP_NOTIF"]:
            if not stack:
                raise ScriptError("UNBALANCED_CONDITIONAL", "IF with empty stack")
            v = pop()
            if minimal_if and v not in (b"", b"\x01", b"\x81"):
                raise ScriptError("MINIMALIF", "non-minimal IF condition")
            b = cast_to_bool(v)
            vfExec.append(b if op == OP["OP_IF"] else not b)
        elif op == OP["OP_ELSE"]:
            if not vfExec:
                raise ScriptError("UNBALANCED_CONDITIONAL", "ELSE without IF")
            vfExec[-1] = not vfExec[-1]
        elif op == OP["OP_ENDIF"]:
            if not vfExec:
                raise ScriptError("UNBALANCED_CONDITIONAL", "ENDIF without IF")
            vfExec.pop()
        elif op == OP["OP_VERIFY"]:
            if not stack:
                raise ScriptError("VERIFY", "empty stack")
            if not cast_to_bool(pop()):
                raise ScriptError("VERIFY", "false")
        elif op == OP["OP_RETURN"]:
            raise ScriptError("RETURN", "OP_RETURN executed")

        # ---- stack ops
        elif op == OP["OP_TOALTSTACK"]:
            alt.append(pop())
        elif op == OP["OP_FROMALTSTACK"]:
            if not alt:
                raise ScriptError("INVALID_ALTSTACK_OPERATION", "altstack empty")
            push(alt.pop())
        elif op == OP["OP_2DROP"]:
            pop(); pop()
        elif op == OP["OP_2DUP"]:
            a, b = pop(), pop(); push(b); push(a); push(b); push(a)
        elif op == OP["OP_3DUP"]:
            a, b, c = pop(), pop(), pop(); push(c); push(b); push(a); push(c); push(b); push(a)
        elif op == OP["OP_2OVER"]:
            a, b, c, d = pop(), pop(), pop(), pop()
            push(d); push(c); push(b); push(a); push(d); push(c)
        elif op == OP["OP_2ROT"]:
            st = [pop() for _ in range(6)][::-1]
            st = st[2:] + st[:2]
            for x in st:
                push(x)
        elif op == OP["OP_2SWAP"]:
            st = [pop() for _ in range(4)][::-1]
            st = st[2:] + st[:2]
            for x in st:
                push(x)
        elif op == OP["OP_IFDUP"]:
            v = stack[-1]
            if cast_to_bool(v):
                push(v)
        elif op == OP["OP_DEPTH"]:
            push(num_serialize(len(stack)))
        elif op == OP["OP_DROP"]:
            pop()
        elif op == OP["OP_DUP"]:
            push(stack[-1])
        elif op == OP["OP_NIP"]:
            if len(stack) < 2:
                raise ScriptError("INVALID_STACK_OPERATION", "NIP")
            del stack[len(stack) - 2]
        elif op == OP["OP_OVER"]:
            push(stack[-1])
        elif op == OP["OP_PICK"]:
            i = num(-1); pop()
            if i < 0 or i >= len(stack):
                raise ScriptError("PICK_WITH_NEGATIVE_INDEX" if i < 0 else "INVALID_STACK_OPERATION", f"depth {i}, stack {len(stack)}")
            push(stack[len(stack) - 1 - i])
        elif op == OP["OP_ROLL"]:
            i = num(-1); pop()
            if i < 0 or i >= len(stack):
                raise ScriptError("INVALID_STACK_OPERATION", f"depth {i}")
            push(stack.pop(len(stack) - 1 - i))
        elif op == OP["OP_ROT"]:
            a, b, c = pop(), pop(), pop(); push(b); push(a); push(c)
        elif op == OP["OP_SWAP"]:
            a, b = pop(), pop(); push(a); push(b)
        elif op == OP["OP_TUCK"]:
            a, b = pop(), pop(); push(a); push(b); push(a)
        elif op == OP["OP_SIZE"]:
            push(num_serialize(len(stack[-1])))
        elif op == OP["OP_CODESEPARATOR"]:
            code_separators.append(off)

        # ---- equality / numbers
        elif op in (OP["OP_EQUAL"], OP["OP_EQUALVERIFY"]):
            a, b = pop(), pop()
            eq = a == b
            push(b"\x01" if eq else b"")
            if op == OP["OP_EQUALVERIFY"]:
                if not cast_to_bool(stack[-1]):
                    raise ScriptError("EQUALVERIFY", "unequal")
                pop()
        elif op == OP["OP_1ADD"]:
            v = pop(); push(num_serialize(rd(v) + 1))
        elif op == OP["OP_1SUB"]:
            v = pop(); push(num_serialize(rd(v) - 1))
        elif op == OP["OP_NEGATE"]:
            v = pop(); push(num_serialize(-rd(v)))
        elif op == OP["OP_ABS"]:
            x = rd(pop()); push(num_serialize(abs(x)))
        elif op == OP["OP_NOT"]:
            v = pop(); push(num_serialize(1 if rd(v) == 0 else 0))
        elif op == OP["OP_0NOTEQUAL"]:
            v = pop(); push(num_serialize(1 if rd(v) != 0 else 0))
        elif op in (OP["OP_ADD"], OP["OP_SUB"], OP["OP_BOOLAND"], OP["OP_BOOLOR"],
                    OP["OP_NUMEQUAL"], OP["OP_NUMEQUALVERIFY"], OP["OP_NUMNOTEQUAL"],
                    OP["OP_LESSTHAN"], OP["OP_GREATERTHAN"], OP["OP_LESSTHANOREQUAL"],
                    OP["OP_GREATERTHANOREQUAL"], OP["OP_MIN"], OP["OP_MAX"]):
            a = num(-2); b = num(-1)
            if op == OP["OP_ADD"]:
                r = a + b
            elif op == OP["OP_SUB"]:
                r = a - b
            elif op == OP["OP_BOOLAND"]:
                r = 1 if (a != 0 and b != 0) else 0
            elif op == OP["OP_BOOLOR"]:
                r = 1 if (a != 0 or b != 0) else 0
            elif op == OP["OP_NUMEQUAL"]:
                r = 1 if a == b else 0
            elif op == OP["OP_NUMEQUALVERIFY"]:
                r = 1 if a == b else 0
            elif op == OP["OP_NUMNOTEQUAL"]:
                r = 1 if a != b else 0
            elif op == OP["OP_LESSTHAN"]:
                r = 1 if a < b else 0
            elif op == OP["OP_GREATERTHAN"]:
                r = 1 if a > b else 0
            elif op == OP["OP_LESSTHANOREQUAL"]:
                r = 1 if a <= b else 0
            elif op == OP["OP_GREATERTHANOREQUAL"]:
                r = 1 if a >= b else 0
            elif op == OP["OP_MIN"]:
                r = min(a, b)
            elif op == OP["OP_MAX"]:
                r = max(a, b)
            pop(); pop()
            push(num_serialize(r))
            if op == OP["OP_NUMEQUALVERIFY"]:
                if not cast_to_bool(stack[-1]):
                    raise ScriptError("NUMEQUALVERIFY", "unequal")
                pop()
        elif op == OP["OP_WITHIN"]:
            x = num(-3); mn = num(-2); mx = num(-1)
            push(num_serialize(1 if mn <= x < mx else 0))
        elif op in (OP["OP_CHECKLOCKTIMEVERIFY"], OP["OP_CHECKSEQUENCEVERIFY"]):
            # Core: operands of CLTV/CSV may be up to 5 bytes (year-2038/2106 rule)
            if len(stack[-1]) > 5:
                raise ScriptError("SCRIPTNUM", "locktime operand > 5 bytes")
            v = num_deserialize(stack[-1], require_minimal, 5)
            if v < 0:
                raise ScriptError("NEGATIVE_LOCKTIME", name)
            is_cltv = op == OP["OP_CHECKLOCKTIMEVERIFY"]
            if is_cltv:
                if not ("CHECKLOCKTIMEVERIFY" in flags):
                    continue                                   # treated as NOP2
                tx_lt = n_locktime
                THRESH = 500_000_000
                same_type = (tx_lt < THRESH) == (v < THRESH)
                if not same_type or v > tx_lt or tx_sequence == 0xFFFFFFFF:
                    raise ScriptError("UNSATISFIED_LOCKTIME", "cltv")
            else:
                if not ("CHECKSEQUENCEVERIFY" in flags):
                    continue                                   # treated as NOP3
                if tx_version < 2:
                    raise ScriptError("UNSATISFIED_LOCKTIME", "tx version < 2")
                if tx_sequence & 0x80000000:
                    raise ScriptError("UNSATISFIED_LOCKTIME", "sequence disable flag")
                MASK = (1 << 22) | 0x3FFFF
                txm, vm = tx_sequence & MASK, v & MASK
                FLAG = 1 << 22
                same_type = (txm < FLAG) == (vm < FLAG)
                if not same_type or vm > txm:
                    raise ScriptError("UNSATISFIED_LOCKTIME", "csv")
        elif op == OP["OP_NOP"] or OP["OP_NOP1"] <= op <= OP["OP_NOP10"]:
            if discourage_nops and op != OP["OP_NOP"]:
                raise ScriptError("DISCOURAGE_UPGRADABLE_NOPS", name)
        elif op in (OP["OP_VER"], OP["OP_VERIF"], OP["OP_VERNOTIF"]):
            raise ScriptError("BAD_OPCODE", name)
        elif OP["OP_RESERVED"] == op or OP["OP_RESERVED1"] <= op <= OP["OP_RESERVED2"]:
            if fExec:
                raise ScriptError("BAD_OPCODE", name)
        else:
            raise ScriptError("BAD_OPCODE", name)

    if vfExec:
        raise ScriptError("UNBALANCED_CONDITIONAL", "unclosed IF")
    if clean_stack and len(stack) != 1:
        raise ScriptError("CLEANSTACK", f"{len(stack)} items left")
    ok = bool(stack) and cast_to_bool(stack[-1])
    return Result(ok, "EVAL_TRUE" if ok else "EVAL_FALSE", stack, alt,
                  op_count, ops_used, steps, max_stack)


def _minimal_ok(data: bytes, off: int, script: bytes) -> bool:
    """CheckMinimalPush: the push must be encoded in its shortest form."""
    if len(data) == 0:
        return script[off] == OP["OP_0"]
    if len(data) == 1 and data[0] >= 1 and data[0] <= 16:
        return script[off] == OP["OP_1"] + data[0] - 1
    if len(data) == 1 and data[0] == 0x81:
        return script[off] == OP["OP_1NEGATE"]
    if len(data) <= 75:
        return script[off] == len(data)
    if len(data) <= 255:
        return script[off] == OP["OP_PUSHDATA1"]
    if len(data) <= 65535:
        return script[off] == OP["OP_PUSHDATA2"]
    return script[off] == OP["OP_PUSHDATA4"]


# ---------------------------------------------------------------- asm helpers

def script_values(script: bytes) -> list[bytes]:
    """Values a push-only script loads onto the stack: data pushes *and* the
    small-value opcodes OP_1NEGATE / OP_1..OP_16 (Core's "Push value" section)."""
    out: list[bytes] = []
    for _, kind, val in parse(script):
        if kind == "push":
            out.append(val)
        elif val == OP["OP_1NEGATE"]:
            out.append(b"\x81")
        elif OP["OP_1"] <= val <= OP["OP_16"]:
            out.append(num_serialize(val - OP["OP_1"] + 1))
    return out


def to_asm(script: bytes) -> str:
    out = []
    for off, kind, val in parse(script):
        if kind == "push":
            out.append(f"{len(val)},{val.hex()}")
        else:
            out.append(NAME.get(val, f"0x{val:02x}"))
    return " ".join(out)


def op_count(script: bytes, sigversion: str = "BASE") -> int:
    c = 0
    for _, kind, val in parse(script):
        if kind == "op" and sigversion in ("BASE", "WITNESS_V0") and val > OP["OP_16"]:
            c += 1
    return c


def banned_used(script: bytes) -> list[str]:
    used = []
    for _, kind, val in parse(script):
        if kind == "op":
            nm = NAME.get(val, "")
            if nm in BANNED or nm in DISABLED:
                used.append(nm)
    return used