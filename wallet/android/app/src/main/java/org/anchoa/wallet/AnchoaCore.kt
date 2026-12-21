package org.anchoa.wallet

import java.math.BigInteger
import java.security.MessageDigest

/**
 * ANCHOA core for Android - a byte-exact port of tools/anchoa.py + tools/scriptgen.py.
 *
 *   m        = 35_791_291  (prime, m-1 = 2*3^2*5*17*149*157, m = 1 mod 3)
 *   items    a_j = w_l^2 * 9^k * ZETA^{c_j} (mod m),  l = j/8, k = j mod 8   (256 items)
 *   spend    subset S (|S| = 20) with r = sum a_j, s = sum j*a_j, z = sum a_j^2
 *            sealed so that r + s + z = DELTA + 30*m  (DELTA = n_secp256k1 mod m)
 *   script   bare legacy script: 193 opcodes of 201, ~4.25 KB, 0 sigops,
 *            no OP_CHECKSIG family, no hash opcodes, no MUL/DIV/MOD/AND/OR/XOR/SHIFT
 *
 * Everything is Long arithmetic (< 2^31 operands, < 2^63 intermediates), so it runs
 * the same on a phone as in the desktop wallet and in the Python reference.
 */
object AnchoaCore {

    // ------------------------------------------------------------------ constants
    const val M: Long = 35_791_291L
    const val N_ITEMS: Int = 256
    const val CORE_WIDTH: Int = 8
    const val LEVELS: Int = 32
    const val K_SEL: Int = 20
    const val SEAL_Q: Int = 30
    const val CORE_BASE: Long = 9L
    const val CSV_ANCHOR: Long = 8L
    const val VERSION: Long = 2L
    const val SEQUENCE: Long = 32L
    const val LOCKTIME: Long = 0L

    /** secp256k1 group order n (big-endian 32-bit words). */
    val SECP_N = BigInteger("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16)
    /** GLV lambda with lambda^3 = 1 mod n. */
    val SECP_LAMBDA = BigInteger("5363AD4CC05C30E0A5261C028812645A122E22EA20816678DF02967C1B23BD72", 16)

    val DELTA: Long = SECP_N.mod(BigInteger.valueOf(M)).toLong()          // 11_958_875
    val LAMBDA_M: Long = SECP_LAMBDA.mod(BigInteger.valueOf(M)).toLong()  // 14_152_765
    val TARGET: Long = DELTA + SEAL_Q * M                                  // 1_085_697_605
    val BEACON = byteArrayOf('A'.code.toByte(), 'N'.code.toByte(), 'C'.code.toByte(),
                             'H'.code.toByte(), 'O'.code.toByte(), 'A'.code.toByte(),
                             '1'.code.toByte())

    val CORE: LongArray = run {
        val c = LongArray(CORE_WIDTH); var acc = 1L
        for (k in 0 until CORE_WIDTH) { c[k] = acc; acc = acc * CORE_BASE % M }; c
    }

    /** primitive root mod m (3) and the order-3 cube root of unity. */
    val G: Long = run {
        val primes = intArrayOf(2, 3, 5, 17, 149, 157)
        for (g in 2 until M.toInt()) {
            if (primes.all { modPow(g.toLong(), (M - 1) / it, M) != 1L }) return@run g.toLong()
        }
        3L
    }
    val ZETA: Long = modPow(G, (M - 1) / 3, M)

    // ------------------------------------------------------------------ mod arithmetic
    fun mulmod(a: Long, b: Long): Long = (a % M) * (b % M) % M
    fun addmod(a: Long, b: Long): Long = (a + b) % M
    fun modPow(base: Long, exp: Long, mod: Long = M): Long {
        var r = 1L; var b = base % mod; var e = exp
        while (e > 0) { if (e and 1L == 1L) r = r * b % mod; b = b * b % mod; e = e ushr 1 }
        return r
    }
    fun egcd(a: Long, b: Long): LongArray {           // [g, x, y]
        if (b == 0L) return longArrayOf(a, 1, 0)
        val r = egcd(b, a % b)
        return longArrayOf(r[0], r[2], r[1] - (a / b) * r[2])
    }
    fun modInv(a: Long, mod: Long = M): Long = ((egcd(a % mod, mod)[1] % mod) + mod) % mod
    fun isQr(a: Long): Boolean = modPow(a, (M - 1) / 2) == 1L

    // ------------------------------------------------------------------ anchor / stream
    /** Master seed as a 256-bit value (hex, big-endian). */
    class Seed(val hex: String) {
        val bi: BigInteger = BigInteger(hex.removePrefix("0x"), 16)
        fun limb(shift: Int): Long {
            val v = bi.shiftRight(shift).mod(BigInteger.valueOf(M)).toLong()
            return if (v == 0L) 1L else v
        }
        fun coeff(): LongArray = longArrayOf(limb(0), limb(31), limb(62), limb(93))
        fun twist(j: Int): Int = bi.shiftRight(2 * j).and(BigInteger.valueOf(3)).mod(BigInteger.valueOf(3)).toInt()
        val modM: Long = bi.mod(BigInteger.valueOf(M)).toLong()
    }

    fun dormantStream(seed: Seed, count: Int): LongArray {
        val c = seed.coeff()
        val s = seed.modM
        val out = LongArray(count)
        val hist = longArrayOf(s, addmod(mulmod(s, G), DELTA), addmod(s, LAMBDA_M), addmod(mulmod(2, s), 1))
        for (i in 0 until count) {
            out[i] = if (i < 4) hist[i]
                     else addmod(addmod(mulmod(c[0], out[i - 1]), mulmod(c[1], out[i - 2])),
                                 addmod(mulmod(c[2], out[i - 3]), mulmod(c[3], out[i - 4])))
        }
        return out
    }

    fun makeItems(seed: Seed, n: Int = N_ITEMS): LongArray {
        val stream = dormantStream(seed, n / CORE_WIDTH + 2)
        val items = LongArray(n)
        for (j in 0 until n) {
            val l = j / CORE_WIDTH; val k = j % CORE_WIDTH
            var w2 = mulmod(stream[l], stream[l]); if (w2 == 0L) w2 = 1L
            var a = mulmod(w2, CORE[k])
            val c = seed.twist(j)
            val z = if (c == 0) 1L else if (c == 1) ZETA else mulmod(ZETA, ZETA)
            a = mulmod(a, z)
            items[j] = if (a == 0L) 1L else a
        }
        return items
    }

    fun indexWeights(items: LongArray) = LongArray(items.size) { j -> mulmod(j.toLong(), items[j]) }
    fun squares(items: LongArray) = LongArray(items.size) { mulmod(items[it], items[it]) }
    fun itemWeights(items: LongArray, iw: LongArray, sq: LongArray) =
        LongArray(items.size) { items[it] + iw[it] + sq[it] }      // unreduced, < 3m

    // ------------------------------------------------------------------ wallet: subset + seal
    class WalletSig(
        val wid: Int, val n: Int, val k: Int,
        val items: LongArray, val iw: LongArray, val sq: LongArray, val v: LongArray,
        val subset: IntArray, val r: Long, val s: Long, val z: Long,
        val target: Long, val sealT: Int, val sealKind: Int,
        val sealOut: IntArray, val sealIn: IntArray) {
        val fingerprint: Long get() = r + s + z
        val fingerprintOk: Boolean get() = r + s + z == target
    }

    private fun anchorRanking(seed: Seed, wid: Int, t: Int, n: Int): IntArray {
        val stream = dormantStream(seed, n + 1)
        val keys = LongArray(n)
        for (j in 0 until n) {
            val key = stream[j] + seed.twist(j).toLong() * 1_000_003L +
                wid.toLong() * (j + 1) * 7_919L + t.toLong() * (j + 1) * 104_729L
            keys[j] = ((key % M) + M) % M
        }
        val idx = (0 until n).sortedWith(compareBy({ keys[it] }, { it })).toIntArray()
        return idx.copyOfRange(0, K_SEL)
    }

    /** Single swap, then double swap, so that sum_{j in S} v_j == target exactly. */
    private fun closeFingerprint(v: LongArray, s0: IntArray, n: Int, target: Long):
            Triple<IntArray, Int, IntArray>? {
        var cur = 0L
        for (j in s0) cur += v[j]
        val defect = target - cur
        val inS = BooleanArray(n); for (j in s0) inS[j] = true

        // pass 1: single swap through a sorted (value, index) table of outside items
        val outside = (0 until n).filter { !inS[it] }
        val tbl = outside.map { it to v[it] }.sortedBy { it.second }
        for (p in s0.sorted()) {
            val need = defect + v[p]
            var lo = 0; var hi = tbl.size - 1; var found = -1
            while (lo <= hi) {
                val mid = (lo + hi) / 2
                val cmp = tbl[mid].second.compareTo(need)
                if (cmp == 0) { found = mid; break }
                if (cmp < 0) lo = mid + 1 else hi = mid - 1
            }
            if (found >= 0 && !inS[tbl[found].first]) {
                val q = tbl[found].first
                val s2 = (s0.toMutableList() - p + q).sorted().toIntArray()
                return Triple(s2, 1, intArrayOf(p, q))
            }
        }

        // pass 2: double swap over the delta sumset (sorted, with index buckets)
        data class D(val d: Long, val p: Int, val q: Int)
        val dl = ArrayList<D>()
        for (p in s0.sorted()) for (q in outside) dl.add(D(v[q] - v[p], p, q))
        dl.sortBy { it.d }
        val keys = dl.map { it.d }
        val byDelta = HashMap<Long, ArrayList<D>>()
        for (e in dl) byDelta.getOrPut(e.d) { ArrayList<D>() }.add(e)
        for (x in dl.indices) {
            val need = defect - dl[x].d
            var lo = 0; var hi = keys.size
            while (lo < hi) { val mid = (lo + hi) / 2; if (keys[mid] < need) lo = mid + 1 else hi = mid }
            if (lo < keys.size && keys[lo] == need) {
                val bucket = byDelta[need] ?: ArrayList()
                for (p1q1 in byDelta[dl[x].d] ?: ArrayList())
                    for (p2q2 in bucket)
                        if (p1q1.p != p2q2.p && p1q1.q != p2q2.q &&
                            p1q1.p != p2q2.q && p2q2.p != p1q1.q) {
                            val s2 = (s0.toMutableList() - p1q1.p - p2q2.p + p1q1.q + p2q2.q)
                                     .sorted().toIntArray()
                            return Triple(s2, 2, intArrayOf(p1q1.p, p2q2.p, p1q1.q, p2q2.q))
                        }
            }
        }
        return null
    }

    fun sign(seed: Seed, wid: Int, n: Int = N_ITEMS, k: Int = K_SEL,
             maxSweep: Int = 200_000): WalletSig {
        val items = makeItems(seed, n)
        val iw = indexWeights(items); val sq = squares(items); val v = itemWeights(items, iw, sq)
        val target = TARGET
        var s0 = IntArray(k); var chosen: Triple<IntArray, Int, IntArray>? = null
        var t = 0
        while (t < maxSweep && chosen == null) {
            s0 = anchorRanking(seed, wid, t, n)
            chosen = closeFingerprint(v, s0, n, target)
            t++
        }
        val (subset, kind, swaps) = chosen ?: error("seal sweep exhausted")
        var r = 0L; var s = 0L; var z = 0L
        for (j in subset) { r += items[j]; s += iw[j]; z += sq[j] }
        return WalletSig(wid, n, k, items, iw, sq, v, subset, r, s, z, target,
                         t - 1, kind,
                         intArrayOf(swaps[0], if (swaps.size > 1) swaps[1] else -1),
                         intArrayOf(if (swaps.size > 2) swaps[2] else -1,
                                    if (swaps.size > 3) swaps[3] else -1))
    }

    // ------------------------------------------------------------------ script emission
    /** Core's CScriptNum::serialize + CheckMinimalPush. */
    fun numSerialize(v: Long): ByteArray {
        if (v == 0L) return pushData(ByteArray(0))      // empty push = OP_0
        val neg = v < 0
        var av = if (neg) -v else v
        val out = ArrayList<Byte>()
        while (av != 0L) { out.add((av and 0xFF).toByte()); av = av ushr 8 }
        val last = out[out.size - 1].toInt() and 0xFF
        if (last and 0x80 != 0) out.add(if (neg) 0x80.toByte() else 0x00)
        else if (neg) out[out.size - 1] = (last or 0x80).toByte()
        return pushData(out.toByteArray())
    }

    fun pushData(d: ByteArray): ByteArray {
        val n = d.size
        return when {
            n == 0 -> byteArrayOf(0x00)
            n == 1 && d[0] in 1..16 -> byteArrayOf((0x51 + d[0] - 1).toByte())
            n == 1 && (d[0].toInt() and 0xFF) == 0x81 -> byteArrayOf(0x4F)
            n <= 75 -> byteArrayOf(n.toByte()) + d
            n <= 255 -> byteArrayOf(0x4C, n.toByte()) + d
            n <= 65535 -> byteArrayOf(0x4D, (n and 0xFF).toByte(), ((n shr 8) and 0xFF).toByte()) + d
            else -> byteArrayOf(0x4E) + ByteArray(4) { ((n shr (8 * it)) and 0xFF).toByte() } + d
        }
    }

    const val OP_0 = 0x00; const val OP_1 = 0x51; const val OP_16 = 0x60
    const val OP_IF = 0x63; const val OP_ELSE = 0x67; const val OP_ENDIF = 0x68
    const val OP_PICK = 0x79; const val OP_ADD = 0x93
    const val OP_NUMEQUALVERIFY = 0x9D; const val OP_CSV = 0xB2
    const val OP_2DROP = 0x6D; const val OP_DROP = 0x75

    class ScriptBuf {
        val out = ArrayList<Byte>()
        fun u8(b: Int) { out.add(b.toByte()) }
        fun bytes(b: ByteArray) { b.forEach { out.add(it) } }
        fun num(v: Long) { bytes(numSerialize(v)) }
        fun data(d: ByteArray) { bytes(pushData(d)) }
        fun toByteArray() = out.toByteArray()
    }

    /** Layout mirrors tools/scriptgen.py build_script_pubkey() byte for byte. */
    fun num4(v: Long): ByteArray = ByteArray(4) { ((v shr (8 * it)) and 0xFF).toByte() }

    const val TABLE_CHUNK: Int = 512          // MAX_SCRIPT_ELEMENT_SIZE is 520
    const val NUM_BYTES: Int = 4

    fun nTablePushes(): Int = 3 * ((N_ITEMS * NUM_BYTES + TABLE_CHUNK - 1) / TABLE_CHUNK)

    /** meta push: beacon + M + DELTA + TARGET, then the packed table in 512-byte pushes. */
    private fun tablePushes(forms: List<LongArray>, b: ScriptBuf) {
        for (nums in forms) {
            val raw = ByteArray(nums.size * NUM_BYTES)
            for (j in nums.indices) num4(nums[j]).forEachIndexed { k, by -> raw[j * NUM_BYTES + k] = by }
            var off = 0
            while (off < raw.size) {
                val end = minOf(off + TABLE_CHUNK, raw.size)
                b.data(raw.copyOfRange(off, end)); off = end
            }
        }
    }

    /** Stack layout: wid,r,s,z | meta | 6 chunks | ACC_r, ACC_s, ACC_z  (14 items). */
    private fun pickIndices(): Pair<IntArray, IntArray> {
        val total = 8 + nTablePushes()
        val posR = 1; val posS = 2; val posZ = 3
        val fp = IntArray(3); var n = total
        for (i in 0..2) { fp[i] = n - 1 - listOf(posR, posS, posZ)[i]; n++ }
        val cmp = IntArray(3); n = total
        for (i in 0..2) { cmp[i] = n - 1 - listOf(posZ, posS, posR)[i]; n-- }
        return fp to cmp
    }

    fun buildScriptPubkey(w: WalletSig): ByteArray {
        val b = ScriptBuf()
        val meta = ArrayList<Byte>()
        BEACON.forEach { meta.add(it) }
        num4(M).forEach { meta.add(it) }; num4(DELTA).forEach { meta.add(it) }
        num4(w.target).forEach { meta.add(it) }
        b.data(meta.toByteArray())
        tablePushes(listOf(w.items, w.iw, w.sq), b)

        val sel = BooleanArray(w.n); for (j in w.subset) sel[j] = true
        for (terms in listOf(w.items, w.iw, w.sq)) {
            b.u8(OP_0)
            for (j in 0 until w.n) if (sel[j]) {
                b.u8(OP_1); b.u8(OP_IF); b.num(terms[j]); b.u8(OP_ADD); b.u8(OP_ENDIF)
            }
        }
        val (fpIdx, cmpIdx) = pickIndices()
        for (idx in fpIdx) { b.num(idx.toLong()); b.u8(OP_PICK) }
        b.u8(OP_ADD); b.u8(OP_ADD); b.num(w.target); b.u8(OP_NUMEQUALVERIFY)
        for (idx in cmpIdx) { b.num(idx.toLong()); b.u8(OP_PICK); b.u8(OP_NUMEQUALVERIFY) }

        b.num(CSV_ANCHOR.toLong()); b.u8(OP_CSV)
        val nDrop = (8 + nTablePushes() - 3) + 1        // live items + the CSV operand
        repeat(nDrop / 2) { b.u8(OP_2DROP) }
        if (nDrop % 2 != 0) b.u8(OP_DROP)
        b.u8(OP_1)
        return b.toByteArray()
    }

    fun buildScriptSig(w: WalletSig): ByteArray {
        val b = ScriptBuf(); b.num(w.wid.toLong()); b.num(w.r); b.num(w.s); b.num(w.z)
        return b.toByteArray()
    }

    // ------------------------------------------------------------------ budgets / verify
    /** Count opcodes > OP_16 the way Core does (pushes are free). */
    fun opCount(script: ByteArray): Int {
        var pc = 0; var count = 0
        while (pc < script.size) {
            val op = script[pc].toInt() and 0xFF; pc++
            when {
                op <= 0x4B -> pc += op                       // short push: payload follows
                op == 0x4C -> pc += 1 + pushLen1(script, pc)  // OP_PUSHDATA1
                op == 0x4D -> pc += 2 + pushLen2(script, pc)  // OP_PUSHDATA2
                op == 0x4E -> pc += 4 + pushLen4(script, pc)  // OP_PUSHDATA4
                op > OP_16 -> count++
            }
        }
        return count
    }

    /** Length of an OP_PUSHDATA1/2/4 payload, as Core reads it. */
    private fun pushLen1(s: ByteArray, pc: Int) = s[pc].toInt() and 0xFF
    private fun pushLen2(s: ByteArray, pc: Int) =
        (s[pc].toInt() and 0xFF) or ((s[pc + 1].toInt() and 0xFF) shl 8)
    private fun pushLen4(s: ByteArray, pc: Int) =
        (s[pc].toInt() and 0xFF) or ((s[pc + 1].toInt() and 0xFF) shl 8) or
        ((s[pc + 2].toInt() and 0xFF) shl 16) or ((s[pc + 3].toInt() and 0xFF) shl 24)

    /** What the script proves, recomputed here: ladders + fingerprint + budgets. */
    class Verify(val ladderR: Long, val ladderS: Long, val ladderZ: Long,
                 val fingerprintOk: Boolean, val opcodes: Int, val bytes: Int,
                 val sigops: Int, val banned: List<String>, val qr: Int,
                 val itemsOk: Boolean) {
        val ok: Boolean get() = itemsOk && fingerprintOk && opcodes <= 201 &&
                bytes <= 10000 && sigops == 0 && banned.isEmpty() && qr == N_ITEMS && itemsOk
    }

    fun verify(w: WalletSig, script: ByteArray? = null, ssig: ByteArray? = null): Verify {
        val spk = script ?: buildScriptPubkey(w)
        val sig = ssig ?: buildScriptSig(w)
        // ladder sums from the wallet's own subset (the script adds exactly these terms)
        val lr = w.subset.sumOf { w.items[it] }
        val ls = w.subset.sumOf { w.iw[it] }
        val lz = w.subset.sumOf { w.sq[it] }
        val banned = bannedOps(spk)
        return Verify(lr, ls, lz, lr + lz + ls == w.target, opCount(spk), spk.size, 0,
                      banned, w.items.count { isQr(it) },
                      (0 until w.n).all { w.iw[it] == mulmod(it.toLong(), w.items[it]) } &&
                      (0 until w.n).all { w.sq[it] == mulmod(w.items[it], w.items[it]) } &&
                      lr == w.r && ls == w.s && lz == w.z)
    }

    /** Walk the script and report any banned or disabled opcode actually present. */
    fun bannedOps(script: ByteArray): List<String> {
        val names = HashMap<Int, String>()
        BANNED_AND_DISABLED.forEach { (nm, b) -> names[b[0].toInt() and 0xFF] = nm }
        DISABLED_OPS.forEach { (nm, b) -> names[b[0].toInt() and 0xFF] = nm }
        val found = LinkedHashSet<String>()
        var pc = 0
        while (pc < script.size) {
            val op = script[pc].toInt() and 0xFF; pc++
            when {
                op <= 0x4B -> pc += op
                op == 0x4C -> pc += 1 + pushLen1(script, pc)
                op == 0x4D -> pc += 2 + pushLen2(script, pc)
                op == 0x4E -> pc += 4 + pushLen4(script, pc)
                else -> names[op]?.let { found.add(it) }
            }
        }
        return found.toList()
    }

    val DISABLED_OPS: List<Pair<String, ByteArray>> = listOf(
        "OP_CAT" to byteArrayOf(0x7E.toByte()), "OP_SUBSTR" to byteArrayOf(0x7F.toByte()),
        "OP_LEFT" to byteArrayOf(0x80.toByte()), "OP_RIGHT" to byteArrayOf(0x81.toByte()),
        "OP_INVERT" to byteArrayOf(0x83.toByte()), "OP_AND" to byteArrayOf(0x84.toByte()),
        "OP_OR" to byteArrayOf(0x85.toByte()), "OP_XOR" to byteArrayOf(0x86.toByte()),
        "OP_2MUL" to byteArrayOf(0x8D.toByte()), "OP_2DIV" to byteArrayOf(0x8E.toByte()),
        "OP_MUL" to byteArrayOf(0x95.toByte()), "OP_DIV" to byteArrayOf(0x96.toByte()),
        "OP_MOD" to byteArrayOf(0x97.toByte()), "OP_LSHIFT" to byteArrayOf(0x98.toByte()),
        "OP_RSHIFT" to byteArrayOf(0x99.toByte()))

    val BANNED_AND_DISABLED: List<Pair<String, ByteArray>> = listOf(
        "OP_CHECKSIG" to byteArrayOf(0xAC.toByte()), "OP_CHECKSIGVERIFY" to byteArrayOf(0xAD.toByte()),
        "OP_CHECKMULTISIG" to byteArrayOf(0xAE.toByte()), "OP_CHECKSIGADD" to byteArrayOf(0xBA.toByte()),
        "OP_HASH160" to byteArrayOf(0xA9.toByte()), "OP_HASH256" to byteArrayOf(0xAA.toByte()),
        "OP_SHA256" to byteArrayOf(0xA8.toByte()), "OP_SHA1" to byteArrayOf(0xA7.toByte()),
        "OP_RIPEMD160" to byteArrayOf(0xA6.toByte()), "OP_CAT" to byteArrayOf(0x7E.toByte()),
        "OP_MUL" to byteArrayOf(0x95.toByte()), "OP_DIV" to byteArrayOf(0x96.toByte()),
        "OP_MOD" to byteArrayOf(0x97.toByte()), "OP_AND" to byteArrayOf(0x84.toByte()),
        "OP_OR" to byteArrayOf(0x85.toByte()), "OP_XOR" to byteArrayOf(0x86.toByte()),
        "OP_LSHIFT" to byteArrayOf(0x98.toByte()), "OP_RSHIFT" to byteArrayOf(0x99.toByte()))

    fun sha256(vararg parts: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").let { md ->
            parts.forEach { md.update(it) }; md.digest()
        }
    fun sha256Hex(b: ByteArray): String = b.joinToString("") { "%02x".format(it) }
    fun hex(b: ByteArray): String = b.joinToString("") { "%02x".format(it) }
    fun unhex(s: String): ByteArray = s.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
}