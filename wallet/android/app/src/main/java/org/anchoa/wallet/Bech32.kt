package org.anchoa.wallet

/** bech32 / bech32m addresses (P2WPKH, P2WSH) for signet (tb), testnet (tb) and mainnet (bc). */
object Bech32 {

    const val CHARS = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

    private fun polymod(values: IntArray): Int {
        val gen = intArrayOf(0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)
        var chk = 1
        for (v in values) {
            val b = chk ushr 25
            chk = ((chk and 0x1ffffff) shl 5) xor v
            for (i in 0 until 5) if ((b shr i) and 1 == 1) chk = chk xor gen[i]
        }
        return chk
    }

    private fun hrpExpand(hrp: String): IntArray {
        val out = ArrayList<Int>()
        hrp.forEach { out.add(it.code ushr 5) }
        out.add(0)                                  // BIP-173 separator sits between the halves
        hrp.forEach { out.add(it.code and 31) }
        return out.toIntArray()
    }

    private fun createChecksum(hrp: String, data: IntArray, constant: Int): IntArray {
        val values = hrpExpand(hrp) + data + intArrayOf(0, 0, 0, 0, 0, 0)
        val mod = polymod(values) xor constant
        return IntArray(6) { (mod ushr (5 * (5 - it))) and 31 }
    }

    fun convertBits(data: IntArray, from: Int, to: Int, pad: Boolean): IntArray {
        var acc = 0; var bits = 0
        val out = ArrayList<Int>()
        val maxv = (1 shl to) - 1
        for (v in data) {
            if (v < 0 || v shr from != 0) throw IllegalArgumentException("invalid value")
            acc = (acc shl from) or v; bits += from
            while (bits >= to) { bits -= to; out.add((acc shr bits) and maxv) }
        }
        if (pad && bits > 0) out.add((acc shl (to - bits)) and maxv)
        return out.toIntArray()
    }

    fun encode(hrp: String, witver: Int, program: ByteArray): String {
        val data = intArrayOf(witver) + convertBits(program.map { it.toInt() and 0xFF }.toIntArray(), 8, 5, true)
        val constValue = if (witver == 0) 1 else 0x2bc830a3
        val check = createChecksum(hrp, data, constValue)
        val all = data + check
        return hrp + "1" + all.joinToString("") { CHARS.get(it.toInt()).toString() }
    }

    fun decode(addr: String): Triple<String, Int, ByteArray> {
        val pos = addr.lastIndexOf('1')
        require(pos >= 1) { "no separator" }
        val hrp = addr.substring(0, pos)
        val data = addr.substring(pos + 1).map { CHARS.indexOf(it) }.toIntArray()
        require(data.all { it >= 0 }) { "bad character" }
        val witver = data[0]
        val constValue = if (witver == 0) 1 else 0x2bc830a3
        require(polymod(hrpExpand(hrp) + data) == constValue) { "checksum (${witver})" }
        val prog = convertBits(data.copyOfRange(1, data.size - 6), 5, 8, false)
        return Triple(hrp, witver, prog.map { it.toByte() }.toByteArray())
    }

    fun p2wpkhAddress(prefix: String, hash160: ByteArray) = encode(prefix, 0, hash160)
    fun p2wpkhHash(addr: String): ByteArray = decode(addr).third
}