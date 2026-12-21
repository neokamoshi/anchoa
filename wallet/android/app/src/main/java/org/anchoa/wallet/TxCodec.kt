package org.anchoa.wallet

import java.security.MessageDigest

/**
 * Bitcoin transaction codec (legacy, no witness) + txid, mirroring tools/txbuild.py
 * so that the Android wallet reproduces the desktop txids byte for byte.
 */
object TxCodec {

    fun u16(v: Int): ByteArray = byteArrayOf((v and 0xFF).toByte(), ((v shr 8) and 0xFF).toByte())
    fun u32(v: Long): ByteArray = ByteArray(4) { ((v shr (8 * it)) and 0xFF).toByte() }
    fun u64(v: Long): ByteArray = ByteArray(8) { ((v shr (8 * it)) and 0xFF).toByte() }

    fun varint(v: Long): ByteArray = when {
        v < 0xFD -> byteArrayOf(v.toByte())
        v <= 0xFFFF -> byteArrayOf(0xFD.toByte()) + u16(v.toInt())
        v <= 0xFFFFFFFF -> byteArrayOf(0xFE.toByte()) + u32(v)
        else -> byteArrayOf(0xFF.toByte()) + u64(v)
    }

    fun scriptBytes(s: ByteArray): ByteArray = varint(s.size.toLong()) + s
    fun rev32(txidLe: ByteArray): ByteArray = txidLe.reversedArray()
    fun txidBytesLe(txidHex: String): ByteArray = AnchoaCore.unhex(txidHex).reversedArray()

    class Vin(val prevTxidHex: String, val vout: Int, val scriptSig: ByteArray,
              val sequence: Long = AnchoaCore.SEQUENCE)
    class Vout(val value: Long, val script: ByteArray)

    class Tx(val version: Long = AnchoaCore.VERSION, val vin: List<Vin> = emptyList(),
             val vout: List<Vout> = emptyList(), val locktime: Long = AnchoaCore.LOCKTIME) {

        fun serialize(): ByteArray {
            val out = ArrayList<Byte>()
            fun add(b: ByteArray) { b.forEach { out.add(it) } }
            add(u32(version)); add(varint(vin.size.toLong()))
            for (i in vin) {
                add(AnchoaCore.unhex(i.prevTxidHex).reversedArray()); add(u32(i.vout.toLong()))
                add(scriptBytes(i.scriptSig)); add(u32(i.sequence))
            }
            add(varint(vout.size.toLong()))
            for (o in vout) { add(u64(o.value)); add(scriptBytes(o.script)) }
            add(u32(locktime))
            return out.toByteArray()
        }

        fun rawHex(): String = AnchoaCore.hex(serialize())

        fun txid(): String {
            val raw = serialize()
            val d1 = MessageDigest.getInstance("SHA-256").digest(raw)
            val d2 = MessageDigest.getInstance("SHA-256").digest(d1)
            return d2.reversedArray().joinToString("") { "%02x".format(it) }
        }

        fun weight(): Int = serialize().size * 4      // legacy: no witness discount
    }

    /** OP_RETURN annex used by both the desktop and the Android builder. */
    /** OP_RETURN + raw beacon + u32(m) - exactly what tools/txbuild.py writes. */
    fun annex(): ByteArray = byteArrayOf(0x6A.toByte()) + AnchoaCore.BEACON + u32(AnchoaCore.M)

    fun p2wpkh(hash160: ByteArray): ByteArray =
        byteArrayOf(0x00, 0x14) + hash160
}

private fun AnchoaCore.u32Little(v: Long): ByteArray = TxCodec.u32(v)