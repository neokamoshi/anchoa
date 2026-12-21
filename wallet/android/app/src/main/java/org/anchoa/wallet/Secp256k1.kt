package org.anchoa.wallet

import java.math.BigInteger
import java.security.MessageDigest

/**
 * Minimal secp256k1 + hash160 + WIF, enough for an ordinary wallet:
 * receive addresses (P2WPKH/P2SH-P2WPKH), signing legacy inputs, txids.
 * Jacobian-free affine arithmetic with BigInteger is plenty at this scale.
 */
object Secp256k1 {

    val P = BigInteger("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F", 16)
    val N = BigInteger("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16)
    val Gx = BigInteger("79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798", 16)
    val Gy = BigInteger("483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8", 16)
    val G = Point(Gx, Gy)

    data class Point(val x: BigInteger, val y: BigInteger, val inf: Boolean = false)

    fun pMod(a: BigInteger) = a.mod(P)
    fun nMod(a: BigInteger) = a.mod(N)

    fun inv(a: BigInteger, m: BigInteger): BigInteger = a.modInverse(m)

    fun dbl(p1: Point): Point {
        if (p1.inf) return p1
        val three = BigInteger.valueOf(3); val two = BigInteger.valueOf(2)
        val lam = p1.x.multiply(three).multiply(p1.x).multiply(inv(p1.y.multiply(two), P)).mod(P)
        val x = (lam * lam - p1.x.multiply(BigInteger.valueOf(2))).mod(P)
        val y = (lam * (p1.x - x) - p1.y).mod(P)
        return Point(x, y)
    }

    fun add(p1: Point, p2: Point): Point {
        if (p1.inf) return p2
        if (p2.inf) return p1
        if (p1.x == p2.x) {
            if (p1.y.add(p2.y).mod(P) == BigInteger.ZERO) return Point(BigInteger.ZERO, BigInteger.ZERO, true)
            return dbl(p1)
        }
        val lam = (p2.y - p1.y).multiply(inv(p2.x - p1.x, P)).mod(P)
        val x = (lam * lam - p1.x - p2.x).mod(P)
        val y = (lam * (p1.x - x) - p1.y).mod(P)
        return Point(x, y)
    }

    fun mul(k: BigInteger, p: Point = G): Point {
        var r = Point(BigInteger.ZERO, BigInteger.ZERO, true)
        var q = p
        var e = k.mod(N)
        while (e.signum() > 0) { if (e.testBit(0)) r = add(r, q); q = dbl(q); e = e.shiftRight(1) }
        return r
    }


    /** Fixed-width big-endian magnitude of a non-negative BigInteger. */
    fun beFixed(v: BigInteger, len: Int = 32): ByteArray {
        val b = v.toByteArray()
        val out = ByteArray(len)
        val start = b.size - len
        for (i in 0 until len) {
            val j = start + i
            if (j in b.indices) out[i] = b[j]
        }
        return out
    }

    fun privFromWif(wif: String): BigInteger {
        val raw = Base58.decode(wif)
        // 0x80 + 32 bytes (+0x01 compressed) + 4 checksum
        val body = raw.copyOfRange(1, raw.size - 4)
        return BigInteger(1, body.copyOfRange(0, 32))
    }

    fun wifFromPriv(k: BigInteger, compressed: Boolean = true, version: Int = 0x80): String {
        val body = ArrayList<Byte>()
        body.add(version.toByte())
        val kb = beFixed(k, 32)
        kb.forEach { body.add(it) }
        while (body.size < 33) body.add(0, version.toByte())
        if (compressed) body.add(0x01)
        val sum = MessageDigest.getInstance("SHA-256").digest(
            MessageDigest.getInstance("SHA-256").digest(body.toByteArray()))
        body.addAll(sum.take(4).toList())
        return Base58.encode(body.toByteArray())
    }

    fun pubkey(k: BigInteger, compressed: Boolean = true): ByteArray {
        val p = mul(k)
        val xb = beFixed(p.x, 32)
        val out = ArrayList<Byte>()
        if (compressed) {
            out.add(if (p.y.testBit(0)) 0x03.toByte() else 0x02.toByte())
            out.addAll(xb.take(32))
        } else {
            out.add(0x04.toByte()); out.addAll(xb.toList())
            val yb = beFixed(p.y, 32)
            out.addAll(yb.toList())
        }
        return out.toByteArray()
    }

    fun hash160(b: ByteArray): ByteArray {
        val s = MessageDigest.getInstance("SHA-256").digest(b)
        return Ripemd160.digest(s)
    }

    /** DER ECDSA signature (low-S), for legacy P2PKH/P2WPKH inputs. */
    fun signDer(k: BigInteger, msgHash: ByteArray): ByteArray {
        val z = BigInteger(1, msgHash)
        val rPoint = mul(k)
        val r = rPoint.x.mod(N)
        var kk = k.mod(N)
        var s = (z + r * kk).multiply(inv(kk, N)).mod(N)
        if (s > N.shiftRight(1)) s = N - s
        fun encInt(v: BigInteger): ByteArray {
            val b = beFixed(v, 32)
            val body = if (b[0].toInt() and 0x80 != 0) byteArrayOf(0) + b else b
            return byteArrayOf(0x02, body.size.toByte()) + body
        }
        val ri = encInt(r); val si = encInt(s)
        val body = ri + si
        return byteArrayOf(0x30, body.size.toByte()) + body
    }
}

object Ripemd160 {
    private fun rol(x: Int, n: Int): Int = (x shl n) or (x ushr (32 - n))
    private fun F1(x: Int, y: Int, z: Int) = x xor y xor z
    private fun F2(x: Int, y: Int, z: Int) = (x and y) or (x.inv() and z)
    private fun F3(x: Int, y: Int, z: Int) = (x or y.inv()) xor z
    private fun F4(x: Int, y: Int, z: Int) = (x and z) or (y and z.inv())
    private fun F5(x: Int, y: Int, z: Int) = x xor (y or z.inv())

    /** One RIPEMD-160 working register; the value lives in v, exactly like Core's uint32_t. */
    private class Reg(var v: Int = 0)
    /** Verbatim Core Round(): a is rotated and gets the 5th register added; c is rotated by 10. */
    private fun ROUND(r1: Reg, r3: Reg, ev: Int, fx: Int, x: Int, k: Int, r: Int) {
        r1.v = rol(r1.v + fx + x + k, r) + ev
        r3.v = rol(r3.v, 10)
    }

    private fun ripemd160Transform(s: IntArray, chunk: ByteArray) {
        val reg = HashMap<String, Reg>()
        for (nm in listOf("a1","b1","c1","d1","e1","a2","b2","c2","d2","e2"))
            reg[nm] = Reg(s["abcde".indexOf(nm[0])])
        val w = IntArray(16) { i ->
            (chunk[4*i].toInt() and 0xFF) or ((chunk[4*i+1].toInt() and 0xFF) shl 8) or
            ((chunk[4*i+2].toInt() and 0xFF) shl 16) or ((chunk[4*i+3].toInt() and 0xFF) shl 24)
        }
        ROUND(reg.getValue("a1"), reg.getValue("c1"), reg.getValue("e1").v, F1(reg.getValue("b1").v, reg.getValue("c1").v, reg.getValue("d1").v), w[0], 0, 11)
        ROUND(reg.getValue("a2"), reg.getValue("c2"), reg.getValue("e2").v, F5(reg.getValue("b2").v, reg.getValue("c2").v, reg.getValue("d2").v), w[5], 0x50A28BE6, 8)
        ROUND(reg.getValue("e1"), reg.getValue("b1"), reg.getValue("d1").v, F1(reg.getValue("a1").v, reg.getValue("b1").v, reg.getValue("c1").v), w[1], 0, 14)
        ROUND(reg.getValue("e2"), reg.getValue("b2"), reg.getValue("d2").v, F5(reg.getValue("a2").v, reg.getValue("b2").v, reg.getValue("c2").v), w[14], 0x50A28BE6, 9)
        ROUND(reg.getValue("d1"), reg.getValue("a1"), reg.getValue("c1").v, F1(reg.getValue("e1").v, reg.getValue("a1").v, reg.getValue("b1").v), w[2], 0, 15)
        ROUND(reg.getValue("d2"), reg.getValue("a2"), reg.getValue("c2").v, F5(reg.getValue("e2").v, reg.getValue("a2").v, reg.getValue("b2").v), w[7], 0x50A28BE6, 9)
        ROUND(reg.getValue("c1"), reg.getValue("e1"), reg.getValue("b1").v, F1(reg.getValue("d1").v, reg.getValue("e1").v, reg.getValue("a1").v), w[3], 0, 12)
        ROUND(reg.getValue("c2"), reg.getValue("e2"), reg.getValue("b2").v, F5(reg.getValue("d2").v, reg.getValue("e2").v, reg.getValue("a2").v), w[0], 0x50A28BE6, 11)
        ROUND(reg.getValue("b1"), reg.getValue("d1"), reg.getValue("a1").v, F1(reg.getValue("c1").v, reg.getValue("d1").v, reg.getValue("e1").v), w[4], 0, 5)
        ROUND(reg.getValue("b2"), reg.getValue("d2"), reg.getValue("a2").v, F5(reg.getValue("c2").v, reg.getValue("d2").v, reg.getValue("e2").v), w[9], 0x50A28BE6, 13)
        ROUND(reg.getValue("a1"), reg.getValue("c1"), reg.getValue("e1").v, F1(reg.getValue("b1").v, reg.getValue("c1").v, reg.getValue("d1").v), w[5], 0, 8)
        ROUND(reg.getValue("a2"), reg.getValue("c2"), reg.getValue("e2").v, F5(reg.getValue("b2").v, reg.getValue("c2").v, reg.getValue("d2").v), w[2], 0x50A28BE6, 15)
        ROUND(reg.getValue("e1"), reg.getValue("b1"), reg.getValue("d1").v, F1(reg.getValue("a1").v, reg.getValue("b1").v, reg.getValue("c1").v), w[6], 0, 7)
        ROUND(reg.getValue("e2"), reg.getValue("b2"), reg.getValue("d2").v, F5(reg.getValue("a2").v, reg.getValue("b2").v, reg.getValue("c2").v), w[11], 0x50A28BE6, 15)
        ROUND(reg.getValue("d1"), reg.getValue("a1"), reg.getValue("c1").v, F1(reg.getValue("e1").v, reg.getValue("a1").v, reg.getValue("b1").v), w[7], 0, 9)
        ROUND(reg.getValue("d2"), reg.getValue("a2"), reg.getValue("c2").v, F5(reg.getValue("e2").v, reg.getValue("a2").v, reg.getValue("b2").v), w[4], 0x50A28BE6, 5)
        ROUND(reg.getValue("c1"), reg.getValue("e1"), reg.getValue("b1").v, F1(reg.getValue("d1").v, reg.getValue("e1").v, reg.getValue("a1").v), w[8], 0, 11)
        ROUND(reg.getValue("c2"), reg.getValue("e2"), reg.getValue("b2").v, F5(reg.getValue("d2").v, reg.getValue("e2").v, reg.getValue("a2").v), w[13], 0x50A28BE6, 7)
        ROUND(reg.getValue("b1"), reg.getValue("d1"), reg.getValue("a1").v, F1(reg.getValue("c1").v, reg.getValue("d1").v, reg.getValue("e1").v), w[9], 0, 13)
        ROUND(reg.getValue("b2"), reg.getValue("d2"), reg.getValue("a2").v, F5(reg.getValue("c2").v, reg.getValue("d2").v, reg.getValue("e2").v), w[6], 0x50A28BE6, 7)
        ROUND(reg.getValue("a1"), reg.getValue("c1"), reg.getValue("e1").v, F1(reg.getValue("b1").v, reg.getValue("c1").v, reg.getValue("d1").v), w[10], 0, 14)
        ROUND(reg.getValue("a2"), reg.getValue("c2"), reg.getValue("e2").v, F5(reg.getValue("b2").v, reg.getValue("c2").v, reg.getValue("d2").v), w[15], 0x50A28BE6, 8)
        ROUND(reg.getValue("e1"), reg.getValue("b1"), reg.getValue("d1").v, F1(reg.getValue("a1").v, reg.getValue("b1").v, reg.getValue("c1").v), w[11], 0, 15)
        ROUND(reg.getValue("e2"), reg.getValue("b2"), reg.getValue("d2").v, F5(reg.getValue("a2").v, reg.getValue("b2").v, reg.getValue("c2").v), w[8], 0x50A28BE6, 11)
        ROUND(reg.getValue("d1"), reg.getValue("a1"), reg.getValue("c1").v, F1(reg.getValue("e1").v, reg.getValue("a1").v, reg.getValue("b1").v), w[12], 0, 6)
        ROUND(reg.getValue("d2"), reg.getValue("a2"), reg.getValue("c2").v, F5(reg.getValue("e2").v, reg.getValue("a2").v, reg.getValue("b2").v), w[1], 0x50A28BE6, 14)
        ROUND(reg.getValue("c1"), reg.getValue("e1"), reg.getValue("b1").v, F1(reg.getValue("d1").v, reg.getValue("e1").v, reg.getValue("a1").v), w[13], 0, 7)
        ROUND(reg.getValue("c2"), reg.getValue("e2"), reg.getValue("b2").v, F5(reg.getValue("d2").v, reg.getValue("e2").v, reg.getValue("a2").v), w[10], 0x50A28BE6, 14)
        ROUND(reg.getValue("b1"), reg.getValue("d1"), reg.getValue("a1").v, F1(reg.getValue("c1").v, reg.getValue("d1").v, reg.getValue("e1").v), w[14], 0, 9)
        ROUND(reg.getValue("b2"), reg.getValue("d2"), reg.getValue("a2").v, F5(reg.getValue("c2").v, reg.getValue("d2").v, reg.getValue("e2").v), w[3], 0x50A28BE6, 12)
        ROUND(reg.getValue("a1"), reg.getValue("c1"), reg.getValue("e1").v, F1(reg.getValue("b1").v, reg.getValue("c1").v, reg.getValue("d1").v), w[15], 0, 8)
        ROUND(reg.getValue("a2"), reg.getValue("c2"), reg.getValue("e2").v, F5(reg.getValue("b2").v, reg.getValue("c2").v, reg.getValue("d2").v), w[12], 0x50A28BE6, 6)
        ROUND(reg.getValue("e1"), reg.getValue("b1"), reg.getValue("d1").v, F2(reg.getValue("a1").v, reg.getValue("b1").v, reg.getValue("c1").v), w[7], 0x5A827999, 7)
        ROUND(reg.getValue("e2"), reg.getValue("b2"), reg.getValue("d2").v, F4(reg.getValue("a2").v, reg.getValue("b2").v, reg.getValue("c2").v), w[6], 0x5C4DD124, 9)
        ROUND(reg.getValue("d1"), reg.getValue("a1"), reg.getValue("c1").v, F2(reg.getValue("e1").v, reg.getValue("a1").v, reg.getValue("b1").v), w[4], 0x5A827999, 6)
        ROUND(reg.getValue("d2"), reg.getValue("a2"), reg.getValue("c2").v, F4(reg.getValue("e2").v, reg.getValue("a2").v, reg.getValue("b2").v), w[11], 0x5C4DD124, 13)
        ROUND(reg.getValue("c1"), reg.getValue("e1"), reg.getValue("b1").v, F2(reg.getValue("d1").v, reg.getValue("e1").v, reg.getValue("a1").v), w[13], 0x5A827999, 8)
        ROUND(reg.getValue("c2"), reg.getValue("e2"), reg.getValue("b2").v, F4(reg.getValue("d2").v, reg.getValue("e2").v, reg.getValue("a2").v), w[3], 0x5C4DD124, 15)
        ROUND(reg.getValue("b1"), reg.getValue("d1"), reg.getValue("a1").v, F2(reg.getValue("c1").v, reg.getValue("d1").v, reg.getValue("e1").v), w[1], 0x5A827999, 13)
        ROUND(reg.getValue("b2"), reg.getValue("d2"), reg.getValue("a2").v, F4(reg.getValue("c2").v, reg.getValue("d2").v, reg.getValue("e2").v), w[7], 0x5C4DD124, 7)
        ROUND(reg.getValue("a1"), reg.getValue("c1"), reg.getValue("e1").v, F2(reg.getValue("b1").v, reg.getValue("c1").v, reg.getValue("d1").v), w[10], 0x5A827999, 11)
        ROUND(reg.getValue("a2"), reg.getValue("c2"), reg.getValue("e2").v, F4(reg.getValue("b2").v, reg.getValue("c2").v, reg.getValue("d2").v), w[0], 0x5C4DD124, 12)
        ROUND(reg.getValue("e1"), reg.getValue("b1"), reg.getValue("d1").v, F2(reg.getValue("a1").v, reg.getValue("b1").v, reg.getValue("c1").v), w[6], 0x5A827999, 9)
        ROUND(reg.getValue("e2"), reg.getValue("b2"), reg.getValue("d2").v, F4(reg.getValue("a2").v, reg.getValue("b2").v, reg.getValue("c2").v), w[13], 0x5C4DD124, 8)
        ROUND(reg.getValue("d1"), reg.getValue("a1"), reg.getValue("c1").v, F2(reg.getValue("e1").v, reg.getValue("a1").v, reg.getValue("b1").v), w[15], 0x5A827999, 7)
        ROUND(reg.getValue("d2"), reg.getValue("a2"), reg.getValue("c2").v, F4(reg.getValue("e2").v, reg.getValue("a2").v, reg.getValue("b2").v), w[5], 0x5C4DD124, 9)
        ROUND(reg.getValue("c1"), reg.getValue("e1"), reg.getValue("b1").v, F2(reg.getValue("d1").v, reg.getValue("e1").v, reg.getValue("a1").v), w[3], 0x5A827999, 15)
        ROUND(reg.getValue("c2"), reg.getValue("e2"), reg.getValue("b2").v, F4(reg.getValue("d2").v, reg.getValue("e2").v, reg.getValue("a2").v), w[10], 0x5C4DD124, 11)
        ROUND(reg.getValue("b1"), reg.getValue("d1"), reg.getValue("a1").v, F2(reg.getValue("c1").v, reg.getValue("d1").v, reg.getValue("e1").v), w[12], 0x5A827999, 7)
        ROUND(reg.getValue("b2"), reg.getValue("d2"), reg.getValue("a2").v, F4(reg.getValue("c2").v, reg.getValue("d2").v, reg.getValue("e2").v), w[14], 0x5C4DD124, 7)
        ROUND(reg.getValue("a1"), reg.getValue("c1"), reg.getValue("e1").v, F2(reg.getValue("b1").v, reg.getValue("c1").v, reg.getValue("d1").v), w[0], 0x5A827999, 12)
        ROUND(reg.getValue("a2"), reg.getValue("c2"), reg.getValue("e2").v, F4(reg.getValue("b2").v, reg.getValue("c2").v, reg.getValue("d2").v), w[15], 0x5C4DD124, 7)
        ROUND(reg.getValue("e1"), reg.getValue("b1"), reg.getValue("d1").v, F2(reg.getValue("a1").v, reg.getValue("b1").v, reg.getValue("c1").v), w[9], 0x5A827999, 15)
        ROUND(reg.getValue("e2"), reg.getValue("b2"), reg.getValue("d2").v, F4(reg.getValue("a2").v, reg.getValue("b2").v, reg.getValue("c2").v), w[8], 0x5C4DD124, 12)
        ROUND(reg.getValue("d1"), reg.getValue("a1"), reg.getValue("c1").v, F2(reg.getValue("e1").v, reg.getValue("a1").v, reg.getValue("b1").v), w[5], 0x5A827999, 9)
        ROUND(reg.getValue("d2"), reg.getValue("a2"), reg.getValue("c2").v, F4(reg.getValue("e2").v, reg.getValue("a2").v, reg.getValue("b2").v), w[12], 0x5C4DD124, 7)
        ROUND(reg.getValue("c1"), reg.getValue("e1"), reg.getValue("b1").v, F2(reg.getValue("d1").v, reg.getValue("e1").v, reg.getValue("a1").v), w[2], 0x5A827999, 11)
        ROUND(reg.getValue("c2"), reg.getValue("e2"), reg.getValue("b2").v, F4(reg.getValue("d2").v, reg.getValue("e2").v, reg.getValue("a2").v), w[4], 0x5C4DD124, 6)
        ROUND(reg.getValue("b1"), reg.getValue("d1"), reg.getValue("a1").v, F2(reg.getValue("c1").v, reg.getValue("d1").v, reg.getValue("e1").v), w[14], 0x5A827999, 7)
        ROUND(reg.getValue("b2"), reg.getValue("d2"), reg.getValue("a2").v, F4(reg.getValue("c2").v, reg.getValue("d2").v, reg.getValue("e2").v), w[9], 0x5C4DD124, 15)
        ROUND(reg.getValue("a1"), reg.getValue("c1"), reg.getValue("e1").v, F2(reg.getValue("b1").v, reg.getValue("c1").v, reg.getValue("d1").v), w[11], 0x5A827999, 13)
        ROUND(reg.getValue("a2"), reg.getValue("c2"), reg.getValue("e2").v, F4(reg.getValue("b2").v, reg.getValue("c2").v, reg.getValue("d2").v), w[1], 0x5C4DD124, 13)
        ROUND(reg.getValue("e1"), reg.getValue("b1"), reg.getValue("d1").v, F2(reg.getValue("a1").v, reg.getValue("b1").v, reg.getValue("c1").v), w[8], 0x5A827999, 12)
        ROUND(reg.getValue("e2"), reg.getValue("b2"), reg.getValue("d2").v, F4(reg.getValue("a2").v, reg.getValue("b2").v, reg.getValue("c2").v), w[2], 0x5C4DD124, 11)
        ROUND(reg.getValue("d1"), reg.getValue("a1"), reg.getValue("c1").v, F3(reg.getValue("e1").v, reg.getValue("a1").v, reg.getValue("b1").v), w[3], 0x6ED9EBA1, 11)
        ROUND(reg.getValue("d2"), reg.getValue("a2"), reg.getValue("c2").v, F3(reg.getValue("e2").v, reg.getValue("a2").v, reg.getValue("b2").v), w[15], 0x6D703EF3, 9)
        ROUND(reg.getValue("c1"), reg.getValue("e1"), reg.getValue("b1").v, F3(reg.getValue("d1").v, reg.getValue("e1").v, reg.getValue("a1").v), w[10], 0x6ED9EBA1, 13)
        ROUND(reg.getValue("c2"), reg.getValue("e2"), reg.getValue("b2").v, F3(reg.getValue("d2").v, reg.getValue("e2").v, reg.getValue("a2").v), w[5], 0x6D703EF3, 7)
        ROUND(reg.getValue("b1"), reg.getValue("d1"), reg.getValue("a1").v, F3(reg.getValue("c1").v, reg.getValue("d1").v, reg.getValue("e1").v), w[14], 0x6ED9EBA1, 6)
        ROUND(reg.getValue("b2"), reg.getValue("d2"), reg.getValue("a2").v, F3(reg.getValue("c2").v, reg.getValue("d2").v, reg.getValue("e2").v), w[1], 0x6D703EF3, 15)
        ROUND(reg.getValue("a1"), reg.getValue("c1"), reg.getValue("e1").v, F3(reg.getValue("b1").v, reg.getValue("c1").v, reg.getValue("d1").v), w[4], 0x6ED9EBA1, 7)
        ROUND(reg.getValue("a2"), reg.getValue("c2"), reg.getValue("e2").v, F3(reg.getValue("b2").v, reg.getValue("c2").v, reg.getValue("d2").v), w[3], 0x6D703EF3, 11)
        ROUND(reg.getValue("e1"), reg.getValue("b1"), reg.getValue("d1").v, F3(reg.getValue("a1").v, reg.getValue("b1").v, reg.getValue("c1").v), w[9], 0x6ED9EBA1, 14)
        ROUND(reg.getValue("e2"), reg.getValue("b2"), reg.getValue("d2").v, F3(reg.getValue("a2").v, reg.getValue("b2").v, reg.getValue("c2").v), w[7], 0x6D703EF3, 8)
        ROUND(reg.getValue("d1"), reg.getValue("a1"), reg.getValue("c1").v, F3(reg.getValue("e1").v, reg.getValue("a1").v, reg.getValue("b1").v), w[15], 0x6ED9EBA1, 9)
        ROUND(reg.getValue("d2"), reg.getValue("a2"), reg.getValue("c2").v, F3(reg.getValue("e2").v, reg.getValue("a2").v, reg.getValue("b2").v), w[14], 0x6D703EF3, 6)
        ROUND(reg.getValue("c1"), reg.getValue("e1"), reg.getValue("b1").v, F3(reg.getValue("d1").v, reg.getValue("e1").v, reg.getValue("a1").v), w[8], 0x6ED9EBA1, 13)
        ROUND(reg.getValue("c2"), reg.getValue("e2"), reg.getValue("b2").v, F3(reg.getValue("d2").v, reg.getValue("e2").v, reg.getValue("a2").v), w[6], 0x6D703EF3, 6)
        ROUND(reg.getValue("b1"), reg.getValue("d1"), reg.getValue("a1").v, F3(reg.getValue("c1").v, reg.getValue("d1").v, reg.getValue("e1").v), w[1], 0x6ED9EBA1, 15)
        ROUND(reg.getValue("b2"), reg.getValue("d2"), reg.getValue("a2").v, F3(reg.getValue("c2").v, reg.getValue("d2").v, reg.getValue("e2").v), w[9], 0x6D703EF3, 14)
        ROUND(reg.getValue("a1"), reg.getValue("c1"), reg.getValue("e1").v, F3(reg.getValue("b1").v, reg.getValue("c1").v, reg.getValue("d1").v), w[2], 0x6ED9EBA1, 14)
        ROUND(reg.getValue("a2"), reg.getValue("c2"), reg.getValue("e2").v, F3(reg.getValue("b2").v, reg.getValue("c2").v, reg.getValue("d2").v), w[11], 0x6D703EF3, 12)
        ROUND(reg.getValue("e1"), reg.getValue("b1"), reg.getValue("d1").v, F3(reg.getValue("a1").v, reg.getValue("b1").v, reg.getValue("c1").v), w[7], 0x6ED9EBA1, 8)
        ROUND(reg.getValue("e2"), reg.getValue("b2"), reg.getValue("d2").v, F3(reg.getValue("a2").v, reg.getValue("b2").v, reg.getValue("c2").v), w[8], 0x6D703EF3, 13)
        ROUND(reg.getValue("d1"), reg.getValue("a1"), reg.getValue("c1").v, F3(reg.getValue("e1").v, reg.getValue("a1").v, reg.getValue("b1").v), w[0], 0x6ED9EBA1, 13)
        ROUND(reg.getValue("d2"), reg.getValue("a2"), reg.getValue("c2").v, F3(reg.getValue("e2").v, reg.getValue("a2").v, reg.getValue("b2").v), w[12], 0x6D703EF3, 5)
        ROUND(reg.getValue("c1"), reg.getValue("e1"), reg.getValue("b1").v, F3(reg.getValue("d1").v, reg.getValue("e1").v, reg.getValue("a1").v), w[6], 0x6ED9EBA1, 6)
        ROUND(reg.getValue("c2"), reg.getValue("e2"), reg.getValue("b2").v, F3(reg.getValue("d2").v, reg.getValue("e2").v, reg.getValue("a2").v), w[2], 0x6D703EF3, 14)
        ROUND(reg.getValue("b1"), reg.getValue("d1"), reg.getValue("a1").v, F3(reg.getValue("c1").v, reg.getValue("d1").v, reg.getValue("e1").v), w[13], 0x6ED9EBA1, 5)
        ROUND(reg.getValue("b2"), reg.getValue("d2"), reg.getValue("a2").v, F3(reg.getValue("c2").v, reg.getValue("d2").v, reg.getValue("e2").v), w[10], 0x6D703EF3, 13)
        ROUND(reg.getValue("a1"), reg.getValue("c1"), reg.getValue("e1").v, F3(reg.getValue("b1").v, reg.getValue("c1").v, reg.getValue("d1").v), w[11], 0x6ED9EBA1, 12)
        ROUND(reg.getValue("a2"), reg.getValue("c2"), reg.getValue("e2").v, F3(reg.getValue("b2").v, reg.getValue("c2").v, reg.getValue("d2").v), w[0], 0x6D703EF3, 13)
        ROUND(reg.getValue("e1"), reg.getValue("b1"), reg.getValue("d1").v, F3(reg.getValue("a1").v, reg.getValue("b1").v, reg.getValue("c1").v), w[5], 0x6ED9EBA1, 7)
        ROUND(reg.getValue("e2"), reg.getValue("b2"), reg.getValue("d2").v, F3(reg.getValue("a2").v, reg.getValue("b2").v, reg.getValue("c2").v), w[4], 0x6D703EF3, 7)
        ROUND(reg.getValue("d1"), reg.getValue("a1"), reg.getValue("c1").v, F3(reg.getValue("e1").v, reg.getValue("a1").v, reg.getValue("b1").v), w[12], 0x6ED9EBA1, 5)
        ROUND(reg.getValue("d2"), reg.getValue("a2"), reg.getValue("c2").v, F3(reg.getValue("e2").v, reg.getValue("a2").v, reg.getValue("b2").v), w[13], 0x6D703EF3, 5)
        ROUND(reg.getValue("c1"), reg.getValue("e1"), reg.getValue("b1").v, F4(reg.getValue("d1").v, reg.getValue("e1").v, reg.getValue("a1").v), w[1], 0x8F1BBCDC.toInt(), 11)
        ROUND(reg.getValue("c2"), reg.getValue("e2"), reg.getValue("b2").v, F2(reg.getValue("d2").v, reg.getValue("e2").v, reg.getValue("a2").v), w[8], 0x7A6D76E9, 15)
        ROUND(reg.getValue("b1"), reg.getValue("d1"), reg.getValue("a1").v, F4(reg.getValue("c1").v, reg.getValue("d1").v, reg.getValue("e1").v), w[9], 0x8F1BBCDC.toInt(), 12)
        ROUND(reg.getValue("b2"), reg.getValue("d2"), reg.getValue("a2").v, F2(reg.getValue("c2").v, reg.getValue("d2").v, reg.getValue("e2").v), w[6], 0x7A6D76E9, 5)
        ROUND(reg.getValue("a1"), reg.getValue("c1"), reg.getValue("e1").v, F4(reg.getValue("b1").v, reg.getValue("c1").v, reg.getValue("d1").v), w[11], 0x8F1BBCDC.toInt(), 14)
        ROUND(reg.getValue("a2"), reg.getValue("c2"), reg.getValue("e2").v, F2(reg.getValue("b2").v, reg.getValue("c2").v, reg.getValue("d2").v), w[4], 0x7A6D76E9, 8)
        ROUND(reg.getValue("e1"), reg.getValue("b1"), reg.getValue("d1").v, F4(reg.getValue("a1").v, reg.getValue("b1").v, reg.getValue("c1").v), w[10], 0x8F1BBCDC.toInt(), 15)
        ROUND(reg.getValue("e2"), reg.getValue("b2"), reg.getValue("d2").v, F2(reg.getValue("a2").v, reg.getValue("b2").v, reg.getValue("c2").v), w[1], 0x7A6D76E9, 11)
        ROUND(reg.getValue("d1"), reg.getValue("a1"), reg.getValue("c1").v, F4(reg.getValue("e1").v, reg.getValue("a1").v, reg.getValue("b1").v), w[0], 0x8F1BBCDC.toInt(), 14)
        ROUND(reg.getValue("d2"), reg.getValue("a2"), reg.getValue("c2").v, F2(reg.getValue("e2").v, reg.getValue("a2").v, reg.getValue("b2").v), w[3], 0x7A6D76E9, 14)
        ROUND(reg.getValue("c1"), reg.getValue("e1"), reg.getValue("b1").v, F4(reg.getValue("d1").v, reg.getValue("e1").v, reg.getValue("a1").v), w[8], 0x8F1BBCDC.toInt(), 15)
        ROUND(reg.getValue("c2"), reg.getValue("e2"), reg.getValue("b2").v, F2(reg.getValue("d2").v, reg.getValue("e2").v, reg.getValue("a2").v), w[11], 0x7A6D76E9, 14)
        ROUND(reg.getValue("b1"), reg.getValue("d1"), reg.getValue("a1").v, F4(reg.getValue("c1").v, reg.getValue("d1").v, reg.getValue("e1").v), w[12], 0x8F1BBCDC.toInt(), 9)
        ROUND(reg.getValue("b2"), reg.getValue("d2"), reg.getValue("a2").v, F2(reg.getValue("c2").v, reg.getValue("d2").v, reg.getValue("e2").v), w[15], 0x7A6D76E9, 6)
        ROUND(reg.getValue("a1"), reg.getValue("c1"), reg.getValue("e1").v, F4(reg.getValue("b1").v, reg.getValue("c1").v, reg.getValue("d1").v), w[4], 0x8F1BBCDC.toInt(), 8)
        ROUND(reg.getValue("a2"), reg.getValue("c2"), reg.getValue("e2").v, F2(reg.getValue("b2").v, reg.getValue("c2").v, reg.getValue("d2").v), w[0], 0x7A6D76E9, 14)
        ROUND(reg.getValue("e1"), reg.getValue("b1"), reg.getValue("d1").v, F4(reg.getValue("a1").v, reg.getValue("b1").v, reg.getValue("c1").v), w[13], 0x8F1BBCDC.toInt(), 9)
        ROUND(reg.getValue("e2"), reg.getValue("b2"), reg.getValue("d2").v, F2(reg.getValue("a2").v, reg.getValue("b2").v, reg.getValue("c2").v), w[5], 0x7A6D76E9, 6)
        ROUND(reg.getValue("d1"), reg.getValue("a1"), reg.getValue("c1").v, F4(reg.getValue("e1").v, reg.getValue("a1").v, reg.getValue("b1").v), w[3], 0x8F1BBCDC.toInt(), 14)
        ROUND(reg.getValue("d2"), reg.getValue("a2"), reg.getValue("c2").v, F2(reg.getValue("e2").v, reg.getValue("a2").v, reg.getValue("b2").v), w[12], 0x7A6D76E9, 9)
        ROUND(reg.getValue("c1"), reg.getValue("e1"), reg.getValue("b1").v, F4(reg.getValue("d1").v, reg.getValue("e1").v, reg.getValue("a1").v), w[7], 0x8F1BBCDC.toInt(), 5)
        ROUND(reg.getValue("c2"), reg.getValue("e2"), reg.getValue("b2").v, F2(reg.getValue("d2").v, reg.getValue("e2").v, reg.getValue("a2").v), w[2], 0x7A6D76E9, 12)
        ROUND(reg.getValue("b1"), reg.getValue("d1"), reg.getValue("a1").v, F4(reg.getValue("c1").v, reg.getValue("d1").v, reg.getValue("e1").v), w[15], 0x8F1BBCDC.toInt(), 6)
        ROUND(reg.getValue("b2"), reg.getValue("d2"), reg.getValue("a2").v, F2(reg.getValue("c2").v, reg.getValue("d2").v, reg.getValue("e2").v), w[13], 0x7A6D76E9, 9)
        ROUND(reg.getValue("a1"), reg.getValue("c1"), reg.getValue("e1").v, F4(reg.getValue("b1").v, reg.getValue("c1").v, reg.getValue("d1").v), w[14], 0x8F1BBCDC.toInt(), 8)
        ROUND(reg.getValue("a2"), reg.getValue("c2"), reg.getValue("e2").v, F2(reg.getValue("b2").v, reg.getValue("c2").v, reg.getValue("d2").v), w[9], 0x7A6D76E9, 12)
        ROUND(reg.getValue("e1"), reg.getValue("b1"), reg.getValue("d1").v, F4(reg.getValue("a1").v, reg.getValue("b1").v, reg.getValue("c1").v), w[5], 0x8F1BBCDC.toInt(), 6)
        ROUND(reg.getValue("e2"), reg.getValue("b2"), reg.getValue("d2").v, F2(reg.getValue("a2").v, reg.getValue("b2").v, reg.getValue("c2").v), w[7], 0x7A6D76E9, 5)
        ROUND(reg.getValue("d1"), reg.getValue("a1"), reg.getValue("c1").v, F4(reg.getValue("e1").v, reg.getValue("a1").v, reg.getValue("b1").v), w[6], 0x8F1BBCDC.toInt(), 5)
        ROUND(reg.getValue("d2"), reg.getValue("a2"), reg.getValue("c2").v, F2(reg.getValue("e2").v, reg.getValue("a2").v, reg.getValue("b2").v), w[10], 0x7A6D76E9, 15)
        ROUND(reg.getValue("c1"), reg.getValue("e1"), reg.getValue("b1").v, F4(reg.getValue("d1").v, reg.getValue("e1").v, reg.getValue("a1").v), w[2], 0x8F1BBCDC.toInt(), 12)
        ROUND(reg.getValue("c2"), reg.getValue("e2"), reg.getValue("b2").v, F2(reg.getValue("d2").v, reg.getValue("e2").v, reg.getValue("a2").v), w[14], 0x7A6D76E9, 8)
        ROUND(reg.getValue("b1"), reg.getValue("d1"), reg.getValue("a1").v, F5(reg.getValue("c1").v, reg.getValue("d1").v, reg.getValue("e1").v), w[4], 0xA953FD4E.toInt(), 9)
        ROUND(reg.getValue("b2"), reg.getValue("d2"), reg.getValue("a2").v, F1(reg.getValue("c2").v, reg.getValue("d2").v, reg.getValue("e2").v), w[12], 0, 8)
        ROUND(reg.getValue("a1"), reg.getValue("c1"), reg.getValue("e1").v, F5(reg.getValue("b1").v, reg.getValue("c1").v, reg.getValue("d1").v), w[0], 0xA953FD4E.toInt(), 15)
        ROUND(reg.getValue("a2"), reg.getValue("c2"), reg.getValue("e2").v, F1(reg.getValue("b2").v, reg.getValue("c2").v, reg.getValue("d2").v), w[15], 0, 5)
        ROUND(reg.getValue("e1"), reg.getValue("b1"), reg.getValue("d1").v, F5(reg.getValue("a1").v, reg.getValue("b1").v, reg.getValue("c1").v), w[5], 0xA953FD4E.toInt(), 5)
        ROUND(reg.getValue("e2"), reg.getValue("b2"), reg.getValue("d2").v, F1(reg.getValue("a2").v, reg.getValue("b2").v, reg.getValue("c2").v), w[10], 0, 12)
        ROUND(reg.getValue("d1"), reg.getValue("a1"), reg.getValue("c1").v, F5(reg.getValue("e1").v, reg.getValue("a1").v, reg.getValue("b1").v), w[9], 0xA953FD4E.toInt(), 11)
        ROUND(reg.getValue("d2"), reg.getValue("a2"), reg.getValue("c2").v, F1(reg.getValue("e2").v, reg.getValue("a2").v, reg.getValue("b2").v), w[4], 0, 9)
        ROUND(reg.getValue("c1"), reg.getValue("e1"), reg.getValue("b1").v, F5(reg.getValue("d1").v, reg.getValue("e1").v, reg.getValue("a1").v), w[7], 0xA953FD4E.toInt(), 6)
        ROUND(reg.getValue("c2"), reg.getValue("e2"), reg.getValue("b2").v, F1(reg.getValue("d2").v, reg.getValue("e2").v, reg.getValue("a2").v), w[1], 0, 12)
        ROUND(reg.getValue("b1"), reg.getValue("d1"), reg.getValue("a1").v, F5(reg.getValue("c1").v, reg.getValue("d1").v, reg.getValue("e1").v), w[12], 0xA953FD4E.toInt(), 8)
        ROUND(reg.getValue("b2"), reg.getValue("d2"), reg.getValue("a2").v, F1(reg.getValue("c2").v, reg.getValue("d2").v, reg.getValue("e2").v), w[5], 0, 5)
        ROUND(reg.getValue("a1"), reg.getValue("c1"), reg.getValue("e1").v, F5(reg.getValue("b1").v, reg.getValue("c1").v, reg.getValue("d1").v), w[2], 0xA953FD4E.toInt(), 13)
        ROUND(reg.getValue("a2"), reg.getValue("c2"), reg.getValue("e2").v, F1(reg.getValue("b2").v, reg.getValue("c2").v, reg.getValue("d2").v), w[8], 0, 14)
        ROUND(reg.getValue("e1"), reg.getValue("b1"), reg.getValue("d1").v, F5(reg.getValue("a1").v, reg.getValue("b1").v, reg.getValue("c1").v), w[10], 0xA953FD4E.toInt(), 12)
        ROUND(reg.getValue("e2"), reg.getValue("b2"), reg.getValue("d2").v, F1(reg.getValue("a2").v, reg.getValue("b2").v, reg.getValue("c2").v), w[7], 0, 6)
        ROUND(reg.getValue("d1"), reg.getValue("a1"), reg.getValue("c1").v, F5(reg.getValue("e1").v, reg.getValue("a1").v, reg.getValue("b1").v), w[14], 0xA953FD4E.toInt(), 5)
        ROUND(reg.getValue("d2"), reg.getValue("a2"), reg.getValue("c2").v, F1(reg.getValue("e2").v, reg.getValue("a2").v, reg.getValue("b2").v), w[6], 0, 8)
        ROUND(reg.getValue("c1"), reg.getValue("e1"), reg.getValue("b1").v, F5(reg.getValue("d1").v, reg.getValue("e1").v, reg.getValue("a1").v), w[1], 0xA953FD4E.toInt(), 12)
        ROUND(reg.getValue("c2"), reg.getValue("e2"), reg.getValue("b2").v, F1(reg.getValue("d2").v, reg.getValue("e2").v, reg.getValue("a2").v), w[2], 0, 13)
        ROUND(reg.getValue("b1"), reg.getValue("d1"), reg.getValue("a1").v, F5(reg.getValue("c1").v, reg.getValue("d1").v, reg.getValue("e1").v), w[3], 0xA953FD4E.toInt(), 13)
        ROUND(reg.getValue("b2"), reg.getValue("d2"), reg.getValue("a2").v, F1(reg.getValue("c2").v, reg.getValue("d2").v, reg.getValue("e2").v), w[13], 0, 6)
        ROUND(reg.getValue("a1"), reg.getValue("c1"), reg.getValue("e1").v, F5(reg.getValue("b1").v, reg.getValue("c1").v, reg.getValue("d1").v), w[8], 0xA953FD4E.toInt(), 14)
        ROUND(reg.getValue("a2"), reg.getValue("c2"), reg.getValue("e2").v, F1(reg.getValue("b2").v, reg.getValue("c2").v, reg.getValue("d2").v), w[14], 0, 5)
        ROUND(reg.getValue("e1"), reg.getValue("b1"), reg.getValue("d1").v, F5(reg.getValue("a1").v, reg.getValue("b1").v, reg.getValue("c1").v), w[11], 0xA953FD4E.toInt(), 11)
        ROUND(reg.getValue("e2"), reg.getValue("b2"), reg.getValue("d2").v, F1(reg.getValue("a2").v, reg.getValue("b2").v, reg.getValue("c2").v), w[0], 0, 15)
        ROUND(reg.getValue("d1"), reg.getValue("a1"), reg.getValue("c1").v, F5(reg.getValue("e1").v, reg.getValue("a1").v, reg.getValue("b1").v), w[6], 0xA953FD4E.toInt(), 8)
        ROUND(reg.getValue("d2"), reg.getValue("a2"), reg.getValue("c2").v, F1(reg.getValue("e2").v, reg.getValue("a2").v, reg.getValue("b2").v), w[3], 0, 13)
        ROUND(reg.getValue("c1"), reg.getValue("e1"), reg.getValue("b1").v, F5(reg.getValue("d1").v, reg.getValue("e1").v, reg.getValue("a1").v), w[15], 0xA953FD4E.toInt(), 5)
        ROUND(reg.getValue("c2"), reg.getValue("e2"), reg.getValue("b2").v, F1(reg.getValue("d2").v, reg.getValue("e2").v, reg.getValue("a2").v), w[9], 0, 11)
        ROUND(reg.getValue("b1"), reg.getValue("d1"), reg.getValue("a1").v, F5(reg.getValue("c1").v, reg.getValue("d1").v, reg.getValue("e1").v), w[13], 0xA953FD4E.toInt(), 6)
        ROUND(reg.getValue("b2"), reg.getValue("d2"), reg.getValue("a2").v, F1(reg.getValue("c2").v, reg.getValue("d2").v, reg.getValue("e2").v), w[11], 0, 11)
        val t = s[0]
        s[0] = s[1] + reg.getValue("c1").v + reg.getValue("d2").v
        s[1] = s[2] + reg.getValue("d1").v + reg.getValue("e2").v
        s[2] = s[3] + reg.getValue("e1").v + reg.getValue("a2").v
        s[3] = s[4] + reg.getValue("a1").v + reg.getValue("b2").v
        s[4] = t + reg.getValue("b1").v + reg.getValue("c2").v
    }

    fun digest(data: ByteArray): ByteArray {
        val s = intArrayOf(0x67452301, 0xEFCDAB89.toInt(), 0x98BADCFE.toInt(), 0x10325476, 0xC3D2E1F0.toInt())
        val total = ((data.size + 8) / 64 + 1) * 64
        val buf = ByteArray(total)
        data.forEachIndexed { i, b -> buf[i] = b }
        buf[data.size] = 0x80.toByte()
        val bits = data.size.toLong() * 8
        for (i in 0 until 8) buf[total - 8 + i] = (bits shr (8 * i)).toByte()
        var off = 0
        while (off < total) { ripemd160Transform(s, buf.copyOfRange(off, off + 64)); off += 64 }
        val out = ByteArray(20)
        for (i in 0 until 5) for (b in 0 until 4) out[4*i+b] = (s[i] shr (8*b)).toByte()
        return out
    }
}

object Base58 {
    const val ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    fun decode(s: String): ByteArray {
        var num = BigInteger.ZERO
        for (ch in s) {
            val idx = ALPHABET.indexOf(ch); require(idx >= 0) { "bad base58 char $ch" }
            num = num.multiply(BigInteger.valueOf(58)).add(BigInteger.valueOf(idx.toLong()))
        }
        var out = num.toByteArray().let { if (it[0].toInt() == 0) it.copyOfRange(1, it.size) else it }
        val zeros = s.takeWhile { it == '1' }.length
        return ByteArray(zeros) + out
    }
    fun encode(b: ByteArray): String {
        var num = BigInteger(1, b)
        val sb = StringBuilder()
        while (num.signum() > 0) { val q = num.divide(BigInteger.valueOf(58)); sb.append(ALPHABET[num.mod(BigInteger.valueOf(58)).toInt()]); num = q }
        b.forEach { if (it == 0.toByte()) sb.append('1') else return@forEach }
        val zeros = b.takeWhile { it == 0.toByte() }.size
        return "1".repeat(zeros) + sb.reverse()
    }
}