package org.anchoa.wallet

/**
 * ANCHOA wallet core (shared by the Android UI and the JVM tests).
 *
 * Ordinary wallet operations: seed -> wallet ids -> anchor coins -> balances ->
 * send/receive -> verify -> scan.  The funding/spending builders reproduce
 * tools/txbuild.py byte for byte, so txids match the desktop wallet.
 */
class AnchorWallet(
    val seedHex: String,
    val network: String = "signet",
    val wif: String? = null,
) {
    val seed = AnchoaCore.Seed(seedHex)
    val backend = Backend(network)
    val hrp: String = if (network == "bitcoin" || network == "main") "bc" else "tb"

    val privKey: java.math.BigInteger? = wif?.let { Secp256k1.privFromWif(it) }
    val publicKey: ByteArray? = privKey?.let { Secp256k1.pubkey(it) }
    val hash160: ByteArray? = publicKey?.let { Secp256k1.hash160(it) }
    val address: String = hash160?.let { Bech32.p2wpkhAddress(hrp, it) } ?: ""

    /** Synthetic change script used by the reference builder (binds seed + constants). */
    fun changeScript(): ByteArray {
        val low = java.math.BigInteger(seedHex.removePrefix("0x"), 16).and(
            java.math.BigInteger.ONE.shiftLeft(64).subtract(java.math.BigInteger.ONE))
        val be = Secp256k1.beFixed(low, 8)               // big-endian, fixed width
        val pub = ByteArray(8)
        for (i in 0 until 8) {                            // little-endian, like Python's u64()
            val j = be.size - 1 - i
            pub[i] = if (j in be.indices) be[j] else 0
        }
        val mBytes = TxCodec.u32(AnchoaCore.M)
        val dBytes = TxCodec.u32(AnchoaCore.DELTA)
        return TxCodec.p2wpkh(Secp256k1.hash160(pub + mBytes + dBytes))
    }

    fun walletSig(wid: Int): AnchoaCore.WalletSig = AnchoaCore.sign(seed, wid)

    /** 4 bare anchor outputs + OP_RETURN annex; mirrors tools/txbuild.build_funding_tx. */
    fun fundingTx(wids: List<Int> = listOf(0, 1, 2, 3), satsEach: Long = 100_000,
                  parentTxid: String = "00".repeat(32), parentVout: Int = 0,
                  sequence: Long = 0xFFFFFFFFL): TxCodec.Tx {
        val vin = listOf(TxCodec.Vin(parentTxid, parentVout, ByteArray(0), sequence))
        val vout = wids.map { wid -> TxCodec.Vout(satsEach, AnchoaCore.buildScriptPubkey(walletSig(wid))) } +
                 TxCodec.Vout(0, TxCodec.annex())
        return TxCodec.Tx(AnchoaCore.VERSION, vin, vout, AnchoaCore.LOCKTIME)
    }

    /** Spend the anchor coins: scriptSig = (wid, r, s, z), no signatures at all. */
    fun spendingTx(fundingTxid: String, wids: List<Int> = listOf(0, 1, 2, 3),
                   satsEach: Long = 100_000, fee: Long = 2_000): TxCodec.Tx {
        val vin = wids.mapIndexed { i, wid ->
            TxCodec.Vin(fundingTxid, i, AnchoaCore.buildScriptSig(walletSig(wid)), AnchoaCore.SEQUENCE)
        }
        val vout = listOf(TxCodec.Vout(0, TxCodec.annex()),
                          TxCodec.Vout(satsEach * wids.size - fee, changeScript()))
        return TxCodec.Tx(AnchoaCore.VERSION, vin, vout, AnchoaCore.LOCKTIME)
    }

    fun verify(wid: Int): AnchoaCore.Verify {
        val w = walletSig(wid)
        return AnchoaCore.verify(w)
    }

    /** P1/P2/P3 pattern report for one wallet (same layers as tools/scanner.py). */
    fun scan(wid: Int): Map<String, Any> {
        val w = walletSig(wid)
        val spk = AnchoaCore.buildScriptPubkey(w)
        val v = AnchoaCore.verify(w, spk)
        val beacon = spk.size > 7 && spk.copyOfRange(1, 8).contentEquals(AnchoaCore.BEACON)
        return mapOf(
            "wid" to wid,
            "P1_beacon" to beacon,
            "P1_opcodes" to v.opcodes,
            "P1_bytes" to v.bytes,
            "P1_sigops" to v.sigops,
            "P1_banned" to v.banned,
            "P2_qr" to "${v.qr}/${AnchoaCore.N_ITEMS}",
            "P3_r" to w.r, "P3_s" to w.s, "P3_z" to w.z,
            "P3_target" to w.target, "P3_fingerprint_ok" to w.fingerprintOk,
            "verdict" to if (beacon && v.ok && w.fingerprintOk) "ANCHOA-COIN" else "NOT-ANCHOR")
    }

    fun balances(): Long = if (address.isNotEmpty()) backend.balance(address) else 0L
}