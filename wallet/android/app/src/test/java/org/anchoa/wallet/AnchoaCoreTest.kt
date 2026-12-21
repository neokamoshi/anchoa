package org.anchoa.wallet

/**
 * JVM-runnable cross-check against the Python reference implementation
 * (tools/anchoa.py, tools/scriptgen.py, tools/txbuild.py).  Every expected value
 * below was produced by the Python side; the Kotlin core must match byte for byte.
 */
object AnchoaCoreTest {

    const val SIGMA = "C0FFEE1234ABCD56789EF01234ABCD56789EF01234ABCD56789EF01234ABCDEF"
    val SEED = AnchoaCore.Seed(SIGMA)

    var fails = 0
    fun check(name: String, got: Any?, want: Any?) {
        val ok = got == want
        if (!ok) fails++
        println("  ${if (ok) "PASS" else "FAIL"}  $name  got=$got want=$want")
    }

    @JvmStatic
    fun main(args: Array<String>) {
        println("== constants ==")
        check("m", AnchoaCore.M, 35791291L)
        check("DELTA", AnchoaCore.DELTA, 11958875L)
        check("TARGET", AnchoaCore.TARGET, 1085697605L)
        check("LAM_M", AnchoaCore.LAMBDA_M, 14152765L)
        check("G", AnchoaCore.G, 3L)
        check("ZETA", AnchoaCore.ZETA, 22864176L)
        check("CORE[7]", AnchoaCore.CORE[7], 4782969L)
        check("super-increasing cores",
              (0 until AnchoaCore.CORE_WIDTH - 1).all { k ->
                  AnchoaCore.CORE[k + 1] > AnchoaCore.CORE.take(k + 1).sum() }, true)

        println("== anchor / dormant stream ==")
        check("sigma mod m", SEED.modM, 10058935L)
        check("coeffs", SEED.coeff().toList(),
              listOf(10058935L, 34585859L, 24008646L, 22019119L))
        val items = AnchoaCore.makeItems(SEED)
        check("items[0..7]", items.take(8).toList(),
              listOf(14720770L, 25113057L, 11841509L, 29845321L,
                     24925067L, 19454504L, 31925372L, 998020L))
        check("all items QR", items.all { AnchoaCore.isQr(it) }, true)
        check("distinct items", items.toSet().size, AnchoaCore.N_ITEMS)

        println("== wallets (r, s, z, seal) ==")
        val ref = listOf(
            Triple(379640989L, 402585597L, 303471019L),
            Triple(359505054L, 413908056L, 312284495L),
            Triple(416106881L, 347557684L, 322033040L),
            Triple(318471062L, 344109892L, 423116651L))
        val refSeal = listOf(Triple(0, 196, 89), Triple(68, 253, 65),
                             Triple(79, 85, 44), Triple(9, 206, 235))
        for (wid in 0..3) {
            val w = AnchoaCore.sign(SEED, wid)
            check("wallet$wid.r", w.r, ref[wid].first)
            check("wallet$wid.s", w.s, ref[wid].second)
            check("wallet$wid.z", w.z, ref[wid].third)
            check("wallet$wid.fingerprint", w.fingerprint, AnchoaCore.TARGET)
            check("wallet$wid.seal_t", w.sealT, refSeal[wid].first)
            check("wallet$wid.seal_kind", w.sealKind, 2)
            check("wallet$wid.seal_out", w.sealOut.toList(), listOf(refSeal[wid].second, refSeal[wid].third))
            check("wallet$wid.subset_size", w.subset.size, AnchoaCore.K_SEL)
        }

        println("== scripts ==")
        val w0 = AnchoaCore.sign(SEED, 0)
        val spk = AnchoaCore.buildScriptPubkey(w0)
        val ssig = AnchoaCore.buildScriptSig(w0)
        check("script bytes", spk.size, 3669)
        check("script sha256", AnchoaCore.sha256Hex(AnchoaCore.sha256(spk)),
              "3cc6dd44567bd8598d648d0e144307b2a08f4846c42abf400d3ff43994f66325")
        check("script opcodes", AnchoaCore.opCount(spk), 199)
        check("banned/disabled ops", AnchoaCore.bannedOps(spk), emptyList<String>())
        check("scriptsig hex", AnchoaCore.hex(ssig), "00049ddca01604fdf7fe1704ab991612")
        val v = AnchoaCore.verify(w0, spk, ssig)
        check("verify ladder r", v.ladderR, w0.r)
        check("verify fingerprint", v.fingerprintOk, true)
        check("verify qr", v.qr, AnchoaCore.N_ITEMS)
        check("verify ok", v.ok, true)

        println("== transactions (must match the desktop wallet txids) ==")
        val aw = AnchorWallet(SIGMA, "signet")
        val fund = aw.fundingTx()
        val spend = aw.spendingTx(fund.txid())
        check("funding txid", fund.txid(),
              "aa261c27f0b23482a1f04a058a37da39305ed9c9afe3a4e224bdec0b35ca8a34")
        check("spending txid", spend.txid(),
              "805e71889ecf366ff9c2c2b2895d689fbe557852f40b12f12c782b21738540d9")
        check("funding bytes", fund.serialize().size, 14796)
        check("spending bytes", spend.serialize().size, 290)
        check("change script", AnchoaCore.hex(aw.changeScript()),
              "0014fe9ea09217301275117ef27949dee96ec90e9b50")

        println("== hashes / addresses ==")
        check("ripemd160(\"\")", AnchoaCore.hex(Ripemd160.digest(ByteArray(0))),
              "9c1185a5c5e9fc54612808977ee8f548b2258d31")
        check("ripemd160(\"abc\")", AnchoaCore.hex(Ripemd160.digest("abc".toByteArray())),
              "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc")
        check("sha256(\"abc\")", AnchoaCore.sha256Hex(AnchoaCore.sha256("abc".toByteArray())),
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        check("hash160 of the reference pubkey",
              Bech32.p2wpkhAddress("tb", Secp256k1.hash160(
                  AnchoaCore.unhex("03759806f0586c08d2e7c33b7c78fe4db9c961d042715a130b2416820afd32ee13"))),
              "tb1qlmlhvdaqspjkwqlcvyn0fculj7zm2qjxwvx6rz")
        val wif = "cSDaAMB6NG7g9WUNtZMozbZaLivEWuRoxgRGgmbSB1hiFDUqv4xu"
        check("wif roundtrip", Secp256k1.wifFromPriv(Secp256k1.privFromWif(wif), version = 0xEF), wif)
        check("pubkey from wif", AnchoaCore.hex(Secp256k1.pubkey(Secp256k1.privFromWif(wif))),
              "03759806f0586c08d2e7c33b7c78fe4db9c961d042715a130b2416820afd32ee13")

        println()
        println(if (fails == 0) "ALL PASS" else "$fails FAILURES")
        if (fails != 0) kotlin.system.exitProcess(1)
    }
}