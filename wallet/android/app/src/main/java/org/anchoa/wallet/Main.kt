package org.anchoa.wallet

/**
 * JVM entry point: the same core as the Android app, runnable on a desktop for
 * end-to-end checks and for CI (no Android SDK needed).
 *
 *   java -cp ... org.anchoa.wallet.Main info|balance|wallet N|verify N|scan N|tx|test
 */
object Main {

    private const val SEED = AnchoaCoreTest.SIGMA

    /** Reference key (WIF 0xEF, testnet/signet/regtest): same key as wallet/linux and node/. */
    private const val WIF = "cSDaAMB6NG7g9WUNtZMozbZaLivEWuRoxgRGgmbSB1hiFDUqv4xu"

    @JvmStatic
    fun main(args: Array<String>) {
        val cmd = args.getOrNull(0) ?: "info"
        val net = args.getOrNull(1) ?: "signet"
        when (cmd) {
            "test" -> AnchoaCoreTest.main(emptyArray())
            "info" -> {
                val aw = AnchorWallet(SEED, net, WIF)
                println("network        : $net (${aw.backend.base})")
                println("address        : ${aw.address}")
                println("m / DELTA      : ${AnchoaCore.M} / ${AnchoaCore.DELTA}")
                println("target         : ${AnchoaCore.TARGET}")
                println("sigma mod m    : ${aw.seed.modM}")
                runCatching { println("tip            : ${aw.backend.tipHeight()} ${aw.backend.tipHash().take(16)}") }
                    .onFailure { println("tip            : unavailable (${it.message})") }
            }
            "balance" -> {
                val aw = AnchorWallet(SEED, net, WIF)
                val u = runCatching { aw.backend.utxos(aw.address) }.getOrDefault(emptyList())
                u.forEach { println("  ${it.txid.take(16)}…:${it.vout} ${it.value} sats") }
                println("total          : ${u.sumOf { it.value }} sats at ${aw.address}")
            }
            "wallet" -> {
                val wid = (args.getOrNull(1) ?: "0").toInt()
                val w = AnchoaCore.sign(AnchoaCore.Seed(SEED), wid)
                println("wid=$wid r=${w.r} s=${w.s} z=${w.z} target=${w.target} fp_ok=${w.fingerprintOk}")
                println("subset=${w.subset.joinToString(",")}")
                println("seal t=${w.sealT} kind=${w.sealKind} out=${w.sealOut.toList()} in=${w.sealIn.toList()}")
            }
            "verify" -> {
                val wid = (args.getOrNull(1) ?: "0").toInt()
                val w = AnchoaCore.sign(AnchoaCore.Seed(SEED), wid)
                val spk = AnchoaCore.buildScriptPubkey(w)
                val v = AnchoaCore.verify(w, spk)
                println("script ${v.bytes} bytes, opcodes ${v.opcodes}/201, sigops ${v.sigops}, banned ${v.banned}")
                println("ladder r=${v.ladderR} fingerprint_ok=${v.fingerprintOk} QR=${v.qr}/${AnchoaCore.N_ITEMS}")
                println("verify ok = ${v.ok}")
            }
            "scan" -> {
                val wid = (args.getOrNull(1) ?: "0").toInt()
                AnchorWallet(SEED, net, WIF).scan(wid).forEach { (k, v) -> println("  $k: $v") }
            }
            "tx" -> {
                val aw = AnchorWallet(SEED, net, WIF)
                val f = aw.fundingTx(listOf(0, 1, 2, 3), 100_000)
                val s = aw.spendingTx(f.txid(), listOf(0, 1, 2, 3), 100_000)
                println("funding  txid ${f.txid()}  bytes ${f.serialize().size}  weight ${f.weight()}")
                println("spending txid ${s.txid()}  bytes ${s.serialize().size}")
                println("change script ${AnchoaCore.hex(aw.changeScript())}")
                runCatching {
                    println("push funding : ${aw.backend.push(f.rawHex()).take(80)}")
                    println("push spending: ${aw.backend.push(s.rawHex()).take(80)}")
                }.onFailure { println("push: ${it.message}") }
            }
            else -> println("usage: Main info|balance|wallet N|verify N|scan N|tx|test [network]")
        }
    }
}