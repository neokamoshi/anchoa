package org.anchoa.wallet

import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.OutputStream
import java.net.HttpURLConnection
import java.net.URL

/**
 * Chain backend: mempool.space/esplora REST (signet, testnet, testnet4, mainnet)
 * with a bitcoinlib-style fallback shape.  Pure HttpURLConnection + org.json so the
 * same code runs on Android and on a JVM test.
 */
class Backend(val network: String = "signet") {

    val base: String = when (network) {
        "bitcoin", "main" -> "https://mempool.space/api"
        "testnet" -> "https://mempool.space/testnet/api"
        "testnet4" -> "https://mempool.space/testnet4/api"
        else -> "https://mempool.space/signet/api"
    }

    private fun get(path: String): String {
        val c = URL(base + path).openConnection() as HttpURLConnection
        c.connectTimeout = 20000; c.readTimeout = 30000
        c.requestMethod = "GET"
        return c.inputStream.bufferedReader().use(BufferedReader::readText)
    }

    private fun post(path: String, body: String): String {
        val c = URL(base + path).openConnection() as HttpURLConnection
        c.connectTimeout = 20000; c.readTimeout = 40000
        c.requestMethod = "POST"; c.doOutput = true
        c.setRequestProperty("Content-Type", "text/plain")
        c.outputStream.use { it.write(body.toByteArray()) }
        val stream = if (c.responseCode in 200..299) c.inputStream else c.errorStream
        return stream?.bufferedReader()?.use(BufferedReader::readText) ?: ""
    }

    data class Utxo(val txid: String, val vout: Int, val value: Long, val height: Long? = null)

    fun tipHeight(): Long = get("/blocks/tip/height").trim().toLong()
    fun tipHash(): String = get("/blocks/tip/hash").trim()

    fun utxos(address: String): List<Utxo> =
        JSONArray(get("/address/$address/utxo")).let { arr ->
            (0 until arr.length()).map { i ->
                val o = arr.getJSONObject(i)
                Utxo(o.getString("txid"), o.getInt("vout"), o.getLong("value"),
                     (o.optJSONObject("status")?.optLong("block_height") ?: -1L).takeIf { it > 0 })
            }
        }

    fun balance(address: String): Long = utxos(address).sumOf { it.value }

    fun tx(txid: String): JSONObject = JSONObject(get("/tx/$txid"))

    fun txStatus(txid: String): JSONObject = tx(txid).optJSONObject("status") ?: JSONObject()

    fun addressTxs(address: String, limit: Int = 20): List<JSONObject> =
        JSONArray(get("/address/$address/txs")).let { arr ->
            (0 until minOf(arr.length(), limit)).map { arr.getJSONObject(it) }
        }

    fun push(rawHex: String): String = post("/tx", rawHex).trim()

    fun broadcast(rawHex: String): Result<String> = runCatching { push(rawHex) }
}