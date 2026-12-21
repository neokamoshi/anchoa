package org.anchoa.wallet

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.activity.compose.setContent
import androidx.appcompat.app.AppCompatActivity
import android.os.Bundle
import kotlinx.coroutines.launch

const val DEFAULT_SEED = "C0FFEE1234ABCD56789EF01234ABCD56789EF01234ABCD56789EF01234ABCDEF"

/**
 * ANCHOA wallet UI (Android).  Ordinary wallet screens: receive address, balance,
 * UTXOs, wallet ids, verify, pattern scan, send.  No mention of how the item table
 * was generated - the user never needs it.
 */
class MainActivity : AppCompatActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent { MaterialTheme { WalletScreen() } }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun WalletScreen() {
    val scope = rememberCoroutineScope()
    var network by remember { mutableStateOf("signet") }
    var seed by remember { mutableStateOf(DEFAULT_SEED) }
    var wid by remember { mutableStateOf("0") }
    var wallet by remember { mutableStateOf(AnchorWallet(DEFAULT_SEED, "signet")) }
    var balance by remember { mutableStateOf<String?>(null) }
    var utxos by remember { mutableStateOf<List<Backend.Utxo>>(emptyList()) }
    var report by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }

    fun rebuild() { wallet = AnchorWallet(seed, network) }

    Scaffold(topBar = { TopAppBar(title = { Text("ANCHOA wallet · $network") }) }) { pad ->
        Column(Modifier.fillMaxSize().padding(pad).padding(16.dp).verticalScroll(rememberScrollState()),
               verticalArrangement = Arrangement.spacedBy(10.dp)) {

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(value = network, onValueChange = { network = it },
                                  label = { Text("network") }, modifier = Modifier.weight(1f))
                OutlinedTextField(value = wid, onValueChange = { wid = it },
                                  label = { Text("wallet id") }, modifier = Modifier.weight(1f))
            }
            OutlinedTextField(value = seed, onValueChange = { seed = it },
                              label = { Text("seed") }, modifier = Modifier.fillMaxWidth())
            Button(onClick = { rebuild(); busy = true; scope.launch {
                balance = runCatching { wallet.backend.balance(wallet.address).toString() }.getOrNull()
                utxos = runCatching { wallet.backend.utxos(wallet.address) }.getOrDefault(emptyList())
                busy = false } }) { Text("Refresh") }

            Card { Column(Modifier.padding(12.dp)) {
                Text("Receive", style = MaterialTheme.typography.labelMedium)
                Text(wallet.address.ifEmpty { "(set a seed / WIF)" },
                     style = MaterialTheme.typography.bodySmall)
                Text("Balance: ${balance ?: "-"} sats   UTXOs: ${utxos.size}",
                     style = MaterialTheme.typography.bodySmall)
                utxos.take(8).forEach { u ->
                    Text("  ${u.txid.take(12)}…:${u.vout}  ${u.value} sats",
                         style = MaterialTheme.typography.bodySmall)
                }
            } }

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = { busy = true; scope.launch {
                    val w = wallet.walletSig(wid.toIntOrNull() ?: 0)
                    val v = AnchoaCore.verify(w)
                    report = buildString {
                        appendLine("wallet ${w.wid}")
                        appendLine("  scriptPubKey  ${v.bytes} bytes / 10000, opcodes ${v.opcodes} / 201")
                        appendLine("  sigops ${v.sigops}, banned/disabled ${v.banned}")
                        appendLine("  r=${w.r} s=${w.s} z=${w.z} target=${w.target}")
                        appendLine("  r+s+z=${w.fingerprint} ok=${w.fingerprintOk}")
                        appendLine("  ladder r=${v.ladderR} ok=${v.ladderR == w.r}")
                        appendLine("  QR items ${v.qr}/${AnchoaCore.N_ITEMS}")
                        appendLine("  verify: ${v.ok}")
                    }; busy = false } }) { Text("Verify") }
                Button(onClick = { busy = true; scope.launch {
                    val rep = wallet.scan(wid.toIntOrNull() ?: 0)
                    report = rep.entries.joinToString("\n") { "  ${it.key}: ${it.value}" }; busy = false } })
                { Text("Scan") }
            }

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = { busy = true; scope.launch {
                    val f = wallet.fundingTx(listOf(0, 1, 2, 3), 10_000)
                    val r = wallet.backend.broadcast(f.rawHex())
                    report = "funding txid ${f.txid()}\n  ${r.getOrDefault("")}\n  bytes ${f.serialize().size}"
                    busy = false } }) { Text("Fund") }
                Button(onClick = { busy = true; scope.launch {
                    val f = wallet.fundingTx(listOf(0, 1, 2, 3), 10_000)
                    val s = wallet.spendingTx(f.txid(), listOf(0, 1, 2, 3), 10_000)
                    val r = wallet.backend.broadcast(s.rawHex())
                    report = "spending txid ${s.txid()}\n  ${r.getOrDefault("")}\n  bytes ${s.serialize().size}"
                    busy = false } }) { Text("Send") }
            }
            if (busy) Text("working…")
            report?.let { Card { Column(Modifier.padding(12.dp)) {
                Text("Report", style = MaterialTheme.typography.labelMedium)
                Text(it, style = MaterialTheme.typography.bodySmall) } } }
        }
    }
}