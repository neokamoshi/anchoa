# ANCHOA wallet — Android

Ordinary ANCHOA wallet for Android: seed → addresses → balances → UTXOs → send →
verify → pattern scan. Nothing in the UI refers to how the item table was generated.

```
wallet/android/
  settings.gradle.kts, build.gradle.kts, gradle.properties     Gradle (Kotlin DSL)
  app/build.gradle.kts                                          AGP 8.5.2, Kotlin 2.0.20, Compose
  app/src/main/AndroidManifest.xml                              INTERNET, MainActivity
  app/src/main/java/org/anchoa/wallet/
      AnchoaCore.kt      constants, dormant stream, item table, seal, script emitter,
                         budgets, banned/disabled opcode scan (byte-exact port of tools/)
      TxCodec.kt         legacy tx serialization, varint, txid (double SHA-256, reversed)
      Secp256k1.kt       secp256k1 (BigInteger), DER ECDSA, RIPEMD-160, SHA-256, WIF, Base58
      Bech32.kt          bech32/bech32m addresses (tb/bc)
      Backend.kt         esplora / mempool.space REST (signet, testnet, testnet4, mainnet)
      AnchorWallet.kt    seed → wallet ids → anchor coins → funding/spending builders,
                         verify, scan, balances
      MainActivity.kt    Compose UI (network/seed/wid fields, Refresh, Verify, Scan, Fund, Send)
      Main.kt            JVM entry point (same core, no SDK): info|balance|wallet|verify|scan|tx|test
  app/src/test/java/org/anchoa/wallet/AnchoaCoreTest.kt
                         JVM cross-check vs the Python reference (constants, items,
                         per-wallet r/s/z, seal, script sha256, opcodes, txids, hashes)
```

## Build

```
# APK (needs the Android SDK + Gradle)
gradle :app:assembleDebug

# JVM-only path used for verification here (kotlinc 2.1.0, no SDK):
KC=/path/to/kotlinc/bin/kotlinc
A=app/src
$KC -jvm-target 17 -cp org.json.jar -d /tmp/kout \
    $A/main/java/org/anchoa/wallet/{AnchoaCore,TxCodec,Secp256k1,Bech32,Backend,AnchorWallet,Main}.kt \
    $A/test/java/org/anchoa/wallet/AnchoaCoreTest.kt
java -cp /tmp/kout:org.json.jar:kotlin-stdlib.jar org.anchoa.wallet.AnchoaCoreTest   # ALL PASS
java -cp /tmp/kout:org.json.jar:kotlin-stdlib.jar org.anchoa.wallet.Main test
java -cp /tmp/kout:org.json.jar:kotlin-stdlib.jar org.anchoa.wallet.Main info signet
java -cp /tmp/kout:org.json.jar:kotlin-stdlib.jar org.anchoa.wallet.Main tx signet
```

## Status of verification

* **Core (`AnchoaCore`, `TxCodec`, `Secp256k1`, `Bech32`, `Backend`, `AnchorWallet`,
  `Main`, `AnchoaCoreTest`)** — compiled with kotlinc 2.1.0 (JVM 17); **all 48 checks of
  `AnchoaCoreTest` pass** against the Python reference: constants, item table, per-wallet `r/s/z`,
  seal records, anchor script sha256 `3cc6dd44567bd859…`, 3669 bytes / 199 opcodes,
  scriptSig `00049ddca0…`, funding txid `aa261c27…`, spending txid `805e7188…`,
  RIPEMD-160/SHA-256 vectors, bech32 address `tb1qlmlh…`.
* **`MainActivity` (Compose UI)** — built by CI with the Android SDK and the Compose
  compiler plugin (`.github/workflows/ci.yml`); the core suite above runs on a plain JVM,
  which is what this machine has.

## Notes

* Anchor coins are bare legacy script outputs (199 opcodes of 201, ~3.7 KB,
  zero sigops); spending needs **no signature** — the scriptSig is `(wid, r, s, z)`.
* Funding from our own UTXOs uses ordinary P2WPKH + DER ECDSA (`Secp256k1.signDer`).
* Backend defaults to signet (`https://mempool.space/signet/api`), switchable to
  testnet/testnet4/mainnet from the UI field.