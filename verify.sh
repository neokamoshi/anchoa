#!/usr/bin/env bash
# One-shot verification of everything this repository claims.
set -euo pipefail
cd "$(dirname "$0")"

step() { printf '\n=== %s ===\n' "$1"; }

step "VM tests (Core 32.x semantics)"
python3 tools/vmtest.py | tail -3

step "constants, wallets, budgets"
python3 tools/anchoa.py | tail -12

step "script emitter + VM check"
python3 tools/scriptgen.py | tail -6

step "transactions"
python3 tools/txbuild.py | tail -8

step "agent package"
python3 tools/agent_package.py | python3 -c 'import sys,json;d=json.load(sys.stdin);print("funding",d["funding_txid"][:16],d["funding_bytes"]);print("spending",d["spending_txid"][:16],d["spending_bytes"]);print("sizes",d["sizes"])'

step "pattern scanner"
python3 tools/scanner.py | tail -6

step "desktop wallet selftest"
(cd wallet/linux && python3 anchoa.py selftest | tail -4)

step "Android/JVM core"
if command -v kotlinc >/dev/null && [ -f "${ORG_JSON:-/tmp/org.json.jar}" ]; then
  rm -rf /tmp/anchoa-kout
  kotlinc -jvm-target 17 -cp "${ORG_JSON:-/tmp/org.json.jar}" -d /tmp/anchoa-kout \
    wallet/android/app/src/main/java/org/anchoa/wallet/*.kt \
    wallet/android/app/src/test/java/org/anchoa/wallet/AnchoaCoreTest.kt
  java -cp "/tmp/anchoa-kout:${ORG_JSON:-/tmp/org.json.jar}:$(dirname "$(command -v kotlinc)")/../lib/kotlin-stdlib.jar" \
    org.anchoa.wallet.AnchoaCoreTest | tail -3
else
  echo "skipped (kotlinc or org.json.jar missing)"
fi

step "local chain (Bitcoin Core validates the anchors)"
if [ -x "${BITCOIND:-/usr/local/bin/bitcoind}" ]; then
  python3 tools/local_chain.py | tail -12
else
  echo "skipped (bitcoind not found; set BITCOIND=...)"
fi

printf '\nALL STEPS DONE\n'
