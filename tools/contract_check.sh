#!/usr/bin/env bash
# Cross-implementation swap contract check.
#
# Python engine -> JSON -> Java wallet parses + signs -> Python engine
# verifies the signed claim. Proves the two implementations agree on the wire
# contract and on the HTLC bytes, using real engine output rather than each
# side's own fixture.
#
# Usage: bash tools/contract_check.sh [path-to-mobile-wallet-repo]
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ENGINE="$(dirname "$HERE")"
WALLET="${1:-/root/maza-mobile-wallet}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

command -v javac >/dev/null || { echo "javac missing (JDK required)" >&2; exit 1; }
[ -d "$WALLET/android/src/com/mazawallet/crypto" ] || {
  echo "mobile wallet repo not found: $WALLET" >&2; exit 1; }

# A fixed test key. Deterministic so a failure is reproducible.
PRIV="1111111111111111111111111111111111111111111111111111111111111111"
FEE=20000

echo "== compiling the wallet crypto package =="
javac --release 11 -nowarn -d "$WORK/classes" \
  $(find "$WALLET/android/src/com/mazawallet/crypto" -name '*.java')

echo
echo "== 1/4 wallet derives the claim pubkey =="
CP_PUBKEY="$(java -cp "$WORK/classes" com.mazawallet.crypto.SwapContractCheck pubkey "$PRIV")"
echo "cp_pubkey=$CP_PUBKEY"

echo
echo "== 2/4 engine creates and funds a swap =="
python3 "$HERE/contract_fixture.py" "$CP_PUBKEY" "$WORK/swap.json"

echo
echo "== 3/4 wallet parses it and signs the claim =="
java -cp "$WORK/classes" com.mazawallet.crypto.SwapContractCheck \
  claim "$WORK/swap.json" "$PRIV" "$FEE" "$WORK/claim.hex" | tee "$WORK/java.out"
JAVA_TXID="$(sed -n 's/^txid=//p' "$WORK/java.out")"

echo
echo "== 4/4 engine verifies the wallet's claim =="
python3 "$HERE/contract_verify.py" "$WORK/swap.json" "$WORK/claim.hex" "$FEE" "$JAVA_TXID"

echo
echo "CONTRACT CHECK PASSED"
