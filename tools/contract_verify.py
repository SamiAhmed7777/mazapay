#!/usr/bin/env python3
"""Verify a claim transaction the MOBILE WALLET built, against the engine.

Input is a raw transaction signed in Java from a swap JSON the engine emitted.
This closes the loop the other way: not "does the wallet parse the response"
but "would the engine recognise this spend as a valid claim of that escrow".

Checks, in order:
  1. The tx parses as a legacy transaction (no segwit, no trailing bytes).
  2. It spends exactly the escrow outpoint the engine funded.
  3. It pays out escrow value minus the declared fee - no value is invented.
  4. The scriptSig carries the preimage whose SHA-256 is the swap's hash.
  5. It is NOT shaped like a refund spend.
  6. The redeem script pushed is byte-identical to the swap's.
  7. The txid matches the one Java computed (endianness/serialisation agree).
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mazapay.swapbase import (  # noqa: E402
    extract_claim_secret,
    is_refund_spend,
    parse_raw_tx,
    parse_script_pushes,
    sha256,
    txid_of,
)


def main() -> int:
    if len(sys.argv) != 5:
        print("usage: contract_verify.py <swap.json> <claim_tx.hex> <fee_sat> <java_txid>",
              file=sys.stderr)
        return 2
    swap_path, tx_path, fee_sat, java_txid = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]

    with open(swap_path) as fh:
        swap = json.load(fh)
    with open(tx_path) as fh:
        raw_hex = fh.read().strip()

    failures = []

    def check(ok: bool, label: str, detail: str = "") -> None:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}{(' - ' + detail) if detail else ''}")
        if not ok:
            failures.append(label)

    parsed = parse_raw_tx(raw_hex)  # raises on segwit / trailing bytes / truncation
    check(True, "claim parses as a legacy transaction")

    vin = parsed["vin"]
    check(len(vin) == 1, "exactly one input", f"got {len(vin)}")
    check(vin[0]["txid"] == swap["funding_txid"],
          "spends the funded escrow txid", vin[0]["txid"][:16])
    check(vin[0]["vout"] == int(swap["escrow_vout"]),
          "spends the funded escrow vout", str(vin[0]["vout"]))

    vout = parsed["vout"]
    check(len(vout) == 1, "exactly one output", f"got {len(vout)}")
    expected = int(swap["satoshis"]) - fee_sat
    check(vout[0]["satoshis"] == expected,
          "pays escrow value minus fee", f"{vout[0]['satoshis']} vs {expected}")

    script_sig = bytes.fromhex(vin[0]["script_sig"])
    secret = extract_claim_secret(script_sig, bytes.fromhex(swap["secret_hash"]))
    check(secret is not None, "scriptSig reveals the preimage for this hash")
    if secret is not None:
        check(sha256(secret).hex() == swap["secret_hash"],
              "SHA-256(preimage) == swap secret_hash")
        check(secret.hex() == swap["secret"], "preimage matches the engine's held secret")

    redeem = bytes.fromhex(swap["redeem_script"])
    check(not is_refund_spend(script_sig, redeem), "not shaped like a refund spend")

    pushes = parse_script_pushes(script_sig)
    check(len(pushes) == 4, "claim scriptSig has 4 pushes", f"got {len(pushes)}")
    if pushes:
        check(pushes[-1] == redeem, "pushed redeem script is byte-identical")
        check(pushes[-2] == b"\x51", "selector is OP_1 immediately before the redeem push")

    check(txid_of(bytes.fromhex(raw_hex)) == java_txid,
          "txid matches the Java implementation", java_txid[:16])

    if failures:
        print(f"\nCONTRACT FAILED: {len(failures)} check(s): {', '.join(failures)}")
        return 1
    print("\nCONTRACT OK: the wallet's claim is a valid spend of the engine's escrow")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
