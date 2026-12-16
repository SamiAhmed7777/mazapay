#!/usr/bin/env python3
"""Emit a REAL funded swap from the engine, as the API would return it.

The mobile wallet parses this exact JSON. Unit tests on either side cannot
catch a wire-contract drift (a renamed key, a number that becomes a string,
a field the engine stops emitting) - only real bytes crossing the boundary
can. This writes them; contract_check.sh drives the Java side against them.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

DB = os.environ.get("MAZAPAY_DB", "/tmp/mazapay-contract.sqlite3")
os.environ["MAZAPAY_DB"] = DB

from mazapay import store, swaps  # noqa: E402
from mazapay.swapchain import MockSwapChain  # noqa: E402


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: contract_fixture.py <cp_pubkey_hex> <out.json>", file=sys.stderr)
        return 2
    cp_pubkey, out_path = sys.argv[1], sys.argv[2]

    # A clean database per run: the swap ids and the held preimage must be
    # this run's, not a previous run's leftovers.
    for suffix in ("", "-wal", "-shm"):
        path = DB + suffix
        if os.path.exists(path):
            os.remove(path)

    store.init_db()

    chain = MockSwapChain(height=800_000)
    view = swaps.create_swap(
        role="offer",           # what SwapActivity sends
        target_chain="BTC",
        cp_pubkey=cp_pubkey,
        amount="1.5",
        chain=chain,
    )
    funded = swaps.fund_swap(view["id"], chain=chain)
    if funded["status"] != "locked":
        print(f"fixture did not reach locked: {funded['status']}", file=sys.stderr)
        return 1

    # Exactly what the HTTP layer serialises: public_view of the stored row.
    payload = swaps.public_view(store.get_swap(view["id"]))
    with open(out_path, "w") as fh:
        json.dump(payload, fh, indent=2, sort_keys=True)
    print(json.dumps({"id": payload["id"], "status": payload["status"],
                      "satoshis": payload["satoshis"],
                      "escrow_vout": payload["escrow_vout"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
