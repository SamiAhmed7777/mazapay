#!/usr/bin/env python3
"""Verify the counterparty-chain parameters against REAL mainnet outputs.

`mazapay/foreignchain.py` hard-codes consensus-level encoding constants
(P2PKH / P2SH version bytes) for BTC, LTC and DOGE. A wrong version byte is
silent in every offline test -- the mock re-derives the same address from the
same constant -- and fatal on a real chain: a client would fund an address the
engine can never recognise, or the engine would build a payout script for an
address that belongs to another chain.

This tool closes that gap with evidence from live chains. For each chain it
pulls recent blocks from a public API, takes the real outputs it finds, and
checks them against the engine's own encoder/decoder:

* P2PKH output -> the explorer's address must decode to OUR P2PKH version
  byte, and `p2pkh_script_pubkey_from_address(address, version)` must
  reproduce the on-chain scriptPubKey byte-for-byte.
* P2SH output -> the address payload must equal the 20-byte hash in the
  on-chain scriptPubKey (a9 14 <20> 87), and re-encoding that payload with
  OUR P2SH version byte must round-trip. An output rendered with a *different*
  version byte still proves the payload binding, but it does NOT verify our
  constant, so it is reported and never counted -- a chain that renders both a
  legacy and a current prefix (Litecoin: 0x05 and 0x32) is normal, while our
  constant going unseen is UNVERIFIED.

It also exercises the escrow path end to end: a real HTLC redeem script is
built, `params.escrow_address()` is derived from it, and the result must
decode back to our P2SH version byte with a payload equal to
`hash160(redeem_script)` -- the same scriptPubKey shape the chain just showed
us in a live output.

Fail-closed: a chain that yields no verified P2PKH output, or no verified
P2SH output, exits non-zero as UNVERIFIED. Nothing prints OK on the strength
of a check that never ran.

    python3 tools/verify_foreign_chains.py                # all chains
    python3 tools/verify_foreign_chains.py --chains BTC   # one chain

Stdlib only, no engine state, no keys: it reads public chain data and writes
nothing. It is NOT part of the offline unit suite -- it needs the network.
"""
import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, __file__.rsplit("/tools/", 1)[0])

from mazapay.foreignchain import FOREIGN_PARAMS, params_for  # noqa: E402
from mazapay.swapbase import (  # noqa: E402
    b58check_decode,
    b58check_encode,
    build_htlc_redeem,
    hash160,
    p2pkh_script_pubkey_from_address,
    p2sh_script_pubkey,
)

UA = {"User-Agent": "mazapay-verify-foreign-chains/1.0"}
TIMEOUT = 30


class SourceError(Exception):
    """A public API could not be read."""


def fetch(url: str, as_json: bool = True) -> Any:
    req = urllib.request.Request(url, headers=UA)
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            body = resp.read().decode()
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, OSError) as exc:
        raise SourceError(f"{url}: {exc}") from None
    if not as_json:
        return body.strip()
    try:
        return json.loads(body)
    except json.JSONDecodeError as exc:
        raise SourceError(f"{url}: non-JSON body ({exc})") from None


# ---------------------------------------------------------------------------
# sources: each returns [(kind, address, script_pubkey_hex, provenance)]
#   kind is "p2pkh" or "p2sh"; provenance names the block/tx it came from.
# ---------------------------------------------------------------------------


def _mempool_style_outputs(base: str, max_blocks: int) -> List[Tuple[str, str, str, str]]:
    """Outputs from recent blocks of a mempool.space-compatible API."""
    height = int(fetch(f"{base}/blocks/tip/height", as_json=False))
    out: List[Tuple[str, str, str, str]] = []
    seen_blocks = 0
    cursor = height
    while seen_blocks < max_blocks and cursor > 0:
        try:
            blocks = fetch(f"{base}/v1/blocks/{cursor}") or []
        except SourceError:
            break
        if not blocks:
            break
        for block in blocks:
            if seen_blocks >= max_blocks:
                break
            bhash = block.get("id")
            if not bhash:
                continue
            seen_blocks += 1
            try:
                txs = fetch(f"{base}/block/{bhash}/txs") or []
            except SourceError:
                continue
            for tx in txs:
                txid = tx.get("txid")
                for vout in tx.get("vout", []):
                    kind = vout.get("scriptpubkey_type")
                    address = vout.get("scriptpubkey_address")
                    script = vout.get("scriptpubkey")
                    if kind in ("p2pkh", "p2sh") and address and script:
                        out.append((kind, address, script, f"{bhash}:{txid}"))
        cursor -= len(blocks)
    return out


def _blockchair_doge_outputs(max_blocks: int) -> List[Tuple[str, str, str, str]]:
    """Outputs from recent Dogecoin blocks via the Blockchair API.

    Uses the `outputs` endpoint (address + scriptPubKey per output) rather than
    `raw/block`: the raw-block path answers 402 on the free tier, and the
    outputs endpoint is the cheaper call anyway -- one request per block
    instead of one per transaction.
    """
    out: List[Tuple[str, str, str, str]] = []
    blocks = (fetch("https://api.blockchair.com/dogecoin/blocks?limit=%d" % max_blocks)
              or {}).get("data") or []
    for block in blocks:
        block_id = block.get("id")
        if block_id is None:
            continue
        try:
            rows = (fetch("https://api.blockchair.com/dogecoin/outputs"
                          f"?q=block_id({block_id})&limit=100") or {}).get("data") or []
        except SourceError:
            continue
        for row in rows:
            script = row.get("script_hex") or ""
            address = row.get("recipient")
            kind = {"pubkeyhash": "p2pkh", "scripthash": "p2sh"}.get(str(row.get("type")))
            if kind is None:
                if script.startswith("76a914") and script.endswith("88ac") and len(script) == 50:
                    kind = "p2pkh"
                elif script.startswith("a914") and script.endswith("87") and len(script) == 46:
                    kind = "p2sh"
            if kind and address and script:
                txid = row.get("transaction_hash") or "?"
                out.append((kind, address, script, f"block {block_id}:{txid}"))
        time.sleep(0.4)  # stay inside the free tier's rate limit
    return out


SOURCES = {
    "BTC": lambda n: _mempool_style_outputs("https://mempool.space/api", n),
    "LTC": lambda n: _mempool_style_outputs("https://litecoinspace.org/api", n),
    "DOGE": lambda n: _blockchair_doge_outputs(n),
}


# ---------------------------------------------------------------------------
# checks
# ---------------------------------------------------------------------------


class Result:
    def __init__(self, code: str) -> None:
        self.code = code
        self.p2pkh_ok = 0
        self.p2sh_ok = 0
        self.failures: List[str] = []
        self.p2sh_versions_seen: Dict[int, int] = {}
        self.samples: List[str] = []
        self.other_renders: List[str] = []

    def fail(self, message: str) -> None:
        self.failures.append(message)


def check_output(result: Result, params: Any, kind: str, address: str,
                 script_hex: str, provenance: str) -> None:
    script = bytes.fromhex(script_hex)
    try:
        version, payload = b58check_decode(address)
    except ValueError as exc:
        result.fail(f"{provenance}: address {address} does not decode ({exc})")
        return

    if kind == "p2pkh":
        if version != params.p2pkh_version:
            result.fail(
                f"{provenance}: P2PKH address {address} carries version {version}, "
                f"engine expects {params.p2pkh_version}"
            )
            return
        try:
            rebuilt = p2pkh_script_pubkey_from_address(address, params.p2pkh_version)
        except ValueError as exc:
            result.fail(f"{provenance}: {exc}")
            return
        if rebuilt != script:
            result.fail(
                f"{provenance}: scriptPubKey mismatch for {address}: "
                f"chain {script.hex()} vs engine {rebuilt.hex()}"
            )
            return
        result.p2pkh_ok += 1
        if len(result.samples) < 4:
            result.samples.append(f"p2pkh {address} <- {provenance}")
        return

    # P2SH: the payload must be the 20-byte hash inside a9 14 <20> 87.
    if len(script) != 23 or script[0] != 0xA9 or script[1] != 0x14 or script[22] != 0x87:
        result.fail(f"{provenance}: {address} is not a P2SH scriptPubKey ({script_hex})")
        return
    on_chain_hash = script[2:22]
    if payload != on_chain_hash:
        result.fail(
            f"{provenance}: address payload {payload.hex()} != on-chain hash {on_chain_hash.hex()}"
        )
        return
    # Re-encode with OUR version byte and prove it round-trips.
    ours = b58check_encode(params.p2sh_version, on_chain_hash)
    try:
        back_version, back_payload = b58check_decode(ours)
    except ValueError as exc:
        result.fail(f"{provenance}: our P2SH encoding does not decode ({exc})")
        return
    if back_version != params.p2sh_version or back_payload != on_chain_hash:
        result.fail(f"{provenance}: our P2SH round-trip failed for {ours}")
        return
    result.p2sh_versions_seen[version] = result.p2sh_versions_seen.get(version, 0) + 1
    if version != params.p2sh_version:
        # The payload binding above still holds, but this output does NOT
        # verify our constant: the chain rendered it with a different version
        # byte, so it is not counted. A chain that renders BOTH a legacy and a
        # current prefix (Litecoin: 0x05 and 0x32) is normal; what must never
        # happen is our constant going unseen, which verify_chain treats as
        # UNVERIFIED. Counting these would let a wrong constant pass.
        result.other_renders.append(
            f"{address} rendered with version {version} (engine emits {params.p2sh_version})"
        )
        return
    result.p2sh_ok += 1
    if len(result.samples) < 4:
        result.samples.append(f"p2sh {address} <- {provenance}")


def check_escrow_path(result: Result, params: Any) -> None:
    """The engine's own escrow derivation, against the live P2SH shape."""
    redeem = build_htlc_redeem(
        bytes.fromhex("6c60f404f8167a38fc70eaf8aa17ac351023bef86bcb9d1086a19afe95bd5333"),
        b"\x02" + b"\x11" * 32,
        b"\x03" + b"\x22" * 32,
        900000,
    )
    address = params.escrow_address(redeem)
    version, payload = b58check_decode(address)
    if version != params.p2sh_version:
        result.fail(f"escrow address {address} carries version {version}, expected {params.p2sh_version}")
        return
    if payload != hash160(redeem):
        result.fail("escrow address payload is not hash160(redeem script)")
        return
    if p2sh_script_pubkey(redeem) != b"\xa9\x14" + payload + b"\x87":
        result.fail("escrow scriptPubKey is not the a914<20>87 shape seen on chain")
        return
    result.samples.append(f"escrow {address} (version {version})")


def verify_chain(code: str, max_blocks: int) -> Result:
    result = Result(code)
    params = params_for(code)
    check_escrow_path(result, params)
    try:
        outputs = SOURCES[code](max_blocks)
    except SourceError as exc:
        result.fail(f"source unavailable: {exc}")
        return result
    if not outputs:
        result.fail("source returned no P2PKH/P2SH outputs")
        return result
    for kind, address, script_hex, provenance in outputs:
        check_output(result, params, kind, address, script_hex, provenance)
    return result


def main() -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
    ap.add_argument("--chains", default=",".join(sorted(FOREIGN_PARAMS)))
    ap.add_argument("--blocks", type=int, default=3,
                    help="recent blocks to sample per chain (default 3)")
    args = ap.parse_args()

    codes = [c.strip().upper() for c in args.chains.split(",") if c.strip()]
    unknown = [c for c in codes if c not in FOREIGN_PARAMS]
    if unknown:
        print(f"unknown chain(s): {', '.join(unknown)}", file=sys.stderr)
        return 2

    failed = False
    for code in codes:
        params = params_for(code)
        print(f"== {code} ({params.name}) p2pkh={params.p2pkh_version} "
              f"p2sh={params.p2sh_version} ==")
        result = verify_chain(code, args.blocks)
        for line in result.samples:
            print(f"   {line}")
        if result.p2sh_versions_seen:
            seen = ", ".join(f"0x{v:02x}:{n}" for v, n in sorted(result.p2sh_versions_seen.items()))
            print(f"   p2sh version bytes rendered by the explorer: {seen}")
        for line in result.other_renders[:3]:
            print(f"   note (not counted) {line}")
        if len(result.other_renders) > 3:
            print(f"   note: {len(result.other_renders) - 3} further output(s) rendered "
                  f"with another version byte")
        for line in result.failures:
            print(f"   FAIL {line}")
        print(f"   verified: {result.p2pkh_ok} P2PKH, {result.p2sh_ok} P2SH outputs")
        if result.failures:
            print(f"   RESULT {code}: FAILED ({len(result.failures)} problem(s))")
            failed = True
        elif result.p2pkh_ok == 0 or result.p2sh_ok == 0:
            if result.p2pkh_ok == 0:
                print(f"   RESULT {code}: UNVERIFIED (no P2PKH output rendered with "
                      f"version 0x{params.p2pkh_version:02x})")
            else:
                seen = ", ".join(f"0x{v:02x}" for v in sorted(result.p2sh_versions_seen))
                print(f"   RESULT {code}: UNVERIFIED (no P2SH output rendered with engine "
                      f"version 0x{params.p2sh_version:02x}; live outputs used {seen or 'none'})")
            failed = True
        else:
            print(f"   RESULT {code}: OK")

    if failed:
        print("VERIFY FAILED: at least one chain was not verified against live outputs")
        return 1
    print("VERIFY OK: every chain's P2PKH and P2SH version bytes were observed "
          "on live mainnet outputs")
    return 0


if __name__ == "__main__":
    sys.exit(main())
