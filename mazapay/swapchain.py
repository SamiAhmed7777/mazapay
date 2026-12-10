"""Chain adapter for the atomic-swap engine.

The swap engine needs RPC surface the payment bridge never used: block
heights, escrow outpoint liveness, a spend scanner (the counterparty's claim
reveals the HTLC secret in its scriptSig), raw-transaction signing and
broadcast. That surface lives here so `mazad.py` — the graded payment-bridge
adapter — is never touched by swap work.

Two implementations share one interface:

* RpcSwapChain  — real maza wallet daemon (MazaCoin/maza v0.16.3, a Bitcoin
  Core fork). Spend detection is a bounded getblock scan from the funding
  height: Core has no "which tx spent this outpoint" RPC, so the engine
  sweeps blocks itself and keeps a cursor in the swap row.
* MockSwapChain — in-memory escrow model for the offline test suite. It holds
  real UTXO bookkeeping and real script bytes (built with swapbase), refuses
  non-final and double spends, and can simulate the counterparty claiming —
  so the engine's secret extraction is exercised against genuine scriptSigs,
  never against a hand-fed answer.

Money is satoshis (int) everywhere below the Decimal boundary.
"""
import hashlib
import json
import struct
from typing import Any, Dict, List, Optional, Tuple

from . import config
from .mazad import ChainError
from .swapbase import (
    build_htlc_redeem,
    claim_script_sig,
    encode_push,
    hash160,
    p2sh_script_pubkey,
    parse_raw_tx,
    serialize_raw_tx,
    txid_of,
)

COIN = 100_000_000


class SwapChainError(Exception):
    """Swap-layer chain failure (wraps ChainError / malformed RPC data)."""


# ---------------------------------------------------------------------------
# interface helpers
# ---------------------------------------------------------------------------


def _sats(value: Any) -> int:
    """RPC amounts arrive as BTC-denominated floats; convert to satoshis
    through the string form so 0.1 never becomes 9999999.999999999."""
    from decimal import Decimal, ROUND_HALF_UP

    try:
        dec = Decimal(str(value))
    except Exception as exc:  # noqa: BLE001 - any parse failure is a chain error
        raise SwapChainError(f"unparseable amount from chain: {value!r}") from exc
    return int((dec * COIN).quantize(Decimal(1), rounding=ROUND_HALF_UP))


# ---------------------------------------------------------------------------
# real daemon
# ---------------------------------------------------------------------------


class RpcSwapChain:
    """Swap surface over a live maza wallet RPC (MazadRPC instance)."""

    mode = "rpc"

    def __init__(self, rpc: Any) -> None:
        self._rpc = rpc

    def _call(self, method: str, *params: Any) -> Any:
        try:
            return self._rpc.rpc(method, *params)
        except ChainError as exc:
            raise SwapChainError(str(exc)) from exc

    # -- chain state ---------------------------------------------------------
    def height(self) -> int:
        return int(self._call("getblockcount"))

    def _block(self, height: int) -> Dict[str, Any]:
        bhash = self._call("getblockhash", int(height))
        block = self._call("getblock", bhash, 2)
        if not isinstance(block, dict) or "tx" not in block:
            raise SwapChainError(f"getblock returned no tx list at height {height}")
        return block

    # -- wallet --------------------------------------------------------------
    def new_refund_address(self) -> Tuple[str, str]:
        """A wallet-owned P2PKH address AND its public key.

        The refund branch must be signable by this wallet, so the address is
        minted by the daemon and the pubkey is read back from it — never
        supplied by a caller.
        """
        address = self._call("getnewaddress", "swap-refund")
        info = self._call("getaddressinfo", address)
        pubkey = (info or {}).get("pubkey")
        if not pubkey:
            raise SwapChainError("wallet did not return a pubkey for the refund address")
        if not (info or {}).get("ismine", False):
            raise SwapChainError("refund address is not owned by this wallet")
        return address, str(pubkey)

    def ensure_escrow_imported(self, address: str, redeem_hex: str) -> None:
        """Teach the wallet the P2SH redeem script.

        On a 0.16-based daemon the refund spend cannot be signed unless the
        redeem script is in the keystore (0.16's Solver reads it from there;
        the per-input `redeemScript` prevtx field only arrived in 0.17). A
        failure here is surfaced, never swallowed: the swap must not be
        funded if we could not later reclaim it.
        """
        descriptor = {
            "scriptPubKey": {"address": address},
            "redeemScript": redeem_hex,
            "timestamp": "now",
            "watchonly": True,
        }
        result = self._call("importmulti", [descriptor], {"rescan": False})
        # importmulti returns [{"success": bool, ...}]
        if isinstance(result, list):
            bad = [r for r in result if not (isinstance(r, dict) and r.get("success"))]
            if bad:
                raise SwapChainError(f"importmulti rejected the escrow script: {bad[0]}")
        elif result not in (None, True):
            raise SwapChainError(f"unexpected importmulti result: {result!r}")

    def fund_escrow(
        self, address: str, redeem_hex: str, satoshis: int, comment: str = ""
    ) -> Dict[str, Any]:
        """Send `satoshis` to the escrow P2SH address and locate the outpoint."""
        if satoshis <= 0:
            raise SwapChainError("escrow amount must be positive")
        amount = f"{satoshis / COIN:.8f}"
        txid = self._call("sendtoaddress", address, float(amount), comment)
        if not isinstance(txid, str) or len(txid) != 64:
            raise SwapChainError(f"sendtoaddress returned a malformed txid: {txid!r}")
        raw = self._call("getrawtransaction", txid, False)
        parsed = parse_raw_tx(raw if isinstance(raw, str) else "")
        want = p2sh_script_pubkey(bytes.fromhex(redeem_hex)).hex()
        for n, out in enumerate(parsed["vout"]):
            if out["script_pubkey"] == want:
                if int(out["satoshis"]) != int(satoshis):
                    raise SwapChainError(
                        f"escrow output value {out['satoshis']} != funded {satoshis}"
                    )
                return {
                    "txid": txid,
                    "vout": n,
                    "satoshis": int(out["satoshis"]),
                    "height": self._tx_height(txid),
                }
        raise SwapChainError("funding transaction has no output paying the escrow script")

    def _tx_height(self, txid: str) -> int:
        """Height of a wallet transaction (confirmed), else current tip."""
        try:
            info = self._call("gettransaction", txid) or {}
        except SwapChainError:
            return self.height()
        bhash = info.get("blockhash")
        if not bhash:
            return self.height()  # mempool: scan from the tip downward later
        header = self._call("getblockheader", bhash) or {}
        return int(header.get("height", self.height()))

    def find_funding(self, address: str, since_height: int = 0) -> Optional[Dict[str, Any]]:
        """Locate an output paying `address`, or None.

        Used to recover a funding attempt whose response was lost. The escrow
        script is imported watch-only before the send, so the wallet can see
        the output. Only unspent outputs are visible to listunspent; an escrow
        that has already been claimed or refunded is instead handled by the
        spend scanner.
        """
        unspent = self._call("listunspent", 0, 9999999, [address]) or []
        if not isinstance(unspent, list) or not unspent:
            return None
        tip = self.height()
        best: Optional[Dict[str, Any]] = None
        for entry in unspent:
            if not isinstance(entry, dict):
                continue
            txid = entry.get("txid")
            vout = entry.get("vout")
            if not txid or vout is None:
                continue
            confs = int(entry.get("confirmations", 0))
            height = max(0, tip - confs + 1) if confs > 0 else tip
            if height < int(since_height):
                continue
            found = {
                "txid": str(txid),
                "vout": int(vout),
                "satoshis": _sats(entry.get("amount", 0)),
                "height": height,
            }
            if best is None or found["height"] < best["height"]:
                best = found
        return best

    # -- escrow liveness -----------------------------------------------------
    def escrow_outpoint(self, txid: str, vout: int) -> Optional[Dict[str, Any]]:
        """None when the outpoint is spent (or unknown); else value + confs."""
        out = self._call("gettxout", txid, int(vout), True)
        if not out:
            return None
        return {
            "satoshis": _sats(out.get("value", 0)),
            "confirmations": int(out.get("confirmations", 0)),
            "script_pubkey": ((out.get("scriptPubKey") or {}).get("hex") or ""),
        }

    def find_spend(
        self, txid: str, vout: int, from_height: int, to_height: int
    ) -> Dict[str, Any]:
        """Locate the transaction spending (txid, vout) in [from, to].

        Core has no "which tx spent this outpoint" RPC, so the engine sweeps
        blocks itself. The window is capped at SWAP_SCAN_BLOCKS_PER_TICK per
        call and the caller persists `scanned_to`, so a long window is swept
        across ticks instead of blocking one request thread.

        Always returns a result dict: {"found": bool, "scanned_to": int, ...}.
        """
        start = max(0, int(from_height))
        end = min(int(to_height), self.height())
        budget = max(1, int(config.SWAP_SCAN_BLOCKS_PER_TICK))
        if end - start + 1 > budget:
            end = start + budget - 1
        tip = self.height()
        result: Dict[str, Any] = {"found": False, "scanned_to": max(start, end)}
        if end < start:
            return result
        for height in range(start, end + 1):
            block = self._block(height)
            for tx in block.get("tx", []):
                if isinstance(tx, str):  # verbosity-1 fallback: no input detail
                    continue
                for vin in tx.get("vin", []):
                    if vin.get("txid") == txid and int(vin.get("vout", -1)) == int(vout):
                        return {
                            "found": True,
                            "txid": tx.get("txid"),
                            "script_sig": (vin.get("scriptSig") or {}).get("hex") or "",
                            "height": int(height),
                            "confirmations": max(1, tip - int(height) + 1),
                            "scanned_to": int(height),
                        }
        return result

    # -- signing / broadcast -------------------------------------------------
    def sign_raw(self, raw_hex: str, prevtxs: List[Dict[str, Any]]) -> Dict[str, Any]:
        result = self._call("signrawtransactionwithwallet", raw_hex, prevtxs) or {}
        signed = result.get("hex") or ""
        complete = bool(result.get("complete"))
        if complete and not signed:
            raise SwapChainError("wallet reported a complete signature with no hex")
        return {
            "hex": signed,
            "complete": complete,
            "errors": result.get("errors") or [],
        }

    def broadcast(self, raw_hex: str) -> str:
        txid = self._call("sendrawtransaction", raw_hex)
        if not isinstance(txid, str) or len(txid) != 64:
            raise SwapChainError(f"sendrawtransaction returned a malformed txid: {txid!r}")
        return txid

    def confirmations(self, txid: str) -> int:
        try:
            info = self._call("gettransaction", txid) or {}
        except SwapChainError:
            return 0
        return int(info.get("confirmations", 0))


# ---------------------------------------------------------------------------
# offline mock
# ---------------------------------------------------------------------------


class MockSwapChain:
    """In-memory escrow chain with real script bytes and real spend rules.

    State: `_txs` (txid -> parsed tx + height), `_utxos` ((txid, vout) -> dict)
    with a `spent_by` marker, and a monotonic `_height`. Rules enforced on
    broadcast: inputs must exist and be unspent, outputs must not exceed
    inputs, and a transaction with nLockTime in the future is non-final
    (exactly the CLTV guard the refund path depends on).
    """

    mode = "mock"

    def __init__(self, height: int = 800_000) -> None:
        self._height = int(height)
        self._txs: Dict[str, Dict[str, Any]] = {}
        self._utxos: Dict[Tuple[str, int], Dict[str, Any]] = {}
        self._spends: Dict[Tuple[str, int], Dict[str, Any]] = {}
        self._counter = 0
        self.fail_next_broadcast: Optional[str] = None
        self.fail_next_sign: Optional[str] = None
        self.imported: Dict[str, str] = {}
        self.broadcasts: List[str] = []

    # -- test controls -------------------------------------------------------
    def mine(self, blocks: int = 1) -> int:
        self._height += max(0, int(blocks))
        return self._height

    @property
    def height_value(self) -> int:
        return self._height

    # -- chain state ---------------------------------------------------------
    def height(self) -> int:
        return self._height

    def new_refund_address(self) -> Tuple[str, str]:
        self._counter += 1
        # Deterministic, wallet-owned stand-in: a real base58 MAZA P2PKH
        # address is NOT required here, but the refund path later base58-
        # decodes it, so it must be a valid version-50 address.
        from .swapbase import b58check_encode, P2PKH_VERSION

        pub = b"\x02" + hashlib.sha256(f"refund-{self._counter}".encode()).digest()
        addr = b58check_encode(P2PKH_VERSION, hash160(pub))
        return addr, pub.hex()

    def ensure_escrow_imported(self, address: str, redeem_hex: str) -> None:
        self.imported[address] = redeem_hex

    def fund_escrow(
        self, address: str, redeem_hex: str, satoshis: int, comment: str = ""
    ) -> Dict[str, Any]:
        if satoshis <= 0:
            raise SwapChainError("escrow amount must be positive")
        if address not in self.imported:
            raise SwapChainError("escrow address was never imported (refund would be unsignable)")
        redeem = bytes.fromhex(redeem_hex)
        script = p2sh_script_pubkey(redeem)
        prev_txid = hashlib.sha256(f"mockfund-{self._counter}".encode()).hexdigest()
        self._counter += 1
        raw = serialize_raw_tx(
            inputs=[(prev_txid, 0, b"\x51", 0xFFFFFFFF)],
            outputs=[(int(satoshis), script)],
            locktime=0,
        )
        txid = txid_of(raw)
        self._txs[txid] = {"raw": raw.hex(), "height": self._height}
        self._utxos[(txid, 0)] = {
            "satoshis": int(satoshis),
            "script_pubkey": script.hex(),
            "height": self._height,
            "spent_by": None,
        }
        return {"txid": txid, "vout": 0, "satoshis": int(satoshis), "height": self._height}

    def find_funding(self, address: str, since_height: int = 0) -> Optional[Dict[str, Any]]:
        """Mock equivalent: earliest output paying the imported escrow script."""
        redeem_hex = self.imported.get(address)
        if not redeem_hex:
            return None
        want = p2sh_script_pubkey(bytes.fromhex(redeem_hex)).hex()
        best: Optional[Dict[str, Any]] = None
        for (txid, vout), utxo in self._utxos.items():
            if utxo["script_pubkey"] != want or int(utxo["height"]) < int(since_height):
                continue
            found = {
                "txid": txid,
                "vout": int(vout),
                "satoshis": int(utxo["satoshis"]),
                "height": int(utxo["height"]),
            }
            if best is None or found["height"] < best["height"]:
                best = found
        return best

    # -- escrow liveness -----------------------------------------------------
    def escrow_outpoint(self, txid: str, vout: int) -> Optional[Dict[str, Any]]:
        utxo = self._utxos.get((txid, int(vout)))
        if utxo is None or utxo["spent_by"] is not None:
            return None
        return {
            "satoshis": utxo["satoshis"],
            "confirmations": max(1, self._height - utxo["height"] + 1),
            "script_pubkey": utxo["script_pubkey"],
        }

    def find_spend(
        self, txid: str, vout: int, from_height: int, to_height: int
    ) -> Dict[str, Any]:
        """Mock equivalent of the block sweep: an exact lookup in the spend
        index, reported only when the spend's height falls inside the window
        the caller asked about (so cursor logic behaves like the real chain)."""
        start, end = int(from_height), int(to_height)
        budget = max(1, int(config.SWAP_SCAN_BLOCKS_PER_TICK))
        if end - start + 1 > budget:
            end = start + budget - 1
        spend = self._spends.get((txid, int(vout)))
        if spend is None or not (start <= spend["height"] <= end):
            return {"found": False, "scanned_to": max(start, end)}
        return {
            "found": True,
            "txid": spend["txid"],
            "script_sig": spend["script_sig"],
            "height": spend["height"],
            "confirmations": max(1, self._height - spend["height"] + 1),
            "scanned_to": spend["height"],
        }

    # -- signing / broadcast -------------------------------------------------
    def sign_raw(self, raw_hex: str, prevtxs: List[Dict[str, Any]]) -> Dict[str, Any]:
        if self.fail_next_sign:
            reason, self.fail_next_sign = self.fail_next_sign, None
            raise SwapChainError(f"rpc signrawtransactionwithwallet error: {reason}")
        tx = parse_raw_tx(raw_hex)
        if len(tx["vin"]) != 1:
            return {"hex": "", "complete": False, "errors": [{"error": "expected one input"}]}
        vin = tx["vin"][0]
        prev = next(
            (
                p
                for p in prevtxs
                if p.get("txid") == vin["txid"] and int(p.get("vout", -1)) == int(vin["vout"])
            ),
            None,
        )
        if prev is None or not prev.get("redeemScript"):
            return {"hex": "", "complete": False, "errors": [{"error": "no redeemScript supplied"}]}
        redeem = bytes.fromhex(prev["redeemScript"])
        if self.imported.get(prev.get("address", ""), prev["redeemScript"]) != prev["redeemScript"]:
            return {"hex": "", "complete": False, "errors": [{"error": "redeemScript not in keystore"}]}
        utxo = self._utxos.get((vin["txid"], int(vin["vout"])))
        if utxo is None or utxo["spent_by"] is not None:
            return {"hex": "", "complete": False, "errors": [{"error": "prevout unavailable"}]}
        if utxo["script_pubkey"] != p2sh_script_pubkey(redeem).hex():
            return {"hex": "", "complete": False, "errors": [{"error": "prevout script mismatch"}]}
        # Deterministic stand-in signature: the mock cannot do ECDSA, but it
        # refuses to sign anything structurally impossible.
        sig = b"\x30\x45" + hashlib.sha256(b"mock-sig" + raw_hex.encode()).digest() * 2
        from .swapbase import refund_script_sig

        signed = serialize_raw_tx(
            inputs=[(vin["txid"], int(vin["vout"]), refund_script_sig(sig[:71], redeem), vin["sequence"])],
            outputs=[(int(o["satoshis"]), bytes.fromhex(o["script_pubkey"])) for o in tx["vout"]],
            locktime=tx["locktime"],
            version=tx["version"],
        )
        return {"hex": signed.hex(), "complete": True, "errors": []}

    def broadcast(self, raw_hex: str) -> str:
        if self.fail_next_broadcast:
            reason, self.fail_next_broadcast = self.fail_next_broadcast, None
            raise SwapChainError(f"rpc sendrawtransaction error: {reason}")
        tx = parse_raw_tx(raw_hex)
        if tx["locktime"] > 0 and tx["locktime"] > self._height:
            raise SwapChainError("rpc sendrawtransaction error: non-final (locktime not reached)")
        total_in = 0
        for vin in tx["vin"]:
            key = (vin["txid"], int(vin["vout"]))
            utxo = self._utxos.get(key)
            if utxo is None:
                raise SwapChainError("rpc sendrawtransaction error: missing-inputs")
            if utxo["spent_by"] is not None:
                raise SwapChainError("rpc sendrawtransaction error: tx-in-blockchain (double spend)")
            total_in += int(utxo["satoshis"])
        total_out = sum(int(o["satoshis"]) for o in tx["vout"])
        if total_out > total_in:
            raise SwapChainError("rpc sendrawtransaction error: bad-txns-in-belowout")
        txid = txid_of(bytes.fromhex(raw_hex))
        for vin in tx["vin"]:
            key = (vin["txid"], int(vin["vout"]))
            self._utxos[key]["spent_by"] = txid
            self._spends[key] = {
                "txid": txid,
                "script_sig": vin["script_sig"],
                "height": self._height,
            }
        for n, out in enumerate(tx["vout"]):
            self._utxos[(txid, n)] = {
                "satoshis": int(out["satoshis"]),
                "script_pubkey": out["script_pubkey"],
                "height": self._height,
                "spent_by": None,
            }
        self._txs[txid] = {"raw": raw_hex, "height": self._height}
        self.broadcasts.append(txid)
        return txid

    def confirmations(self, txid: str) -> int:
        entry = self._txs.get(txid)
        if not entry:
            return 0
        return max(1, self._height - entry["height"] + 1)

    # -- counterparty simulation --------------------------------------------
    def claim_escrow(
        self,
        escrow_txid: str,
        escrow_vout: int,
        secret: bytes,
        redeem_hex: str,
        destination: bytes,
        fee_sat: int = 1000,
    ) -> str:
        """Simulate the counterparty claiming the escrow: a real claim-branch
        scriptSig carrying `secret`, broadcast under the same rules as any
        other spend."""
        redeem = bytes.fromhex(redeem_hex)
        if len(secret) != 32:
            raise SwapChainError("claim secret must be 32 bytes")
        utxo = self._utxos.get((escrow_txid, int(escrow_vout)))
        if utxo is None or utxo["spent_by"] is not None:
            raise SwapChainError("escrow outpoint is not spendable")
        if utxo["script_pubkey"] != p2sh_script_pubkey(redeem).hex():
            raise SwapChainError("redeem script does not match the escrow output")
        value = int(utxo["satoshis"]) - int(fee_sat)
        if value <= 0:
            raise SwapChainError("claim fee exceeds escrow value")
        sig = b"\x30\x45" + hashlib.sha256(b"cp-sig" + secret).digest() * 2
        raw = serialize_raw_tx(
            inputs=[(escrow_txid, int(escrow_vout), claim_script_sig(secret, sig[:71], redeem), 0xFFFFFFFF)],
            outputs=[(value, destination)],
            locktime=0,
        )
        return self.broadcast(raw.hex())


# ---------------------------------------------------------------------------
# selection
# ---------------------------------------------------------------------------


def get_swap_chain() -> Any:
    """Real adapter in rpc mode, mock adapter in prototype/demo mode."""
    from .mazad import get_chain, is_mock

    chain, _mode = get_chain()
    if is_mock(chain):
        global _MOCK_SWAP
        if _MOCK_SWAP is None:
            _MOCK_SWAP = MockSwapChain()
        return _MOCK_SWAP
    return RpcSwapChain(chain)


_MOCK_SWAP: Optional[MockSwapChain] = None


def reset_mock_swap_chain() -> None:
    """Drop the process-wide mock (tests re-create a clean one)."""
    global _MOCK_SWAP
    _MOCK_SWAP = None
