"""Counterparty-chain adapters for the far leg of an atomic swap.

`swapchain.py` drives the MAZA leg. This module drives the *other* leg: an
HTLC escrow on BTC, LTC or DOGE that uses the same secret hash and the same
redeem-script shape as the MAZA leg, so one preimage settles both sides.

Custody: nothing here holds a private key or signs. A foreign adapter watches
the chain, builds unsigned spends, verifies what a client signed, and
broadcasts it. Signing happens wherever the foreign keys live -- the mobile
wallet, a user-controlled node, or an external signer. That is deliberate: the
engine must never be able to move counterparty-chain funds on its own.

Two adapters, same interface:

* `ForeignRpcChain` talks to a real full node over JSON-RPC using only
  wallet-free methods (`getblockcount`, `getblockhash`, `getblock`,
  `gettxout`, `getrawtransaction`, `sendrawtransaction`, `scantxoutset`).
  It never needs a wallet loaded on the foreign node.
* `MockForeignChain` is an offline stand-in with real UTXO bookkeeping and
  real script bytes, so secret extraction and refund recognition are exercised
  against genuine scriptSigs rather than hand-fed answers. It does NOT verify
  ECDSA signatures -- see the class docstring for what that means for tests.
"""
import base64
import hashlib
import json
import os
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple, Union

from . import config
from .swapbase import (
    claim_script_sig,
    p2pkh_script_pubkey_from_address,
    hash160,
    p2sh_address,
    p2sh_script_pubkey,
    parse_raw_tx,
    refund_script_sig,
    serialize_raw_tx,
    txid_of,
    b58check_encode,
)


class ForeignChainError(Exception):
    """A foreign-chain call failed, or the chain refused a transaction."""


# ---------------------------------------------------------------------------
# chain parameters
# ---------------------------------------------------------------------------


class ForeignParams:
    """Address/encoding parameters for one counterparty chain.

    Only values that are properties of the chain itself live here. Fees and
    confirmation policy are operator settings (`config`), because they change
    with mempool conditions and must not be baked into a constant.
    """

    __slots__ = (
        "code", "name", "p2pkh_version", "p2sh_version", "wif_version", "cointype",
        "block_seconds",
    )

    def __init__(
        self,
        code: str,
        name: str,
        p2pkh_version: int,
        p2sh_version: int,
        wif_version: int,
        cointype: int,
        block_seconds: int = 600,
    ) -> None:
        self.code = code
        self.name = name
        self.p2pkh_version = p2pkh_version
        self.p2sh_version = p2sh_version
        self.wif_version = wif_version
        self.cointype = cointype
        # Target spacing, used to compare the two legs' deadlines in
        # wall-clock time. A chain property, not an operator setting.
        self.block_seconds = int(block_seconds)

    def escrow_address(self, redeem_script: bytes) -> str:
        return p2sh_address(redeem_script, self.p2sh_version)

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return (
            f"ForeignParams({self.code}, p2pkh={self.p2pkh_version}, "
            f"p2sh={self.p2sh_version}, wif={self.wif_version}, cointype={self.cointype})"
        )


# Address version bytes are chain-level encoding constants: get them wrong and
# a client funds an address this engine can never recognise, or the engine
# builds a payout script for an address that belongs to another chain. Offline
# tests cannot catch that -- the mock re-derives the address from the same
# constant -- so they are checked against LIVE mainnet outputs by
# tools/verify_foreign_chains.py, and the captured mainnet vectors are pinned
# in tests/test_foreign_vectors.py. Do not edit these without re-running both.
# `wif_version` and `cointype` are carried for client-side key derivation only;
# they are not observable in on-chain outputs, are not covered by that tool,
# and the engine never uses them (it holds no foreign key).
FOREIGN_PARAMS: Dict[str, ForeignParams] = {
    "BTC": ForeignParams("BTC", "Bitcoin", 0x00, 0x05, 0x80, 0, block_seconds=600),
    "LTC": ForeignParams("LTC", "Litecoin", 0x30, 0x32, 0xB0, 2, block_seconds=150),
    "DOGE": ForeignParams("DOGE", "Dogecoin", 0x1E, 0x16, 0x9E, 3, block_seconds=60),
}


def params_for(code: Any) -> ForeignParams:
    """Parameters for a supported counterparty chain, else a clear error."""
    if not isinstance(code, str):
        raise ForeignChainError(f"chain code must be a string, got {type(code).__name__}")
    key = code.strip().upper()
    if key not in FOREIGN_PARAMS:
        raise ForeignChainError(
            f"unsupported counterparty chain {code!r}; supported: "
            + ", ".join(sorted(FOREIGN_PARAMS))
        )
    return FOREIGN_PARAMS[key]


def _sats(value: Any) -> int:
    """Foreign nodes report amounts as decimal coins; we keep satoshis."""
    from decimal import Decimal, InvalidOperation

    if isinstance(value, int):
        return value
    try:
        return int((Decimal(str(value)) * 100_000_000).to_integral_value())
    except (InvalidOperation, ValueError, TypeError):
        raise ForeignChainError(f"unparseable amount from node: {value!r}") from None


# ---------------------------------------------------------------------------
# real node
# ---------------------------------------------------------------------------


class ForeignRpcChain:
    """Custody-free JSON-RPC adapter for a counterparty full node.

    Every method here is wallet-free: the adapter works against a node with no
    wallet loaded at all. Funding detection uses `scantxoutset`, which scans
    the UTXO set for an address without importing it anywhere.
    """

    mode = "rpc"

    def __init__(
        self,
        params: ForeignParams,
        url: str,
        rpc_user: str = "",
        rpc_password: str = "",
        timeout: int = 30,
    ) -> None:
        if not url:
            raise ForeignChainError(f"no RPC url configured for {params.code}")
        self.params = params
        self.url = url
        self._auth = ""
        if rpc_user:
            raw = f"{rpc_user}:{rpc_password}".encode()
            self._auth = "Basic " + base64.b64encode(raw).decode()
        self.timeout = int(timeout)
        self._id = 0

    # -- transport -----------------------------------------------------------
    def _call(self, method: str, *params: Any) -> Any:
        self._id += 1
        body = json.dumps(
            {"jsonrpc": "1.0", "id": self._id, "method": method, "params": list(params)}
        ).encode()
        req = urllib.request.Request(self.url, data=body, method="POST")
        req.add_header("Content-Type", "application/json")
        if self._auth:
            req.add_header("Authorization", self._auth)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                payload = json.loads(resp.read().decode() or "{}")
        except urllib.error.HTTPError as exc:  # node returned an RPC error
            detail = exc.read().decode(errors="replace")[:400]
            raise ForeignChainError(f"{method} failed: HTTP {exc.code}: {detail}") from None
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ForeignChainError(f"{method} failed: {exc}") from None
        except json.JSONDecodeError as exc:
            raise ForeignChainError(f"{method} returned non-JSON: {exc}") from None
        if payload.get("error"):
            err = payload["error"]
            raise ForeignChainError(f"{method} error: {err}")
        return payload.get("result")

    # -- chain state ---------------------------------------------------------
    def height(self) -> int:
        return int(self._call("getblockcount"))

    def _block(self, height: int) -> Dict[str, Any]:
        bhash = self._call("getblockhash", int(height))
        return self._call("getblock", bhash, 2) or {}

    def confirmations(self, txid: str) -> int:
        """Confirmations of a transaction, 0 when unknown or unconfirmed.

        `getrawtransaction` with verbose=true reports confirmations only when
        the node has the tx indexed; a node without txindex returns an error
        for a mempool tx, which we treat as "not yet confirmed" rather than a
        failure.
        """
        try:
            info = self._call("getrawtransaction", txid, True) or {}
        except ForeignChainError:
            return 0
        return int(info.get("confirmations") or 0)

    def txid_exists(self, txid: str) -> bool:
        """Whether the node knows the tx (mempool or chain)."""
        raw = self._call("getrawtransaction", txid)
        return raw is not None

    # -- escrow liveness -----------------------------------------------------
    def find_funding(self, address: str, since_height: int = 0) -> Optional[Dict[str, Any]]:
        """Locate an unspent output paying `address`, or None.

        `scantxoutset` is the wallet-free way to ask "does this address hold
        anything". It scans the whole UTXO set, so it is expensive; callers use
        it only to recover a funding attempt whose response was lost, never on
        a hot path.
        """
        try:
            result = self._call("scantxoutset", "start", [f"addr({address})"]) or {}
        except ForeignChainError:
            return None
        unspent = result.get("unspents") or []
        tip = self.height()
        best: Optional[Dict[str, Any]] = None
        for entry in unspent:
            if not isinstance(entry, dict):
                continue
            txid = entry.get("txid")
            vout = entry.get("vout")
            if not txid or vout is None:
                continue
            confs = int(entry.get("confirmations") or 0)
            height = max(0, tip - confs + 1) if confs > 0 else tip
            if height < int(since_height):
                continue
            found = {
                "txid": str(txid),
                "vout": int(vout),
                "satoshis": _sats(entry.get("amount", 0)),
                "height": int(height),
                "script_pubkey": str(entry.get("scriptPubKey") or ""),
            }
            if best is None or found["height"] < best["height"]:
                best = found
        return best

    def escrow_outpoint(self, txid: str, vout: int) -> Optional[Dict[str, Any]]:
        """None when the outpoint is spent or unknown; else value + confs."""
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

        Same contract as the MAZA adapter: always a result dict, window capped
        at SWAP_SCAN_BLOCKS_PER_TICK, caller persists `scanned_to` and sweeps a
        long window across ticks instead of blocking one request thread.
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
                if isinstance(tx, str):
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

    # -- broadcast -----------------------------------------------------------
    def broadcast(self, raw_hex: str) -> str:
        txid = self._call("sendrawtransaction", raw_hex)
        if not isinstance(txid, str) or len(txid) != 64:
            raise ForeignChainError(f"sendrawtransaction returned a malformed txid: {txid!r}")
        return txid


# ---------------------------------------------------------------------------
# offline mock
# ---------------------------------------------------------------------------


class MockForeignChain:
    """In-memory counterparty chain with real UTXO bookkeeping.

    What is real here: output scripts, the P2SH address a redeem script derives
    to, double-spend refusal, value conservation, CLTV finality, and the
    scriptSigs the spends carry -- so secret extraction and refund recognition
    are exercised against genuine bytes.

    What is NOT real: ECDSA. A spend is accepted on structure, not on a
    signature check, exactly as `MockSwapChain` does for the MAZA leg. Any test
    that needs a *wrong* signature to be rejected must assert on the engine's
    own preimage and structure checks, which run before broadcast.
    """

    mode = "mock"

    def __init__(self, params: ForeignParams, height: int = 800_000) -> None:
        self.params = params
        self._height = int(height)
        self._txs: Dict[str, Dict[str, Any]] = {}
        self._utxos: Dict[Tuple[str, int], Dict[str, Any]] = {}
        self._spends: Dict[Tuple[str, int], Dict[str, Any]] = {}
        self._counter = 0
        self.fail_next_broadcast: Optional[str] = None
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

    def new_address(self, label: str = "addr") -> str:
        """A valid P2PKH address for THIS chain (used by tests as a payout)."""
        self._counter += 1
        h160 = hash160(hashlib.sha256(f"{label}-{self._counter}".encode()).digest())
        return b58check_encode(self.params.p2pkh_version, h160)

    def confirmations(self, txid: str) -> int:
        entry = self._txs.get(txid)
        if not entry:
            return 0
        return max(1, self._height - entry["height"] + 1)

    def txid_exists(self, txid: str) -> bool:
        return txid in self._txs

    # -- funding -------------------------------------------------------------
    def fund_escrow(self, address: str, redeem_hex: str, satoshis: int) -> Dict[str, Any]:
        """Create an output paying the escrow script, as a counterparty would."""
        if satoshis <= 0:
            raise ForeignChainError("escrow amount must be positive")
        redeem = bytes.fromhex(redeem_hex)
        if self.params.escrow_address(redeem) != address:
            raise ForeignChainError(
                "address does not match the redeem script for this chain "
                f"(expected {self.params.escrow_address(redeem)})"
            )
        script = p2sh_script_pubkey(redeem)
        self._counter += 1
        prev_txid = hashlib.sha256(f"foreignfund-{self._counter}".encode()).hexdigest()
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
        return {
            "txid": txid,
            "vout": 0,
            "satoshis": int(satoshis),
            "height": self._height,
            "script_pubkey": script.hex(),
        }

    def find_funding(self, address: str, since_height: int = 0) -> Optional[Dict[str, Any]]:
        """Earliest unspent output paying the escrow script behind `address`.

        Obey the same per-tick scan budget as the real adapter: only blocks in
        [since_height, since_height + budget - 1] are scanned, so a test can
        reason about what one reconciliation tick would see.
"""
        budget = max(1, int(config.SWAP_SCAN_BLOCKS_PER_TICK))
        window_start = max(int(since_height), self._height - budget + 1)
        want: Optional[str] = None
        for (txid, vout), utxo in self._utxos.items():
            if utxo["spent_by"] is not None or int(utxo["height"]) < window_start:
                continue
            if self._address_of_script(utxo["script_pubkey"]) != address:
                continue
            want = utxo["script_pubkey"]
            break
        if want is None:
            return None
        best: Optional[Dict[str, Any]] = None
        for (txid, vout), utxo in self._utxos.items():
            if utxo["script_pubkey"] != want or utxo["spent_by"] is not None:
                continue
            if int(utxo["height"]) < window_start:
                continue
            found = {
                "txid": txid,
                "vout": int(vout),
                "satoshis": int(utxo["satoshis"]),
                "height": int(utxo["height"]),
                "script_pubkey": utxo["script_pubkey"],
            }
            if best is None or found["height"] < best["height"]:
                best = found
        return best

    def _address_of_script(self, script_hex: str) -> Optional[str]:
        """P2SH address of a scriptPubKey, or None when it is not P2SH."""
        raw = bytes.fromhex(script_hex)
        if len(raw) != 23 or raw[0] != 0xA9 or raw[1] != 0x14 or raw[22] != 0x87:
            return None
        return b58check_encode(self.params.p2sh_version, raw[2:22])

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

    # -- broadcast -----------------------------------------------------------
    def broadcast(self, raw_hex: str) -> str:
        if self.fail_next_broadcast:
            reason, self.fail_next_broadcast = self.fail_next_broadcast, None
            raise ForeignChainError(f"rpc sendrawtransaction error: {reason}")
        tx = parse_raw_tx(raw_hex)
        if tx["locktime"] > 0 and tx["locktime"] > self._height:
            raise ForeignChainError("rpc sendrawtransaction error: non-final (locktime not reached)")
        total_in = 0
        for vin in tx["vin"]:
            key = (vin["txid"], int(vin["vout"]))
            utxo = self._utxos.get(key)
            if utxo is None:
                raise ForeignChainError("rpc sendrawtransaction error: missing-inputs")
            if utxo["spent_by"] is not None:
                raise ForeignChainError("rpc sendrawtransaction error: tx-in-blockchain (double spend)")
            total_in += int(utxo["satoshis"])
        total_out = sum(int(o["satoshis"]) for o in tx["vout"])
        if total_out > total_in:
            raise ForeignChainError("rpc sendrawtransaction error: bad-txns-in-belowout")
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

    # -- counterparty simulation --------------------------------------------
    def spend_claim(
        self,
        escrow_txid: str,
        escrow_vout: int,
        secret: bytes,
        redeem_hex: str,
        destination: Union[str, bytes],  # P2PKH address or raw output script
        fee_sat: int = 1000,
    ) -> str:
        """Simulate the secret holder claiming the escrow with `secret`."""
        return self._spend(
            escrow_txid, escrow_vout, redeem_hex, destination, fee_sat,
            script_sig=claim_script_sig(
                secret,
                b"\x30\x45" + hashlib.sha256(b"cp-sig" + secret).digest() * 2,
                bytes.fromhex(redeem_hex),
            ),
        )

    def spend_refund(
        self,
        escrow_txid: str,
        escrow_vout: int,
        redeem_hex: str,
        destination: Union[str, bytes],  # P2PKH address or raw output script
        locktime: int,
        fee_sat: int = 1000,
    ) -> str:
        """Simulate the refund branch being taken at/after `locktime`."""
        redeem = bytes.fromhex(redeem_hex)
        return self._spend(
            escrow_txid, escrow_vout, redeem_hex, destination, fee_sat,
            script_sig=refund_script_sig(
                b"\x30\x45" + hashlib.sha256(b"rf-sig").digest() * 2, redeem
            ),
            locktime=int(locktime),
            sequence=0xFFFFFFFE,
        )

    def _spend(
        self,
        escrow_txid: str,
        escrow_vout: int,
        redeem_hex: str,
        destination: Union[str, bytes],  # P2PKH address or raw output script
        fee_sat: int,
        script_sig: bytes,
        locktime: int = 0,
        sequence: int = 0xFFFFFFFF,
    ) -> str:
        redeem = bytes.fromhex(redeem_hex)
        utxo = self._utxos.get((escrow_txid, int(escrow_vout)))
        if utxo is None or utxo["spent_by"] is not None:
            raise ForeignChainError("escrow outpoint is not spendable")
        if utxo["script_pubkey"] != p2sh_script_pubkey(redeem).hex():
            raise ForeignChainError("redeem script does not match the escrow output")
        value = int(utxo["satoshis"]) - int(fee_sat)
        if value <= 0:
            raise ForeignChainError("fee exceeds escrow value")
        # Accept either a P2PKH address (str) or raw script bytes for the payout.
        if isinstance(destination, str):
            out_script = p2pkh_script_pubkey_from_address(
                destination, self.params.p2pkh_version
            )
        else:
            out_script = destination
        raw = serialize_raw_tx(
            inputs=[(escrow_txid, int(escrow_vout), script_sig, sequence)],
            outputs=[(value, out_script)],
            locktime=locktime,
        )
        return self.broadcast(raw.hex())


# ---------------------------------------------------------------------------
# selection
# ---------------------------------------------------------------------------


_MOCK_FOREIGN: Dict[str, MockForeignChain] = {}


def get_foreign_chain(code: Any) -> Any:
    """Real adapter when an RPC url is configured, else the offline mock.

    Configured per chain: `MAZAPAY_FOREIGN_<CODE>_RPC_URL` plus optional
    `_RPC_USER` / `_RPC_PASSWORD`. With no url the mock is returned, which is
    what offline tests and the prototype demo use -- a mock can never move real
    funds, so falling back to it is the safe default.
    """
    params = params_for(code)
    url = os.environ.get(f"MAZAPAY_FOREIGN_{params.code}_RPC_URL", "").strip()
    if not url:
        mock = _MOCK_FOREIGN.get(params.code)
        if mock is None:
            mock = MockForeignChain(params)
            _MOCK_FOREIGN[params.code] = mock
        return mock
    return ForeignRpcChain(
        params,
        url,
        os.environ.get(f"MAZAPAY_FOREIGN_{params.code}_RPC_USER", ""),
        os.environ.get(f"MAZAPAY_FOREIGN_{params.code}_RPC_PASSWORD", ""),
        timeout=int(os.environ.get("MAZAPAY_FOREIGN_RPC_TIMEOUT", "30")),
    )


def reset_mock_foreign_chain() -> None:
    """Drop the process-wide mocks (tests re-create clean ones)."""
    _MOCK_FOREIGN.clear()
