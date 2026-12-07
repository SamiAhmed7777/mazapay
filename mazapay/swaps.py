"""MAZA atomic-swap engine.

One swap = one HTLC escrow on MAZA whose claim branch is spendable by the
counterparty with a SHA-256 preimage, and whose refund branch returns the
funds to this wallet after a CLTV block height.

Two roles:

* ``offer``  — we generate the secret and publish only its SHA-256 hash. The
  counterparty claims our escrow by revealing the preimage; we need that
  preimage to claim THEIR leg, so the claim is scanned for and the secret is
  extracted from the spending scriptSig.
* ``accept`` — the counterparty generated the secret and gave us the hash. We
  fund an escrow they can claim; our own claim on their leg happens outside
  this engine (their chain), so we only ever track our escrow here.

Safety properties this module is responsible for:

1. The secret is NEVER written to a row whose funding has not been observed.
   Until the escrow is locked on chain, the preimage stays in memory only, so
   a crash before funding can never leak a secret for an unfunded escrow.
2. A refund is only built once the chain tip has reached the CLTV height AND
   the escrow outpoint is still unspent. Both checks run on every tick, so a
   claim that landed in the same block as the expiry is never raced away by a
   refund.
3. The unsigned refund transaction is recorded BEFORE any signing or
   broadcast attempt (same intent-first discipline as outbound payments), so a
   broadcast whose response is lost is reconcilable.
4. Every status change is a compare-and-set in the store; two concurrent
   reconcilers cannot both drive a swap to refunded.
"""
import json
import secrets
import time
from decimal import Decimal, InvalidOperation
from typing import Any, Dict, List, Optional, Tuple

from . import config, store
from .swapbase import (
    P2PKH_VERSION,
    build_htlc_redeem,
    build_refund_tx,
    extract_claim_secret,
    is_refund_spend,
    p2sh_address,
    sha256,
    txid_of,
)
from .swapchain import SwapChainError, get_swap_chain

COIN = Decimal(100_000_000)

# In-memory preimages for swaps that are created but not yet funded. Keyed by
# swap id. Never persisted before funding (property 1 above).
_PENDING_SECRETS: Dict[str, bytes] = {}


class SwapError(Exception):
    """Client-correctable failure (400/409 at the API edge)."""

    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.status = status


# ---------------------------------------------------------------------------
# validation helpers
# ---------------------------------------------------------------------------


def _parse_amount(amount: Any) -> Tuple[str, int]:
    """Decimal in, (canonical string, satoshis) out. Floats are refused."""
    if isinstance(amount, float):
        raise SwapError("amount must be a decimal string, not a float")
    try:
        dec = Decimal(str(amount))
    except (InvalidOperation, ValueError):
        raise SwapError(f"amount is not a decimal: {amount!r}") from None
    if dec <= 0:
        raise SwapError("amount must be positive")
    sats = dec * COIN
    if sats != sats.to_integral_value():
        raise SwapError("amount has more precision than one satoshi")
    if sats > Decimal(21_000_000) * COIN:
        raise SwapError("amount exceeds the total supply")
    return format(dec.normalize(), "f"), int(sats)


def _validate_pubkey(hex_str: Any, label: str) -> bytes:
    try:
        raw = bytes.fromhex(str(hex_str))
    except ValueError:
        raise SwapError(f"{label} is not hex") from None
    if len(raw) == 33 and raw[:1] in (b"\x02", b"\x03"):
        return raw
    if len(raw) == 65 and raw[:1] == b"\x04":
        return raw
    raise SwapError(f"{label} must be a 33-byte compressed or 65-byte uncompressed pubkey")


def _validate_secret_hash(hex_str: Any) -> bytes:
    try:
        raw = bytes.fromhex(str(hex_str))
    except ValueError:
        raise SwapError("secret_hash is not hex") from None
    if len(raw) != 32:
        raise SwapError("secret_hash must be 32 bytes (SHA-256)")
    return raw


def _target_chain(name: Any) -> str:
    chain = str(name or "").upper()
    if chain not in config.SWAP_TARGET_CHAINS:
        raise SwapError(
            f"unsupported target chain {chain!r}; supported: {', '.join(config.SWAP_TARGET_CHAINS)}"
        )
    return chain


# ---------------------------------------------------------------------------
# creation
# ---------------------------------------------------------------------------


def create_swap(
    role: str,
    target_chain: str,
    cp_pubkey: str,
    amount: Any,
    secret_hash: Optional[str] = None,
    refund_blocks: Optional[int] = None,
    chain: Any = None,
) -> Dict[str, Any]:
    """Build the escrow (redeem script + P2SH address) and persist the swap.

    For role 'offer' a fresh 32-byte preimage is generated here and held in
    memory only; its SHA-256 hash is what the counterparty sees. For role
    'accept' the caller supplies the counterparty's hash.
    """
    if role not in ("offer", "accept"):
        raise SwapError("role must be 'offer' or 'accept'")
    chain = chain or get_swap_chain()
    target = _target_chain(target_chain)
    cp = _validate_pubkey(cp_pubkey, "cp_pubkey")
    amount_str, satoshis = _parse_amount(amount)

    if role == "offer":
        if secret_hash:
            raise SwapError("an offer generates its own secret; do not pass secret_hash")
        preimage: Optional[bytes] = secrets.token_bytes(32)
        s_hash = sha256(preimage)
    else:
        if not secret_hash:
            raise SwapError("an accept requires the counterparty's secret_hash")
        s_hash = _validate_secret_hash(secret_hash)
        preimage = None

    refund_address, refund_pubkey_hex = chain.new_refund_address()
    refund_pubkey = _validate_pubkey(refund_pubkey_hex, "refund_pubkey")
    window = int(refund_blocks or config.SWAP_REFUND_BLOCKS)
    if window < 6:
        raise SwapError("refund_blocks must be at least 6 blocks")
    locktime = int(chain.height()) + window

    redeem = build_htlc_redeem(s_hash, cp, refund_pubkey, locktime)
    address = p2sh_address(redeem)

    row = store.create_swap(
        {
            "role": role,
            "target_chain": target,
            "cp_pubkey": cp.hex(),
            "refund_address": refund_address,
            "refund_pubkey": refund_pubkey.hex(),
            "secret_hash": s_hash.hex(),
            "secret": None,  # property 1: never persisted before funding
            "amount": amount_str,
            "satoshis": satoshis,
            "redeem_hex": redeem.hex(),
            "address": address,
            "locktime": locktime,
        }
    )
    if preimage is not None:
        _PENDING_SECRETS[row["id"]] = preimage
    return public_view(row)


# ---------------------------------------------------------------------------
# funding
# ---------------------------------------------------------------------------


def fund_swap(swap_id: str, chain: Any = None) -> Dict[str, Any]:
    """Import the escrow script into the wallet, then fund it.

    Import comes first and its failure aborts the funding: an escrow the
    wallet cannot later sign a refund from is money with no way home.
    """
    chain = chain or get_swap_chain()
    row = store.get_swap(swap_id)
    if row is None:
        raise SwapError("swap not found", 404)
    if row["status"] != "awaiting_funding":
        raise SwapError(f"swap is {row['status']}, not awaiting_funding", 409)

    try:
        chain.ensure_escrow_imported(row["address"], row["redeem_hex"])
        funded = chain.fund_escrow(
            row["address"], row["redeem_hex"], int(row["satoshis"]), comment=f"swap {swap_id}"
        )
    except SwapChainError as exc:
        raise SwapError(f"funding failed: {exc}", 502) from exc

    # Persist the secret only now that the escrow exists on chain.
    preimage = _PENDING_SECRETS.pop(swap_id, None)
    fields: Dict[str, Any] = {
        "funding_txid": funded["txid"],
        "funding_height": int(funded["height"]),
        "escrow_vout": int(funded["vout"]),
        "escrow_value_sat": int(funded["satoshis"]),
        "scan_height": max(0, int(funded["height"]) - 1),
    }
    if preimage is not None:
        fields["secret"] = preimage.hex()
    won = store.swap_transition(
        swap_id, ("awaiting_funding",), "locked", fields=fields, event="funded"
    )
    if not won:
        # Another caller funded it first; ours may be a duplicate send.
        raise SwapError("swap was funded concurrently", 409)
    return public_view(store.get_swap(swap_id) or {})


# ---------------------------------------------------------------------------
# reconciliation
# ---------------------------------------------------------------------------


def reconcile_swap(swap_id: str, chain: Any = None) -> Dict[str, Any]:
    """Advance one swap by at most one step. Safe to call repeatedly."""
    chain = chain or get_swap_chain()
    row = store.get_swap(swap_id)
    if row is None:
        raise SwapError("swap not found", 404)
    status = row["status"]

    if status == "awaiting_funding":
        # Funded-but-unrecorded is impossible: fund_swap transitions in the
        # same call that broadcasts. A stale awaiting_funding row is simply
        # unfunded; nothing to reconcile.
        return public_view(row)

    if status not in ("locked", "refund_uncertain"):
        return public_view(row)

    txid = row["funding_txid"]
    vout = int(row["escrow_vout"])
    if not txid:
        return public_view(row)

    try:
        live = chain.escrow_outpoint(txid, vout)
    except SwapChainError:
        return public_view(row)  # chain unavailable: retry next tick

    if live is not None:
        # Still unspent. If the CLTV height has passed, it is refundable now.
        try:
            tip = int(chain.height())
        except SwapChainError:
            return public_view(row)
        if tip >= int(row["locktime"]):
            return _refund(row, chain)
        return public_view(row)

    # Spent — find the spending transaction and classify it.
    try:
        scan_from = int(row["scan_height"] or row["funding_height"] or 0)
        found = chain.find_spend(txid, vout, scan_from, int(chain.height()))
    except SwapChainError:
        return public_view(row)

    if not found.get("found"):
        # Cursor advance only; no status change. A spend we cannot yet see is
        # never assumed to be a refund.
        store.update_swap(
            swap_id, {"scan_height": int(found.get("scanned_to", scan_from))}, "scan_advanced"
        )
        return public_view(store.get_swap(swap_id) or {})

    secret = extract_claim_secret(
        bytes.fromhex(found.get("script_sig") or ""), bytes.fromhex(row["secret_hash"])
    )
    if secret is None:
        # Spent by something that is not a valid claim. Two recognisable
        # cases: our own refund (matched by txid OR by the refund-branch shape
        # of our redeem script — the latter covers a lost broadcast response,
        # where no txid was ever returned), and anything else, which is
        # surfaced as an audit event and left in its current state.
        spends_refund = is_refund_spend(
            bytes.fromhex(found.get("script_sig") or ""), bytes.fromhex(row["redeem_hex"])
        )
        if spends_refund or (row.get("refund_txid") and found.get("txid") == row["refund_txid"]):
            store.swap_transition(
                swap_id,
                ("locked", "refund_uncertain"),
                "refunded",
                fields={
                    "refunded_ts": time.time(),
                    "refund_txid": found.get("txid") or row.get("refund_txid"),
                    "scan_height": int(found.get("scanned_to", scan_from)),
                },
                event="refund_confirmed",
            )
        else:
            store.update_swap(
                swap_id,
                {"scan_height": int(found.get("scanned_to", scan_from))},
                "unrecognised_spend",
            )
        return public_view(store.get_swap(swap_id) or {})

    fields = {"claimed_ts": time.time(), "scan_height": int(found.get("scanned_to", scan_from))}
    if not row.get("secret"):
        fields["secret"] = secret.hex()
    store.swap_transition(
        swap_id, ("locked", "refund_uncertain"), "claimed", fields=fields, event="claimed"
    )
    return public_view(store.get_swap(swap_id) or {})


def reconcile_all(chain: Any = None) -> List[Dict[str, Any]]:
    chain = chain or get_swap_chain()
    return [reconcile_swap(row["id"], chain=chain) for row in store.swaps_needing_watch()]


# ---------------------------------------------------------------------------
# refund
# ---------------------------------------------------------------------------


def _refund(row: Dict[str, Any], chain: Any) -> Dict[str, Any]:
    """Build, record, sign and broadcast the refund spend.

    The intent (unsigned hex + prevtx context) is persisted BEFORE signing so
    a lost broadcast response can be reconciled: the engine moves to
    'refund_uncertain' and the next tick looks for the txid on chain.
    """
    swap_id = row["id"]
    value = int(row["escrow_value_sat"])
    fee = int(config.SWAP_FEE_SAT)
    if value - fee <= 0:
        raise SwapError("escrow value does not cover the refund fee", 409)

    raw = build_refund_tx(
        escrow_txid=row["funding_txid"],
        escrow_vout=int(row["escrow_vout"]),
        escrow_value_sat=value,
        redeem_script=bytes.fromhex(row["redeem_hex"]),
        refund_address=row["refund_address"],
        fee_sat=fee,
        locktime=int(row["locktime"]),
    )
    intent = {
        "raw_hex": raw.hex(),
        "prevtxs": [
            {
                "txid": row["funding_txid"],
                "vout": int(row["escrow_vout"]),
                "scriptPubKey": None,
                "redeemScript": row["redeem_hex"],
                "address": row["address"],
                "amount": f"{value / 100_000_000:.8f}",
            }
        ],
        "created_ts": time.time(),
    }
    store.swap_transition(
        swap_id,
        ("locked",),
        "refund_uncertain",
        fields={"refund_intent_json": json.dumps(intent, sort_keys=True)},
        event="refund_intent_recorded",
    )

    try:
        signed = chain.sign_raw(raw.hex(), intent["prevtxs"])
    except SwapChainError as exc:
        store.update_swap(swap_id, {}, "refund_sign_failed")
        raise SwapError(f"refund signing failed: {exc}", 502) from exc
    if not signed.get("complete"):
        raise SwapError(
            f"wallet could not complete the refund signature: {signed.get('errors')}", 502
        )

    # The signed tx's id is known BEFORE the broadcast, so a lost response
    # still leaves an exact txid to reconcile against.
    expected_txid = txid_of(bytes.fromhex(signed["hex"]))
    store.update_swap(swap_id, {"refund_txid": expected_txid}, "refund_signed")

    try:
        refund_txid = chain.broadcast(signed["hex"])
    except SwapChainError as exc:
        # Broadcast may or may not have landed; 'refund_uncertain' is exactly
        # the state that survives that ambiguity.
        store.update_swap(swap_id, {}, "refund_broadcast_failed")
        raise SwapError(f"refund broadcast failed: {exc}", 502) from exc

    store.swap_transition(
        swap_id,
        ("refund_uncertain",),
        "refunded",
        fields={"refund_txid": refund_txid, "refunded_ts": time.time()},
        event="refunded",
    )
    return public_view(store.get_swap(swap_id) or {})


# ---------------------------------------------------------------------------
# views
# ---------------------------------------------------------------------------


def public_view(row: Dict[str, Any]) -> Dict[str, Any]:
    """API shape. The preimage is exposed ONLY after the escrow is funded and
    only to the authenticated operator — it is the key to the counterparty's
    leg, so it must never appear on an unauthenticated surface."""
    if not row:
        return {}
    view = {
        "id": row["id"],
        "role": row["role"],
        "target_chain": row["target_chain"],
        "status": row["status"],
        "amount": row["amount"],
        "satoshis": int(row["satoshis"]),
        "address": row["address"],
        "locktime": int(row["locktime"]),
        "secret_hash": row["secret_hash"],
        "redeem_script": row["redeem_hex"],
        "cp_pubkey": row["cp_pubkey"],
        "refund_address": row["refund_address"],
        "funding_txid": row.get("funding_txid"),
        "escrow_vout": row.get("escrow_vout"),
        "refund_txid": row.get("refund_txid"),
        "created_ts": row.get("created_ts"),
        "claimed_ts": row.get("claimed_ts"),
        "refunded_ts": row.get("refunded_ts"),
    }
    if row.get("secret") and row["status"] in ("locked", "claimed", "refund_uncertain"):
        view["secret"] = row["secret"]
    return view


def get_swap(swap_id: str) -> Dict[str, Any]:
    row = store.get_swap(swap_id)
    if row is None:
        raise SwapError("swap not found", 404)
    return public_view(row)


def list_swaps(status: Optional[str] = None) -> List[Dict[str, Any]]:
    return [public_view(r) for r in store.list_swaps(status)]
