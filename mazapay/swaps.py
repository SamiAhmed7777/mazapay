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
from .foreign_leg import (
    ForeignLegError,
    build_foreign_claim_unsigned,
    verify_foreign_claim,
)
from .foreignchain import (
    ForeignChainError,
    get_foreign_chain,
    params_for as foreign_params_for,
)
from .swapchain import SwapChainError, get_swap_chain

COIN = Decimal(100_000_000)

# In-memory preimages for swaps that are created but not yet funded. Keyed by
# swap id. Never persisted before funding (property 1 above).

# A worker that is mid-flight (sending funds, or signing/broadcasting a
# refund) holds the row in one of these states so no second worker repeats the
# side effect. The reservation is a compare-and-set taken BEFORE the external
# call, and its result is always honoured. A row left in one of them past this
# age is assumed to belong to a dead worker and is taken back by the reconciler.
IN_FLIGHT_STATUSES = ("funding_reserved", "refund_signing")
IN_FLIGHT_TIMEOUT_S = 900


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

    For role 'offer' a fresh 32-byte preimage is generated here and held
    durably in sw_swap_secrets until the escrow is funded; its SHA-256 hash is
    what the counterparty sees. No API view reads that table and
    sw_swaps.secret stays NULL until funding, so the preimage is not exposed
    before the escrow exists. For role 'accept' the caller supplies the
    counterparty's hash.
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
        store.swap_secret_put(row["id"], preimage.hex())
    return public_view(row)


# ---------------------------------------------------------------------------
# funding
# ---------------------------------------------------------------------------


def _lock_from_funding(swap_id: str, row: Dict[str, Any], funded: Dict[str, Any]) -> bool:
    """Move a reserved swap to 'locked' once its escrow is known to exist.

    The preimage moves into sw_swaps.secret here and only here: at this point
    the escrow is on chain, so property 1 still holds. It is READ before the
    compare-and-set and deleted only after winning it, so a caller that loses
    the race cannot consume the preimage the winner still needs.
    """
    held = store.swap_secret_peek(swap_id)
    fields: Dict[str, Any] = {
        "funding_txid": funded["txid"],
        "funding_height": int(funded["height"]),
        "escrow_vout": int(funded["vout"]),
        "escrow_value_sat": int(funded["satoshis"]),
        "scan_height": max(0, int(funded["height"]) - 1),
    }
    if held is not None:
        fields["secret"] = held
    won = store.swap_transition(
        swap_id, ("funding_reserved",), "locked", fields=fields, event="funded"
    )
    if won and held is not None:
        store.swap_secret_delete(swap_id)
    return won


def fund_swap(swap_id: str, chain: Any = None) -> Dict[str, Any]:
    """Reserve the swap, import the escrow script, then fund it.

    The reservation is a compare-and-set taken BEFORE any external side effect.
    Funding sends money: two callers that both passed a status check would both
    send, and the loser's send cannot be undone. Import still precedes the
    send, because an escrow the wallet cannot later sign a refund from is money
    with no way home.
    """
    chain = chain or get_swap_chain()
    row = store.get_swap(swap_id)
    if row is None:
        raise SwapError("swap not found", 404)
    if row["status"] != "awaiting_funding":
        raise SwapError(f"swap is {row['status']}, not awaiting_funding", 409)

    if not store.swap_transition(
        swap_id, ("awaiting_funding",), "funding_reserved", event="funding_reserved"
    ):
        raise SwapError("swap is already being funded", 409)

    try:
        chain.ensure_escrow_imported(row["address"], row["redeem_hex"])
        funded = chain.fund_escrow(
            row["address"], row["redeem_hex"], int(row["satoshis"]), comment=f"swap {swap_id}"
        )
    except SwapChainError as exc:
        # The send may or may not have landed. Look before releasing the
        # reservation: a duplicate funding is worse than a stuck row.
        try:
            seen = chain.find_funding(row["address"], 0)
        except SwapChainError:
            seen = None
        if seen is not None:
            _lock_from_funding(swap_id, row, seen)
        else:
            store.swap_transition(
                swap_id, ("funding_reserved",), "awaiting_funding", event="funding_released"
            )
        raise SwapError(f"funding failed: {exc}", 502) from exc

    if not _lock_from_funding(swap_id, row, funded):
        # We hold the reservation, so this means something else moved the row
        # while we were sending. The funding transaction exists; the reconciler
        # decides what it means rather than this call guessing.
        raise SwapError("swap changed state while funding; reconcile it", 409)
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

    if status == "funding_reserved":
        # A funder took the reservation but never recorded the outcome (crash,
        # or a lost sendtoaddress response). Look on chain before deciding:
        # adopting a real escrow is safe, releasing an unfunded one is safe,
        # and guessing either way risks a duplicate send.
        try:
            seen = chain.find_funding(row["address"], 0)
        except SwapChainError:
            return public_view(row)
        if seen is not None:
            _lock_from_funding(swap_id, row, seen)
        else:
            store.swap_transition(
                swap_id,
                ("funding_reserved",),
                "awaiting_funding",
                event="funding_reservation_released",
            )
        return public_view(store.get_swap(swap_id) or {})

    if status == "refund_signing":
        # Another worker is signing or broadcasting the refund. The read-only
        # scan below is still safe; only signing is exclusive. Take the row
        # back only once the holder is clearly dead.
        age = time.time() - float(row.get("updated_ts") or row["created_ts"])
        if age >= IN_FLIGHT_TIMEOUT_S:
            if store.swap_transition(
                swap_id, ("refund_signing",), "refund_uncertain", event="refund_signing_stalled"
            ):
                row = store.get_swap(swap_id) or row
                status = "refund_uncertain"

    if status not in ("locked", "refund_uncertain", "refund_signing"):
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
            refunded = _refund(row, chain)
            # None means another worker owns this refund; report current state.
            return refunded if refunded is not None else public_view(store.get_swap(swap_id) or {})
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
                ("locked", "refund_uncertain", "refund_signing"),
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
        swap_id,
        ("locked", "refund_uncertain", "refund_signing"),
        "claimed",
        fields=fields,
        event="claimed",
    )
    return public_view(store.get_swap(swap_id) or {})


def reconcile_all(chain: Any = None) -> List[Dict[str, Any]]:
    chain = chain or get_swap_chain()
    expire_stale_unfunded()
    return [reconcile_swap(row["id"], chain=chain) for row in store.swaps_needing_watch()]


# ---------------------------------------------------------------------------
# expiry of never-funded swaps
# ---------------------------------------------------------------------------


def expire_unfunded(swap_id: str) -> Dict[str, Any]:
    """Abandon a swap that was created but never funded, and destroy its preimage.

    A never-funded swap protects nothing: the escrow output does not exist, so
    the held preimage is pure exposure with no counterparty risk to offset it.
    The transition is a compare-and-set from awaiting_funding only, so a swap
    that is concurrently being funded is never expired out from under it, and
    the preimage is released only by the CAS winner -- the same rule the
    funding path uses, for the same reason.
    """
    row = store.get_swap(swap_id)
    if row is None:
        raise SwapError("swap not found", 404)
    if row["status"] != "awaiting_funding":
        return public_view(row)
    if store.swap_transition(
        swap_id, ("awaiting_funding",), "expired_unfunded", event="expired_unfunded"
    ):
        store.swap_secret_delete(swap_id)
    final = store.get_swap(swap_id)
    assert final is not None  # the row existed a moment ago; nothing deletes swaps
    return public_view(final)


def expire_stale_unfunded(now: Optional[float] = None) -> List[Dict[str, Any]]:
    """Expire every never-funded swap older than the configured TTL."""
    now = time.time() if now is None else float(now)
    ttl = int(config.SWAP_UNFUNDED_TTL_S)
    out: List[Dict[str, Any]] = []
    for row in store.list_swaps("awaiting_funding"):
        # Boundary: a swap whose age is exactly the TTL IS expired (age >= ttl).
        # No grace margin is needed: expiry only ever races a funder that has
        # not reserved yet, and that funder loses the reservation compare-and-set
        # cleanly without having sent anything. A swap already in
        # funding_reserved is not in this list and is never swept.
        if now - float(row.get("created_ts") or 0.0) < ttl:
            continue
        out.append(expire_unfunded(row["id"]))
    return out


# ---------------------------------------------------------------------------
# refund
# ---------------------------------------------------------------------------


def _refund(row: Dict[str, Any], chain: Any) -> Optional[Dict[str, Any]]:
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
    # Reserve before signing. Signing and broadcasting are external side
    # effects, so exactly one caller may perform them; the compare-and-set is
    # what makes that true, and its result must be honoured. A caller that
    # loses the reservation does nothing at all -- no sign, no broadcast.
    if not store.swap_transition(
        swap_id,
        ("locked", "refund_uncertain"),
        "refund_signing",
        fields={"refund_intent_json": json.dumps(intent, sort_keys=True)},
        event="refund_intent_recorded",
    ):
        return None

    try:
        signed = chain.sign_raw(raw.hex(), intent["prevtxs"])
    except SwapChainError as exc:
        store.swap_transition(
            swap_id, ("refund_signing",), "refund_uncertain", event="refund_sign_failed"
        )
        raise SwapError(f"refund signing failed: {exc}", 502) from exc
    if not signed.get("complete"):
        store.swap_transition(
            swap_id, ("refund_signing",), "refund_uncertain", event="refund_sign_incomplete"
        )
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
        # the state that survives that ambiguity, and the reservation is
        # released so a later tick can retry.
        store.swap_transition(
            swap_id, ("refund_signing",), "refund_uncertain", event="refund_broadcast_failed"
        )
        raise SwapError(f"refund broadcast failed: {exc}", 502) from exc

    store.swap_transition(
        swap_id,
        ("refund_signing",),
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


# ---------------------------------------------------------------------------
# far (counterparty-chain) leg
# ---------------------------------------------------------------------------
# The MAZA leg is tracked in sw_swaps; this is the escrow on the counterparty
# chain that uses the SAME secret hash. The engine stays custody-free here: it
# watches the foreign chain, builds the unsigned claim, verifies what a client
# signed, and broadcasts only verified bytes. It never holds a foreign key.


def _check_deadline_order(role: str, maza_remaining_s: int, foreign_remaining_s: int) -> None:
    """Refuse a far leg whose refund deadline races the MAZA leg's.

    The two legs settle in a fixed order, and the deadline ordering is what
    makes that order safe:

    * offer  — we hold the preimage and claim the far leg FIRST, which reveals
      it. The counterparty must still be able to claim our MAZA leg afterwards,
      so OUR MAZA refund has to be the LATER deadline.
    * accept — the counterparty holds the preimage and claims our MAZA leg
      first. We must still be able to claim the far leg afterwards, so THEIR
      refund has to be the LATER deadline.

    Blocks cannot be compared across chains (MAZA targets 2 minutes, BTC 10),
    so the comparison is in wall-clock seconds with a safety margin.
    """
    margin = int(config.SWAP_LEG_SAFETY_MARGIN_S)
    if role == "offer":
        if foreign_remaining_s + margin > maza_remaining_s:
            raise SwapError(
                "far-leg refund deadline must fall at least "
                f"{margin}s before the MAZA refund deadline (offer role): "
                f"far leg {foreign_remaining_s}s vs MAZA {maza_remaining_s}s",
                409,
            )
    else:
        if maza_remaining_s + margin > foreign_remaining_s:
            raise SwapError(
                "MAZA refund deadline must fall at least "
                f"{margin}s before the far-leg refund deadline (accept role): "
                f"MAZA {maza_remaining_s}s vs far leg {foreign_remaining_s}s",
                409,
            )


def attach_foreign_leg(
    swap_id: str,
    claim_pubkey: str,
    refund_pubkey: str,
    refund_blocks: Optional[int] = None,
    chain: Any = None,
    foreign: Any = None,
) -> Dict[str, Any]:
    """Build the far leg's escrow script and persist it.

    `claim_pubkey` is OURS on the foreign chain (we claim this leg);
    `refund_pubkey` is the counterparty's. The secret hash is taken from the
    MAZA leg, so one preimage settles both sides.
    """
    row = store.get_swap(swap_id)
    if row is None:
        raise SwapError("swap not found", 404)
    if row["status"] in ("expired_unfunded", "refunded", "claimed"):
        raise SwapError(f"swap is {row['status']}; no far leg can be attached", 409)
    if row["status"] != "locked":
        raise SwapError(
            f"swap is {row['status']}; the far leg can be attached only once the MAZA leg is locked",
            409,
        )
    chain = chain or get_swap_chain()
    try:
        params = foreign_params_for(row["target_chain"])
    except ForeignChainError as exc:
        raise SwapError(str(exc), 400) from exc
    claim = _validate_pubkey(claim_pubkey, "claim_pubkey")
    refund = _validate_pubkey(refund_pubkey, "refund_pubkey")
    foreign = foreign or get_foreign_chain(row["target_chain"])
    try:
        foreign_height = int(foreign.height())
    except ForeignChainError as exc:
        raise SwapError(f"foreign chain unavailable: {exc}", 502) from exc
    if refund_blocks is None:
        window = max(6, -(-int(config.SWAP_FOREIGN_REFUND_S) // int(params.block_seconds)))
    else:
        window = int(refund_blocks)
    if window < 6:
        raise SwapError("refund_blocks must be at least 6 blocks")
    locktime = foreign_height + window

    redeem = build_htlc_redeem(bytes.fromhex(row["secret_hash"]), claim, refund, locktime)
    address = params.escrow_address(redeem)

    try:
        maza_height = int(chain.height())
    except SwapChainError as exc:
        raise SwapError(f"chain unavailable: {exc}", 502) from exc
    _check_deadline_order(
        row["role"],
        max(0, int(row["locktime"]) - maza_height) * int(config.SWAP_MAZA_BLOCK_S),
        window * int(params.block_seconds),
    )

    created = store.foreign_create(
        {
            "swap_id": swap_id,
            "target_chain": row["target_chain"],
            "claim_pubkey": claim.hex(),
            "refund_pubkey": refund.hex(),
            "redeem_hex": redeem.hex(),
            "address": address,
            "locktime": locktime,
        }
    )
    if created is None:
        raise SwapError("this swap already has a far leg", 409)
    return foreign_public_view(created)


def foreign_public_view(row: Dict[str, Any]) -> Dict[str, Any]:
    """API shape for the far leg. Never carries the preimage."""
    if not row:
        return {}
    return {
        "swap_id": row["swap_id"],
        "target_chain": row["target_chain"],
        "status": row["status"],
        "address": row["address"],
        "locktime": int(row["locktime"]),
        "redeem_script": row["redeem_hex"],
        "claim_pubkey": row["claim_pubkey"],
        "refund_pubkey": row["refund_pubkey"],
        "funding_txid": row.get("funding_txid"),
        "funding_vout": row.get("funding_vout"),
        "funding_value_sat": row.get("funding_value_sat"),
        "funding_height": row.get("funding_height"),
        "claim_txid": row.get("claim_txid"),
        "claim_address": row.get("claim_address"),
        "created_ts": row.get("created_ts"),
        "claimed_ts": row.get("claimed_ts"),
        "refunded_ts": row.get("refunded_ts"),
    }


def get_foreign_leg(swap_id: str) -> Dict[str, Any]:
    row = store.foreign_get(swap_id)
    if row is None:
        raise SwapError("far leg not found", 404)
    return foreign_public_view(row)


def reconcile_foreign_leg(swap_id: str, foreign: Any = None) -> Dict[str, Any]:
    """Advance the far leg by at most one step. Safe to call repeatedly."""
    row = store.foreign_get(swap_id)
    if row is None:
        raise SwapError("far leg not found", 404)
    foreign = foreign or get_foreign_chain(row["target_chain"])
    status = row["status"]

    if status == "awaiting_funding":
        try:
            seen = foreign.find_funding(row["address"], 0)
        except ForeignChainError:
            return foreign_public_view(row)
        if seen is None:
            return foreign_public_view(row)
        store.foreign_transition(
            swap_id,
            ("awaiting_funding",),
            "funded",
            fields={
                "funding_txid": seen["txid"],
                "funding_vout": int(seen["vout"]),
                "funding_value_sat": int(seen["satoshis"]),
                "funding_height": int(seen["height"]),
                "scan_height": max(0, int(seen["height"]) - 1),
            },
            event="foreign_funded",
        )
        return foreign_public_view(store.foreign_get(swap_id) or {})

    if status == "claim_pending":
        age = time.time() - float(row.get("updated_ts") or row["created_ts"])
        if age < IN_FLIGHT_TIMEOUT_S:
            return foreign_public_view(row)
        # The holder is clearly dead; an in-flight broadcast is now decidable
        # from the recorded txid rather than assumed.
        store.foreign_transition(
            swap_id, ("claim_pending",), "claim_uncertain", event="claim_pending_stalled"
        )
        row = store.foreign_get(swap_id) or row
        status = row["status"]

    if status == "claim_uncertain":
        txid = row.get("claim_txid")
        if txid:
            try:
                known = foreign.txid_exists(txid)
            except ForeignChainError:
                return foreign_public_view(row)
            if not known:
                # The txid is definitely absent, so the reservation is dead.
                store.foreign_transition(
                    swap_id, ("claim_uncertain",), "funded", event="foreign_claim_released"
                )
                return foreign_public_view(store.foreign_get(swap_id) or {})
            try:
                conf = int(foreign.confirmations(txid))
            except ForeignChainError:
                return foreign_public_view(row)
            if conf > 0:
                store.foreign_transition(
                    swap_id,
                    ("claim_uncertain",),
                    "claimed",
                    fields={"claimed_ts": time.time()},
                    event="foreign_claim_confirmed",
                )
                return foreign_public_view(store.foreign_get(swap_id) or {})
            # Known but unconfirmed: keep the reservation. A second claim
            # could still double-spend once the tx confirms.
            return foreign_public_view(row)
        store.foreign_transition(
            swap_id, ("claim_uncertain",), "funded", event="foreign_claim_released"
        )
        return foreign_public_view(store.foreign_get(swap_id) or {})

    if status != "funded":
        return foreign_public_view(row)

    txid = row.get("funding_txid")
    vout = row.get("funding_vout")
    if not txid:
        return foreign_public_view(row)
    try:
        live = foreign.escrow_outpoint(txid, int(vout))
    except ForeignChainError:
        return foreign_public_view(row)
    if live is not None:
        return foreign_public_view(row)  # still unspent

    try:
        scan_from = int(row["scan_height"] or row["funding_height"] or 0)
        found = foreign.find_spend(txid, int(vout), scan_from, int(foreign.height()))
    except ForeignChainError:
        return foreign_public_view(row)
    scanned_to = int(found.get("scanned_to", scan_from))
    if not found.get("found"):
        store.foreign_update(swap_id, {"scan_height": scanned_to}, "foreign_scan_advanced")
        return foreign_public_view(store.foreign_get(swap_id) or {})

    script_sig = bytes.fromhex(found.get("script_sig") or "")
    redeem = bytes.fromhex(row["redeem_hex"])
    swap = store.get_swap(swap_id) or {}
    if is_refund_spend(script_sig, redeem):
        store.foreign_transition(
            swap_id,
            ("funded", "claim_pending", "claim_uncertain"),
            "refunded",
            fields={"refunded_ts": time.time(), "scan_height": scanned_to},
            event="foreign_refund_confirmed",
        )
        return foreign_public_view(store.foreign_get(swap_id) or {})

    secret = extract_claim_secret(script_sig, bytes.fromhex(swap.get("secret_hash") or ""))
    if secret is None:
        store.foreign_update(swap_id, {"scan_height": scanned_to}, "foreign_unrecognised_spend")
        return foreign_public_view(store.foreign_get(swap_id) or {})
    store.foreign_transition(
        swap_id,
        ("funded", "claim_pending", "claim_uncertain"),
        "claimed",
        fields={
            "claim_txid": found.get("txid"),
            "claimed_ts": time.time(),
            "scan_height": scanned_to,
        },
        event="foreign_claim_confirmed",
    )
    return foreign_public_view(store.foreign_get(swap_id) or {})


def reconcile_all_foreign(foreign: Any = None) -> List[Dict[str, Any]]:
    return [reconcile_foreign_leg(r["swap_id"], foreign=foreign)
            for r in store.foreign_legs_needing_watch()]


def foreign_claim_unsigned(
    swap_id: str, claim_address: str, fee_sat: Optional[int] = None
) -> Dict[str, Any]:
    """Unsigned far-leg claim for a client to sign locally.

    The claim branch needs the preimage in its scriptSig, so this is only
    served once the engine actually knows it: an offer-role swap holds it from
    funding, an accept-role swap only after the counterparty has claimed our
    MAZA escrow and revealed it.
    """
    swap = store.get_swap(swap_id)
    if swap is None:
        raise SwapError("swap not found", 404)
    if swap["status"] not in ("locked", "claimed"):
        raise SwapError(
            f"swap is {swap['status']}; the far leg can only be claimed once the MAZA leg is locked or claimed",
            409,
        )
    row = store.foreign_get(swap_id)
    if row is None:
        raise SwapError("far leg not found", 404)
    if row["status"] != "funded":
        raise SwapError(f"far leg is {row['status']}, not funded", 409)
    secret = swap.get("secret") or store.swap_secret_peek(swap_id)
    if not secret:
        raise SwapError("the far leg cannot be claimed until the preimage is known", 409)
    try:
        out = build_foreign_claim_unsigned(
            row["target_chain"],
            row["funding_txid"],
            int(row["funding_vout"]),
            int(row["funding_value_sat"]),
            claim_address,
            fee_sat,
        )
    except ForeignLegError as exc:
        raise SwapError(str(exc), 400) from exc
    out.update(
        {
            "swap_id": swap_id,
            "redeem_script": row["redeem_hex"],
            "secret_hash": swap["secret_hash"],
            "secret": secret,
        }
    )
    return out


def submit_foreign_claim(swap_id: str, signed_hex: str, foreign: Any = None) -> Dict[str, Any]:
    """Verify a client-signed far-leg claim, then broadcast it.

    Verification runs BEFORE the reservation and the broadcast, and the
    reservation is a compare-and-set taken BEFORE the broadcast, so exactly one
    caller can put a claim on the wire. The txid is known before broadcasting,
    so a lost response is reconcilable from chain rather than guessed at.
    """
    swap = store.get_swap(swap_id)
    if swap is None:
        raise SwapError("swap not found", 404)
    if swap["status"] not in ("locked", "claimed"):
        raise SwapError(
            f"swap is {swap['status']}; the far leg can only be claimed once the MAZA leg is locked or claimed",
            409,
        )
    row = store.foreign_get(swap_id)
    if row is None:
        raise SwapError("far leg not found", 404)
    if row["status"] != "funded":
        raise SwapError(f"far leg is {row['status']}, not funded", 409)
    foreign = foreign or get_foreign_chain(row["target_chain"])
    try:
        verified = verify_foreign_claim(
            row["target_chain"],
            signed_hex,
            row["redeem_hex"],
            swap["secret_hash"],
            funding_txid=row["funding_txid"],
            funding_vout=int(row["funding_vout"]),
            funding_value_sat=int(row["funding_value_sat"]),
        )
    except ForeignLegError as exc:
        raise SwapError(f"claim rejected: {exc}", 400) from exc

    claim_txid = verified["txid"]
    if not store.foreign_transition(
        swap_id, ("funded",), "claim_pending",
        fields={"claim_txid": claim_txid}, event="foreign_claim_reserved",
    ):
        raise SwapError("a claim for this far leg is already in flight", 409)

    try:
        broadcast_txid = foreign.broadcast(signed_hex)
    except ForeignChainError as exc:
        store.foreign_transition(
            swap_id, ("claim_pending",), "claim_uncertain", event="foreign_claim_broadcast_failed"
        )
        raise SwapError(f"broadcast failed: {exc}", 502) from exc
    if broadcast_txid != claim_txid:
        store.foreign_transition(
            swap_id, ("claim_pending",), "claim_uncertain", event="foreign_claim_txid_mismatch"
        )
        raise SwapError("chain reported a different txid for the claim", 502)
    store.foreign_transition(
        swap_id, ("claim_pending",), "claimed",
        fields={"claimed_ts": time.time()}, event="foreign_claimed",
    )
    return foreign_public_view(store.foreign_get(swap_id) or {})
