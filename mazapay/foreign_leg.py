"""Orchestration for the far (counterparty-chain) leg of an atomic swap.

`swapchain.py` drives the MAZA leg and `foreignchain.py` drives the other
chain. This module ties the two legs together under the standing custody
rule: the engine watches, builds unsigned transactions, verifies client
signatures, and broadcasts only verified bytes. It never holds a foreign
private key and never signs a foreign transaction.

The atomicity contract across both legs is one secret: the counterparty
claims the MAZA escrow by publishing the preimage on the MAZA chain, or we
claim the foreign escrow the same way. Whichever leg publishes first hands
the other side the key it needs, which is what makes the swap atomic.

Typical flow for an offer-role swap targeting BTC:

1.  `create_swap(role='offer', target_chain='BTC', ...)` in swaps.py
    builds the MAZA escrow and holds the preimage durably until funded.
2.  The counterparty funds the foreign escrow with the SAME secret hash and
    redeem-script shape. `foreign_funding_view()` turns what the engine can
    observe into the data a client needs to build and sign its claim.
3.  `observe_foreign_claim()` watches the foreign escrow for a claim spend
    and extracts the preimage from the scriptSig -- genuine chain bytes, not
    a trusted API answer.
4.  With the preimage in hand, the MAZA-side claim can be built/verified by
    the existing claim path (the mobile wallet signs; the engine verifies).
"""
from typing import Any, Dict, Optional

from . import config
from .foreignchain import (
    ForeignChainError,
    ForeignParams,
    get_foreign_chain,
    params_for,
)
from .swapbase import (
    build_claim_tx,
    claim_script_sig,
    extract_claim_secret,
    is_refund_spend,
    parse_raw_tx,
    txid_of,
)


class ForeignLegError(Exception):
    """The far leg could not be observed, built or verified."""


def foreign_funding_view(target_chain: str, address: str, since_height: int = 0) -> Dict[str, Any]:
    """What a client needs to fund/observe the far leg, custody-free.

    Returns the chain parameters and, when the escrow is already visible on
    the foreign chain, its outpoint facts. No keys, no signatures, no
    broadcast -- funding the foreign escrow is always the counterparty's or
    the client's own act.
    """
    params = params_for(target_chain)
    view: Dict[str, Any] = {
        "target_chain": params.code,
        "p2pkh_version": params.p2pkh_version,
        "p2sh_version": params.p2sh_version,
        "address": address,
        "funded": False,
    }
    chain = get_foreign_chain(params.code)
    try:
        seen = chain.find_funding(address, int(since_height))
    except ForeignChainError as exc:
        raise ForeignLegError(f"foreign chain unreachable: {exc}") from exc
    if seen is None:
        return view
    view.update(
        {
            "funded": True,
            "txid": seen["txid"],
            "vout": int(seen["vout"]),
            "satoshis": int(seen["satoshis"]),
            "height": int(seen["height"]),
        }
    )
    return view


def build_foreign_claim_unsigned(
    target_chain: str,
    funding_txid: str,
    funding_vout: int,
    funding_value_sat: int,
    claim_address: str,
    fee_sat: Optional[int] = None,
) -> Dict[str, Any]:
    """Unsigned foreign claim spend for a client to sign locally.

    The client fills the scriptSig with <sig> <secret> OP_1 <redeemScript>
    using its own foreign key -- the engine cannot and must not. `claim_address`
    must be a P2PKH address on the target chain (its version byte is checked).
    """
    params = params_for(target_chain)
    fee = int(config.SWAP_FEE_SAT if fee_sat is None else fee_sat)
    try:
        raw = build_claim_tx(
            funding_txid,
            int(funding_vout),
            int(funding_value_sat),
            claim_address,
            fee,
            address_version=params.p2pkh_version,
        )
    except ValueError as exc:
        raise ForeignLegError(str(exc)) from exc
    return {
        "target_chain": params.code,
        "unsigned_hex": raw.hex(),
        "fee_sat": fee,
        "claim_address": claim_address,
        "note": "sign locally; only signed bytes go back to the engine",
    }


def verify_foreign_claim(
    target_chain: str,
    signed_hex: str,
    redeem_script_hex: str,
    secret_hash_hex: str,
    expected_txid: Optional[str] = None,
    funding_txid: Optional[str] = None,
    funding_vout: Optional[int] = None,
    funding_value_sat: Optional[int] = None,
) -> Dict[str, Any]:
    """Verify a client-signed foreign claim BEFORE broadcasting it.

    Checks, in order, the things that make a claim spend OUR escrow:

    * the transaction parses and spends exactly one input;
    * the scriptSig carries the selector-last claim shape
      (<sig> <secret> OP_1 <redeemScript>);
    * the redeem script inside the scriptSig is byte-identical to the escrow's;
    * the revealed secret hashes (SHA-256) to the escrow's secret hash
      (enforced inside extract_claim_secret);
    * when the funding outpoint is supplied, the input actually spends that
      outpoint -- otherwise a claim of a different escrow that happens to
      share the secret hash would be broadcast as if it settled our leg;
    * when the funding value is supplied, the outputs do not exceed it;
    * at least one output exists.

    Returns the parsed facts, including the txid that broadcast() would use.
    """
    params = params_for(target_chain)
    try:
        redeem = bytes.fromhex(redeem_script_hex)
        s_hash = bytes.fromhex(secret_hash_hex)
    except ValueError:
        raise ForeignLegError("redeem script and secret hash must be hex") from None
    if len(s_hash) != 32:
        raise ForeignLegError("secret hash must be 32 bytes")
    try:
        tx = parse_raw_tx(signed_hex)
    except ValueError as exc:
        raise ForeignLegError(f"signed claim does not parse: {exc}") from exc
    if len(tx["vin"]) != 1:
        raise ForeignLegError("a claim spend has exactly one input")
    vin = tx["vin"][0]
    if funding_txid is not None:
        if str(vin["txid"]) != str(funding_txid):
            raise ForeignLegError(
                f"claim spends {vin['txid']}, not the escrow funding tx {funding_txid}"
            )
        if funding_vout is not None and int(vin["vout"]) != int(funding_vout):
            raise ForeignLegError(
                f"claim spends output {vin['vout']}, not escrow output {funding_vout}"
            )
    script_sig = bytes.fromhex(vin["script_sig"])
    secret = extract_claim_secret(script_sig, s_hash)
    if secret is None:
        raise ForeignLegError(
            "scriptSig is not a valid claim of this escrow: wrong shape, "
            "wrong redeem script, or the secret does not match the hash"
        )
    # The redeem script embedded in the scriptSig must be OUR escrow script,
    # not merely a script whose claim verifies.
    embedded = _embedded_redeem(script_sig)
    if embedded != redeem:
        raise ForeignLegError("scriptSig embeds a different redeem script")
    if not tx["vout"]:
        raise ForeignLegError("a claim spend has at least one output")
    if funding_value_sat is not None:
        paid = sum(int(o["satoshis"]) for o in tx["vout"])
        if paid > int(funding_value_sat):
            raise ForeignLegError(
                f"claim pays out {paid} sat, more than the escrow holds ({funding_value_sat})"
            )
    txid = txid_of(bytes.fromhex(signed_hex))
    if expected_txid and txid != expected_txid:
        raise ForeignLegError(f"txid mismatch: got {txid}, expected {expected_txid}")
    return {
        "verified": True,
        "txid": txid,
        "secret": secret.hex(),
        "outputs": [
            {"satoshis": int(o["satoshis"]), "script_pubkey": o["script_pubkey"]}
            for o in tx["vout"]
        ],
        "locktime": int(tx["locktime"]),
    }


def _embedded_redeem(script_sig: bytes) -> bytes:
    """The redeem-script push inside a selector-last claim scriptSig.

    Layout is <sig> <secret> OP_1 <redeemScript>; the redeem script is the
    final push, so we walk pushes from the end instead of trusting an offset.
    """
    # Reuse the parser's discipline: last successful push before the trailing
    # OP_1 is the selector; the final push is the redeem script. Simpler and
    # safe here: the redeem script is the last complete push in the script.
    # Walk pushes manually (stdlib only, no script parser dependency here).
    i = 0
    pushes = []
    while i < len(script_sig):
        op = script_sig[i]
        if op == 0:  # OP_0 (refund selector) -- not a claim
            i += 1
            continue
        if 1 <= op <= 75:
            n = op
            i += 1
        elif op == 0x4C:  # OP_PUSHDATA1
            if i + 1 >= len(script_sig):
                break
            n = script_sig[i + 1]
            i += 2
        elif op == 0x4D:  # OP_PUSHDATA2
            if i + 3 >= len(script_sig):
                break
            n = int.from_bytes(script_sig[i + 1 : i + 3], "little")
            i += 3
        elif op == 0x4E:  # OP_PUSHDATA4
            if i + 5 >= len(script_sig):
                break
            n = int.from_bytes(script_sig[i + 1 : i + 5], "little")
            i += 5
        else:
            # OP_1/OP_CHECKSIG etc -- only OP_1 (0x51) is expected mid-script.
            i += 1
            continue
        if i + n > len(script_sig):
            break
        pushes.append(script_sig[i : i + n])
        i += n
    if not pushes:
        raise ForeignLegError("scriptSig carries no pushes")
    return pushes[-1]


def observe_foreign_claim(
    target_chain: str,
    funding_txid: str,
    funding_vout: int,
    redeem_script_hex: str,
    secret_hash_hex: str,
    scan_from: int,
    scan_to: Optional[int] = None,
) -> Dict[str, Any]:
    """Watch the foreign escrow for a claim and return the revealed preimage.

    The secret comes out of the claim's scriptSig on the foreign chain -- the
    same secret that opens the MAZA leg. A refund-branch spend yields no
    secret and is reported as such so the caller can fall back to its own
    refund path.
    """
    chain = get_foreign_chain(target_chain)
    try:
        to_height = int(chain.height() if scan_to is None else scan_to)
        found = chain.find_spend(funding_txid, int(funding_vout), int(scan_from), to_height)
    except ForeignChainError as exc:
        raise ForeignLegError(f"foreign chain unreachable: {exc}") from exc
    if not found.get("found"):
        return {"spend_seen": False, "scanned_to": int(found.get("scanned_to", scan_from))}
    script_sig = bytes.fromhex(found.get("script_sig") or "")

    redeem = bytes.fromhex(redeem_script_hex)
    if is_refund_spend(script_sig, redeem):
        return {
            "spend_seen": True,
            "is_claim": False,
            "txid": found["txid"],
            "height": int(found["height"]),
        }
    secret = extract_claim_secret(script_sig, bytes.fromhex(secret_hash_hex))
    if secret is None:
        return {
            "spend_seen": True,
            "is_claim": False,
            "txid": found["txid"],
            "height": int(found["height"]),
            "note": "spend is neither a valid claim nor a refund-branch spend",
        }
    return {
        "spend_seen": True,
        "is_claim": True,
        "txid": found["txid"],
        "height": int(found["height"]),
        "secret": secret.hex(),
    }
