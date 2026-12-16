"""HTLC primitives for MAZA atomic swaps — pure stdlib, no daemon calls.

Everything here is a deterministic byte transformation: redeem-script
assembly, P2SH address derivation, raw-transaction serialization and
parsing, spending-scriptSig parsing with secret extraction. The wallet
daemon does all signing and verification; this layer only builds what the
daemon signs and reads what the chain returns.

MAZA address version bytes verified against MazaCoin/maza
src/chainparams.cpp (mainnet): PUBKEY_ADDRESS = 50, SCRIPT_ADDRESS = 9.
A P2SH HTLC address on MAZA therefore encodes with version byte 9 — never
the Bitcoin value 5. (Counterparty chains use THEIR OWN version bytes; the
MAZA leg of every swap in this engine is the only chain we derive here.)
"""
import hashlib
import hmac
import struct
from typing import Dict, List, Optional, Tuple

from .ripemd160 import ripemd160

# -- MAZA network constants (mainnet, chainparams.cpp) ------------------------
P2PKH_VERSION = 50
P2SH_VERSION = 9

# -- script opcodes ------------------------------------------------------------
OP_0 = 0x00
OP_1 = 0x51
OP_PUSHDATA1 = 0x4C
OP_PUSHDATA2 = 0x4D
OP_PUSHDATA4 = 0x4E
OP_DROP = 0x75
OP_EQUALVERIFY = 0x88
OP_CHECKSIG = 0xAC
OP_IF = 0x63
OP_ELSE = 0x67
OP_ENDIF = 0x68
OP_SHA256 = 0xA8
OP_CHECKLOCKTIMEVERIFY = 0xB1

B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


# -- hashes --------------------------------------------------------------------
def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def dsha256(data: bytes) -> bytes:
    return sha256(sha256(data))


def hash160(data: bytes) -> bytes:
    return ripemd160(sha256(data))


# -- base58check ---------------------------------------------------------------
def b58check_encode(version: int, payload: bytes) -> str:
    raw = bytes([version]) + payload
    raw += dsha256(raw)[:4]
    n = int.from_bytes(raw, "big")
    out = []
    while n > 0:
        n, rem = divmod(n, 58)
        out.append(B58_ALPHABET[rem])
    # leading zero bytes each encode as '1'
    pad = 0
    for byte in raw:
        if byte == 0:
            pad += 1
        else:
            break
    return B58_ALPHABET[0] * pad + "".join(reversed(out))


def b58check_decode(address: str) -> Tuple[int, bytes]:
    """Decode to (version, payload); raises ValueError on any malformation.

    The 4-byte checksum is verified; the version byte is returned for the
    caller to check (a BTC address passed where a MAZA address is required
    is a caller error we refuse, not a silently-mismatched hash).
    """
    if not address or len(address) > 100:
        raise ValueError("address length out of range")
    n = 0
    for ch in address:
        idx = B58_ALPHABET.find(ch)
        if idx < 0:
            raise ValueError("invalid base58 character")
        n = n * 58 + idx
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    pad = 0
    for ch in address:
        if ch == B58_ALPHABET[0]:
            pad += 1
        else:
            break
    raw = b"\x00" * pad + raw
    if len(raw) < 5:
        raise ValueError("address too short")
    payload, checksum = raw[:-4], raw[-4:]
    if dsha256(payload)[:4] != checksum:
        raise ValueError("base58 checksum mismatch")
    return payload[0], payload[1:]


# -- script assembly -------------------------------------------------------------
def encode_push(data: bytes) -> bytes:
    n = len(data)
    if n == 0:
        return b"\x4c\x00"  # OP_PUSHDATA1 0 — used for an empty placeholder
    if n <= 0x4B:
        return bytes([n]) + data
    if n <= 0xFF:
        return bytes([OP_PUSHDATA1, n]) + data
    if n <= 0xFFFF:
        return bytes([OP_PUSHDATA2]) + struct.pack("<H", n) + data
    return bytes([OP_PUSHDATA4]) + struct.pack("<I", n) + data


def encode_script_num(value: int) -> bytes:
    """Minimal CScriptNum encoding (little-endian, sign bit in top byte)."""
    if value == 0:
        return b"\x00"
    if value < 0:
        raise ValueError("script numbers in this engine are non-negative")
    out = bytearray()
    while value:
        out.append(value & 0xFF)
        value >>= 8
    if out[-1] & 0x80:
        out.append(0x00)  # positive sign bit
    return bytes([len(out)]) + bytes(out)


def build_htlc_redeem(secret_hash: bytes, claim_pubkey: bytes, refund_pubkey: bytes, locktime: int) -> bytes:
    """The atomic-swap redeem script (P2SH redeemScript):

        OP_IF
          OP_SHA256 <secret_hash>
          OP_EQUALVERIFY
          <claim_pubkey> OP_CHECKSIG        <- counterparty reveals secret
        OP_ELSE
          <locktime> OP_CHECKLOCKTIMEVERIFY OP_DROP
          <refund_pubkey> OP_CHECKSIG       <- we reclaim after locktime
        OP_ENDIF

    secret_hash MUST be the SHA-256 of the preimage (32 bytes) so both legs
    of the swap use the same hash function across chains.
    """
    if len(secret_hash) != 32:
        raise ValueError("secret_hash must be 32 bytes (SHA-256)")
    if not claim_pubkey or not refund_pubkey:
        raise ValueError("both pubkeys required")
    if not (claim_pubkey[:1] in (b"\x02", b"\x03") and len(claim_pubkey) == 33) and not (
        claim_pubkey[:1] == b"\x04" and len(claim_pubkey) == 65
    ):
        raise ValueError("claim_pubkey is not a compressed/uncompressed SEC point")
    if not (refund_pubkey[:1] in (b"\x02", b"\x03") and len(refund_pubkey) == 33) and not (
        refund_pubkey[:1] == b"\x04" and len(refund_pubkey) == 65
    ):
        raise ValueError("refund_pubkey is not a compressed/uncompressed SEC point")
    if locktime <= 0:
        raise ValueError("locktime must be a positive block height")
    return (
        bytes([OP_IF, OP_SHA256])
        + encode_push(secret_hash)
        + bytes([OP_EQUALVERIFY])
        + encode_push(claim_pubkey)
        + bytes([OP_CHECKSIG, OP_ELSE])
        + encode_script_num(locktime)
        + bytes([OP_CHECKLOCKTIMEVERIFY, OP_DROP])
        + encode_push(refund_pubkey)
        + bytes([OP_CHECKSIG, OP_ENDIF])
    )


def p2sh_script_pubkey(redeem_script: bytes) -> bytes:
    """P2SH scriptPubKey: OP_HASH160 <hash160(redeem)> OP_EQUAL.

    That is a9 <20-byte push> 87 — NOT the P2PKH shape (76 a9 … 88 ac), which
    is what `p2pkh_script_pubkey_from_address` builds. Getting these confused
    is silent in a self-consistent mock and fatal on a real chain: the funding
    output would never match and the escrow would be undetectable.
    """
    return b"\xa9" + encode_push(hash160(redeem_script)) + b"\x87"


def p2sh_address(redeem_script: bytes, version: int = P2SH_VERSION) -> str:
    return b58check_encode(version, hash160(redeem_script))


def p2pkh_script_pubkey_from_address(address: str, version: int = P2PKH_VERSION) -> bytes:
    """P2PKH scriptPubKey for `address`, which must carry `version`.

    MAZA (50) is the default so every existing call site is unchanged; the
    foreign legs pass their own chain's version byte.
    """
    got, h160 = b58check_decode(address)
    if got != version:
        raise ValueError(f"not a P2PKH address for version byte {version} (got {got})")
    return b"\x76\xa9" + encode_push(h160) + b"\x88\xac"


# -- spending scriptSigs -----------------------------------------------------------
def claim_script_sig(secret: bytes, der_sig: bytes, redeem_script: bytes) -> bytes:
    """scriptSig for the claim branch: <sig> <secret> OP_1 <redeemScript>.

    The selector must be pushed LAST, immediately before the redeem script: a
    P2SH spend pops the redeem script off the stack first, so the opcode
    underneath it is what OP_IF tests. Pushing the selector first makes OP_IF
    test the signature, take the claim branch with the signature as the
    preimage, and fail OP_EQUALVERIFY.
    """
    if len(secret) != 32:
        raise ValueError("secret must be the 32-byte SHA-256 preimage")
    return encode_push(der_sig) + encode_push(secret) + bytes([OP_1]) + encode_push(redeem_script)


def refund_script_sig(der_sig: bytes, redeem_script: bytes) -> bytes:
    """scriptSig for the refund branch: <sig> OP_0 <redeemScript>.

    See claim_script_sig: the selector goes immediately before the redeem push.
    """
    return encode_push(der_sig) + bytes([OP_0]) + encode_push(redeem_script)


# -- scriptSig parsing ----------------------------------------------------------------
def parse_script_pushes(script: bytes) -> List[bytes]:
    """Return the data pushes of a script (opcodes other than pushes are
    represented by their single opcode byte as a 1-byte push). Raises
    ValueError on truncated/oversized pushes — a malformed script is never
    silently truncated into a false secret match.

    OP_0 (0x00) is an OPCODE, not a zero-length data push: it is the branch
    selector in a refund scriptSig. It is returned as b"\\x00" so branch
    detection can distinguish it from an empty push.
    """
    pushes: List[bytes] = []
    i = 0
    while i < len(script):
        op = script[i]
        i += 1
        if op == OP_0:
            pushes.append(bytes([OP_0]))
        elif op in (OP_IF, OP_ELSE, OP_ENDIF, OP_DROP, OP_EQUALVERIFY, OP_CHECKSIG,
                    OP_SHA256, OP_CHECKLOCKTIMEVERIFY):
            pushes.append(bytes([op]))
        elif op <= 0x4B:
            if i + op > len(script):
                raise ValueError("truncated push")
            pushes.append(script[i : i + op])
            i += op
        elif op == OP_PUSHDATA1:
            if i + 1 > len(script):
                raise ValueError("truncated PUSHDATA1")
            n = script[i]
            i += 1
            if i + n > len(script):
                raise ValueError("truncated PUSHDATA1 payload")
            pushes.append(script[i : i + n])
            i += n
        elif op == OP_PUSHDATA2:
            if i + 2 > len(script):
                raise ValueError("truncated PUSHDATA2")
            n = struct.unpack("<H", script[i : i + 2])[0]
            i += 2
            if i + n > len(script):
                raise ValueError("truncated PUSHDATA2 payload")
            pushes.append(script[i : i + n])
            i += n
        elif op == OP_PUSHDATA4:
            if i + 4 > len(script):
                raise ValueError("truncated PUSHDATA4")
            n = struct.unpack("<I", script[i : i + 4])[0]
            i += 4
            if i + n > len(script):
                raise ValueError("truncated PUSHDATA4 payload")
            pushes.append(script[i : i + n])
            i += n
        else:
            pushes.append(bytes([op]))
    return pushes


def is_refund_spend(script_sig: bytes, redeem_script: bytes) -> bool:
    """True when `script_sig` spends OUR redeem script's refund branch.

    Shape: [sig][OP_0][redeemScript] with the redeem script byte-identical to
    ours. A confirmed spend matching this shape passed consensus, which means
    it carried a valid signature for the refund key — and only this wallet
    holds that key. That is what makes it safe to conclude "our refund landed"
    even when the broadcast response was lost.
    """
    try:
        pushes = parse_script_pushes(script_sig)
    except ValueError:
        return False
    if len(pushes) != 3:
        return False
    sig, selector, redeem = pushes
    if selector != bytes([OP_0]) or not sig:
        return False
    return hmac.compare_digest(redeem, redeem_script)


def extract_claim_secret(script_sig: bytes, secret_hash: bytes) -> Optional[bytes]:
    """Pull the 32-byte preimage out of a claim-branch scriptSig.

    Accepts ONLY the exact shape [sig][32-byte secret][OP_1][redeem] and
    only when SHA-256(secret) == secret_hash. Anything else (refund branch,
    malformed push sequence, wrong hash) returns None — absence of a
    secret is never inferred from a script we could not parse.
    """
    try:
        pushes = parse_script_pushes(script_sig)
    except ValueError:
        return None
    if len(pushes) != 4:
        return None
    sig, secret, selector, _redeem = pushes
    if selector != bytes([OP_1]) or len(secret) != 32:
        return None
    if not sig:
        return None
    if hmac.compare_digest(sha256(secret), secret_hash):
        return secret
    return None


# -- raw transactions ---------------------------------------------------------------
_SEQUENCE_CLTV = 0xFFFFFFFE  # replace-by-<nLockTime> enabled, RBF not flagged


def _varint(n: int) -> bytes:
    if n < 0:
        raise ValueError("varint cannot be negative")
    if n < 0xFD:
        return struct.pack("<B", n)
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def serialize_raw_tx(
    inputs: List[Tuple[str, int, bytes, int]],
    outputs: List[Tuple[int, bytes]],
    locktime: int = 0,
    version: int = 1,
) -> bytes:
    """Legacy raw transaction. inputs: (txid_hex, vout, script_sig, sequence);
    outputs: (satoshis, script_pubkey). txid_hex is the display (big-endian)
    form; on the wire the prevout hash is little-endian. Script lengths are
    proper varints (a claim scriptSig runs ~235 bytes).
    """
    out = struct.pack("<I", version)
    out += _varint(len(inputs))
    for txid_hex, vout, script_sig, sequence in inputs:
        if len(txid_hex) != 64:
            raise ValueError("prevout txid must be 64 hex chars")
        try:
            prev = bytes.fromhex(txid_hex)
        except ValueError:
            raise ValueError("prevout txid must be hex") from None
        out += prev[::-1] + struct.pack("<I", vout)
        out += _varint(len(script_sig)) + script_sig + struct.pack("<I", sequence)
    out += _varint(len(outputs))
    for satoshis, script in outputs:
        if satoshis < 0 or satoshis > 21_000_000 * 100_000_000:
            raise ValueError("satoshis out of range")
        out += struct.pack("<q", satoshis)
        out += _varint(len(script)) + script
    out += struct.pack("<I", locktime)
    return out


def build_claim_tx(
    escrow_txid: str,
    escrow_vout: int,
    escrow_value_sat: int,
    claim_address: str,
    fee_sat: int,
    address_version: int = P2PKH_VERSION,
) -> bytes:
    """Unsigned claim spend of the HTLC output (scriptSig left empty).

    The claim branch carries no CLTV, so the spend is final immediately:
    nLockTime 0 and the maximum sequence. The signer fills the scriptSig with
    <sig> <secret> OP_1 <redeemScript> -- see claim_script_sig for why the
    selector sits immediately before the redeem push.
    """
    if fee_sat <= 0:
        raise ValueError("fee must be positive")
    value_out = escrow_value_sat - fee_sat
    if value_out <= 0:
        raise ValueError("escrow value does not cover the fee")
    return serialize_raw_tx(
        inputs=[(escrow_txid, escrow_vout, b"", 0xFFFFFFFF)],
        outputs=[(value_out, p2pkh_script_pubkey_from_address(claim_address, address_version))],
        locktime=0,
    )


def build_refund_tx(
    escrow_txid: str,
    escrow_vout: int,
    escrow_value_sat: int,
    redeem_script: bytes,
    refund_address: str,
    fee_sat: int,
    locktime: int,
    address_version: int = P2PKH_VERSION,
) -> bytes:
    """Unsigned refund spend of the HTLC output (scriptSig left empty for
    the wallet's signrawtransactionwithwallet). Sequence = 0xfffffffe and
    nLockTime = locktime so the CLTV branch finalizes exactly at expiry."""
    if fee_sat <= 0:
        raise ValueError("fee must be positive")
    value_out = escrow_value_sat - fee_sat
    if value_out <= 0:
        raise ValueError("escrow value does not cover the fee")
    return serialize_raw_tx(
        inputs=[(escrow_txid, escrow_vout, b"", _SEQUENCE_CLTV)],
        outputs=[
            (value_out, p2pkh_script_pubkey_from_address(refund_address, address_version))
        ],
        locktime=locktime,
    )


def txid_of(raw: bytes) -> str:
    """Display txid (big-endian hex) of a serialized transaction."""
    return dsha256(raw)[::-1].hex()


def parse_raw_tx(raw_hex: str) -> Dict:
    """Minimal legacy-tx parse: version, vin (prevout + scriptSig + sequence),
    vout (value + scriptPubKey), locktime. Refuses non-legacy (segwit marker)
    transactions explicitly — swaps are P2SH-legacy by design."""
    data = bytes.fromhex(raw_hex)
    pos = 0

    def take(n: int) -> bytes:
        nonlocal pos
        if pos + n > len(data):
            raise ValueError("truncated transaction")
        chunk = data[pos : pos + n]
        pos += n
        return chunk

    def varint() -> int:
        first = take(1)[0]
        if first < 0xFD:
            return first
        if first == 0xFD:
            return struct.unpack("<H", take(2))[0]
        if first == 0xFE:
            return struct.unpack("<I", take(4))[0]
        return struct.unpack("<Q", take(8))[0]

    version = struct.unpack("<i", take(4))[0]
    n_in = varint()
    if n_in >= 0xFD:
        raise ValueError("implausible input count")
    marker = take(1)[0] if n_in == 0 else None
    if n_in == 0:
        raise ValueError("segwit transactions are not supported by this parser")
    vins = []
    for _ in range(n_in):
        prev = take(32)[::-1].hex()
        vout = struct.unpack("<I", take(4))[0]
        slen = varint()
        ssig = take(slen)
        seq = struct.unpack("<I", take(4))[0]
        vins.append({"txid": prev, "vout": vout, "script_sig": ssig.hex(), "sequence": seq})
    n_out = varint()
    if n_out >= 0xFD:
        raise ValueError("implausible output count")
    vouts = []
    for _ in range(n_out):
        value = struct.unpack("<q", take(8))[0]
        slen = varint()
        spk = take(slen)
        vouts.append({"satoshis": value, "script_pubkey": spk.hex()})
    locktime = struct.unpack("<I", take(4))[0]
    if pos != len(data):
        raise ValueError("trailing bytes after transaction")
    return {"version": version, "vin": vins, "vout": vouts, "locktime": locktime}
