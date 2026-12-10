"""Offline end-to-end tests for the far-leg orchestrator (mazapay.foreign_leg).

Everything runs against MockForeignChain: a counterparty funds the foreign
escrow, claims it with the preimage, and the orchestrator must observe the
claim and recover the secret from genuine chain bytes. Also covers the
unsigned-claim builder and the verification gate that runs before broadcast.
"""
import hashlib
import os
import unittest

# Must precede any mazapay import: config.DB_PATH freezes at import time, and
# test_swaps relies on this variable for per-test DB isolation.
os.environ.setdefault("MAZAPAY_DB", "/tmp/mazapay-swaps-test.sqlite3")

from mazapay import foreign_leg as fl  # noqa: E402
from mazapay import foreignchain as fc  # noqa: E402
from mazapay.swapbase import (
    build_htlc_redeem,
    claim_script_sig,
    serialize_raw_tx,
    txid_of,
)

CLAIM_PUB = b"\x02" + b"\x11" * 32
REFUND_PUB = b"\x03" + b"\x22" * 32
SECRET = hashlib.sha256(b"far-leg").digest()
SECRET_HASH = hashlib.sha256(SECRET).digest()
LOCKTIME = 900000


def _btc_dest():
    from mazapay.swapbase import b58check_encode, hash160
    return b58check_encode(0x00, hash160(hashlib.sha256(b"btc-dest").digest()))

def _redeem():
    return build_htlc_redeem(SECRET_HASH, CLAIM_PUB, REFUND_PUB, LOCKTIME)


class TestForeignFundingView(unittest.TestCase):
    def setUp(self):
        fc.reset_mock_foreign_chain()
        self.chain = fc.MockForeignChain(fc.params_for("BTC"), height=800_000)
        fc._MOCK_FOREIGN["BTC"] = self.chain

    def test_unfunded_reports_funded_false(self):
        view = fl.foreign_funding_view("BTC", "addr-not-seen")
        self.assertFalse(view["funded"])
        self.assertEqual(view["target_chain"], "BTC")
        self.assertEqual(view["p2sh_version"], 5)

    def test_funded_reports_the_outpoint(self):
        redeem = _redeem()
        address = fc.params_for("BTC").escrow_address(redeem)
        funded = self.chain.fund_escrow(address, redeem.hex(), 250_000)
        self.chain.mine(1)
        view = fl.foreign_funding_view("BTC", address)
        self.assertTrue(view["funded"])
        self.assertEqual(view["txid"], funded["txid"])
        self.assertEqual(view["satoshis"], 250_000)

    def test_unknown_chain_is_rejected(self):
        with self.assertRaises((fl.ForeignLegError, fc.ForeignChainError)):
            fl.foreign_funding_view("XRP", "addr")


class TestUnsignedClaimBuilder(unittest.TestCase):
    def test_unsigned_claim_uses_the_chain_version(self):
        import hashlib
        from mazapay.swapbase import b58check_encode, hash160
        addr = b58check_encode(
            fc.params_for("LTC").p2pkh_version,
            hash160(hashlib.sha256(b"ltc-dest").digest()),
        )
        out = fl.build_foreign_claim_unsigned("LTC", "aa" * 32, 0, 150_000, addr)
        # A version-0x30 LTC P2PKH address: builder must accept it.
        self.assertEqual(out["target_chain"], "LTC")
        self.assertIn("unsigned_hex", out)

    def test_bad_address_is_a_clear_error(self):
        with self.assertRaises(fl.ForeignLegError):
            fl.build_foreign_claim_unsigned("BTC", "aa" * 32, 0, 150_000, "not-an-address")

    def test_fee_cannot_exceed_the_value(self):
        with self.assertRaises(fl.ForeignLegError):
            fl.build_foreign_claim_unsigned(
            "BTC", "aa" * 32, 0, 500,
            _btc_dest(), fee_sat=1000,
        )


class TestVerifyForeignClaim(unittest.TestCase):
    """A client signs; the engine must verify before broadcasting."""

    def setUp(self):
        self.redeem = _redeem()
        self.redeem_hex = self.redeem.hex()
        # A structurally signed claim: the mock signs on structure (no ECDSA),
        # exactly what the mock chain accepts.
        sig = b"\x30\x45" + hashlib.sha256(b"sig").digest() * 2
        script_sig = claim_script_sig(SECRET, sig, self.redeem)
        self.raw = serialize_raw_tx(
            inputs=[("bb" * 32, 0, script_sig, 0xFFFFFFFF)],
            outputs=[(149_000, bytes.fromhex("76a914" + "11" * 20 + "88ac"))],
            locktime=0,
        )
        self.signed_hex = self.raw.hex()

    def test_valid_claim_verifies_and_recovers_the_secret(self):
        out = fl.verify_foreign_claim("BTC", self.signed_hex, self.redeem_hex, SECRET_HASH.hex())
        self.assertTrue(out["verified"])
        self.assertEqual(out["secret"], SECRET.hex())
        self.assertEqual(out["txid"], txid_of(self.raw))

    def test_wrong_secret_is_refused(self):
        wrong = hashlib.sha256(b"wrong").digest()
        sig = b"\x30\x45" + hashlib.sha256(b"sig").digest() * 2
        raw = serialize_raw_tx(
            inputs=[("bb" * 32, 0, claim_script_sig(wrong, sig, self.redeem), 0xFFFFFFFF)],
            outputs=[(149_000, bytes.fromhex("76a914" + "11" * 20 + "88ac"))],
            locktime=0,
        )
        with self.assertRaises(fl.ForeignLegError):
            fl.verify_foreign_claim("BTC", raw.hex(), self.redeem_hex, SECRET_HASH.hex())

    def test_different_redeem_script_is_refused(self):
        other = build_htlc_redeem(SECRET_HASH, CLAIM_PUB, REFUND_PUB, LOCKTIME + 1)
        with self.assertRaises(fl.ForeignLegError):
            fl.verify_foreign_claim("BTC", self.signed_hex, other.hex(), SECRET_HASH.hex())

    def test_refund_selector_is_refused_as_a_claim(self):
        from mazapay.swapbase import refund_script_sig
        sig = b"\x30\x45" + hashlib.sha256(b"sig").digest() * 2
        raw = serialize_raw_tx(
            inputs=[("bb" * 32, 0, refund_script_sig(sig, self.redeem), 0xFFFFFFFE)],
            outputs=[(149_000, bytes.fromhex("76a914" + "11" * 20 + "88ac"))],
            locktime=LOCKTIME,
        )
        with self.assertRaises(fl.ForeignLegError):
            fl.verify_foreign_claim("BTC", raw.hex(), self.redeem_hex, SECRET_HASH.hex())

    def test_garbage_hex_is_refused(self):
        with self.assertRaises(fl.ForeignLegError):
            fl.verify_foreign_claim("BTC", "zz", self.redeem_hex, SECRET_HASH.hex())

    def test_claim_of_a_different_funding_tx_is_refused(self):
        with self.assertRaises(fl.ForeignLegError):
            fl.verify_foreign_claim(
                "BTC", self.signed_hex, self.redeem_hex, SECRET_HASH.hex(),
                funding_txid="cc" * 32, funding_vout=0,
            )

    def test_claim_of_a_different_output_is_refused(self):
        with self.assertRaises(fl.ForeignLegError):
            fl.verify_foreign_claim(
                "BTC", self.signed_hex, self.redeem_hex, SECRET_HASH.hex(),
                funding_txid="bb" * 32, funding_vout=1,
            )

    def test_matching_funding_outpoint_verifies(self):
        out = fl.verify_foreign_claim(
            "BTC", self.signed_hex, self.redeem_hex, SECRET_HASH.hex(),
            funding_txid="bb" * 32, funding_vout=0, funding_value_sat=150_000,
        )
        self.assertTrue(out["verified"])
        self.assertEqual(out["secret"], SECRET.hex())

    def test_claim_paying_more_than_the_escrow_holds_is_refused(self):
        with self.assertRaises(fl.ForeignLegError):
            fl.verify_foreign_claim(
                "BTC", self.signed_hex, self.redeem_hex, SECRET_HASH.hex(),
                funding_value_sat=100_000,
            )


class TestObserveForeignClaim(unittest.TestCase):
    def setUp(self):
        fc.reset_mock_foreign_chain()
        self.chain = fc.MockForeignChain(fc.params_for("BTC"), height=800_000)
        fc._MOCK_FOREIGN["BTC"] = self.chain
        self.redeem = _redeem()
        self.address = fc.params_for("BTC").escrow_address(self.redeem)
        self.funded = self.chain.fund_escrow(self.address, self.redeem.hex(), 150_000)
        self.chain.mine(1)

    def test_no_spend_yet(self):
        out = fl.observe_foreign_claim(
            "BTC", self.funded["txid"], self.funded["vout"],
            self.redeem.hex(), SECRET_HASH.hex(), 800_000,
        )
        self.assertFalse(out["spend_seen"])

    def test_claim_spend_returns_the_secret(self):
        claimer = self.chain.new_address("claim")
        txid = self.chain.spend_claim(
            self.funded["txid"], self.funded["vout"], SECRET, self.redeem.hex(), claimer
        )
        out = fl.observe_foreign_claim(
            "BTC", self.funded["txid"], self.funded["vout"],
            self.redeem.hex(), SECRET_HASH.hex(), 800_000,
        )
        self.assertTrue(out["spend_seen"])
        self.assertTrue(out["is_claim"])
        self.assertEqual(out["secret"], SECRET.hex())
        self.assertEqual(out["txid"], txid)

    def test_refund_spend_is_reported_as_not_a_claim(self):
        locktime = 800_003
        redeem = build_htlc_redeem(SECRET_HASH, CLAIM_PUB, REFUND_PUB, locktime)
        address = fc.params_for("BTC").escrow_address(redeem)
        f2 = self.chain.fund_escrow(address, redeem.hex(), 150_000)
        self.chain.mine(3)
        self.chain.spend_refund(f2["txid"], f2["vout"], redeem.hex(), self.chain.new_address("r"), locktime)
        out = fl.observe_foreign_claim(
            "BTC", f2["txid"], f2["vout"], redeem.hex(), SECRET_HASH.hex(), 800_000,
        )
        self.assertTrue(out["spend_seen"])
        self.assertFalse(out["is_claim"])
        self.assertNotIn("secret", out)


class TestFullAtomicStory(unittest.TestCase):
    """One preimage, two legs: the foreign claim reveals the secret that
    opens the MAZA leg -- observed from chain bytes, not from an API."""

    def test_secret_crosses_the_legs(self):
        fc.reset_mock_foreign_chain()
        chain = fc.MockForeignChain(fc.params_for("DOGE"), height=800_000)
        fc._MOCK_FOREIGN["DOGE"] = chain
        redeem = _redeem()
        address = fc.params_for("DOGE").escrow_address(redeem)
        funded = chain.fund_escrow(address, redeem.hex(), 500_000_000)
        chain.mine(1)
        claimer = chain.new_address("claim")
        chain.spend_claim(funded["txid"], funded["vout"], SECRET, redeem.hex(), claimer)
        observed = fl.observe_foreign_claim(
            "DOGE", funded["txid"], funded["vout"],
            redeem.hex(), SECRET_HASH.hex(), 800_000,
        )
        self.assertTrue(observed["is_claim"])
        # The recovered secret hashes to the escrow hash -- it is the MAZA key.
        self.assertEqual(hashlib.sha256(bytes.fromhex(observed["secret"])).hexdigest(), SECRET_HASH.hex())


if __name__ == "__main__":
    unittest.main()
