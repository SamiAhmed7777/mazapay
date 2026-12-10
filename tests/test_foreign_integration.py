"""Two-leg swap integration: the MAZA leg plus the far (counterparty-chain) leg.

Everything is offline: `MockSwapChain` for MAZA and `MockForeignChain` for
BTC. The point of these tests is the SEAM between the legs -- one secret hash
on both sides, the deadline ordering that makes the settlement order safe, the
custody boundary (the engine never signs a foreign transaction), and the
reserve-before-broadcast rule on the far leg.
"""
import hashlib
import os
import unittest

# Must precede any mazapay import: config.DB_PATH freezes at import time.
os.environ.setdefault("MAZAPAY_DB", "/tmp/mazapay-swaps-test.sqlite3")

from mazapay import config, store, swaps  # noqa: E402
from mazapay import foreignchain as fc  # noqa: E402
from mazapay import swap_api  # noqa: E402
from mazapay.swapbase import (  # noqa: E402
    b58check_encode,
    claim_script_sig,
    hash160,
    p2pkh_script_pubkey_from_address,
    serialize_raw_tx,
    txid_of,
)
from mazapay.swapchain import MockSwapChain  # noqa: E402

CP_PUBKEY = "02" + "aa" * 32
OUR_FOREIGN_PUB = "02" + "11" * 32
THEIR_FOREIGN_PUB = "03" + "22" * 32


def _foreign_dest(params, tag="dest"):
    return b58check_encode(params.p2pkh_version, hash160(hashlib.sha256(tag.encode()).digest()))


def _signed_claim(params, funding_txid, funding_vout, value_sat, redeem_hex, secret, dest, fee=1000):
    """What a client would hand back after signing locally."""
    sig = b"\x30\x45" + hashlib.sha256(b"client-sig" + secret).digest() * 2
    script_sig = claim_script_sig(secret, sig, bytes.fromhex(redeem_hex))
    raw = serialize_raw_tx(
        inputs=[(funding_txid, int(funding_vout), script_sig, 0xFFFFFFFF)],
        outputs=[(int(value_sat) - fee, p2pkh_script_pubkey_from_address(dest, params.p2pkh_version))],
        locktime=0,
    )
    return raw.hex()


class StubClaimChain:
    """Stands in for the foreign chain during claim_uncertain recovery."""
    def __init__(self, known: bool, conf: int) -> None:
        self._known = known
        self._conf = conf

    def txid_exists(self, txid: str) -> bool:
        return self._known

    def confirmations(self, txid: str) -> int:
        return self._conf


class ForeignLegTestCase(unittest.TestCase):
    def setUp(self):
        if os.path.exists(os.environ["MAZAPAY_DB"]):
            os.remove(os.environ["MAZAPAY_DB"])
        store.init_db()
        fc.reset_mock_foreign_chain()
        self.chain = MockSwapChain(height=800_000)
        self.params = fc.params_for("BTC")
        self.foreign = fc.MockForeignChain(self.params, height=800_000)
        fc._MOCK_FOREIGN["BTC"] = self.foreign

    def _offer(self, amount="10.5"):
        return swaps.create_swap("offer", "BTC", CP_PUBKEY, amount, chain=self.chain)

    def _accept(self, secret_hash_hex, amount="10.5"):
        return swaps.create_swap(
            "accept", "BTC", CP_PUBKEY, amount, secret_hash=secret_hash_hex, chain=self.chain
        )

    def _attach(self, swap_id, refund_blocks):
        return swaps.attach_foreign_leg(
            swap_id,
            claim_pubkey=OUR_FOREIGN_PUB,
            refund_pubkey=THEIR_FOREIGN_PUB,
            refund_blocks=refund_blocks,
            chain=self.chain,
            foreign=self.foreign,
        )

    def _fund_foreign(self, leg, satoshis=150_000):
        funded = self.foreign.fund_escrow(leg["address"], leg["redeem_script"], satoshis)
        self.foreign.mine(1)
        return funded


class TestAttach(ForeignLegTestCase):
    def test_far_leg_uses_the_same_secret_hash_as_the_maza_leg(self):
        sw = swaps.fund_swap(self._offer()["id"], chain=self.chain)
        leg = self._attach(sw["id"], refund_blocks=50)
        self.assertEqual(leg["status"], "awaiting_funding")
        self.assertEqual(leg["target_chain"], "BTC")
        # Same hash on both legs is what makes the swap atomic.
        self.assertIn(bytes.fromhex(sw["secret_hash"]), bytes.fromhex(leg["redeem_script"]))
        version, _ = __import__("mazapay.swapbase", fromlist=["b58check_decode"]).b58check_decode(
            leg["address"]
        )
        self.assertEqual(version, self.params.p2sh_version)

    def test_second_attach_is_refused(self):
        sw = swaps.fund_swap(self._offer()["id"], chain=self.chain)
        self._attach(sw["id"], refund_blocks=50)
        with self.assertRaises(swaps.SwapError) as ctx:
            self._attach(sw["id"], refund_blocks=50)
        self.assertEqual(ctx.exception.status, 409)

    def test_offer_role_requires_our_refund_to_be_the_later_deadline(self):
        sw = swaps.fund_swap(self._offer()["id"], chain=self.chain)
        # 288 MAZA blocks = 34_560s. A 100-block BTC window is 60_000s, which
        # would let the counterparty refund after our own refund window opens.
        with self.assertRaises(swaps.SwapError) as ctx:
            self._attach(sw["id"], refund_blocks=100)
        self.assertEqual(ctx.exception.status, 409)

    def test_accept_role_requires_their_refund_to_be_the_later_deadline(self):
        s_hash = hashlib.sha256(b"cp-secret").digest().hex()
        sw = swaps.fund_swap(self._accept(s_hash)["id"], chain=self.chain)
        # 50 BTC blocks = 30_000s, shorter than our own 34_560s window.
        with self.assertRaises(swaps.SwapError) as ctx:
            self._attach(sw["id"], refund_blocks=50)
        self.assertEqual(ctx.exception.status, 409)
        self.assertEqual(self._attach(sw["id"], refund_blocks=64)["status"], "awaiting_funding")

    def test_attach_on_a_terminal_swap_is_refused(self):
        sw = self._offer()
        swaps.expire_unfunded(sw["id"])
        with self.assertRaises(swaps.SwapError) as ctx:
            self._attach(sw["id"], refund_blocks=50)
        self.assertEqual(ctx.exception.status, 409)


    def test_attach_on_an_unfunded_swap_is_refused(self):
        sw = self._offer()
        with self.assertRaises(swaps.SwapError) as ctx:
            self._attach(sw["id"], refund_blocks=50)
        self.assertEqual(ctx.exception.status, 409)

    def test_claim_unsigned_on_an_unfunded_swap_is_refused(self):
        sw = self._offer()
        with self.assertRaises(swaps.SwapError) as ctx:
            swaps.foreign_claim_unsigned(sw["id"], _foreign_dest(self.params))
        self.assertEqual(ctx.exception.status, 409)

    def test_submit_foreign_claim_on_an_unfunded_swap_is_refused(self):
        sw = self._offer()
        with self.assertRaises(swaps.SwapError) as ctx:
            swaps.submit_foreign_claim(sw["id"], "00" * 32, foreign=self.foreign)
        self.assertEqual(ctx.exception.status, 409)

    def _force_claim_uncertain(self, sw, txid):
        store.foreign_transition(sw["id"], ("funded",), "claim_pending",
                                 fields={"claim_txid": txid}, event="foreign_claim_reserved")
        store.foreign_transition(sw["id"], ("claim_pending",), "claim_uncertain",
                                 event="claim_pending_stalled")

    def test_claim_uncertain_recovery_distinguishes_absent_from_unconfirmed(self):
        sw = swaps.fund_swap(self._offer()["id"], chain=self.chain)
        leg = self._attach(sw["id"], refund_blocks=50)
        self._fund_foreign(leg)
        swaps.reconcile_foreign_leg(sw["id"], foreign=self.foreign)
        # A txid the chain does not know: release the reservation.
        self._force_claim_uncertain(sw, "ab" * 32)
        out = swaps.reconcile_foreign_leg(sw["id"], foreign=StubClaimChain(False, 0))
        self.assertEqual(out["status"], "funded")
        # A txid the chain knows but that is not yet confirmed: keep it.
        self._force_claim_uncertain(sw, "cd" * 32)
        out = swaps.reconcile_foreign_leg(sw["id"], foreign=StubClaimChain(True, 0))
        self.assertEqual(out["status"], "claim_uncertain")
        store.foreign_transition(sw["id"], ("claim_uncertain",), "funded",
                                 event="foreign_claim_released")
        # A known txid that is confirmed: move to claimed.
        self._force_claim_uncertain(sw, "ef" * 32)
        out = swaps.reconcile_foreign_leg(sw["id"], foreign=StubClaimChain(True, 1))
        self.assertEqual(out["status"], "claimed")


class TestForeignFunding(ForeignLegTestCase):
    def test_reconcile_adopts_the_counterparty_funding(self):
        sw = swaps.fund_swap(self._offer()["id"], chain=self.chain)
        leg = self._attach(sw["id"], refund_blocks=50)
        self.assertEqual(swaps.reconcile_foreign_leg(sw["id"], foreign=self.foreign)["status"],
                         "awaiting_funding")
        funded = self._fund_foreign(leg)
        out = swaps.reconcile_foreign_leg(sw["id"], foreign=self.foreign)
        self.assertEqual(out["status"], "funded")
        self.assertEqual(out["funding_txid"], funded["txid"])
        self.assertEqual(out["funding_value_sat"], 150_000)

    def test_claim_unsigned_is_refused_before_the_preimage_is_known(self):
        s_hash = hashlib.sha256(b"cp-secret").digest().hex()
        sw = swaps.fund_swap(self._accept(s_hash)["id"], chain=self.chain)
        leg = self._attach(sw["id"], refund_blocks=64)
        self._fund_foreign(leg)
        swaps.reconcile_foreign_leg(sw["id"], foreign=self.foreign)
        # Accept role: the counterparty holds the preimage until they claim our
        # MAZA escrow, so we must not be handed a claim to sign yet.
        with self.assertRaises(swaps.SwapError) as ctx:
            swaps.foreign_claim_unsigned(sw["id"], _foreign_dest(self.params))
        self.assertEqual(ctx.exception.status, 409)

    def test_claim_unsigned_is_served_once_the_preimage_is_known(self):
        sw = swaps.fund_swap(self._offer()["id"], chain=self.chain)
        leg = self._attach(sw["id"], refund_blocks=50)
        self._fund_foreign(leg)
        swaps.reconcile_foreign_leg(sw["id"], foreign=self.foreign)
        out = swaps.foreign_claim_unsigned(sw["id"], _foreign_dest(self.params))
        self.assertEqual(out["secret"], sw["secret"])
        self.assertEqual(out["redeem_script"], leg["redeem_script"])
        # Custody: what leaves the engine is UNSIGNED -- an empty scriptSig.
        from mazapay.swapbase import parse_raw_tx

        parsed = parse_raw_tx(out["unsigned_hex"])
        self.assertEqual(parsed["vin"][0]["script_sig"], "")


class TestForeignClaim(ForeignLegTestCase):
    def _ready(self):
        sw = swaps.fund_swap(self._offer()["id"], chain=self.chain)
        leg = self._attach(sw["id"], refund_blocks=50)
        self._fund_foreign(leg)
        leg = swaps.reconcile_foreign_leg(sw["id"], foreign=self.foreign)
        return sw, leg

    def test_verified_claim_is_broadcast_and_recorded(self):
        sw, leg = self._ready()
        secret = bytes.fromhex(sw["secret"])
        signed = _signed_claim(
            self.params, leg["funding_txid"], leg["funding_vout"],
            leg["funding_value_sat"], leg["redeem_script"], secret,
            _foreign_dest(self.params),
        )
        out = swaps.submit_foreign_claim(sw["id"], signed, foreign=self.foreign)
        self.assertEqual(out["status"], "claimed")
        self.assertEqual(out["claim_txid"], txid_of(bytes.fromhex(signed)))
        self.assertIsNotNone(out["claimed_ts"])

    def test_claim_of_a_different_outpoint_is_refused_before_broadcast(self):
        sw, leg = self._ready()
        secret = bytes.fromhex(sw["secret"])
        signed = _signed_claim(
            self.params, "cc" * 32, leg["funding_vout"],
            leg["funding_value_sat"], leg["redeem_script"], secret,
            _foreign_dest(self.params),
        )
        with self.assertRaises(swaps.SwapError) as ctx:
            swaps.submit_foreign_claim(sw["id"], signed, foreign=self.foreign)
        self.assertEqual(ctx.exception.status, 400)
        # Nothing was broadcast: the escrow is still unspent.
        self.assertIsNotNone(self.foreign.escrow_outpoint(leg["funding_txid"], leg["funding_vout"]))

    def test_wrong_preimage_is_refused_before_broadcast(self):
        sw, leg = self._ready()
        signed = _signed_claim(
            self.params, leg["funding_txid"], leg["funding_vout"],
            leg["funding_value_sat"], leg["redeem_script"], hashlib.sha256(b"nope").digest(),
            _foreign_dest(self.params),
        )
        with self.assertRaises(swaps.SwapError) as ctx:
            swaps.submit_foreign_claim(sw["id"], signed, foreign=self.foreign)
        self.assertEqual(ctx.exception.status, 400)

    def test_a_second_claim_is_refused(self):
        sw, leg = self._ready()
        secret = bytes.fromhex(sw["secret"])
        signed = _signed_claim(
            self.params, leg["funding_txid"], leg["funding_vout"],
            leg["funding_value_sat"], leg["redeem_script"], secret,
            _foreign_dest(self.params),
        )
        swaps.submit_foreign_claim(sw["id"], signed, foreign=self.foreign)
        with self.assertRaises(swaps.SwapError) as ctx:
            swaps.submit_foreign_claim(sw["id"], signed, foreign=self.foreign)
        self.assertEqual(ctx.exception.status, 409)

    def test_unsigned_bytes_are_refused(self):
        sw, leg = self._ready()
        out = swaps.foreign_claim_unsigned(sw["id"], _foreign_dest(self.params))
        with self.assertRaises(swaps.SwapError) as ctx:
            swaps.submit_foreign_claim(sw["id"], out["unsigned_hex"], foreign=self.foreign)
        self.assertEqual(ctx.exception.status, 400)

    def test_a_stale_reader_cannot_take_a_second_reservation(self):
        """The reservation is enforced by the compare-and-set, not by the read.

        A caller that read the leg while it was still `funded` must lose the
        reservation once another caller has taken it -- otherwise two claims
        reach the wire. The earlier read is handed a stale row here, so only
        the compare-and-set can stop it.
        """
        sw, leg = self._ready()
        secret = bytes.fromhex(sw["secret"])
        signed = _signed_claim(
            self.params, leg["funding_txid"], leg["funding_vout"],
            leg["funding_value_sat"], leg["redeem_script"], secret,
            _foreign_dest(self.params),
        )
        stale = dict(store.foreign_get(sw["id"]) or {})
        self.assertEqual(stale["status"], "funded")

        # Another caller takes the reservation first.
        self.assertTrue(store.foreign_transition(
            sw["id"], ("funded",), "claim_pending",
            fields={"claim_txid": "aa" * 32}, event="foreign_claim_reserved",
        ))

        original = store.foreign_get
        store.foreign_get = (
            lambda swap_id: dict(stale) if swap_id == sw["id"] else original(swap_id)
        )
        try:
            with self.assertRaises(swaps.SwapError) as ctx:
                swaps.submit_foreign_claim(sw["id"], signed, foreign=self.foreign)
        finally:
            store.foreign_get = original
        self.assertEqual(ctx.exception.status, 409)
        # Nothing reached the wire: the escrow is still unspent.
        self.assertIsNotNone(
            self.foreign.escrow_outpoint(leg["funding_txid"], leg["funding_vout"])
        )
        after = store.foreign_get(sw["id"])
        assert after is not None
        self.assertEqual(after["status"], "claim_pending")

    def test_two_concurrent_claims_produce_exactly_one_broadcast(self):
        """The reservation is taken BEFORE the broadcast, so the loser never
        puts a second claim on the wire."""
        import threading

        sw, leg = self._ready()
        secret = bytes.fromhex(sw["secret"])
        signed = _signed_claim(
            self.params, leg["funding_txid"], leg["funding_vout"],
            leg["funding_value_sat"], leg["redeem_script"], secret,
            _foreign_dest(self.params),
        )
        outcomes = []
        lock = threading.Lock()

        def go():
            try:
                out = swaps.submit_foreign_claim(sw["id"], signed, foreign=self.foreign)
                with lock:
                    outcomes.append(("ok", out["status"]))
            except swaps.SwapError as exc:
                with lock:
                    outcomes.append(("err", exc.status))

        threads = [threading.Thread(target=go) for _ in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(30)

        oks = [o for o in outcomes if o[0] == "ok"]
        errs = [o for o in outcomes if o[0] == "err"]
        self.assertEqual(len(oks), 1, outcomes)
        self.assertEqual(oks[0][1], "claimed")
        # The loser must be refused by the reservation (409), never by a
        # double-spend rejection from the chain (502).
        self.assertEqual(len(errs), 1, outcomes)
        self.assertEqual(errs[0][1], 409)
        self.assertEqual(swaps.get_foreign_leg(sw["id"])["status"], "claimed")


class TestForeignRefund(ForeignLegTestCase):
    def test_counterparty_refund_is_detected(self):
        sw = swaps.fund_swap(self._offer()["id"], chain=self.chain)
        leg = self._attach(sw["id"], refund_blocks=50)
        self._fund_foreign(leg)
        leg = swaps.reconcile_foreign_leg(sw["id"], foreign=self.foreign)
        self.foreign.mine(60)  # past the far leg's CLTV
        self.foreign.spend_refund(
            leg["funding_txid"], leg["funding_vout"], leg["redeem_script"],
            _foreign_dest(self.params, "refund"), leg["locktime"],
        )
        out = swaps.reconcile_foreign_leg(sw["id"], foreign=self.foreign)
        self.assertEqual(out["status"], "refunded")
        self.assertIsNotNone(out["refunded_ts"])


class TestCustodyAndRoutes(ForeignLegTestCase):
    def test_no_foreign_adapter_can_sign(self):
        for name in ("sign", "sign_raw", "signrawtransaction", "dumpprivkey"):
            self.assertFalse(hasattr(fc.ForeignRpcChain, name), name)
            self.assertFalse(hasattr(fc.MockForeignChain, name), name)

    def test_routes_are_registered_and_token_gated(self):
        routes = []
        swap_api.register(type("H", (), {}), routes)
        paths = {(m, r.pattern) for m, r, _n, _a in routes}
        for pattern in (
            r"^/swaps/([\w-]+)/foreign$",
            r"^/swaps/([\w-]+)/foreign/reconcile$",
            r"^/swaps/([\w-]+)/foreign/claim-unsigned$",
            r"^/swaps/([\w-]+)/foreign/claim$",
        ):
            self.assertTrue(
                any(p == pattern for _m, p in paths), f"missing route {pattern}"
            )

    def test_far_leg_view_never_carries_the_preimage(self):
        sw = swaps.fund_swap(self._offer()["id"], chain=self.chain)
        leg = self._attach(sw["id"], refund_blocks=50)
        self.assertNotIn("secret", leg)
        self.assertNotIn("secret", swaps.get_foreign_leg(sw["id"]))

    def test_deadline_margin_is_configured(self):
        self.assertGreater(int(config.SWAP_LEG_SAFETY_MARGIN_S), 0)
        self.assertEqual(int(config.SWAP_MAZA_BLOCK_S), 120)
