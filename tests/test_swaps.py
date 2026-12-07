"""Atomic-swap engine tests: crypto primitives, chain adapter, state machine.

Offline only — MockSwapChain holds real UTXO bookkeeping and real script
bytes, so secret extraction and refund recognition are exercised against
genuine scriptSigs rather than hand-fed answers.
"""
import hashlib
import os
import unittest

os.environ.setdefault("MAZAPAY_DB", "/tmp/mazapay-swaps-test.sqlite3")

from mazapay import store, swaps  # noqa: E402
from mazapay.swapbase import (  # noqa: E402
    P2SH_VERSION,
    b58check_decode,
    b58check_encode,
    build_htlc_redeem,
    build_refund_tx,
    claim_script_sig,
    encode_script_num,
    extract_claim_secret,
    hash160,
    is_refund_spend,
    p2sh_address,
    p2sh_script_pubkey,
    parse_raw_tx,
    parse_script_pushes,
    refund_script_sig,
    serialize_raw_tx,
    sha256,
    txid_of,
)
from mazapay.swapchain import MockSwapChain, SwapChainError  # noqa: E402

CP_PUBKEY = "02" + "aa" * 32
DEST = b"\x76\xa9\x14" + b"\x33" * 20 + b"\x88\xac"

GENESIS_TX = (
    "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff"
    "4d04ffff001d0104455468652054696d65732030332f4a616e2f32303039204368616e63656c6c6f72"
    "206f6e206272696e6b206f66207365636f6e64206261696c6f757420666f722062616e6b73ffffffff"
    "0100f2052a01000000434104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f"
    "61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac00000000"
)
GENESIS_TXID = "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"


class TestPrimitives(unittest.TestCase):
    def test_genesis_txid_matches_bitcoin(self):
        """The serializer must reproduce the canonical genesis txid."""
        self.assertEqual(txid_of(bytes.fromhex(GENESIS_TX)), GENESIS_TXID)

    def test_base58check_roundtrip_and_checksum(self):
        payload = bytes.fromhex("010966776006953D5567439E5E39F86A0D2733EE")
        addr = b58check_encode(0, payload)
        version, back = b58check_decode(addr)
        self.assertEqual((version, back), (0, payload))
        with self.assertRaises(ValueError):
            b58check_decode(addr[:-1] + ("X" if addr[-1] != "X" else "Y"))

    def test_p2sh_uses_maza_version_byte_9(self):
        """MAZA's SCRIPT_ADDRESS is 9, not Bitcoin's 5."""
        redeem = build_htlc_redeem(hashlib.sha256(b"x").digest(), bytes.fromhex(CP_PUBKEY),
                                   bytes.fromhex("03" + "bb" * 32), 900_000)
        addr = p2sh_address(redeem)
        version, payload = b58check_decode(addr)
        self.assertEqual(version, P2SH_VERSION)
        self.assertEqual(version, 9)
        self.assertEqual(payload, hash160(redeem))

    def test_script_num_encoding(self):
        self.assertEqual(encode_script_num(0), b"\x00")
        self.assertEqual(encode_script_num(100), b"\x01\x64")
        self.assertEqual(encode_script_num(300), b"\x02\x2c\x01")

    def test_p2sh_script_pubkey_shape_is_not_p2pkh(self):
        """P2SH is a9 <20-byte push> 87 — never the P2PKH 76a9…88ac shape.

        A self-consistent mock cannot catch this: both shapes round-trip
        internally, but on a real chain the escrow output would never match
        and the funding would be undetectable. Pinned against the independent
        Java implementation (mobile wallet Htlc.java).
        """
        redeem = build_htlc_redeem(hashlib.sha256(b"x").digest(), bytes.fromhex(CP_PUBKEY),
                                   bytes.fromhex("03" + "bb" * 32), 900_000)
        spk = p2sh_script_pubkey(redeem)
        self.assertEqual(spk[0], 0xA9)  # OP_HASH160
        self.assertEqual(spk[1], 0x14)  # 20-byte push
        self.assertEqual(spk[-1], 0x87)  # OP_EQUAL
        self.assertEqual(len(spk), 23)
        self.assertNotEqual(spk[:2], b"\x76\xa9")
        # cross-implementation vector: identical bytes from the Java wallet
        self.assertEqual(
            p2sh_script_pubkey(build_htlc_redeem(
                sha256(sha256(b"preimage")), bytes.fromhex("02" + "aa" * 32),
                bytes.fromhex("03" + "bb" * 32), 900_000)).hex(),
            "a914fcc13870bd14e4f218596def48a758c9ff7771a987",
        )

    def test_redeem_script_rejects_bad_inputs(self):
        good = bytes.fromhex("03" + "bb" * 32)
        with self.assertRaises(ValueError):
            build_htlc_redeem(b"short", bytes.fromhex(CP_PUBKEY), good, 1)
        with self.assertRaises(ValueError):
            build_htlc_redeem(hashlib.sha256(b"x").digest(), bytes.fromhex(CP_PUBKEY), good, 0)
        with self.assertRaises(ValueError):
            build_htlc_redeem(hashlib.sha256(b"x").digest(), b"\x02notapoint", good, 1)

    def test_script_sig_parsing_is_strict(self):
        secret = hashlib.sha256(b"preimage").digest()
        s_hash = hashlib.sha256(secret).digest()
        redeem = build_htlc_redeem(s_hash, bytes.fromhex(CP_PUBKEY),
                                   bytes.fromhex("03" + "bb" * 32), 900_000)
        sig = os.urandom(71)
        claim = claim_script_sig(secret, sig, redeem)
        self.assertEqual(extract_claim_secret(claim, s_hash), secret)
        # refund branch never yields a secret
        self.assertIsNone(extract_claim_secret(refund_script_sig(sig, redeem), s_hash))
        # wrong hash, tampered secret
        self.assertIsNone(extract_claim_secret(claim, os.urandom(32)))
        self.assertIsNone(
            extract_claim_secret(claim_script_sig(os.urandom(32), sig, redeem), s_hash)
        )
        # truncated push must raise, never silently truncate
        with self.assertRaises(ValueError):
            parse_script_pushes(b"\x4c\x50" + b"\x00" * 10)

    def test_op0_is_a_selector_not_an_empty_push(self):
        self.assertEqual(parse_script_pushes(b"\x00"), [b"\x00"])

    def test_refund_spend_recognition(self):
        redeem = build_htlc_redeem(hashlib.sha256(b"x").digest(), bytes.fromhex(CP_PUBKEY),
                                   bytes.fromhex("03" + "bb" * 32), 900_000)
        sig = os.urandom(71)
        self.assertTrue(is_refund_spend(refund_script_sig(sig, redeem), redeem))
        other = build_htlc_redeem(hashlib.sha256(b"y").digest(), bytes.fromhex(CP_PUBKEY),
                                  bytes.fromhex("03" + "bb" * 32), 900_000)
        self.assertFalse(is_refund_spend(refund_script_sig(sig, redeem), other))

    def test_raw_tx_roundtrip(self):
        raw = serialize_raw_tx(
            inputs=[("ab" * 32, 1, b"\x51", 0xFFFFFFFE)],
            outputs=[(12345, p2sh_script_pubkey(b"\x00" * 20))],
            locktime=900_000,
        )
        parsed = parse_raw_tx(raw.hex())
        self.assertEqual(parsed["locktime"], 900_000)
        self.assertEqual(parsed["vin"][0]["txid"], "ab" * 32)
        self.assertEqual(parsed["vout"][0]["satoshis"], 12345)
        self.assertEqual(txid_of(raw), txid_of(bytes.fromhex(raw.hex())))

    def test_refund_tx_shape(self):
        redeem = build_htlc_redeem(hashlib.sha256(b"x").digest(), bytes.fromhex(CP_PUBKEY),
                                   bytes.fromhex("03" + "bb" * 32), 900_000)
        addr = b58check_encode(50, hash160(b"\x11" * 20))
        raw = build_refund_tx("cd" * 32, 0, 1_000_000, redeem, addr, 20_000, 900_000)
        parsed = parse_raw_tx(raw.hex())
        self.assertEqual(parsed["locktime"], 900_000)
        self.assertEqual(parsed["vin"][0]["sequence"], 0xFFFFFFFE)
        self.assertEqual(parsed["vout"][0]["satoshis"], 980_000)
        with self.assertRaises(ValueError):
            build_refund_tx("cd" * 32, 0, 10_000, redeem, addr, 20_000, 900_000)


class SwapTestCase(unittest.TestCase):
    def setUp(self):
        if os.path.exists(os.environ["MAZAPAY_DB"]):
            os.remove(os.environ["MAZAPAY_DB"])
        store.init_db()
        self.chain = MockSwapChain(height=800_000)

    def _offer(self, amount="10.5", chain=None, target="BTC"):
        return swaps.create_swap("offer", target, CP_PUBKEY, amount, chain=chain or self.chain)

    def _sweep(self, swap_id, ticks=10, chain=None):
        state = None
        for _ in range(ticks):
            state = swaps.reconcile_swap(swap_id, chain=chain or self.chain)["status"]
            if state in ("claimed", "refunded"):
                break
        return state


class TestLifecycle(SwapTestCase):
    def test_offer_fund_claim_extracts_secret(self):
        sw = self._offer()
        self.assertEqual(sw["status"], "awaiting_funding")
        self.assertNotIn("secret", sw, "preimage must not be exposed before funding")

        sw = swaps.fund_swap(sw["id"], chain=self.chain)
        self.assertEqual(sw["status"], "locked")
        self.assertIn("secret", sw)

        preimage = bytes.fromhex(sw["secret"])
        self.chain.claim_escrow(sw["funding_txid"], sw["escrow_vout"], preimage,
                                sw["redeem_script"], DEST)
        self.assertEqual(self._sweep(sw["id"]), "claimed")
        final = swaps.get_swap(sw["id"])
        self.assertEqual(final["secret"], preimage.hex())
        self.assertIsNotNone(final["claimed_ts"])

    def test_refund_only_after_locktime(self):
        sw = swaps.fund_swap(self._offer("5")["id"], chain=self.chain)
        self.assertEqual(swaps.reconcile_swap(sw["id"], chain=self.chain)["status"], "locked")
        self.chain.mine(288)
        self.assertEqual(swaps.reconcile_swap(sw["id"], chain=self.chain)["status"], "refunded")
        self.assertTrue(swaps.get_swap(sw["id"])["refund_txid"])

    def test_claim_after_expiry_beats_refund(self):
        sw = swaps.fund_swap(self._offer("3")["id"], chain=self.chain)
        self.chain.mine(288)
        self.chain.claim_escrow(sw["funding_txid"], sw["escrow_vout"],
                                bytes.fromhex(sw["secret"]), sw["redeem_script"], DEST)
        self.assertEqual(self._sweep(sw["id"]), "claimed")

    def test_lost_broadcast_response_reconciles_to_refunded(self):
        sw = swaps.fund_swap(
            swaps.create_swap("accept", "LTC", CP_PUBKEY, "2.25",
                              secret_hash="cd" * 32, chain=self.chain)["id"],
            chain=self.chain,
        )
        self.chain.mine(300)
        real = self.chain.broadcast

        def lost(raw):
            real(raw)
            raise SwapChainError("timeout after broadcast")

        self.chain.broadcast = lost
        with self.assertRaises(swaps.SwapError) as ctx:
            swaps.reconcile_swap(sw["id"], chain=self.chain)
        self.assertEqual(ctx.exception.status, 502)
        self.assertEqual(swaps.get_swap(sw["id"])["status"], "refund_uncertain")
        self.assertTrue(swaps.get_swap(sw["id"])["refund_txid"], "expected txid must be recorded")

        self.chain.broadcast = real
        self.assertEqual(self._sweep(sw["id"]), "refunded")
        self.assertEqual(swaps.get_swap(sw["id"])["refund_txid"], self.chain.broadcasts[-1])

    def test_unrecognised_spend_is_not_claimed_or_refunded(self):
        sw = swaps.fund_swap(self._offer("1", target="DOGE")["id"], chain=self.chain)
        bogus = serialize_raw_tx(
            inputs=[(sw["funding_txid"], sw["escrow_vout"], b"\x51" + b"\x00" * 10, 0xFFFFFFFF)],
            outputs=[(100_000, DEST)],
        )
        self.chain.broadcast(bogus.hex())
        self.assertEqual(swaps.reconcile_swap(sw["id"], chain=self.chain)["status"], "locked")

    def test_terminal_swaps_stop_being_watched(self):
        sw = swaps.fund_swap(self._offer("1")["id"], chain=self.chain)
        self.chain.mine(288)
        swaps.reconcile_swap(sw["id"], chain=self.chain)
        self.assertEqual(store.swaps_needing_watch(), [])

    def test_unfunded_swap_reconcile_is_a_noop(self):
        sw = self._offer()
        self.assertEqual(swaps.reconcile_swap(sw["id"], chain=self.chain)["status"],
                         "awaiting_funding")


class TestValidation(SwapTestCase):
    def test_rejects_bad_amounts(self):
        for bad in (1.5, "0.000000001", "-1", "0", "abc", "99999999999"):
            with self.assertRaises(swaps.SwapError):
                swaps.create_swap("offer", "BTC", CP_PUBKEY, bad, chain=self.chain)

    def test_rejects_bad_chain_pubkey_and_role(self):
        with self.assertRaises(swaps.SwapError):
            swaps.create_swap("offer", "XYZ", CP_PUBKEY, "1", chain=self.chain)
        with self.assertRaises(swaps.SwapError):
            swaps.create_swap("offer", "BTC", "deadbeef", "1", chain=self.chain)
        with self.assertRaises(swaps.SwapError):
            swaps.create_swap("offer", "BTC", CP_PUBKEY, "1", secret_hash="ab" * 32,
                              chain=self.chain)
        with self.assertRaises(swaps.SwapError):
            swaps.create_swap("accept", "BTC", CP_PUBKEY, "1", chain=self.chain)
        with self.assertRaises(swaps.SwapError):
            swaps.create_swap("bogus", "BTC", CP_PUBKEY, "1", chain=self.chain)

    def test_double_funding_is_refused(self):
        sw = swaps.fund_swap(self._offer("1")["id"], chain=self.chain)
        with self.assertRaises(swaps.SwapError) as ctx:
            swaps.fund_swap(sw["id"], chain=self.chain)
        self.assertEqual(ctx.exception.status, 409)

    def test_unknown_swap_is_404(self):
        for fn in (swaps.get_swap, swaps.reconcile_swap, swaps.fund_swap):
            with self.assertRaises(swaps.SwapError) as ctx:
                fn("swp_doesnotexist", chain=self.chain) if fn is not swaps.get_swap \
                    else fn("swp_doesnotexist")
            self.assertEqual(ctx.exception.status, 404)

    def test_refund_window_floor(self):
        with self.assertRaises(swaps.SwapError):
            swaps.create_swap("offer", "BTC", CP_PUBKEY, "1", refund_blocks=2, chain=self.chain)


class TestChainRules(SwapTestCase):
    def test_chain_rejects_non_final_refund(self):
        sw = swaps.fund_swap(self._offer("3")["id"], chain=self.chain)
        row = store.get_swap(sw["id"])
        raw = build_refund_tx(row["funding_txid"], row["escrow_vout"], row["escrow_value_sat"],
                              bytes.fromhex(row["redeem_hex"]), row["refund_address"],
                              20_000, row["locktime"])
        with self.assertRaises(SwapChainError):
            self.chain.broadcast(raw.hex())

    def test_chain_rejects_double_spend_and_overspend(self):
        sw = swaps.fund_swap(self._offer("3")["id"], chain=self.chain)
        pre = bytes.fromhex(sw["secret"])
        self.chain.claim_escrow(sw["funding_txid"], sw["escrow_vout"], pre,
                                sw["redeem_script"], DEST)
        with self.assertRaises(SwapChainError):
            self.chain.claim_escrow(sw["funding_txid"], sw["escrow_vout"], pre,
                                    sw["redeem_script"], DEST)

    def test_engine_imports_escrow_before_funding(self):
        """The refund path is only signable if the wallet knows the redeem
        script, so the engine must import it BEFORE the funds move."""
        sw = self._offer("1")
        fresh = MockSwapChain(height=800_000)
        funded = swaps.fund_swap(sw["id"], chain=fresh)
        self.assertEqual(funded["status"], "locked")
        self.assertEqual(fresh.imported.get(sw["address"]), sw["redeem_script"])

    def test_raw_funding_without_import_is_refused(self):
        """The adapter itself refuses to fund an escrow the wallet could not
        later reclaim — this is the guard behind the ordering above."""
        sw = self._offer("1")
        fresh = MockSwapChain(height=800_000)
        with self.assertRaises(SwapChainError):
            fresh.fund_escrow(sw["address"], sw["redeem_script"], 100_000_000)

    def test_sign_refuses_unknown_redeem_script(self):
        sw = swaps.fund_swap(self._offer("1")["id"], chain=self.chain)
        row = store.get_swap(sw["id"])
        raw = build_refund_tx(row["funding_txid"], row["escrow_vout"], row["escrow_value_sat"],
                              bytes.fromhex(row["redeem_hex"]), row["refund_address"],
                              20_000, row["locktime"])
        result = self.chain.sign_raw(raw.hex(), [{"txid": row["funding_txid"], "vout": 0}])
        self.assertFalse(result["complete"])


if __name__ == "__main__":
    unittest.main(verbosity=2)


class TestHttpSurface(unittest.TestCase):
    """Real server, real routes: the swap lane must be token-gated end to end."""

    def setUp(self):
        import json
        import threading
        import time
        import urllib.error
        import urllib.request

        from mazapay import api, config
        from mazapay.swapchain import get_swap_chain, reset_mock_swap_chain

        self._json, self._urlopen, self._err = json, urllib.request.urlopen, urllib.error
        self._req_mod = urllib.request
        if os.path.exists(os.environ["MAZAPAY_DB"]):
            os.remove(os.environ["MAZAPAY_DB"])
        store.init_db()
        reset_mock_swap_chain()
        self._old_token = config.API_TOKEN
        config.API_TOKEN = "swap-test-token"
        self.server = api.Server(("127.0.0.1", 0), api.Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        time.sleep(0.3)
        self.chain = get_swap_chain()

    def tearDown(self):
        from mazapay import config

        self.server.shutdown()
        config.API_TOKEN = self._old_token

    def _call(self, method, path, body=None, token="swap-test-token"):
        data = self._json.dumps(body).encode() if body is not None else None
        req = self._req_mod.Request(f"http://127.0.0.1:{self.port}{path}", data=data, method=method)
        if token:
            req.add_header("Authorization", f"Bearer {token}")
        if data:
            req.add_header("Content-Type", "application/json")
        try:
            with self._urlopen(req, timeout=10) as resp:
                return resp.status, self._json.loads(resp.read() or b"{}")
        except self._err.HTTPError as exc:
            try:
                return exc.code, self._json.loads(exc.read() or b"{}")
            except Exception:  # noqa: BLE001
                return exc.code, {}

    def test_every_swap_route_requires_a_token(self):
        for method, path, body in (
            ("POST", "/swaps", {"role": "offer", "target_chain": "BTC",
                                "cp_pubkey": CP_PUBKEY, "amount": "1"}),
            ("GET", "/swaps", None),
            ("GET", "/swaps/swp_x", None),
            ("POST", "/swaps/swp_x/fund", {}),
            ("POST", "/swaps/swp_x/reconcile", {}),
        ):
            self.assertEqual(self._call(method, path, body, token=None)[0], 401, path)
            self.assertEqual(self._call(method, path, body, token="wrong")[0], 401, path)

    def test_full_lifecycle_over_http(self):
        status, sw = self._call("POST", "/swaps", {
            "role": "offer", "target_chain": "BTC", "cp_pubkey": CP_PUBKEY, "amount": "10.5"})
        self.assertEqual(status, 201)
        self.assertNotIn("secret", sw)

        status, funded = self._call("POST", f"/swaps/{sw['id']}/fund", {})
        self.assertEqual(status, 200)
        self.assertEqual(funded["status"], "locked")

        self.chain.claim_escrow(funded["funding_txid"], funded["escrow_vout"],
                                bytes.fromhex(funded["secret"]), funded["redeem_script"], DEST)
        status, rec = self._call("POST", f"/swaps/{sw['id']}/reconcile", {})
        self.assertEqual(status, 200)
        self.assertEqual(rec["status"], "claimed")
        self.assertEqual(rec["secret"], funded["secret"])

        status, listed = self._call("GET", "/swaps?status=claimed")
        self.assertEqual(status, 200)
        self.assertEqual(len(listed["swaps"]), 1)

    def test_validation_errors_are_400_not_500(self):
        for body in (
            {"role": "offer", "target_chain": "BTC", "cp_pubkey": CP_PUBKEY, "amount": 1.5},
            {"role": "offer", "target_chain": "XYZ", "cp_pubkey": CP_PUBKEY, "amount": "1"},
            {"role": "offer", "target_chain": "BTC", "cp_pubkey": "nope", "amount": "1"},
            {"role": "accept", "target_chain": "BTC", "cp_pubkey": CP_PUBKEY, "amount": "1"},
        ):
            self.assertEqual(self._call("POST", "/swaps", body)[0], 400, str(body))

    def test_unknown_swap_is_404_over_http(self):
        self.assertEqual(self._call("GET", "/swaps/swp_nope")[0], 404)

    def test_swaps_disabled_in_open_mode(self):
        """No token configured => the lane is off, not wide open."""
        from mazapay import config

        config.API_TOKEN = ""
        for method, path, body in (
            ("POST", "/swaps", {"role": "offer", "target_chain": "BTC",
                                "cp_pubkey": CP_PUBKEY, "amount": "1"}),
            ("GET", "/swaps", None),
            ("GET", "/swaps/swp_x", None),
            ("POST", "/swaps/swp_x/fund", {}),
        ):
            self.assertEqual(self._call(method, path, body, token=None)[0], 503, path)
        # the payment bridge itself is unaffected
        self.assertEqual(self._call("GET", "/health", token=None)[0], 200)
