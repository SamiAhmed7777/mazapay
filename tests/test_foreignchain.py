"""Offline tests for the counterparty-chain adapters (mazapay.foreignchain).

Everything here runs against MockForeignChain, plus ForeignRpcChain against a
scripted fake JSON-RPC transport. A real-node test would need an RPC endpoint
and is out of scope for the offline suite. The mock keeps real UTXO
bookkeeping and real script bytes, so secret extraction and refund recognition
are exercised against genuine scriptSigs.
"""
import hashlib
import json
import os
import unittest

# Must precede any mazapay import: config.DB_PATH freezes at import time, and
# test_swaps relies on this variable for per-test DB isolation.
os.environ.setdefault("MAZAPAY_DB", "/tmp/mazapay-swaps-test.sqlite3")

from mazapay import config, foreignchain as fc  # noqa: E402
from mazapay.swapbase import (
    b58check_decode,
    build_htlc_redeem,
    extract_claim_secret,
    is_refund_spend,
)

CLAIM_PUB = b"\x02" + b"\x11" * 32
REFUND_PUB = b"\x03" + b"\x22" * 32


def _secret(label: str) -> bytes:
    return hashlib.sha256(label.encode()).digest()


def _redeem(secret_hash: bytes, locktime: int = 900000) -> bytes:
    return build_htlc_redeem(secret_hash, CLAIM_PUB, REFUND_PUB, locktime)


class TestForeignParams(unittest.TestCase):
    def test_known_chains_resolve(self):
        for code in ("BTC", "LTC", "DOGE"):
            self.assertEqual(fc.params_for(code).code, code)

    def test_case_and_whitespace_are_normalised(self):
        self.assertEqual(fc.params_for(" btc ").code, "BTC")

    def test_unknown_chain_is_a_clear_error(self):
        with self.assertRaises(fc.ForeignChainError):
            fc.params_for("XRP")
        with self.assertRaises(fc.ForeignChainError):
            fc.params_for(None)

    def test_escrow_address_uses_the_chain_p2sh_version(self):
        redeem = _redeem(hashlib.sha256(b"x").digest())
        for code, version in (("BTC", 5), ("LTC", 0x32), ("DOGE", 0x16)):
            addr = fc.params_for(code).escrow_address(redeem)
            got, _ = b58check_decode(addr)
            self.assertEqual(got, version, code)


class TestMockLifecycle(unittest.TestCase):
    def setUp(self):
        self.p = fc.params_for("BTC")
        self.chain = fc.MockForeignChain(self.p, height=800_000)
        self.secret = _secret("lifecycle")
        self.secret_hash = hashlib.sha256(self.secret).digest()
        self.redeem = _redeem(self.secret_hash)
        self.address = self.p.escrow_address(self.redeem)

    def _fund(self):
        funded = self.chain.fund_escrow(self.address, self.redeem.hex(), 150_000)
        self.chain.mine(1)
        return funded

    def test_funding_is_observed_with_height_and_confirmations(self):
        funded = self._fund()
        self.assertEqual(funded["satoshis"], 150_000)
        self.assertEqual(funded["height"], 800_000)
        self.assertEqual(self.chain.confirmations(funded["txid"]), 2)

    def test_find_funding_returns_the_escrow_outpoint(self):
        funded = self._fund()
        seen = self.chain.find_funding(self.address, 0)
        self.assertIsNotNone(seen)
        self.assertEqual(seen["txid"], funded["txid"])
        self.assertEqual(seen["vout"], funded["vout"])
        self.assertEqual(seen["satoshis"], 150_000)

    def test_find_funding_since_excludes_older_blocks(self):
        self._fund()
        self.assertIsNone(self.chain.find_funding(self.address, 800_001))

    def test_spent_escrow_is_not_reported_as_funding(self):
        funded = self._fund()
        claimer = self.chain.new_address("claim")
        self.chain.spend_claim(
            funded["txid"], funded["vout"], self.secret, self.redeem.hex(), claimer
        )
        # A claimed (spent) escrow is no longer live funding.
        self.assertIsNone(self.chain.find_funding(self.address, 0))

    def test_claim_spend_yields_the_secret_back(self):
        funded = self._fund()
        claimer = self.chain.new_address("claim")
        txid = self.chain.spend_claim(
            funded["txid"], funded["vout"], self.secret, self.redeem.hex(), claimer
        )
        spend = self.chain.find_spend(
            funded["txid"], funded["vout"], 800_000, self.chain.height()
        )
        self.assertTrue(spend["found"])
        self.assertEqual(spend["txid"], txid)
        got = extract_claim_secret(bytes.fromhex(spend["script_sig"]), self.secret_hash)
        self.assertEqual(got, self.secret)

    def test_refund_spend_is_recognised_and_not_a_claim(self):
        locktime = 800_002
        redeem = _redeem(self.secret_hash, locktime)
        address = self.p.escrow_address(redeem)
        f2 = self.chain.fund_escrow(address, redeem.hex(), 150_000)
        self.chain.mine(2)
        redeemer = self.chain.new_address("refund")
        self.chain.spend_refund(f2["txid"], f2["vout"], redeem.hex(), redeemer, locktime)
        spend = self.chain.find_spend(f2["txid"], f2["vout"], 800_000, self.chain.height())
        self.assertTrue(spend["found"])
        script_sig = bytes.fromhex(spend["script_sig"])
        self.assertTrue(is_refund_spend(script_sig, redeem))
        self.assertIsNone(extract_claim_secret(script_sig, self.secret_hash))

    def test_double_spend_is_refused(self):
        funded = self._fund()
        dest = self.chain.new_address("d")
        self.chain.spend_claim(
            funded["txid"], funded["vout"], self.secret, self.redeem.hex(), dest
        )
        with self.assertRaises(fc.ForeignChainError):
            self.chain.spend_claim(
                funded["txid"], funded["vout"], self.secret, self.redeem.hex(), dest
            )

    def test_refund_before_locktime_is_refused(self):
        funded = self._fund()
        dest = self.chain.new_address("d")
        with self.assertRaises(fc.ForeignChainError):
            self.chain.spend_refund(
                funded["txid"], funded["vout"], self.redeem.hex(), dest, 900000
            )

    def test_broadcast_failure_flag(self):
        funded = self._fund()
        self.chain.fail_next_broadcast = "test-flush"
        dest = self.chain.new_address("d")
        with self.assertRaises(fc.ForeignChainError):
            self.chain.spend_claim(
                funded["txid"], funded["vout"], self.secret, self.redeem.hex(), dest
            )
        self.assertIsNone(self.chain.fail_next_broadcast)

    def test_wrong_redeem_script_is_refused(self):
        other = _redeem(hashlib.sha256(b"other").digest())
        with self.assertRaises(fc.ForeignChainError):
            self.chain.fund_escrow(self.address, other.hex(), 150_000)


class TestRpcAdapter(unittest.TestCase):
    """ForeignRpcChain against a scripted fake JSON-RPC transport."""

    def _chain_with(self, answers):
        calls = []
        chain = fc.ForeignRpcChain(fc.params_for("BTC"), "http://rpc.invalid", "", "")

        def fake_call(method, *params):
            # RPC params may contain lists; hash them deterministically.
            key = (method, json.dumps(list(params), sort_keys=True))
            calls.append((method, params))
            if key not in answers:
                raise AssertionError(f"unexpected rpc call {method} {params!r}")
            v = answers[key]
            if isinstance(v, Exception):
                raise v
            return v

        chain._call = fake_call  # noqa: SLF001 - the seam under test
        return chain, calls

    def test_height_reads_getblockcount(self):
        chain, calls = self._chain_with({("getblockcount", "[]"): 812_345})
        self.assertEqual(chain.height(), 812_345)
        self.assertEqual(calls[0][0], "getblockcount")

    def test_confirmations_via_getrawtransaction(self):
        chain, _ = self._chain_with(
            {("getrawtransaction", json.dumps(["ab" * 32, True])): {"confirmations": 4}}
        )
        self.assertEqual(chain.confirmations("ab" * 32), 4)

    def test_confirmations_zero_when_spent_or_unknown(self):
        chain, _ = self._chain_with(
            {("getrawtransaction", json.dumps(["ab" * 32, True])): None}
        )
        self.assertEqual(chain.confirmations("ab" * 32), 0)

    def test_confirmations_zero_when_node_lacks_the_tx(self):
        chain, _ = self._chain_with(
            {("getrawtransaction", json.dumps(["ab" * 32, True])): fc.ForeignChainError("no tx")}
        )
        self.assertEqual(chain.confirmations("ab" * 32), 0)

    def test_find_funding_scans_the_utxo_set(self):
        # The real adapter uses wallet-free scantxoutset, not block scanning.
        unspent = [
            {
                "txid": "bb" * 32,
                "vout": 0,
                "amount": 0.0015,
                "confirmations": 3,
                "scriptPubKey": "a914" + "11" * 20 + "87",
            }
        ]
        chain, calls = self._chain_with(
            {
                ("scantxoutset", json.dumps(["start", ["addr(addr)"]])): {"unspents": unspent},
                ("getblockcount", "[]"): 800_000,
            }
        )
        seen = chain.find_funding("addr", 0)
        self.assertIsNotNone(seen)
        self.assertEqual(seen["txid"], "bb" * 32)
        self.assertEqual(seen["satoshis"], 150_000)
        self.assertEqual(seen["height"], 799_998)  # tip - confs + 1
        self.assertTrue(any(m == "scantxoutset" for m, _ in calls))

    def test_find_funding_none_when_scan_is_empty(self):
        chain, _ = self._chain_with(
            {
                ("scantxoutset", json.dumps(["start", ["addr(addr)"]])): {"unspents": []},
                ("getblockcount", "[]"): 800_000,
            }
        )
        self.assertIsNone(chain.find_funding("addr", 0))

    def test_find_funding_none_when_node_unreachable(self):
        # A recovery probe must not raise on a dead node; it returns None.
        chain, _ = self._chain_with(
            {("scantxoutset", json.dumps(["start", ["addr(addr)"]])): fc.ForeignChainError("down")}
        )
        self.assertIsNone(chain.find_funding("addr", 0))

    def test_broadcast_returns_the_txid(self):
        raw = fc.serialize_raw_tx(
            inputs=[("aa" * 32, 0, b"", 0xFFFFFFFF)],
            outputs=[(100_000, bytes.fromhex("76a914" + "22" * 20 + "88ac"))],
            locktime=0,
        )
        expected = fc.txid_of(raw)
        chain, _ = self._chain_with({("sendrawtransaction", json.dumps([raw.hex()])): expected})
        self.assertEqual(chain.broadcast(raw.hex()), expected)

    def test_rpc_error_surfaces_as_foreign_chain_error(self):
        chain, _ = self._chain_with({("getblockcount", "[]"): fc.ForeignChainError("boom")})
        with self.assertRaises(fc.ForeignChainError):
            chain.height()

    def test_rpc_transport_requires_a_url(self):
        with self.assertRaises(fc.ForeignChainError):
            fc.ForeignRpcChain(fc.params_for("BTC"), "", "", "")

    def test_escrow_outpoint_maps_gettxout(self):
        chain, _ = self._chain_with(
            {
                ("gettxout", json.dumps(["ab" * 32, 0, True])): {
                    "value": 0.0015,
                    "confirmations": 2,
                    "scriptPubKey": {"hex": "a914" + "33" * 20 + "87"},
                }
            }
        )
        out = chain.escrow_outpoint("ab" * 32, 0)
        self.assertEqual(out["satoshis"], 150_000)
        self.assertEqual(out["confirmations"], 2)

    def test_escrow_outpoint_none_when_spent(self):
        chain, _ = self._chain_with({("gettxout", json.dumps(["ab" * 32, 0, True])): None})
        self.assertIsNone(chain.escrow_outpoint("ab" * 32, 0))


class TestCustodyFreeSurface(unittest.TestCase):
    def test_no_signing_or_key_methods_on_adapters(self):
        for cls in (fc.ForeignRpcChain, fc.MockForeignChain):
            names = {n for n in dir(cls) if not n.startswith("_")}
            banned = {"sign", "signraw", "signrawtransaction", "wif", "privkey", "dumpprivkey"}
            self.assertEqual(names & banned, set(), cls.__name__)

    def _clear_env(self):
        saved = {k: os.environ.pop(k) for k in list(os.environ) if k.startswith("MAZAPAY_FOREIGN_")}
        return saved

    def test_factory_uses_mock_without_rpc_url(self):
        saved = self._clear_env()
        try:
            chain = fc.get_foreign_chain("LTC")
            self.assertIsInstance(chain, fc.MockForeignChain)
        finally:
            os.environ.update(saved)
        fc.reset_mock_foreign_chain()

    def test_factory_returns_rpc_chain_with_url(self):
        saved = self._clear_env()
        os.environ["MAZAPAY_FOREIGN_BTC_RPC_URL"] = "http://rpc.invalid"
        try:
            chain = fc.get_foreign_chain("BTC")
            self.assertIsInstance(chain, fc.ForeignRpcChain)
        finally:
            # Remove ONLY the key this test set -- never clear the whole
            # environment, which would strip MAZAPAY_DB from later modules.
            os.environ.pop("MAZAPAY_FOREIGN_BTC_RPC_URL", None)
            os.environ.update(saved)


if __name__ == "__main__":
    unittest.main()
