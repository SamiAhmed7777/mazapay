"""Offline regression guard for the counterparty-chain version bytes.

`tools/verify_foreign_chains.py` proves the P2PKH/P2SH version bytes in
`mazapay/foreignchain.py` against LIVE mainnet outputs. That tool needs the
network, so it cannot run in the offline suite -- which would leave the
constants unguarded between manual runs.

This module pins the same check offline: the vectors below are REAL outputs
captured from each chain's mainnet by that tool (provenance recorded per
vector), and every assertion here is one the tool performs against live data.
If a version byte is edited without re-running the tool, these fail.

Nothing here is derived from the engine's own constants: each vector carries
the address and scriptPubKey exactly as the chain published them.
"""
import importlib.util
import os
import types
import unittest

# Must precede any mazapay import: config.DB_PATH freezes at import time, and
# test_swaps relies on this variable for per-test DB isolation.
os.environ.setdefault("MAZAPAY_DB", "/tmp/mazapay-swaps-test.sqlite3")

from mazapay import foreignchain as fc  # noqa: E402
from mazapay.swapbase import (  # noqa: E402
    b58check_decode,
    b58check_encode,
    build_htlc_redeem,
    hash160,
    p2pkh_script_pubkey_from_address,
    p2sh_script_pubkey,
)

# (address, scriptPubKey hex, provenance) captured 2026-12-09 by
# tools/verify_foreign_chains.py from live mainnet blocks.
VECTORS = {
    "BTC": {
        "p2pkh": [
            (
                "1ByQ7yQxnyZ6vQrmR6aBYoc54SBhUq4dok",
                "76a914785bd9fada9e22bbb7a2dede06a18ffb1816bb8e88ac",
                "block 00000000000000000000b5f885d875c1c7a00b6fcf4b4f988e1420bbe0e6a28e "
                "tx 2b863ebf5e7de3187e39d3ec9de5a074cdbf8d35d05ae25a5b4333d4326e687e",
            ),
            (
                "1Eg784BEp1hyboHMF3Hq2PvQwgWuWpmHBD",
                "76a91495fef7c08812995525db53bc1e11467ad936cdba88ac",
                "block 00000000000000000000b5f885d875c1c7a00b6fcf4b4f988e1420bbe0e6a28e "
                "tx 57eb08ccc0a7519b23a81f954a77d5e54c23d5d4f7bd4c20d2869c5ff2fbb4a4",
            ),
        ],
        "p2sh": [
            (
                "37jKPSmbEGwgfacCr2nayn1wTaqMAbA94Z",
                "a91442402a28dd61f2718a4b27ae72a4791d5bbdade787",
                "block 00000000000000000000b5f885d875c1c7a00b6fcf4b4f988e1420bbe0e6a28e "
                "tx 6a52dfd3ee2b214fb0146e491b4526a5b73b8e816df2ce95252ab3160b5943fe",
            ),
            (
                "39C7fxSzEACPjM78Z7xdPxhf7mKxJwvfMJ",
                "a9145249bdf2c131d43995cff42e8feee293f79297a887",
                "block 00000000000000000000b5f885d875c1c7a00b6fcf4b4f988e1420bbe0e6a28e "
                "tx 6a52dfd3ee2b214fb0146e491b4526a5b73b8e816df2ce95252ab3160b5943fe",
            ),
        ],
    },
    "LTC": {
        "p2pkh": [
            (
                "LfdYLbP9F9CpmCX6atZnHZb8KkS8T6x4DK",
                "76a914dfd88711bf5d20f2ac7049ba28d053a89186ce9288ac",
                "block 1fad4ffb5bf7f307f3dcf6124d012ca14db079860c7aaaae696389822139c294 "
                "tx 154a7a5acb810d56f303f911d3adf580dc638695d150b51b70f708f84ec1395a",
            ),
            (
                "LTJ4Lv6aw4KTjxUH6nGcBYEqH8nK6Dynth",
                "76a9145887bf11333aa704bfd1793cf185b0f6db7beb3688ac",
                "block 1fad4ffb5bf7f307f3dcf6124d012ca14db079860c7aaaae696389822139c294 "
                "tx d7c4be30bdf57794b34be1334ab4ca21eb0b00d4ae9655b5b2eb8d44b085b457",
            ),
        ],
        "p2sh": [
            (
                "MCbXHzAbcGvKRgVxhX2ZaCmB3gQQuPqewy",
                "a9143382b9034d4e337459c80cb26eef579da6e90f0787",
                "block 1fad4ffb5bf7f307f3dcf6124d012ca14db079860c7aaaae696389822139c294 "
                "tx e97597392297437807c8cc4c1a8f589928694399a1ef263fda0d8b8fa4d84ed7",
            ),
            (
                "MMug9z8KHM728Wuphuj11bJKGGVx6gj29n",
                "a91499aabd5ff97fc5fc41446462f9f3632d2076ea2f87",
                "block 1fad4ffb5bf7f307f3dcf6124d012ca14db079860c7aaaae696389822139c294 "
                "tx 370a87472cb8104b5e96bf0c36a24d0b1349d41aec09456df27cac57d129f618",
            ),
        ],
    },
    "DOGE": {
        "p2pkh": [
            (
                "D8AXXiGEZeZnMKTKnC9AWB3YUU4jfMAmYU",
                "76a914212da786d4574d8401d73ac295f34a9ebd98386b88ac",
                "block 6492136 tx 7fc91f3a754bfe6974654fd35ded05b1cd9cf772e49fefab0e93ff927ecace71",
            ),
            (
                "D85fpBH7yxcaYsxUdXjVbrwiNpy8p6WNEV",
                "76a91420427d58e38562c4df9ace81e43bdaea6a359cef88ac",
                "block 6492135 tx 3aded54e7423d3d8db84ddf1d80a9e8e19f10ae65d016eb899e2f45af1a9c8ef",
            ),
        ],
        "p2sh": [
            (
                "AEJtkzMJ4xvtXUwjWetaHhoRizeEfELFKk",
                "a914efed92494aab09df2685a8c838600f861fdb323887",
                "block 6492135 tx c6805962566b236ea064bb211d21c5acb53b96dca97313eb8a3388b8d3e90e3e",
            ),
            (
                "ADPTem7MnsWkfTR7HcJLsejBnFUCnj9JBM",
                "a914e5d2911e3550e93b144a20a74c850af0f9c0b23387",
                "block 6492135 tx 546a4b770a42f5f3f51acc09c41ec7b09061d46bda4f2410971689d8700c0fdc",
            ),
        ],
    },
}

# The constants themselves, pinned. An edit here must be re-verified with
# tools/verify_foreign_chains.py against live outputs.
EXPECTED_VERSIONS = {
    "BTC": (0x00, 0x05),
    "LTC": (0x30, 0x32),
    "DOGE": (0x1E, 0x16),
}


def _load_verifier():
    path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "tools",
        "verify_foreign_chains.py",
    )
    spec = importlib.util.spec_from_file_location("verify_foreign_chains", path)
    assert spec is not None and spec.loader is not None, path
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestRealMainnetVectors(unittest.TestCase):
    def test_version_bytes_are_the_pinned_constants(self):
        for code, (p2pkh, p2sh) in EXPECTED_VERSIONS.items():
            params = fc.params_for(code)
            self.assertEqual(params.p2pkh_version, p2pkh, code)
            self.assertEqual(params.p2sh_version, p2sh, code)

    def test_real_p2pkh_outputs_rebuild_byte_for_byte(self):
        for code, groups in VECTORS.items():
            params = fc.params_for(code)
            for address, script_hex, provenance in groups["p2pkh"]:
                version, _ = b58check_decode(address)
                self.assertEqual(
                    version, params.p2pkh_version,
                    f"{code} {address} ({provenance}) decoded to version {version}",
                )
                rebuilt = p2pkh_script_pubkey_from_address(address, params.p2pkh_version)
                self.assertEqual(
                    rebuilt.hex(), script_hex,
                    f"{code} {address} ({provenance}) scriptPubKey mismatch",
                )

    def test_real_p2sh_outputs_carry_the_on_chain_hash(self):
        for code, groups in VECTORS.items():
            params = fc.params_for(code)
            for address, script_hex, provenance in groups["p2sh"]:
                script = bytes.fromhex(script_hex)
                self.assertEqual(
                    (script[0], script[1], script[-1]), (0xA9, 0x14, 0x87),
                    f"{code} {address} ({provenance}) is not a P2SH scriptPubKey",
                )
                version, payload = b58check_decode(address)
                self.assertEqual(
                    payload, script[2:22],
                    f"{code} {address} ({provenance}) payload != on-chain hash",
                )
                self.assertEqual(
                    version, params.p2sh_version,
                    f"{code} {address} ({provenance}) rendered with version {version}",
                )
                self.assertEqual(
                    b58check_encode(params.p2sh_version, payload), address,
                    f"{code} {address} ({provenance}) does not re-encode to itself",
                )

    def test_an_address_from_another_chain_is_refused(self):
        btc = VECTORS["BTC"]["p2pkh"][0][0]
        for code in ("LTC", "DOGE"):
            params = fc.params_for(code)
            with self.assertRaises(ValueError):
                p2pkh_script_pubkey_from_address(btc, params.p2pkh_version)

    def test_escrow_address_matches_the_live_p2sh_shape(self):
        redeem = build_htlc_redeem(
            bytes.fromhex("6c60f404f8167a38fc70eaf8aa17ac351023bef86bcb9d1086a19afe95bd5333"),
            b"\x02" + b"\x11" * 32,
            b"\x03" + b"\x22" * 32,
            900000,
        )
        for code in VECTORS:
            params = fc.params_for(code)
            address = params.escrow_address(redeem)
            version, payload = b58check_decode(address)
            self.assertEqual(version, params.p2sh_version, code)
            self.assertEqual(payload, hash160(redeem), code)
            self.assertEqual(p2sh_script_pubkey(redeem), b"\xa9\x14" + payload + b"\x87", code)


class TestVerifierRejectsAWrongVersionByte(unittest.TestCase):
    """The offline vectors only guard anything if the check can fail."""

    def setUp(self):
        self.verifier = _load_verifier()

    def test_a_real_output_under_the_right_params_passes(self):
        params = fc.params_for("BTC")
        result = self.verifier.Result("BTC")
        address, script_hex, provenance = VECTORS["BTC"]["p2pkh"][0]
        self.verifier.check_output(result, params, "p2pkh", address, script_hex, provenance)
        self.assertEqual(result.failures, [])
        self.assertEqual(result.p2pkh_ok, 1)

    def test_the_same_output_under_another_chains_params_fails(self):
        params = fc.params_for("LTC")
        result = self.verifier.Result("LTC")
        address, script_hex, provenance = VECTORS["BTC"]["p2pkh"][0]
        self.verifier.check_output(result, params, "p2pkh", address, script_hex, provenance)
        self.assertEqual(result.p2pkh_ok, 0)
        self.assertTrue(result.failures)
        self.assertIn("version", result.failures[0])

    def test_a_p2sh_payload_that_does_not_match_the_script_fails(self):
        params = fc.params_for("BTC")
        result = self.verifier.Result("BTC")
        address, _, provenance = VECTORS["BTC"]["p2sh"][0]
        wrong_script = "a914" + "00" * 20 + "87"
        self.verifier.check_output(result, params, "p2sh", address, wrong_script, provenance)
        self.assertEqual(result.p2sh_ok, 0)
        self.assertTrue(result.failures)

    def test_a_p2sh_output_rendered_with_another_version_is_not_counted(self):
        """A wrong engine constant must not be able to pass on live outputs.

        A BTC P2SH output checked under DOGE parameters binds the payload
        correctly but is rendered with 0x05, not DOGE's 0x16 -- so it proves
        nothing about the engine's constant and must not count as verified.
        """
        params = fc.params_for("DOGE")
        result = self.verifier.Result("DOGE")
        address, script_hex, provenance = VECTORS["BTC"]["p2sh"][0]
        self.verifier.check_output(result, params, "p2sh", address, script_hex, provenance)
        self.assertEqual(result.p2pkh_ok, 0)
        self.assertEqual(result.p2sh_ok, 0)
        self.assertEqual(result.failures, [])
        self.assertEqual(len(result.other_renders), 1)
        self.assertEqual(result.p2sh_versions_seen, {0x05: 1})

    def test_a_wrong_scriptpubkey_for_a_real_address_fails(self):
        """The tool must compare script bytes, not merely decode the address."""
        params = fc.params_for("BTC")
        result = self.verifier.Result("BTC")
        address, script_hex, provenance = VECTORS["BTC"]["p2pkh"][0]
        wrong_script = "76a914" + "00" * 20 + "88ac"
        self.assertNotEqual(wrong_script, script_hex)
        self.verifier.check_output(result, params, "p2pkh", address, wrong_script, provenance)
        self.assertEqual(result.p2pkh_ok, 0)
        self.assertTrue(result.failures)
        self.assertIn("scriptPubKey mismatch", result.failures[0])

    def test_an_escrow_address_for_another_redeem_script_fails(self):
        """The escrow check must bind the address payload to this redeem script."""
        redeem = build_htlc_redeem(
            bytes.fromhex("6c60f404f8167a38fc70eaf8aa17ac351023bef86bcb9d1086a19afe95bd5333"),
            b"\x02" + b"\x11" * 32,
            b"\x03" + b"\x22" * 32,
            900000,
        )
        result = self.verifier.Result("BTC")
        impostor = types.SimpleNamespace(
            p2sh_version=0x05,
            escrow_address=lambda _redeem: b58check_encode(0x05, hash160(b"another script")),
        )
        self.verifier.check_escrow_path(result, impostor)
        self.assertTrue(result.failures)
        self.assertIn("hash160(redeem script)", result.failures[0])

    def test_an_escrow_address_with_the_wrong_version_fails(self):
        redeem = build_htlc_redeem(
            bytes.fromhex("6c60f404f8167a38fc70eaf8aa17ac351023bef86bcb9d1086a19afe95bd5333"),
            b"\x02" + b"\x11" * 32,
            b"\x03" + b"\x22" * 32,
            900000,
        )
        result = self.verifier.Result("BTC")
        impostor = types.SimpleNamespace(
            p2sh_version=0x32,
            escrow_address=lambda r: b58check_encode(0x05, hash160(r)),
        )
        self.verifier.check_escrow_path(result, impostor)
        self.assertTrue(result.failures)
        self.assertIn("carries version", result.failures[0])
