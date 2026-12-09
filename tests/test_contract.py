"""Cross-implementation swap contract: engine <-> mobile wallet.

Runs tools/contract_check.sh, which drives real engine output through the
Java wallet's parser and claim signer and verifies the signed bytes back in
Python. Skipped when the JDK or the mobile wallet checkout is absent - the
rest of the suite stays offline and dependency-free.
"""
import os
import shutil
import subprocess
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
SCRIPT = os.path.join(REPO, "tools", "contract_check.sh")
WALLET = os.environ.get("MAZA_MOBILE_WALLET", "/root/maza-mobile-wallet")


def _wallet_present() -> bool:
    return os.path.isdir(
        os.path.join(WALLET, "android", "src", "com", "mazawallet", "crypto")
    )


def _scratch_available() -> bool:
    """The harness compiles into a temp dir and the fixture needs a scratch DB.

    The read-only sandbox gate runs the whole suite with an unwritable TMPDIR
    to prove nothing writes where it should not; this test genuinely needs a
    scratch directory, so it skips there rather than failing the gate.

    Probed with the same command the script uses: tempfile.gettempdir() falls
    back to /tmp when TMPDIR is unusable, which would let the test start and
    then die inside mktemp.
    """
    try:
        proc = subprocess.run(["mktemp", "-d"], capture_output=True, text=True, timeout=30)
        if proc.returncode != 0:
            return False
        shutil.rmtree(proc.stdout.strip(), ignore_errors=True)
        return True
    except (OSError, subprocess.SubprocessError):
        return False


@unittest.skipUnless(shutil.which("javac"), "javac not available")
@unittest.skipUnless(_wallet_present(), f"mobile wallet checkout not at {WALLET}")
@unittest.skipUnless(_scratch_available(), "no scratch dir (read-only sandbox)")
class TestWalletContract(unittest.TestCase):
    def test_wallet_parses_engine_swap_and_signs_a_valid_claim(self):
        proc = subprocess.run(
            ["bash", SCRIPT, WALLET],
            capture_output=True,
            text=True,
            timeout=600,
            cwd=REPO,
        )
        self.assertEqual(
            proc.returncode, 0,
            "contract check failed\n--- stdout ---\n" + proc.stdout
            + "\n--- stderr ---\n" + proc.stderr,
        )
        # Both directions must have run, not just the last one.
        self.assertIn("wallet parsed the engine's swap", proc.stdout)
        self.assertIn("valid spend of the engine's escrow", proc.stdout)
        self.assertIn("txid matches the Java implementation", proc.stdout)
