#!/usr/bin/env python3
"""Measure the atomic-swap engine: throughput, lifecycle latency, coverage.

Stdlib only (same rule as the rest of the service). Three sections:

  primitives  micro-benchmarks of the HTLC primitives, ops/sec + p50/p95
  lifecycle   full offer -> fund -> claim -> reconcile, and the refund path,
              timed against MockSwapChain (real UTXO + script rules, no RPC)
  coverage    statement-line coverage of the swap modules while the swap
              test suite runs (stdlib `trace` + `ast`, no third-party tool)

Every section also ASSERTS the behaviour it measures, so this is a gate and
not only a stopwatch: it exits non-zero if the lifecycle stops reaching a
terminal state or a primitive returns the wrong bytes.

    python3 tools/measure_swaps.py                 # all sections
    python3 tools/measure_swaps.py --iterations 200
    python3 tools/measure_swaps.py --json out.json
    python3 tools/measure_swaps.py --skip-coverage

Mock-chain numbers exclude daemon RPC latency by construction; the RPC
adapter is exercised by its own tests, not measured here.
"""
import argparse
import ast
import json
import os
import platform
import statistics
import sys
import tempfile
import threading
import time
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)

# The store resolves its own path from the environment at import time, so the
# scratch DB has to be in place before mazapay is imported.
_SCRATCH = tempfile.mkdtemp(prefix="mazapay-measure-")
os.environ["MAZAPAY_DB"] = os.path.join(_SCRATCH, "measure.sqlite3")

from mazapay import store, swaps  # noqa: E402
from mazapay.ripemd160 import ripemd160  # noqa: E402
from mazapay.swapbase import (  # noqa: E402
    P2SH_VERSION,
    b58check_encode,
    build_htlc_redeem,
    claim_script_sig,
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
from mazapay.swapchain import MockSwapChain  # noqa: E402

CP_PUBKEY = "02" + "aa" * 32
REFUND_PUBKEY = "03" + "bb" * 32
DEST = b"\x76\xa9\x14" + b"\x33" * 20 + b"\x88\xac"
SECRET = sha256(b"preimage")
SECRET_HASH = sha256(SECRET)
REDEEM = build_htlc_redeem(SECRET_HASH, bytes.fromhex(CP_PUBKEY),
                           bytes.fromhex(REFUND_PUBKEY), 900_000)
# Shape-only signature: these benchmarks time byte assembly, never ECDSA.
SIG = bytes.fromhex("30" + "45" * 68)
CLAIM_SIG = claim_script_sig(SECRET, SIG, REDEEM)
REFUND_SIG = refund_script_sig(SIG, REDEEM)
TX_HEX = serialize_raw_tx(
    inputs=[("11" * 32, 0, CLAIM_SIG, 0xFFFFFFFE)],
    outputs=[(1_000_000, DEST)],
    locktime=900_000,
).hex()


def _time_calls(fn, iterations, warmup=25):
    """Run fn() `iterations` times; return the per-call durations in seconds."""
    for _ in range(warmup):
        fn()
    samples = []
    for _ in range(iterations):
        t0 = time.perf_counter()
        fn()
        samples.append(time.perf_counter() - t0)
    return samples


def _stats(samples):
    ordered = sorted(samples)
    p50 = ordered[len(ordered) // 2]
    p95 = ordered[min(len(ordered) - 1, int(len(ordered) * 0.95))]
    mean = statistics.fmean(ordered)
    return {
        "n": len(ordered),
        "ops_per_sec": round(1.0 / mean, 1) if mean > 0 else None,
        "mean_ms": round(mean * 1000, 4),
        "p50_ms": round(p50 * 1000, 4),
        "p95_ms": round(p95 * 1000, 4),
    }


def _reserialize(parsed):
    """Rebuild a parsed tx from its parts (proves parse and serialize agree)."""
    return serialize_raw_tx(
        inputs=[(v["txid"], v["vout"], bytes.fromhex(v["script_sig"]), v["sequence"])
                for v in parsed["vin"]],
        outputs=[(o["satoshis"], bytes.fromhex(o["script_pubkey"]))
                 for o in parsed["vout"]],
        locktime=parsed["locktime"],
        version=parsed["version"],
    )


def bench_primitives(iterations):
    cases = {
        "ripemd160_32B": lambda: ripemd160(SECRET),
        "sha256_32B": lambda: sha256(SECRET),
        "hash160_32B": lambda: hash160(SECRET),
        "build_htlc_redeem": lambda: build_htlc_redeem(
            SECRET_HASH, bytes.fromhex(CP_PUBKEY), bytes.fromhex(REFUND_PUBKEY), 900_000),
        "p2sh_address": lambda: p2sh_address(REDEEM),
        "p2sh_script_pubkey": lambda: p2sh_script_pubkey(REDEEM),
        "b58check_encode": lambda: b58check_encode(P2SH_VERSION, hash160(REDEEM)),
        "serialize_raw_tx": lambda: serialize_raw_tx(
            [("11" * 32, 0, CLAIM_SIG, 0xFFFFFFFE)], [(1_000_000, DEST)], locktime=900_000),
        "parse_raw_tx": lambda: parse_raw_tx(TX_HEX),
        "parse_script_pushes": lambda: parse_script_pushes(CLAIM_SIG),
        "extract_claim_secret": lambda: extract_claim_secret(CLAIM_SIG, SECRET_HASH),
        "is_refund_spend_refund": lambda: is_refund_spend(REFUND_SIG, REDEEM),
        "txid_of": lambda: txid_of(bytes.fromhex(TX_HEX)),
    }

    out = {}
    for name, fn in cases.items():
        out[name] = _stats(_time_calls(fn, iterations))

    # The numbers are only meaningful if the primitives still return the right
    # bytes, so each measured path is asserted once here.
    parsed = parse_raw_tx(TX_HEX)
    spk = p2sh_script_pubkey(REDEEM)
    checks = {
        "redeem_script_starts_OP_IF": REDEEM[:1] == b"\x63",
        "p2sh_spk_shape_a914_87": spk[:2] == b"\xa9\x14" and spk[-1:] == b"\x87" and len(spk) == 23,
        "claim_secret_roundtrip": extract_claim_secret(CLAIM_SIG, SECRET_HASH) == SECRET,
        "refund_recognised": is_refund_spend(REFUND_SIG, REDEEM) is True,
        "claim_is_not_refund": is_refund_spend(CLAIM_SIG, REDEEM) is False,
        "tx_parse_serialize_roundtrip": _reserialize(parsed).hex() == TX_HEX,
        "txid_matches_parsed_prevout": parsed["vin"][0]["txid"] == "11" * 32,
        "ripemd160_len_20": len(ripemd160(SECRET)) == 20,
    }
    failed = sorted(k for k, ok in checks.items() if not ok)
    if failed:
        raise SystemExit("primitive self-check FAILED: " + ", ".join(failed))
    out["_self_checks_passed"] = len(checks)
    return out


def _sweep(swap_id, chain, ticks=10):
    state = None
    for _ in range(ticks):
        state = swaps.reconcile_swap(swap_id, chain=chain)["status"]
        if state in ("claimed", "refunded"):
            break
    return state


def bench_lifecycle(rounds):
    """Time both terminal paths end to end; assert they reach a terminal state."""
    claim_s, refund_s = [], []
    for _ in range(rounds):
        chain = MockSwapChain(height=800_000)
        store.init_db()

        t0 = time.perf_counter()
        sw = swaps.create_swap("offer", "BTC", CP_PUBKEY, "10.5", chain=chain)
        if sw["status"] != "awaiting_funding" or "secret" in sw:
            raise SystemExit("offer must not expose the preimage before funding")
        sw = swaps.fund_swap(sw["id"], chain=chain)
        if sw["status"] != "locked":
            raise SystemExit("funded swap must be locked, got " + sw["status"])
        chain.claim_escrow(sw["funding_txid"], sw["escrow_vout"],
                           bytes.fromhex(sw["secret"]), sw["redeem_script"], DEST)
        state = _sweep(sw["id"], chain)
        if state != "claimed":
            raise SystemExit("claim path did not reach claimed, got " + str(state))
        if swaps.get_swap(sw["id"])["secret"] != sw["secret"]:
            raise SystemExit("stored preimage does not match the revealed one")
        claim_s.append(time.perf_counter() - t0)

        chain2 = MockSwapChain(height=800_000)
        t0 = time.perf_counter()
        sw2 = swaps.fund_swap(
            swaps.create_swap("offer", "LTC", CP_PUBKEY, "2.25", chain=chain2)["id"],
            chain=chain2)
        chain2.mine(288)
        state2 = _sweep(sw2["id"], chain2)
        if state2 != "refunded":
            raise SystemExit("refund path did not reach refunded, got " + str(state2))
        if not swaps.get_swap(sw2["id"])["refund_txid"]:
            raise SystemExit("refunded swap has no refund txid")
        refund_s.append(time.perf_counter() - t0)

    return {
        "rounds": rounds,
        "claim_path": _stats(claim_s),
        "refund_path": _stats(refund_s),
        "note": "mock chain: excludes daemon RPC and network latency",
    }


def measure_coverage():
    """Statement-line coverage of the swap modules while tests.test_swaps runs."""
    import trace

    modules = ["ripemd160.py", "swapbase.py", "swapchain.py", "swaps.py", "swap_api.py"]
    suite = unittest.TestLoader().loadTestsFromNames(["tests.test_swaps"])
    tracer = trace.Trace(count=1, trace=0,
                         ignoredirs=[sys.prefix, sys.exec_prefix])

    def _run():
        # sys.settrace only covers the calling thread; the HTTP tests serve
        # requests on their own threads, so without this the swap_api
        # handlers would be invisible to the tracer and read as uncovered.
        threading.settrace(tracer.globaltrace)
        try:
            with open(os.devnull, "w") as sink:
                result = unittest.TextTestRunner(stream=sink, verbosity=0).run(suite)
        finally:
            threading.settrace(None)
        if not result.wasSuccessful():
            raise SystemExit("swap test suite failed under coverage tracing")

    tracer.runfunc(_run)
    hit = {}
    for (filename, lineno), n in tracer.results().counts.items():
        if n:
            hit.setdefault(os.path.abspath(filename), set()).add(lineno)

    report = {}
    for mod in modules:
        path = os.path.join(REPO, "mazapay", mod)
        with open(path, "r", encoding="utf-8") as fh:
            tree = ast.parse(fh.read(), filename=path)
        statements = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.stmt) and not (
                    isinstance(node, ast.Expr)
                    and isinstance(node.value, ast.Constant)
                    and isinstance(node.value.value, str)):
                statements.add(node.lineno)
        covered = statements & hit.get(path, set())
        report[mod] = {
            "statements": len(statements),
            "covered": len(covered),
            "percent": round(100.0 * len(covered) / len(statements), 1) if statements else None,
        }
    report["_method"] = ("stdlib trace + ast statement lines; approximate - "
                         "branch coverage and docstring lines are not counted")
    return report


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iterations", type=int, default=2000)
    ap.add_argument("--lifecycle-rounds", type=int, default=25)
    ap.add_argument("--skip-coverage", action="store_true")
    ap.add_argument("--json", default=None)
    args = ap.parse_args()

    store.init_db()
    report = {
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "cpu_count": os.cpu_count(),
            "measured_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        },
        "primitives": bench_primitives(args.iterations),
        "lifecycle": bench_lifecycle(args.lifecycle_rounds),
    }
    if not args.skip_coverage:
        report["coverage"] = measure_coverage()

    env = report["environment"]
    print("environment: python %s, %s, %s cpu" % (env["python"], env["platform"], env["cpu_count"]))
    print("primitives (%d iterations each; %d self-checks passed)"
          % (args.iterations, report["primitives"]["_self_checks_passed"]))
    for name, s in report["primitives"].items():
        if name.startswith("_"):
            continue
        print("  %-26s %10s ops/s   p50 %8.4f ms   p95 %8.4f ms"
              % (name, s["ops_per_sec"], s["p50_ms"], s["p95_ms"]))
    life = report["lifecycle"]
    print("lifecycle (%d rounds; mock chain, no RPC latency)" % life["rounds"])
    for key in ("claim_path", "refund_path"):
        s = life[key]
        print("  %-26s %10s ops/s   p50 %8.4f ms   p95 %8.4f ms"
              % (key, s["ops_per_sec"], s["p50_ms"], s["p95_ms"]))
    if "coverage" in report:
        print("coverage (statement lines while tests.test_swaps runs)")
        for name, c in report["coverage"].items():
            if name.startswith("_"):
                continue
            print("  %-26s %4d/%-4d statements   %5.1f%%"
                  % (name, c["covered"], c["statements"], c["percent"]))
        print("  method: " + report["coverage"]["_method"])

    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2, sort_keys=True)
        print("json: " + args.json)
    return 0


if __name__ == "__main__":
    sys.exit(main())
