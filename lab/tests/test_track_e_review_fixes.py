"""Regression tests for the Track E findings of the 2026-12-20 independent review wave.

Fast and offline: no real lattice reduction beyond one 8-dimensional profile row, and `rotate_retest`
runs against an in-memory fake chain (the live-chain test in `tests/integration/lab-signer-swap`
calls the same module). One test per fixed finding: 14B-9/10/11/12 (run_e), 14B-15 (lattice_profile),
14B-17/18/105 (evaluator), 14B-19/20 (solver), 14B-21 (generator), 14B-29/30 (rotate_retest),
14B-98 (leak_models).
"""

import argparse
import json
import sys

import pytest
from eth_account import Account

import lab.track_e.experiments.rotate_retest as rr
import lab.track_e.experiments.run_e as run_e
from lab.common.curves import load_d1
from lab.common.ec import mul
from lab.common.hashing import key_fingerprint
from lab.common.runner import RunConfig
from lab.track_e.evaluator.hnp_eval import evaluate_hnp
from lab.track_e.experiments.lattice_profile import profile_case
from lab.track_e.generator.target import EcdsaNonceTarget
from lab.track_e.leak_models import hnp_from_window
from lab.track_e.solver import solve_e


# ------------------------------------------------------------------ run_e (14B-9, 10, 11, 12)
def test_sweep_with_no_seeds_reports_zero_rate_and_the_full_interval():
    """No seeds = no trials: a rate of 0.0 over a (0, 1) Wilson interval, never a ZeroDivisionError."""
    rows = run_e.sweep([], None)
    assert rows and all(r["trials"] == 0 for r in rows)
    assert all(r["success_rate"] == 0.0 and (r["ci_low"], r["ci_high"]) == (0.0, 1.0) for r in rows)
    assert run_e.sweep_rows([24, 32], lambda v, s: True, [], "N") == [
        {"N": 24, "trials": 0, "recovered": 0, "rate": 0.0, "ci_low": 0.0, "ci_high": 1.0},
        {"N": 32, "trials": 0, "recovered": 0, "rate": 0.0, "ci_low": 0.0, "ci_high": 1.0},
    ]


def test_cli_rejects_non_positive_seeds_and_malformed_ns():
    """A mistyped CLI argument is an argparse error (exit 2), not a traceback."""
    for argv in (["--seeds", "0"], ["--seeds", "-3"], ["--seeds", "x"], ["--sweep-n", "--ns", "abc"]):
        with pytest.raises(SystemExit) as exc:
            run_e.main(argv)
        assert exc.value.code == 2, argv
    assert run_e._seeds_arg("10") == 10
    assert run_e._ns_arg("24, 32") == [24, 32]
    assert run_e._ns_arg("") is None          # falls back to P521_N_GRID
    for bad in ("0", "-1", "x"):
        with pytest.raises(argparse.ArgumentTypeError):
            run_e._seeds_arg(bad)
    with pytest.raises(argparse.ArgumentTypeError):
        run_e._ns_arg("24,,x")


def test_rejected_claim_keeps_its_reason_and_the_artifact_matches_the_returned_dict(tmp_path, monkeypatch):
    c = load_d1()["toy32"]
    d, Q = 123456789, mul(c, 123456789, c.G)
    monkeypatch.setattr(run_e, "biased_signatures", lambda _c, n, bits, seed: (d, Q, [("h", "r", "s")] * n))

    # a candidate the independent check cannot even parse: the row records WHY it was rejected
    monkeypatch.setattr(run_e, "recover_msb", lambda *_a, **_k: ("not-a-number", {"lattice_dim": 8}))
    out = run_e.run_profile("E_nonce_bias", [1], tmp_path)
    assert out["rows"][0] == {
        "seed": 1, "solver_claimed": True, "verified": False,
        "verification_error": "ValueError: invalid literal for int() with base 10: 'not-a-number'",
    }
    assert out["claims_rejected"] == 1 and out["recovered"] == 0
    # run_dir is set BEFORE the artifact is written, so disk and return value agree
    on_disk = json.loads((tmp_path / "track-e" / out["run_dir"].rsplit("/", 1)[-1] / "sweep.json").read_text())
    assert on_disk == out and on_disk["run_dir"] == out["run_dir"]

    # a well-formed but wrong candidate keeps the plain three-key row
    monkeypatch.setattr(run_e, "recover_msb", lambda *_a, **_k: (d + 1, {"lattice_dim": 8}))
    out = run_e.run_profile("E_nonce_bias", [1], None)
    assert out["rows"][0] == {"seed": 1, "solver_claimed": True, "verified": False}


# ------------------------------------------------------------------ lattice_profile / leak_models
def test_profile_case_reports_an_error_row_instead_of_raising():
    """A configuration that builds no lattice is an `error` row, never a KeyError/ValueError."""
    for model, params in (("window", {"high_bits": 128, "low_bits": 128}),      # no hidden bits left
                          ("msb_known", {"known_bits": 256}),
                          ("msb_zero", {"zero_msb_bits": 256})):               # no nonce range left
        row = profile_case("secp256k1", model, 6, params, 1)
        assert set(row) == {"curve", "curve_bits", "model", "leak_params", "n_signatures", "leaked_bits",
                            "seed", "error", "seconds", "candidate", "recovered"}, row
        assert row["error"] and row["candidate"] is False and row["recovered"] is False
    ok = profile_case("secp256k1", "msb_zero", 6, {"zero_msb_bits": 128}, 1)
    assert "error" not in ok and ok["recovered"] is True


def test_hnp_from_window_rejects_a_window_without_hidden_bits():
    c = load_d1()["secp256k1"]
    for high, low in ((128, 128), (200, 100), (300, 0)):
        with pytest.raises(ValueError, match="no hidden nonce bits"):
            hnp_from_window(c, [], [], high, [], low)
    _t, _a, B = hnp_from_window(c, [], [], 128, [], 120)
    assert B == 1 << 8


# ------------------------------------------------------------------ evaluator (14B-17, 18, 105)
def _evaluate(tmp_path, truth_files: dict, candidate: dict):
    c = load_d1()["toy32"]
    truth, public = tmp_path / "truth", tmp_path / "public"
    truth.mkdir(exist_ok=True)
    public.mkdir(exist_ok=True)
    Q = mul(c, 4242, c.G)
    (truth / "public_key.json").write_text(json.dumps({"curve": c.name, "Qx": str(Q[0]), "Qy": str(Q[1])}))
    for name, content in truth_files.items():
        (truth / name).write_text(content)
    (public / "candidate.json").write_text(json.dumps(candidate))
    cfg = RunConfig("E", "biased", "synthetic", "toy32", 1, 20, 60.0, "x")
    return evaluate_hnp(public, truth, cfg)


def test_evaluator_turns_malformed_input_into_inconclusive_instead_of_raising(tmp_path):
    fp = key_fingerprint(4242)
    cases = {
        "truth without key_fingerprint": ({}, {"d": "4242"}),
        "superscript two (isdigit, not int)": ({"key_fingerprint": fp}, {"d": "²"}),
        "non-ASCII digits": ({"key_fingerprint": fp}, {"d": "٤٢٤٢"}),
        "more digits than int() converts": ({"key_fingerprint": fp}, {"d": "9" * 5000}),
        "public_key.json with an array root": ({"key_fingerprint": fp, "public_key.json": "[]"}, {"d": "4242"}),
    }
    for name, (truth_files, candidate) in cases.items():
        ev = _evaluate(tmp_path, truth_files, candidate)
        assert (ev.outcome, ev.verified) == ("inconclusive", False), name
        assert ev.detail["reason"], name
    ev = _evaluate(tmp_path, {"key_fingerprint": fp}, {"d": "4242"})
    assert (ev.outcome, ev.verified) == ("recovered", True)
    assert ev.detail == {"check": "dG == Q", "holdout": "verified", "curve": "toy32"}


# ------------------------------------------------------------------ solver (14B-19, 20)
def test_solver_stops_with_a_message_without_a_public_key_and_reports_no_lattice(tmp_path, monkeypatch):
    run_dir, out = tmp_path / "run", tmp_path / "candidate.json"
    run_dir.mkdir()
    (run_dir / "config.json").write_text(json.dumps({"curve": "toy32", "params": {"zero_msb_bits": 8}}))
    (run_dir / "observations.jsonl").write_text("")
    monkeypatch.setattr(sys, "argv", ["solve_e", "--input", str(run_dir), "--out", str(out)])
    with pytest.raises(SystemExit, match="public_key"):
        solve_e.main()
    assert not out.exists()

    # no assumed bias: the attack is skipped, so NO lattice was built and none may be reported
    c = load_d1()["toy32"]
    d, Q = 4242, mul(c, 4242, c.G)
    (run_dir / "config.json").write_text(json.dumps({"curve": "toy32", "params": {}}))
    lines = [json.dumps({"type": "public_key", "Qx": str(Q[0]), "Qy": str(Q[1])})]
    lines += [json.dumps({"type": "signature", "h": str(h), "r": str(r), "s": str(s)})
              for h, r, s in ((1, 2, 3), (4, 5, 6))]
    (run_dir / "observations.jsonl").write_text("\n".join(lines) + "\n")
    solve_e.main()
    candidate = json.loads(out.read_text())
    assert candidate["d"] is None and candidate["metrics"]["lattice_dim"] == 0
    assert d == 4242  # the key is never read back from the candidate


# ------------------------------------------------------------------ generator (14B-21)
def test_unknown_generator_profile_is_rejected_even_without_asserts():
    with pytest.raises(ValueError, match="unknown Track E profile"):
        EcdsaNonceTarget("typo")
    assert EcdsaNonceTarget("biased").profile == "biased"
    assert EcdsaNonceTarget("secure").profile == "secure"


# ------------------------------------------------------------------ rotate_retest (14B-29, 30)
_MANIFEST = {"chainId": 999,  # deliberately NOT 31337: the EIP-712 domain must follow the manifest
             "router": "0x" + "11" * 20, "faucet": "0x" + "22" * 20,
             "tokenA": {"address": "0x" + "33" * 20}, "tokenB": {"address": "0x" + "44" * 20}}
_OLD_KEY, _NEW_KEY, _RELAYER_KEY = "0x" + "01" * 32, "0x" + "02" * 32, "0x" + "03" * 32


class _FakeChain:
    """In-memory stand-in for the lab chain: allowance-gated swaps, sequential Router nonces."""

    def __init__(self, chain_id: int, accept_pre_rotation: bool = True):
        self.chain_id = chain_id
        self.accept_pre_rotation = accept_pre_rotation
        self.allowance: dict = {}
        self.balance: dict = {}
        self.nonce: dict = {}
        self.calls: list = []
        self.swaps: list = []
        self.old_owner = Account.from_key(_OLD_KEY).address
        self._old_swaps = 0

    def install(self, monkeypatch) -> None:
        chain = self

        class FakeRPC:
            def __init__(self, url, timeout=30.0):
                self.url = url

            def chain_id(self):
                return chain.chain_id

            def block_timestamp(self, tag="latest"):
                return 1_700_000_000

            def set_balance(self, address, wei):
                pass

        def approve(rpc, token, private_key, spender, amount):
            owner = Account.from_key(private_key).address
            chain.allowance[(token, owner, spender)] = amount
            chain.balance.setdefault((token, owner), 10 * 10**18)
            chain.calls.append(("approve", owner, amount))
            return {"status": "0x1"}

        def swap(rpc, router, sender_key, order, signature_hex):
            owner, amount, nonce = order["owner"], int(order["amountIn"]), int(order["nonce"])
            ok = (chain.allowance.get((order["tokenIn"], owner, router), 0) >= amount
                  and nonce == chain.nonce.get(owner, 0))
            if owner == chain.old_owner and chain._old_swaps == 0:
                chain._old_swaps += 1
                ok = ok and chain.accept_pre_rotation
            chain.calls.append(("swap", owner, nonce, ok))
            chain.swaps.append((order, signature_hex))
            if not ok:
                return {"status": "0x0"}
            chain.balance[(order["tokenIn"], owner)] -= amount
            chain.nonce[owner] = nonce + 1
            return {"status": "0x1"}

        monkeypatch.setattr(rr, "ChainRPC", FakeRPC)
        monkeypatch.setattr(rr, "faucet_drip", lambda rpc, faucet, funder_key, to: {"status": "0x1"})
        monkeypatch.setattr(rr, "erc20_approve", approve)
        monkeypatch.setattr(rr, "erc20_allowance",
                            lambda rpc, token, owner, spender: chain.allowance.get((token, owner, spender), 0))
        monkeypatch.setattr(rr, "erc20_balance_of", lambda rpc, token, owner: chain.balance.get((token, owner), 0))
        monkeypatch.setattr(rr, "router_nonce", lambda rpc, router, owner: chain.nonce.get(owner, 0))
        monkeypatch.setattr(rr, "router_execute_swap", swap)


def test_rotate_retest_signs_under_the_manifest_chain_id_and_controls_the_rejection(monkeypatch):
    chain = _FakeChain(chain_id=999)
    chain.install(monkeypatch)
    ev = rr.rotate_and_retest("http://fake", _MANIFEST, _OLD_KEY, relayer_key=_RELAYER_KEY,
                              new_private_key=_NEW_KEY)
    old, new = Account.from_key(_OLD_KEY).address, Account.from_key(_NEW_KEY).address

    # control swap of the OLD key BEFORE the revoke, then the revoke, then the re-tests
    assert chain.calls == [("approve", old, 2**256 - 1), ("approve", new, 2**256 - 1),
                           ("swap", old, 0, True),
                           ("approve", old, 0),
                           ("swap", old, 1, False),
                           ("swap", new, 0, True)]
    assert ev["chain_id"] == 999
    assert ev["old_key_order_accepted_before_rotation"] is True
    assert ev["rotation_revoked_old_allowance"] is True
    assert ev["old_key_order_rejected"] is True and ev["old_key_balance_unchanged"] is True
    assert ev["new_key_order_accepted"] is True and ev["new_key_balance_moved"] is True
    assert ev["rotation_retest_passed"] is True
    # every signature was made under the domain of the chain the Router runs on
    for order, signature in chain.swaps:
        key = _OLD_KEY if order["owner"] == old else _NEW_KEY
        assert signature == rr._sign_order(rr._domain(_MANIFEST["router"], 999), order, key)


def test_rotate_retest_refuses_a_chain_id_that_is_not_the_deployments_one(monkeypatch):
    chain = _FakeChain(chain_id=31337)  # the manifest says 999
    chain.install(monkeypatch)
    with pytest.raises(RuntimeError, match="chain id mismatch"):
        rr.rotate_and_retest("http://fake", _MANIFEST, _OLD_KEY, relayer_key=_RELAYER_KEY,
                             new_private_key=_NEW_KEY)
    assert chain.calls == []  # nothing was funded, signed or submitted


def test_rotation_retest_is_not_passed_when_the_pre_rotation_control_fails(monkeypatch):
    chain = _FakeChain(chain_id=999, accept_pre_rotation=False)
    chain.install(monkeypatch)
    ev = rr.rotate_and_retest("http://fake", _MANIFEST, _OLD_KEY, relayer_key=_RELAYER_KEY,
                              new_private_key=_NEW_KEY)
    assert ev["old_key_order_accepted_before_rotation"] is False
    assert ev["old_key_order_rejected"] is True
    assert ev["rotation_retest_passed"] is False  # an unattributable rejection proves nothing
