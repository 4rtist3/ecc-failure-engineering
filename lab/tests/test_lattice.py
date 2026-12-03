"""Track E+ — general recentered HNP solver."""

import pytest

from lab.common.curves import load_d1
from lab.track_e.hnp import biased_signatures, recover_msb
from lab.track_e.lattice import hnp_from_msb, recover_hnp


def test_recover_msb_still_works():
    c = load_d1()["toy32"]
    d, Q, sigs = biased_signatures(c, 6, 8, 3)
    found, meta = recover_msb(c, Q, sigs, 8)
    assert found == d
    assert meta["lattice_dim"] == len(sigs) + 2


def test_too_few_returns_none():
    c = load_d1()["toy32"]
    d, Q, sigs = biased_signatures(c, 4, 8, 3)
    found, _ = recover_msb(c, Q, sigs, 8)
    assert found is None


def test_wrong_candidate_rejected():
    # Feed a transform whose `a` is corrupted so the short vector doesn't encode the real d;
    # the solver must verify dG==Q and return None rather than a wrong key.
    c = load_d1()["toy32"]
    d, Q, sigs = biased_signatures(c, 6, 8, 3)
    t, a, B = hnp_from_msb(c, sigs, 8)
    # Corrupt one offset by a large amount: the hidden vector is no longer short, so the
    # lattice cannot encode d. The dG==Q verification must then yield None, never a wrong key.
    a_bad = list(a)
    a_bad[0] = (a_bad[0] + c.n // 2) % c.n
    found, _ = recover_hnp(c, Q, t, a_bad, B)
    assert found is None


@pytest.mark.slow
def test_recenter_recovers_marginal():
    # P-521, 9-bit bias — infeasible for LLL without recentering (spike: 16min BKZ failed),
    # recovered in ~1.5s with recentering.
    c = load_d1()["P-521"]
    d, Q, sigs = biased_signatures(c, 70, 9, 42)
    t, a, B = hnp_from_msb(c, sigs, 9)
    found, meta = recover_hnp(c, Q, t, a, B, recenter=True)
    assert found == d
    assert meta["recentered"] is True
