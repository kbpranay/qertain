# Copyright 2026 Qertain
# SPDX-License-Identifier: Apache-2.0
from datetime import datetime, timezone

from qertain.classify import (
    VERDICT_CLASSICAL_TLS13,
    VERDICT_HYBRID,
    VERDICT_NO_TLS13,
    annotate,
    days_left,
)


NOW = datetime(2026, 12, 6, tzinfo=timezone.utc)


def test_hybrid_groups_are_pqc_ready():
    result = annotate(
        {
            "reachable": True,
            "pq_hybrid_groups": "X25519MLKEM768 SecP256r1MLKEM768",
            "tls13": True,
            "not_after": "Feb  1 23:47:08 2027 GMT",
        },
        now=NOW,
    )
    assert result["status"] == "hybrid"
    assert result["pq_kex"] is True
    assert result["x25519mlkem768"] is True
    assert result["verdict"] == VERDICT_HYBRID
    assert result["days_left"] == (datetime(2027, 2, 1, tzinfo=timezone.utc).date() - NOW.date()).days


def test_other_hybrid_without_x25519_is_still_ready():
    result = annotate({"reachable": True, "pq_hybrid_groups": "SecP384r1MLKEM1024", "tls13": True})
    assert result["status"] == "hybrid"
    assert result["x25519mlkem768"] is False


def test_tls13_classical_verdict_matches_prototype():
    result = annotate({"reachable": True, "pq_hybrid_groups": "", "tls13": True})
    assert result["status"] == "classical"
    assert result["pq_kex"] is False
    assert result["verdict"] == VERDICT_CLASSICAL_TLS13


def test_no_tls13_is_classical_not_unreachable():
    result = annotate({"reachable": True, "pq_hybrid_groups": "", "tls13": False})
    assert result["status"] == "classical"
    assert result["verdict"] == VERDICT_NO_TLS13


def test_timeout_is_unreachable():
    result = annotate({"reachable": False, "error": "TIMEOUT"})
    assert result["status"] == "unreachable"
    assert result["pq_kex"] is False
    assert "verdict" not in result


def test_days_left_none_when_unparsed():
    assert days_left("not a date", now=NOW) is None
