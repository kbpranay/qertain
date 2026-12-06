# Copyright 2026 Qertain
# SPDX-License-Identifier: Apache-2.0
from qertain.headline import headline_for


def _row(host, status, role, apex="example.com"):
    return {"host": host, "apex": apex, "role": role, "status": status, "port": 443}


def test_homepage_ready_product_hosts_classical():
    rows = [_row("example.com", "hybrid", "homepage"), _row("www.example.com", "hybrid", "homepage")]
    rows += [_row(f"h{i}.example.com", "classical", "product") for i in range(4)]
    rows += [_row(f"p{i}.example.com", "hybrid", "product") for i in range(5)]
    assert (
        headline_for("example.com", rows)
        == "Homepage is PQ-ready, but 4 of 9 product hosts are classical-only."
    )


def test_homepage_and_products_ready():
    rows = [
        _row("example.com", "hybrid", "homepage"),
        _row("api.example.com", "hybrid", "product"),
        _row("login.example.com", "hybrid", "product"),
    ]
    assert headline_for("example.com", rows) == "Homepage and all 2 product hosts are PQ-ready."


def test_no_product_hosts():
    rows = [_row("example.com", "hybrid", "homepage")]
    assert headline_for("example.com", rows) == "Homepage is PQ-ready. No other product hosts were found."


def test_www_disagreement_is_named():
    rows = [
        _row("example.com", "hybrid", "homepage"),
        _row("www.example.com", "classical", "homepage"),
        _row("api.example.com", "classical", "product"),
    ]
    text = headline_for("example.com", rows)
    assert text.startswith("Homepage is PQ-ready, but the product host is classical-only.")
    assert "www.example.com is classical-only." in text


def test_unreachable_homepage():
    rows = [
        _row("example.com", "unreachable", "homepage"),
        _row("api.example.com", "hybrid", "product"),
    ]
    assert "Homepage could not be reached." in headline_for("example.com", rows)
