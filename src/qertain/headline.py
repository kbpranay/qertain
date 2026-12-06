# Copyright 2026 Qertain
# SPDX-License-Identifier: Apache-2.0
"""The sentence a scan leads with.

CDN-fronted homepages often negotiate a hybrid group while the login, API, and
SSO names stay classical. That contrast is the first line of the report.
"""

from __future__ import annotations

from qertain.classify import STATUS_LABEL


def _label(status: str) -> str:
    return STATUS_LABEL.get(status, status)


def _counts(products: list[dict]) -> tuple[int, int, int, int]:
    total = len(products)
    classical = sum(1 for row in products if row.get("status") == "classical")
    hybrid = sum(1 for row in products if row.get("status") == "hybrid")
    unreachable = sum(1 for row in products if row.get("status") == "unreachable")
    return total, classical, hybrid, unreachable


def _classical_phrase(total: int, classical: int) -> str:
    if total == 1:
        return "the product host is classical-only"
    if classical == 1:
        return f"1 of {total} product hosts is classical-only"
    return f"{classical} of {total} product hosts are classical-only"


def _unreachable_sentence(unreachable: int) -> str:
    if unreachable <= 0:
        return ""
    noun = "host" if unreachable == 1 else "hosts"
    return f"{unreachable} product {noun} could not be reached."


def _product_sentences(products: list[dict]) -> str:
    total, classical, hybrid, unreachable = _counts(products)
    if total == 0:
        return "No other product hosts were found."
    parts: list[str] = []
    if classical == 0 and hybrid == total:
        if total == 1:
            parts.append("The product host is PQ-ready.")
        else:
            parts.append(f"All {total} product hosts are PQ-ready.")
    elif classical == total and unreachable == 0:
        if total == 1:
            parts.append("The product host is classical-only.")
        else:
            parts.append(f"All {total} product hosts are classical-only.")
    elif classical:
        phrase = _classical_phrase(total, classical)
        parts.append(phrase[0].upper() + phrase[1:] + ".")
        extra = _unreachable_sentence(unreachable)
        if extra:
            parts.append(extra)
    elif unreachable:
        parts.append(_unreachable_sentence(unreachable))
        if hybrid:
            verb = "is" if hybrid == 1 else "are"
            parts.append(f"{hybrid} of {total} product hosts {verb} PQ-ready.")
    elif hybrid:
        verb = "is" if hybrid == 1 else "are"
        parts.append(f"{hybrid} of {total} product hosts {verb} PQ-ready.")
    return " ".join(parts)


def headline_for(apex: str, rows: list[dict]) -> str:
    homepage = [row for row in rows if row.get("role") == "homepage" and row.get("apex") == apex]
    products = [row for row in rows if row.get("role") == "product" and row.get("apex") == apex]
    apex_row = next((row for row in homepage if row.get("host") == apex), None)
    www_row = next((row for row in homepage if row.get("host") == f"www.{apex}"), None)
    primary = apex_row if apex_row and apex_row.get("status") != "unreachable" else www_row or apex_row
    if primary is None:
        return f"No homepage result for {apex}. {_product_sentences(products)}".strip()

    status = primary.get("status")
    total, classical, hybrid, _unreachable = _counts(products)
    disagree = ""
    if (
        apex_row
        and www_row
        and apex_row.get("status") not in {None, "unreachable"}
        and www_row.get("status") not in {None, "unreachable"}
        and apex_row.get("status") != www_row.get("status")
    ):
        disagree = f" www.{apex} is {_label(str(www_row.get('status')))}."

    if status == "hybrid" and classical:
        phrase = _classical_phrase(total, classical)
        text = f"Homepage is PQ-ready, but {phrase}."
        extra = _unreachable_sentence(_counts(products)[3])
        if extra:
            text = f"{text} {extra}"
        return f"{text}{disagree}".strip()
    if status == "hybrid" and total > 0 and hybrid == total:
        if total == 1:
            return f"Homepage and the product host are PQ-ready.{disagree}".strip()
        return f"Homepage and all {total} product hosts are PQ-ready.{disagree}".strip()
    if status == "hybrid" and total == 0:
        return f"Homepage is PQ-ready. No other product hosts were found.{disagree}".strip()

    if status == "hybrid":
        lead = "Homepage is PQ-ready"
    elif status == "classical":
        lead = "Homepage is classical-only"
    else:
        lead = "Homepage could not be reached"
    body = _product_sentences(products)
    if disagree:
        return f"{lead}.{disagree} {body}".strip()
    return f"{lead}. {body}".strip()


def headlines(rows: list[dict]) -> list[str]:
    apexes: list[str] = []
    for row in rows:
        apex = row.get("apex") or row.get("host")
        if apex and apex not in apexes:
            apexes.append(str(apex))
    if not apexes:
        return ["No hosts were scanned."]
    return [headline_for(apex, rows) for apex in apexes]
