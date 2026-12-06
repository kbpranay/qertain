# Copyright 2026 Qertain
# SPDX-License-Identifier: Apache-2.0
"""Sourced statements and vendor questions an external TLS scan can speak to.

The vendor publication does not number its questions. These entries quote the
question or sentence and cite the section. They do not invent a question
number or a count of questions in the source.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass

NIST_URL = "https://doi.org/10.6028/NIST.IR.8547"
NIST_PUB = "https://csrc.nist.gov/pubs/ir/8547/final"
NIST_PDF = "https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf"
VENDOR_URL = "https://www.cyber.gov.au/publication/post-quantum-questions-to-ask-your-vendors"
VENDOR_CISA = "https://www.cisa.gov/resources-tools/resources/post-quantum-questions-ask-your-vendors"
VENDOR_PDF = (
    "https://www.cyber.gov.au/sites/default/files/2026-11/"
    "Post-quantum%20questions%20to%20ask%20your%20vendors%20%28November-2026%29.pdf"
)


@dataclass(frozen=True)
class Guidance:
    id: str
    document: str
    version: str
    published: str
    url: str
    section: str
    question: str | None
    statement: str
    scan_can_show: str
    scan_cannot_show: str

    def as_dict(self) -> dict:
        data = asdict(self)
        if data["question"] is None:
            data.pop("question")
        return data


def _nist(item_id: str, section: str, statement: str, can: str, cannot: str) -> Guidance:
    return Guidance(
        id=item_id,
        document="NIST IR 8547, Transition to Post-Quantum Cryptography Standards",
        version="October 2026 (final). Approved by the NIST Editorial Review Board on 2026-10-21.",
        published="October 2026",
        url=NIST_URL,
        section=section,
        question=None,
        statement=statement,
        scan_can_show=can,
        scan_cannot_show=cannot,
    )


def _vendor(item_id: str, section: str, question: str, can: str, cannot: str) -> Guidance:
    return Guidance(
        id=item_id,
        document=(
            "Post-quantum questions to ask your vendors "
            "(ASD's ACSC, in partnership with CISA and NSA)"
        ),
        version="First published July 2026. Last updated November 2026.",
        published="November 2026",
        url=VENDOR_URL,
        section=section,
        question=question,
        statement=question,
        scan_can_show=can,
        scan_cannot_show=cannot,
    )


CATALOG: tuple[Guidance, ...] = (
    _nist(
        "nist-ir-8547-tls-hybrid",
        "Section 4.2, Application-Specific Standards and Guidelines",
        "TLS is an early priority for the migration as it protects data in transit for nearly "
        "every federal system and service, making it a primary target for “harvest now, decrypt "
        "later” collection, and agencies are required to support TLS version 1.3 no later than "
        "January 2, 2030 [OMB2615]. TLS 1.3 also provides a practical near-term path to "
        "quantum-resistant key establishment, including through hybrid key-exchange mechanisms "
        "that combine ML-KEM with classical algorithms.",
        "Whether this endpoint negotiated TLS 1.3 and a hybrid ML-KEM group (X25519MLKEM768, "
        "SecP256r1MLKEM768, or SecP384r1MLKEM1024) during an ordinary handshake.",
        "Whether the operator is a federal agency, whether every system they run meets the "
        "January 2, 2030 TLS 1.3 date, or what SP 800-52 will say in its next revision. "
        "NIST IR 8547 does not name the TLS group identifier X25519MLKEM768.",
    ),
    _nist(
        "nist-ir-8547-mlkem-768",
        "Section 4.1.2, Key Establishment",
        "At this time, ML-KEM is the only approved post-quantum key-establishment scheme based "
        "on public-key cryptography. NIST recommends using ML-KEM-768 as the default parameter "
        "set, as it provides a large security margin at a reasonable performance cost.",
        "Whether the hybrid group that completed was X25519MLKEM768 (ML-KEM-768 combined with "
        "X25519) or one of the other two hybrid groups this scanner offers.",
        "That NIST has approved the TLS hybrid construction itself, or that a different "
        "parameter set was wrong to deploy. HQC is noted in the same section as a future "
        "alternative and is not probed.",
    ),
    _nist(
        "nist-ir-8547-hybrid-definition",
        "Section 3.2.1, Hybrid Key-Establishment Techniques",
        "A hybrid key-establishment mode is defined here to be a key-establishment scheme that "
        "is a combination of two or more components that are themselves cryptographic "
        "key-establishment schemes.",
        "That the negotiated group is a hybrid of a classical ECDH share and ML-KEM, which is "
        "the kind of combination Section 3.2 describes, as observed on the wire.",
        "A proof that the server's combiner matches SP 800-56C or SP 800-227, or that the "
        "deployment is FIPS 140 validated.",
    ),
    _nist(
        "nist-ir-8547-hndl-key-establishment",
        "Section 4.1.2, Key Establishment",
        "However, in order to mitigate the risk of “harvest now, decrypt later” attacks on "
        "network communications, application-specific guidance, as described in Sec. 4.2, may "
        "require or recommend migration to quantum-resistant key-establishment schemes before "
        "the classical schemes are generally disallowed.",
        "Whether this endpoint still completes a classical-only key exchange, which leaves the "
        "session exposed to harvest-now-decrypt-later collection.",
        "How long the data behind the service must stay confidential, or whether a migration "
        "deadline applies to this operator.",
    ),
    _nist(
        "nist-ir-8547-signatures",
        "Section 4.1.1, Digital Signatures",
        "NIST will instead deprecate all quantum vulnerable digital signature algorithms after "
        "2030 and disallow their use under NIST standards and guidelines after 2035.",
        "The leaf certificate's public-key algorithm, size, and signature algorithm observed "
        "today. Current public web certificates are still classical (RSA or ECDSA).",
        "That the certificate is forbidden today, or when this operator will move to a "
        "post-quantum signature. Deprecation in the report is after 2030.",
    ),
    _vendor(
        "vendor-inventory",
        "Locate and inventory cryptographic dependencies",
        "Do you maintain a current inventory of cryptographic dependencies, such as "
        "cryptographic bills of materials (CBOM) or equivalent artefacts?",
        "Nothing directly. This file is one external observation a vendor can attach. It is "
        "not itself a CBOM.",
        "Whether the vendor keeps a current inventory of libraries, protocols, and parameters "
        "across its products.",
    ),
    _vendor(
        "vendor-data-flows",
        "Assess risk to individual systems",
        "Which customer data flows rely on traditional asymmetric cryptography?",
        "Which of the discovered public TLS endpoints still used a classical key exchange, and "
        "which negotiated a hybrid, at the time of the scan. The certificate signature is "
        "reported separately from the key exchange.",
        "A map of customer data flows, or of authentication and signing paths that are not "
        "visible on these public ports.",
    ),
    _vendor(
        "vendor-distinguish-risks",
        "Assess risk to individual systems",
        "Do you distinguish between signing, encryption and authentication risks?",
        "The scan keeps session key establishment (hybrid or classical) separate from the leaf "
        "certificate's signature algorithm and the handshake signature.",
        "Whether the vendor's own risk assessment treats those cases separately, or what their "
        "timelines are.",
    ),
    _vendor(
        "vendor-hybrid-modes",
        "Triage and prioritise systems for PQC transition",
        "Do you support PQ/T hybrid modes as a temporary PQC transition mechanism, and how and "
        "when will you transition to PQC-only?",
        "Whether each scanned endpoint accepted a post-quantum/traditional hybrid group when "
        "that group was the only one offered, and whether a classical-only offer still succeeded.",
        "That the hybrid mode is temporary, or when the operator will disable the classical "
        "algorithm. The publication says hybrid modes are not recommended as a long-term solution.",
    ),
    _vendor(
        "vendor-algorithms",
        "Implement post-quantum cryptographic algorithms",
        "Which PQC algorithms will you support, and when will support be generally available "
        "to customers?",
        "Which of X25519MLKEM768, SecP256r1MLKEM768, and SecP384r1MLKEM1024 this endpoint "
        "negotiated today. X25519MLKEM768 is ML-KEM-768 with X25519.",
        "The vendor's committed list of algorithms or a general-availability date.",
    ),
    _vendor(
        "vendor-production-ready",
        "Implement post-quantum cryptographic algorithms",
        "Is your PQC implementation production-ready and available for customer use?",
        "That a public hostname completed a hybrid handshake at scan time. That is evidence the "
        "endpoint offered the group to an ordinary client, not a vendor attestation.",
        "Support arrangements, service levels, or that every environment the vendor runs is "
        "production-ready.",
    ),
    _vendor(
        "vendor-deprecation",
        "Communicate with vendors and educate relevant stakeholders",
        "How will traditional cryptography be deprecated, including any temporary use of PQ/T "
        "hybrid approaches?",
        "Whether classical key establishment still succeeds on the same host that also accepts "
        "a hybrid. Both observations are in the handshake list.",
        "The deprecation timetable, the warning period, or a path to PQC-only operation.",
    ),
)

BY_ID = {item.id: item for item in CATALOG}


def refs_for_host(result: dict) -> list[str]:
    """Stable ids, not question numbers. Every host gets the same public-TLS set."""
    if result.get("status") == "unreachable":
        return ["nist-ir-8547-tls-hybrid", "vendor-data-flows"]
    return [
        "nist-ir-8547-tls-hybrid",
        "nist-ir-8547-mlkem-768",
        "nist-ir-8547-hybrid-definition",
        "nist-ir-8547-hndl-key-establishment",
        "nist-ir-8547-signatures",
        "vendor-data-flows",
        "vendor-distinguish-risks",
        "vendor-hybrid-modes",
        "vendor-algorithms",
        "vendor-production-ready",
        "vendor-deprecation",
    ]


def catalog_dicts() -> list[dict]:
    return [item.as_dict() for item in CATALOG]
