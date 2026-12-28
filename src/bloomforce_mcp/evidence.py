"""Small, deterministic helpers for evidence references.

This module does not fetch, authenticate, publish, or enforce anything.
It validates record shape and reports integrity metadata without treating a
hash or an archive entry as proof that an allegation is true.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any
from urllib.parse import urlparse

_SHA256 = re.compile(r"^[0-9a-fA-F]{64}$")


def sha256_bytes(data: bytes) -> str:
    """Return the SHA-256 digest of bytes the caller is authorized to handle."""
    return hashlib.sha256(data).hexdigest()


def assess_evidence_reference(record: dict[str, Any]) -> dict[str, Any]:
    """Validate a minimal public evidence reference and preserve uncertainty."""
    if not isinstance(record, dict):
        raise TypeError("record must be a dictionary")

    source = record.get("source")
    evidence = record.get("evidence")
    if not isinstance(source, dict) or not isinstance(evidence, dict):
        raise ValueError("source and evidence must be objects")

    name = source.get("name")
    url = source.get("url")
    if not isinstance(name, str) or not name.strip():
        raise ValueError("source.name must be non-empty")
    if not isinstance(url, str):
        raise ValueError("source.url must be an HTTPS URL")
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValueError("source.url must be an HTTPS URL")

    digest = evidence.get("sha256")
    if digest is not None and (not isinstance(digest, str) or not _SHA256.fullmatch(digest)):
        raise ValueError("evidence.sha256 must be 64 hexadecimal characters")

    reference = evidence.get("original_reference")
    if reference is not None and not isinstance(reference, str):
        raise ValueError("evidence.original_reference must be a string or null")

    # A digest can support byte-integrity checks when compared with a trusted
    # copy. It cannot establish source authenticity, context, or truth.
    return {
        "schema_version": "1.0",
        "source_name": name.strip(),
        "source_url": url,
        "original_reference": reference,
        "sha256": digest.lower() if digest else None,
        "provenance_status": "HASH_RECORDED_NOT_AUTHENTICATED" if digest else "REFERENCE_ONLY",
        "evidence_status": "UNVERIFIED",
        "human_review_required": True,
        "automatic_publication": False,
        "automatic_enforcement": False,
        "capabilities_granted": [],
        "notice": (
            "A source reference or hash does not prove authenticity, context, "
            "intent, or the truth of an allegation. Corroboration and human review are required."
        ),
    }
