# ============================================================================
# PCredz Studio
# Data models
#
# Copyright (c) Ayman Elbanhawy - SoftwareMile.com
# Code updates and packaging work for the public GitHub edition.
# ============================================================================

"""Strongly-typed data containers shared across analysis, storage, and exports."""

from __future__ import annotations

from dataclasses import asdict, dataclass


@dataclass
class Finding:
    """Represent one analyst-facing event extracted from packet traffic."""

    timestamp: str
    source: str
    destination: str
    protocol: str
    port: str
    event_type: str
    severity: str
    evidence: str

    def to_dict(self) -> dict[str, str]:
        """Return a dict form that tables, exports, and SQLite writes can share."""

        return asdict(self)


@dataclass
class Credential:
    """Represent one extracted secret or authentication artifact."""

    timestamp: str
    source: str
    destination: str
    protocol: str
    port: str
    cred_type: str
    username: str
    password: str
    extra: str

    def to_dict(self) -> dict[str, str]:
        """Return a dict form that tables, exports, and SQLite writes can share."""

        return asdict(self)
