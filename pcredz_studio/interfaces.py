# ============================================================================
# PCredz Studio
# Capture-interface helpers
#
# Copyright (c) Ayman Elbanhawy - SoftwareMile.com
# Code updates and packaging work for the public GitHub edition.
# ============================================================================

"""Collect and sort Scapy/Npcap interfaces for display in the desktop GUI."""

from __future__ import annotations

from scapy.all import conf


def interface_choices() -> list[dict[str, str]]:
    """Return GUI-ready interface metadata for the live-capture selector.

    The GUI wants a readable label for the analyst and a concrete device string
    that Scapy can pass into sniffing APIs. This helper normalizes those fields
    and includes MAC/IP context when the interface exposes it.
    """

    choices: list[dict[str, str]] = []
    for iface in conf.ifaces.values():
        name = str(getattr(iface, "name", "") or "")
        description = str(getattr(iface, "description", "") or "")
        device = str(getattr(iface, "network_name", "") or name)
        mac = str(getattr(iface, "mac", "") or "")
        ips_obj = getattr(iface, "ips", {}) or {}
        ips: list[str] = []

        try:
            # Scapy adapters expose IP metadata differently across platforms.
            # Flatten anything iterable into one display string for the combo box.
            for values in ips_obj.values():
                ips.extend(str(value) for value in values)
        except Exception:
            pass

        label = " - ".join([part for part in [name, description] if part]) or device
        detail = ", ".join([value for value in [mac, " ".join(ips)] if value])
        if detail:
            label = f"{label} [{detail}]"

        choices.append(
            {
                "label": label,
                "device": device,
                "name": name,
                "description": description,
                "ips": " ".join(ips),
                "mac": mac,
            }
        )

    choices.sort(key=_sort_key)
    return choices


def _sort_key(choice: dict[str, str]) -> tuple[int, str]:
    """Prefer common analyst-facing adapters before virtual/noisy interfaces."""

    text = f"{choice.get('name', '')} {choice.get('description', '')}".lower()
    name = choice.get("name", "").lower()
    if name in {"wi-fi", "wifi"}:
        return 0, name
    if "ethernet" in text:
        return 1, name
    if "wireless" in text and "direct" not in text:
        return 2, name
    if choice.get("mac") and choice.get("ips") and "bluetooth" not in text:
        return 3, name
    if "loopback" in text:
        return 8, name
    if "wan miniport" in text:
        return 9, name
    return 6, name
