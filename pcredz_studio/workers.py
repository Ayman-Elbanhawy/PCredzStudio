# ============================================================================
# PCredz Studio
# Background workers
#
# Copyright (c) Ayman Elbanhawy - SoftwareMile.com
# Code updates and packaging work for the public GitHub edition.
# ============================================================================

"""Qt worker objects for file-backed analysis and live capture tasks."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from PySide6.QtCore import QObject, Signal, Slot
from scapy.all import AsyncSniffer, PcapReader, sniff

from .analysis import analyze_packet, packet_metadata
from .models import Credential, Finding


class PcapWorker(QObject):
    """Read one or more PCAP files off the UI thread and emit parsed results."""

    finding = Signal(object)
    credential = Signal(object)
    progress = Signal(int)
    finished = Signal(int, str, str)
    failed = Signal(str)

    def __init__(self, paths: list[Path], disabled: set[str], excluded_hosts: set[str]) -> None:
        super().__init__()
        self.paths = paths
        self.disabled = disabled
        self.excluded_hosts = excluded_hosts

    @Slot()
    def run(self) -> None:
        """Walk every selected capture file and emit findings incrementally."""

        packets = 0
        first_ts = ""
        last_ts = ""
        try:
            for path in self.paths:
                # PcapReader streams packets lazily, which keeps memory use under
                # control for directory-sized case loads.
                for pkt in PcapReader(str(path)):
                    packets += 1
                    timestamp, *_ = packet_metadata(pkt)
                    first_ts = first_ts or timestamp
                    last_ts = timestamp
                    findings, credentials = analyze_packet(pkt, self.disabled, self.excluded_hosts)
                    for finding in findings:
                        self.finding.emit(finding)
                    for cred in credentials:
                        self.credential.emit(cred)
                    if packets % 500 == 0:
                        self.progress.emit(packets)
            self.finished.emit(packets, first_ts, last_ts)
        except Exception as exc:
            self.failed.emit(str(exc))


class LiveWorker(QObject):
    """Wrap Scapy's async sniffer so the GUI can start/stop live capture safely."""

    finding = Signal(object)
    credential = Signal(object)
    packet_seen = Signal(int)
    status = Signal(str)
    failed = Signal(str)

    def __init__(self) -> None:
        super().__init__()
        self.sniffer: AsyncSniffer | None = None
        self.packet_count = 0
        self.disabled: set[str] = set()
        self.excluded_hosts: set[str] = set()

    def start(self, iface: str, bpf_filter: str, disabled: set[str], excluded_hosts: set[str]) -> None:
        """Start background capture for the selected interface and filter set."""

        if self.sniffer and self.sniffer.running:
            self.status.emit("Live capture is already running.")
            return
        try:
            self.packet_count = 0
            self.disabled = disabled
            self.excluded_hosts = excluded_hosts
            kwargs: dict[str, Any] = {"iface": iface, "prn": self._packet, "store": False}
            if bpf_filter.strip():
                kwargs["filter"] = bpf_filter.strip()
            self.sniffer = AsyncSniffer(**kwargs)
            self.sniffer.start()
            if not self.sniffer.running:
                self.failed.emit("Live capture did not start. Try running as Administrator and confirm Npcap is installed.")
                return
            self.status.emit("Live capture started.")
        except Exception as exc:
            self.failed.emit(str(exc))

    def stop(self) -> None:
        """Stop live capture and emit a status update."""

        try:
            if self.sniffer and self.sniffer.running:
                self.sniffer.stop()
            self.status.emit("Live capture stopped.")
        except Exception as exc:
            self.failed.emit(str(exc))

    def _packet(self, pkt: Any) -> None:
        """Handle one live packet by emitting counters, findings, and credentials."""

        self.packet_count += 1
        self.packet_seen.emit(self.packet_count)
        findings, credentials = analyze_packet(pkt, self.disabled, self.excluded_hosts)
        for finding in findings:
            self.finding.emit(finding)
        for cred in credentials:
            self.credential.emit(cred)


def probe_interface(iface: str, bpf_filter: str = "", timeout: int = 5) -> tuple[int, str]:
    """Capture briefly on an interface to confirm packets are observable."""

    try:
        kwargs: dict[str, Any] = {"iface": iface, "timeout": timeout, "store": True}
        if bpf_filter.strip():
            kwargs["filter"] = bpf_filter.strip()
        return len(sniff(**kwargs)), ""
    except Exception as exc:
        return 0, str(exc)
