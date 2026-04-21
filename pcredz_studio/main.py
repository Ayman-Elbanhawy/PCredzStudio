# ============================================================================
# PCredz Studio
# Qt desktop application
#
# Copyright (c) Ayman Elbanhawy - SoftwareMile.com
# Code updates and packaging work for the public GitHub edition.
# ============================================================================

"""Main Qt window and application entrypoint for PCredz Studio."""

from __future__ import annotations

import argparse
import sys
import webbrowser
from collections import Counter
from pathlib import Path

import pyqtgraph as pg
from PySide6.QtCore import QThread, Qt, QTimer
from PySide6.QtGui import QColor, QDesktopServices, QFont, QPalette, QPainter, QPen
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from . import APP_NAME, REPO_URL, SUPPORT_EMAIL
from .analysis import PROTOCOLS, build_metrics
from .database import Repository
from .interfaces import interface_choices
from .models import Credential, Finding
from .reports import (
    export_credentials_csv,
    export_credentials_html,
    export_credentials_json,
    export_csv,
    export_html,
    export_json,
)
from .workers import LiveWorker, PcapWorker, probe_interface

APP_DIR = Path(__file__).resolve().parents[1]
DATA_DIR = APP_DIR / "PCredzStudioData"
EXPORT_DIR = APP_DIR / "exports"
DOCS_HELP = APP_DIR / "docs" / "help" / "index.html"
DB_PATH = DATA_DIR / "pcredz_studio.db"
APP_FONT_FAMILY = "Segoe UI"
SIDEBAR_WIDTH = 340
SIDEBAR_CONTENT_WIDTH = 316

DATA_DIR.mkdir(exist_ok=True)
EXPORT_DIR.mkdir(exist_ok=True)


class CredentialTable(QTableWidget):
    """Display extracted credentials with a consistent column layout."""

    HEADERS = ["Timestamp", "Src IP", "Dst IP", "Protocol", "Port", "Type", "Username", "Password", "Extra"]

    def __init__(self) -> None:
        super().__init__(0, len(self.HEADERS))
        self.setHorizontalHeaderLabels(self.HEADERS)
        self.verticalHeader().setVisible(False)
        self.setSelectionBehavior(QTableWidget.SelectRows)
        self.setEditTriggers(QTableWidget.NoEditTriggers)

    def set_credentials(self, credentials: list[Credential]) -> None:
        """Replace the table contents with the supplied credential collection."""

        self.setRowCount(0)
        for cred in credentials:
            self.add_credential(cred)
        self.resizeColumnsToContents()

    def add_credential(self, cred: Credential) -> None:
        """Append one credential row and visually emphasize secret values."""

        row = self.rowCount()
        self.insertRow(row)
        values = [
            cred.timestamp,
            cred.source,
            cred.destination,
            cred.protocol,
            cred.port,
            cred.cred_type,
            cred.username,
            cred.password,
            cred.extra,
        ]
        for col, value in enumerate(values):
            item = QTableWidgetItem(str(value))
            if col == 7 and value and value not in ["", "<password>"]:
                item.setForeground(Qt.GlobalColor.cyan)
            self.setItem(row, col, item)


class FindingTable(QTableWidget):
    """Display extracted events/findings with severity-based highlighting."""

    HEADERS = ["Timestamp", "Src IP", "Dst IP", "Protocol", "Port", "Event Type", "Severity", "Evidence"]

    def __init__(self) -> None:
        super().__init__(0, len(self.HEADERS))
        self.setHorizontalHeaderLabels(self.HEADERS)
        self.verticalHeader().setVisible(False)
        self.setSelectionBehavior(QTableWidget.SelectRows)
        self.setEditTriggers(QTableWidget.NoEditTriggers)

    def set_findings(self, findings: list[Finding]) -> None:
        """Replace the current finding rows with a filtered finding list."""

        self.setRowCount(0)
        for item in findings:
            self.add_finding(item)
        self.resizeColumnsToContents()

    def add_finding(self, item: Finding) -> None:
        """Append one finding and highlight higher-severity rows."""

        row = self.rowCount()
        self.insertRow(row)
        for col, value in enumerate(item.to_dict().values()):
            cell = QTableWidgetItem(str(value))
            if item.severity in {"High", "Critical"}:
                cell.setForeground(Qt.GlobalColor.yellow)
            self.setItem(row, col, cell)


class SidebarButton(QPushButton):
    """Custom-painted sidebar button with a more polished desktop look."""

    def __init__(self, text: str) -> None:
        super().__init__(text)
        self.setFont(QFont(APP_FONT_FAMILY, 10, QFont.Weight.Bold))
        self.setMinimumHeight(38)
        self.setCursor(Qt.PointingHandCursor)

        palette = self.palette()
        palette.setColor(QPalette.ColorRole.ButtonText, QColor("#06151b"))
        palette.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.ButtonText, QColor("#d4dbea"))
        self.setPalette(palette)

    def paintEvent(self, event) -> None:
        """Paint button states manually so sidebar actions feel more intentional."""

        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        if not self.isEnabled():
            background = QColor("#3e4a66")
            foreground = QColor("#d4dbea")
        elif self.isDown():
            background = QColor("#1686a5")
            foreground = QColor("#ffffff")
        elif self.underMouse():
            background = QColor("#58c7e5")
            foreground = QColor("#06151b")
        else:
            background = QColor("#20a4c8")
            foreground = QColor("#06151b")

        rect = self.rect().adjusted(0, 0, -1, -1)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(background)
        painter.drawRoundedRect(rect, 4, 4)

        if self.hasFocus():
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.setPen(QPen(QColor("#ffffff"), 1))
            painter.drawRoundedRect(rect.adjusted(2, 2, -2, -2), 3, 3)

        painter.setPen(foreground)
        painter.setFont(self.font())
        painter.drawText(
            self.rect().adjusted(10, 0, -10, 0),
            Qt.AlignmentFlag.AlignCenter | Qt.TextFlag.TextSingleLine,
            self.text(),
        )


class MainWindow(QMainWindow):
    """Main analyst workspace for file, directory, and live-capture workflows."""

    def __init__(self, startup_tab: str | None = None, close_after: int = 0) -> None:
        super().__init__()
        self.setWindowTitle(APP_NAME)
        self.resize(1450, 900)

        self.repo = Repository(DB_PATH)
        self.session_id: int | None = None
        self.findings: list[Finding] = []
        self.filtered: list[Finding] = []
        self.credentials: list[Credential] = []
        self.packet_count = 0
        self.first_ts = ""
        self.last_ts = ""
        self.worker_thread: QThread | None = None
        self.live = LiveWorker()
        self.startup_tab = startup_tab or "overview"

        self._build_ui()
        self._connect_live()
        self.refresh_interfaces()
        self._apply_theme()
        self.statusBar().showMessage("Ready")
        self._apply_startup_state()

        if close_after > 0:
            QTimer.singleShot(close_after, self.close)

    def _build_ui(self) -> None:
        """Create the full desktop layout, sidebar, cards, and analysis tabs."""

        root = QWidget()
        layout = QHBoxLayout(root)
        self.setCentralWidget(root)

        sidebar_container = QWidget()
        sidebar_container.setFixedWidth(SIDEBAR_CONTENT_WIDTH)
        sidebar_container.setStyleSheet(
            """
            QLabel { color: #eef3fb; }
            QCheckBox { color: #eef3fb; spacing: 8px; }
            QCheckBox::indicator {
                width: 16px; height: 16px; border-radius: 3px;
                border: 1px solid #3e4a66; background-color: #101522;
            }
            QCheckBox::indicator:checked {
                background-color: #20a4c8; border-color: #20a4c8;
            }
            QLineEdit, QComboBox {
                background-color: #101522; color: #eef3fb;
                border: 1px solid #3e4a66; border-radius: 4px; padding: 4px;
            }
            QComboBox::drop-down { border: none; }
            QComboBox::down-arrow {
                image: none;
                border-left: 5px solid transparent;
                border-right: 5px solid transparent;
                border-top: 5px solid #eef3fb;
                margin-right: 8px;
            }
            QComboBox QAbstractItemView {
                background-color: #101522;
                color: #eef3fb;
                selection-background-color: #20a4c8;
                selection-color: black;
            }
            """
        )

        sidebar_layout = QVBoxLayout(sidebar_container)
        sidebar_layout.setContentsMargins(0, 0, 0, 0)

        sidebar_layout.addWidget(QLabel("Input Source"))
        self.iface_combo = QComboBox()
        self.iface_combo.setMinimumContentsLength(1)
        self.iface_combo.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.bpf_filter = QLineEdit()
        self.bpf_filter.setPlaceholderText("BPF filter")
        self.exclude_hosts = QLineEdit()
        self.exclude_hosts.setPlaceholderText("Exclude hosts, comma-separated")
        for control in (self.iface_combo, self.bpf_filter, self.exclude_hosts):
            control.setMinimumWidth(0)
            control.setMaximumWidth(SIDEBAR_CONTENT_WIDTH)
            control.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        sidebar_layout.addWidget(self.iface_combo)
        sidebar_layout.addWidget(self.bpf_filter)
        sidebar_layout.addWidget(self.exclude_hosts)
        sidebar_layout.addWidget(self._button("Refresh Interfaces", self.refresh_interfaces))
        sidebar_layout.addWidget(self._button("Probe 5 Seconds", self.probe_selected))
        self.start_btn = self._button("Start Live Capture", self.start_live)
        self.stop_btn = self._button("Stop Live Capture", self.stop_live)
        self.stop_btn.setEnabled(False)
        sidebar_layout.addWidget(self.start_btn)
        sidebar_layout.addWidget(self.stop_btn)
        sidebar_layout.addWidget(self._button("Open PCAP File", self.open_pcap))
        sidebar_layout.addWidget(self._button("Open PCAP Directory", self.open_directory))
        sidebar_layout.addWidget(self._button("Open Help", self.open_help))
        sidebar_layout.addWidget(self._button("Open GitHub Repo", self.open_github))

        sidebar_layout.addSpacing(12)
        sidebar_layout.addWidget(QLabel("Disable Protocol Analysis"))
        self.protocol_checks: dict[str, QCheckBox] = {}
        for proto in PROTOCOLS:
            box = QCheckBox(proto)
            self.protocol_checks[proto] = box
            sidebar_layout.addWidget(box)

        sidebar_layout.addSpacing(12)
        sidebar_layout.addWidget(QLabel("Filters"))
        self.protocol_filter = QComboBox()
        self.protocol_filter.addItem("All")
        self.protocol_filter.setMinimumContentsLength(1)
        self.protocol_filter.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.severity_filter = QComboBox()
        self.severity_filter.addItems(["All", "Critical", "High", "Medium", "Info"])
        self.severity_filter.setMinimumContentsLength(1)
        self.severity_filter.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.search_filter = QLineEdit()
        self.search_filter.setPlaceholderText("Host, protocol, evidence, event")
        for control in (self.protocol_filter, self.severity_filter, self.search_filter):
            control.setMinimumWidth(0)
            control.setMaximumWidth(SIDEBAR_CONTENT_WIDTH)
            control.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        sidebar_layout.addWidget(self.protocol_filter)
        sidebar_layout.addWidget(self.severity_filter)
        sidebar_layout.addWidget(self.search_filter)
        sidebar_layout.addWidget(self._button("Apply Filters", self.apply_filters))
        sidebar_layout.addWidget(self._button("Reset Filters", self.reset_filters))

        sidebar_layout.addSpacing(12)
        sidebar_layout.addWidget(QLabel("Exports"))
        sidebar_layout.addWidget(self._button("Export Findings CSV", self.export_csv_file))
        sidebar_layout.addWidget(self._button("Export Findings JSON", self.export_json_file))
        sidebar_layout.addWidget(self._button("Export Credentials CSV", self.export_credentials_csv))
        sidebar_layout.addWidget(self._button("Export Credentials JSON", self.export_credentials_json))
        sidebar_layout.addWidget(self._button("Export Credentials HTML", self.export_credentials_html))
        sidebar_layout.addWidget(self._button("Export HTML Summary", self.export_html_file))
        sidebar_layout.addStretch(1)

        sidebar_scroll = QScrollArea()
        sidebar_scroll.setWidget(sidebar_container)
        sidebar_scroll.setWidgetResizable(True)
        sidebar_scroll.setFixedWidth(SIDEBAR_WIDTH)
        sidebar_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        sidebar_scroll.setVerticalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        sidebar_scroll.setStyleSheet("QScrollArea { border: none; background: transparent; }")
        layout.addWidget(sidebar_scroll)

        main = QVBoxLayout()

        header_row = QHBoxLayout()
        title = QLabel(APP_NAME)
        title.setStyleSheet("font-size: 26px; font-weight: 700; color: #eef3fb;")
        subtitle = QLabel(
            "Desktop credential extraction, capture triage, and export workflow for PCAP files, directories, and live traffic."
        )
        subtitle.setStyleSheet("color: #b8c5df; margin-bottom: 2px;")
        title_column = QVBoxLayout()
        title_column.addWidget(title)
        title_column.addWidget(subtitle)
        header_row.addLayout(title_column, 1)

        support_card = QLabel(f"GitHub: {REPO_URL}\nSupport: {SUPPORT_EMAIL}")
        support_card.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        support_card.setStyleSheet(
            "background: #27324a; border: 1px solid #48536e; border-radius: 6px; padding: 10px; color: #eef3fb;"
        )
        header_row.addWidget(support_card)
        main.addLayout(header_row)

        self.status_label = QLabel(
            "Extract actual credentials, hashes, tokens, SNMP community strings, and card numbers from supported traffic."
        )
        self.status_label.setStyleSheet("color: #b8c5df;")
        main.addWidget(self.status_label)

        cards = QHBoxLayout()
        self.packet_card = QLabel("Packets\n0")
        self.events_card = QLabel("Flagged Events\n0")
        self.creds_card = QLabel("Credentials\n0")
        self.hosts_card = QLabel("Unique Hosts\n0")
        self.duration_card = QLabel("Capture Window\n-")
        for card in [self.packet_card, self.events_card, self.creds_card, self.hosts_card, self.duration_card]:
            card.setAlignment(Qt.AlignCenter)
            card.setStyleSheet(
                "background: #27324a; border: 1px solid #48536e; border-radius: 6px; padding: 10px; color: #eef3fb;"
            )
            cards.addWidget(card)
        main.addLayout(cards)

        self.tabs = QTabWidget()

        self.overview = QWidget()
        overview_layout = QGridLayout(self.overview)
        self.protocol_plot = pg.PlotWidget(title="Protocol Distribution")
        self.severity_plot = pg.PlotWidget(title="Events by Severity")
        self.timeline_plot = pg.PlotWidget(title="Events Over Time")
        self.activity_table = QTableWidget(0, 3)
        self.activity_table.setHorizontalHeaderLabels(["Source", "Destination", "Events"])
        overview_layout.addWidget(self.protocol_plot, 0, 0)
        overview_layout.addWidget(self.severity_plot, 0, 1)
        overview_layout.addWidget(self.timeline_plot, 1, 0)
        overview_layout.addWidget(self.activity_table, 1, 1)

        self.finding_table = FindingTable()
        self.credential_table = CredentialTable()
        self.log_view = QTextEdit()
        self.log_view.setReadOnly(True)
        self.notes = QTextEdit()
        self.notes.setPlaceholderText("Analyst notes, case summary, and triage comments")

        self.tabs.addTab(self.overview, "Overview")
        self.tabs.addTab(self.finding_table, "Findings")
        self.tabs.addTab(self.credential_table, "Credentials")
        self.tabs.addTab(self.log_view, "Live Log")
        self.tabs.addTab(self.notes, "Notes")

        main.addWidget(self.tabs)
        layout.addLayout(main)

    def _button(self, text: str, slot) -> QPushButton:
        """Create one consistently styled sidebar action button."""

        button = SidebarButton(text)
        button.clicked.connect(slot)
        button.setMinimumWidth(0)
        button.setMaximumWidth(SIDEBAR_CONTENT_WIDTH)
        button.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        return button

    def _connect_live(self) -> None:
        """Connect the live-capture worker signals to GUI update handlers."""

        self.live.finding.connect(self.add_finding)
        self.live.credential.connect(self.add_credential)
        self.live.packet_seen.connect(self.on_packet_seen)
        self.live.status.connect(self.statusBar().showMessage)
        self.live.failed.connect(self.show_error)

    def _apply_theme(self) -> None:
        """Apply the shared dark theme for the public Windows desktop release."""

        self.setStyleSheet(
            """
            QWidget { background: #1b2131; color: #eef3fb; }
            QWidget, QMenuBar, QMenu, QPushButton, QLabel, QCheckBox, QLineEdit, QComboBox, QTextEdit, QTableWidget {
                font-family: "Segoe UI", "Arial", sans-serif;
            }
            QLineEdit, QComboBox, QTextEdit, QTableWidget {
                background: #101522;
                color: #eef3fb;
                border: 1px solid #3e4a66;
                border-radius: 4px;
                padding: 4px;
            }
            QHeaderView::section {
                background: #2a344d;
                color: #eef3fb;
                padding: 5px;
                border: 0;
            }
            QScrollArea { border: none; background: transparent; }
            QScrollBar:vertical {
                background: #101522;
                width: 12px;
                border-radius: 6px;
            }
            QScrollBar::handle:vertical {
                background: #20a4c8;
                border-radius: 6px;
                min-height: 20px;
            }
            QScrollBar::handle:vertical:hover { background: #58c7e5; }
            QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0px; }
            QTabWidget::pane { border: 1px solid #3e4a66; background: #1b2131; }
            QTabBar::tab {
                background: #101522;
                color: #eef3fb;
                padding: 8px 16px;
                margin-right: 2px;
                border-top-left-radius: 4px;
                border-top-right-radius: 4px;
            }
            QTabBar::tab:selected { background: #20a4c8; color: #05131a; }
            QTabBar::tab:hover:!selected { background: #2a344d; }
            QTableWidget { gridline-color: #3e4a66; }
            QTableWidget::item:selected { background: #20a4c8; color: #05131a; }
            QTextEdit {
                background: #101522;
                color: #eef3fb;
                border: 1px solid #3e4a66;
                border-radius: 4px;
            }
            """
        )

    def _apply_startup_state(self) -> None:
        """Honor optional startup tab selection used during scripted screenshots."""

        tab_map = {
            "overview": self.overview,
            "findings": self.finding_table,
            "credentials": self.credential_table,
            "log": self.log_view,
            "notes": self.notes,
        }
        target = tab_map.get(self.startup_tab.lower())
        if target is not None:
            self.tabs.setCurrentWidget(target)

    def refresh_interfaces(self) -> None:
        """Reload available interfaces so the user sees current Npcap adapters."""

        self.iface_combo.clear()
        for choice in interface_choices():
            self.iface_combo.addItem(choice["label"], choice["device"])

    def disabled_protocols(self) -> set[str]:
        """Collect disabled protocol toggles from the sidebar checklist."""

        return {proto for proto, box in self.protocol_checks.items() if box.isChecked()}

    def excluded_host_set(self) -> set[str]:
        """Parse the comma-separated host exclusion list into a set."""

        return {item.strip() for item in self.exclude_hosts.text().split(",") if item.strip()}

    def probe_selected(self) -> None:
        """Run a short interface probe so the analyst can confirm capture works."""

        iface = str(self.iface_combo.currentData() or self.iface_combo.currentText())
        count, error = probe_interface(iface, self.bpf_filter.text(), 5)
        if error:
            self.show_error(error)
        else:
            QMessageBox.information(self, APP_NAME, f"Captured {count} packets in 5 seconds.")

    def start_live(self) -> None:
        """Start live capture using the selected interface and filter controls."""

        iface = str(self.iface_combo.currentData() or self.iface_combo.currentText())
        self.new_session("Live Capture", self.iface_combo.currentText())
        self.start_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.log(f"Started live capture on {self.iface_combo.currentText()}")
        self.live.start(iface, self.bpf_filter.text(), self.disabled_protocols(), self.excluded_host_set())

    def stop_live(self) -> None:
        """Stop live capture and restore the start/stop button state."""

        self.live.stop()
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.log(f"Stopped live capture after {self.live.packet_count} packets.")

    def open_pcap(self) -> None:
        """Open a file picker for one capture file."""

        file, _ = QFileDialog.getOpenFileName(self, "Open PCAP", "", "Capture Files (*.pcap *.pcapng);;All Files (*)")
        if file:
            self.load_pcaps([Path(file)], f"File: {file}")

    def open_directory(self) -> None:
        """Open a directory picker and recursively collect PCAP/PCAPNG files."""

        folder = QFileDialog.getExistingDirectory(self, "Open PCAP Directory", "")
        if not folder:
            return
        paths = sorted(Path(folder).rglob("*.pcap")) + sorted(Path(folder).rglob("*.pcapng"))
        if not paths:
            self.show_error("No PCAP or PCAPNG files found in that directory.")
            return
        self.load_pcaps(paths, f"Directory: {folder}")

    def load_pcaps(self, paths: list[Path], source: str) -> None:
        """Run file-backed analysis on a background thread."""

        self.new_session("PCAP Analysis", source)
        worker = PcapWorker(paths, self.disabled_protocols(), self.excluded_host_set())
        thread = QThread()
        worker.moveToThread(thread)
        thread.started.connect(worker.run)
        worker.finding.connect(self.add_finding)
        worker.credential.connect(self.add_credential)
        worker.progress.connect(lambda packets: self.on_packet_seen(packets))
        worker.finished.connect(self.on_pcap_finished)
        worker.finished.connect(thread.quit)
        worker.failed.connect(self.show_error)
        worker.failed.connect(thread.quit)
        thread.finished.connect(worker.deleteLater)
        thread.finished.connect(thread.deleteLater)
        self.worker_thread = thread
        thread.start()
        self.log(f"Loading {len(paths)} capture file(s).")

    def new_session(self, name: str, source: str) -> None:
        """Reset in-memory UI state and create a new stored session record."""

        self.findings.clear()
        self.filtered.clear()
        self.credentials.clear()
        self.packet_count = 0
        self.first_ts = ""
        self.last_ts = ""
        self.finding_table.setRowCount(0)
        self.credential_table.setRowCount(0)
        self.activity_table.setRowCount(0)
        self.log_view.clear()
        self.session_id = self.repo.create_session(name, source)
        self.update_dashboard()

    def add_finding(self, finding: Finding) -> None:
        """Store one finding, apply filters, and refresh the dashboard."""

        self.findings.append(finding)
        self.repo.add_finding(self.session_id, finding)
        if self.matches(finding):
            self.filtered.append(finding)
            self.finding_table.add_finding(finding)
        self.refresh_protocol_filter()
        self.update_dashboard()

    def add_credential(self, credential: Credential) -> None:
        """Store one extracted credential and update the credential tab badge."""

        self.credentials.append(credential)
        self.repo.add_credential(self.session_id, credential)
        self.credential_table.add_credential(credential)
        self.tabs.setTabText(self.tabs.indexOf(self.credential_table), f"Credentials ({len(self.credentials)})")
        self.log(f"Extracted: [{credential.protocol}] {credential.username}:{credential.password}")
        self.update_dashboard()

    def on_packet_seen(self, packets: int) -> None:
        """Refresh packet counters during analysis or live capture."""

        self.packet_count = packets
        if packets == 1 or packets % 500 == 0:
            self.log(f"Observed {packets} packets.")
        self.update_dashboard()

    def on_pcap_finished(self, packets: int, first_ts: str, last_ts: str) -> None:
        """Finalize the dashboard state after background PCAP analysis completes."""

        self.packet_count = packets
        self.first_ts = first_ts
        self.last_ts = last_ts
        self.log(
            f"Finished PCAP analysis: {packets} packets, {len(self.findings)} findings, {len(self.credentials)} credentials."
        )
        self.update_dashboard()

    def refresh_protocol_filter(self) -> None:
        """Rebuild the protocol filter combo box from the currently loaded findings."""

        current = self.protocol_filter.currentText()
        values = ["All"] + sorted({item.protocol for item in self.findings})
        self.protocol_filter.blockSignals(True)
        self.protocol_filter.clear()
        self.protocol_filter.addItems(values)
        self.protocol_filter.setCurrentText(current if current in values else "All")
        self.protocol_filter.blockSignals(False)

    def matches(self, finding: Finding) -> bool:
        """Return whether a finding satisfies the active protocol/severity/search filters."""

        if self.protocol_filter.currentText() != "All" and finding.protocol != self.protocol_filter.currentText():
            return False
        if self.severity_filter.currentText() != "All" and finding.severity != self.severity_filter.currentText():
            return False
        query = self.search_filter.text().strip().lower()
        return not query or query in " ".join(finding.to_dict().values()).lower()

    def apply_filters(self) -> None:
        """Apply sidebar filters and repopulate the finding table."""

        self.filtered = [item for item in self.findings if self.matches(item)]
        self.finding_table.set_findings(self.filtered)
        self.update_dashboard()

    def reset_filters(self) -> None:
        """Reset filter controls to defaults and show the full finding set."""

        self.protocol_filter.setCurrentText("All")
        self.severity_filter.setCurrentText("All")
        self.search_filter.clear()
        self.apply_filters()

    def update_dashboard(self) -> None:
        """Refresh cards, charts, activity table, and status line."""

        metrics = build_metrics(self.filtered, self.credentials, self.packet_count, self.first_ts, self.last_ts)
        self.packet_card.setText(f"Packets\n{metrics['packet_count']}")
        self.events_card.setText(f"Flagged Events\n{metrics['flagged_events']}")
        self.creds_card.setText(f"Credentials\n{metrics['credentials_extracted']}")
        self.hosts_card.setText(f"Unique Hosts\n{metrics['unique_hosts']}")
        window = f"{self.first_ts} to {self.last_ts}" if self.first_ts and self.last_ts else "-"
        self.duration_card.setText(f"Capture Window\n{window}")
        self._bar(self.protocol_plot, metrics["protocol_counts"])
        self._bar(self.severity_plot, metrics["severity_counts"])
        self.timeline_plot.clear()
        if metrics["timeline"]:
            ys = list(metrics["timeline"].values())
            self.timeline_plot.plot(list(range(len(ys))), ys, pen=pg.mkPen("#ffb347", width=2), symbol="o")
        self.activity_table.setRowCount(0)
        for (src, dst), count in metrics["activity"].most_common(100):
            row = self.activity_table.rowCount()
            self.activity_table.insertRow(row)
            for col, value in enumerate([src, dst, count]):
                self.activity_table.setItem(row, col, QTableWidgetItem(str(value)))
        self.status_label.setText(f"Findings: {len(self.filtered)}/{len(self.findings)} | Credentials: {len(self.credentials)}")

    def _bar(self, widget: pg.PlotWidget, counts: Counter) -> None:
        """Render one simple bar chart using pyqtgraph."""

        widget.clear()
        if not counts:
            return
        labels = list(counts.keys())
        values = list(counts.values())
        widget.addItem(pg.BarGraphItem(x=list(range(len(values))), height=values, width=0.6, brush="#20a4c8"))
        widget.getAxis("bottom").setTicks([[(idx, label) for idx, label in enumerate(labels)]])

    def export_csv_file(self) -> None:
        """Export the currently filtered findings set to CSV."""

        file, _ = QFileDialog.getSaveFileName(self, "Export Findings CSV", str(EXPORT_DIR / "pcredz-findings.csv"), "CSV (*.csv)")
        if file:
            export_csv(Path(file), self.filtered)

    def export_json_file(self) -> None:
        """Export the currently filtered findings set to JSON."""

        file, _ = QFileDialog.getSaveFileName(self, "Export Findings JSON", str(EXPORT_DIR / "pcredz-findings.json"), "JSON (*.json)")
        if file:
            export_json(Path(file), self.filtered)

    def export_credentials_csv(self) -> None:
        """Export the extracted credential set to CSV."""

        file, _ = QFileDialog.getSaveFileName(
            self, "Export Credentials CSV", str(EXPORT_DIR / "pcredz-credentials.csv"), "CSV (*.csv)"
        )
        if file:
            export_credentials_csv(Path(file), self.credentials)

    def export_credentials_json(self) -> None:
        """Export the extracted credential set to JSON."""

        file, _ = QFileDialog.getSaveFileName(
            self, "Export Credentials JSON", str(EXPORT_DIR / "pcredz-credentials.json"), "JSON (*.json)"
        )
        if file:
            export_credentials_json(Path(file), self.credentials)

    def export_credentials_html(self) -> None:
        """Export a styled HTML evidence report containing the credentials."""

        file, _ = QFileDialog.getSaveFileName(
            self, "Export Credentials HTML", str(EXPORT_DIR / "pcredz-credentials.html"), "HTML (*.html)"
        )
        if file:
            if self.notes.toPlainText().strip():
                self.repo.add_note(self.session_id, "case", self.notes.toPlainText())
            export_credentials_html(Path(file), self.credentials, self.notes.toPlainText())

    def export_html_file(self) -> None:
        """Export the filtered findings set to a styled HTML summary."""

        file, _ = QFileDialog.getSaveFileName(
            self, "Export HTML Summary", str(EXPORT_DIR / "pcredz-summary.html"), "HTML (*.html)"
        )
        if file:
            if self.notes.toPlainText().strip():
                self.repo.add_note(self.session_id, "case", self.notes.toPlainText())
            export_html(Path(file), self.filtered, self.notes.toPlainText())

    def open_help(self) -> None:
        """Open the repo-shipped HTML help guide in the default browser."""

        if not DOCS_HELP.exists():
            self.show_error(f"Help file not found: {DOCS_HELP}")
            return
        QDesktopServices.openUrl(DOCS_HELP.as_uri())

    def open_github(self) -> None:
        """Open the public GitHub repository."""

        webbrowser.open(REPO_URL)

    def log(self, message: str) -> None:
        """Append a message to the live log tab and status bar."""

        self.log_view.append(message)
        self.statusBar().showMessage(message)

    def show_error(self, message: str) -> None:
        """Restore safe UI state and display a warning dialog."""

        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        QMessageBox.warning(self, APP_NAME, message)
        self.statusBar().showMessage(message)


def parse_args() -> argparse.Namespace:
    """Parse optional startup arguments used for documentation screenshots."""

    parser = argparse.ArgumentParser(description=APP_NAME)
    parser.add_argument(
        "--tab",
        choices=["overview", "findings", "credentials", "log", "notes"],
        default="overview",
        help="Select the initial tab. Useful for automated screenshots.",
    )
    parser.add_argument(
        "--close-after",
        type=int,
        default=0,
        help="Automatically close the app after N milliseconds.",
    )
    return parser.parse_args()


def main() -> int:
    """Create the Qt application, show the main window, and start the event loop."""

    args = parse_args()
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    app.setFont(QFont(APP_FONT_FAMILY, 10))
    pg.setConfigOptions(antialias=True)
    win = MainWindow(startup_tab=args.tab, close_after=args.close_after)
    win.show()
    return app.exec()
