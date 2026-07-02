"""
main.py — ReconSuite v1.0 GUI
Dark terminal aesthetic with mode selector, OSINT, DNS, and security header tabs.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime
from pathlib import Path
from typing import List, Optional

from PySide6.QtCore import Qt, QTimer, QPropertyAnimation, QEasingCurve
from PySide6.QtGui import QColor, QFont, QPalette, QIcon, QTextCharFormat, QTextCursor
from PySide6.QtWidgets import (
    QApplication, QCheckBox, QFileDialog, QFormLayout, QGroupBox,
    QHBoxLayout, QLabel, QLineEdit, QMainWindow, QMessageBox,
    QPushButton, QPlainTextEdit, QProgressBar, QScrollArea,
    QSplitter, QTabWidget, QTableWidget, QTableWidgetItem,
    QTextEdit, QVBoxLayout, QWidget, QComboBox, QFrame,
    QSizePolicy, QButtonGroup, QRadioButton, QToolButton,
    QStackedWidget,
)

from engine import ReconMode, MODE_PROFILES
from worker import ScanWorker

# ---------------------------------------------------------------------------
# Theme
# ---------------------------------------------------------------------------

DARK_THEME = """
QMainWindow, QWidget {
    background-color: #0d1117;
    color: #c9d1d9;
    font-family: 'JetBrains Mono', 'Cascadia Code', 'Fira Code', 'Consolas', monospace;
    font-size: 12px;
}
QGroupBox {
    border: 1px solid #30363d;
    border-radius: 6px;
    margin-top: 10px;
    padding-top: 8px;
    font-weight: 600;
    color: #8b949e;
    font-size: 11px;
    letter-spacing: 1px;
    text-transform: uppercase;
}
QGroupBox::title {
    subcontrol-origin: margin;
    left: 12px;
    padding: 0 4px;
    color: #58a6ff;
}
QLineEdit, QComboBox, QPlainTextEdit, QTextEdit {
    background-color: #161b22;
    border: 1px solid #30363d;
    border-radius: 4px;
    padding: 5px 8px;
    color: #c9d1d9;
    selection-background-color: #1f6feb;
}
QLineEdit:focus, QComboBox:focus {
    border-color: #58a6ff;
    outline: none;
}
QComboBox QAbstractItemView {
    background-color: #161b22;
    border: 1px solid #30363d;
    selection-background-color: #1f6feb;
    color: #c9d1d9;
}
QComboBox::drop-down {
    border: none;
    padding-right: 8px;
}
QPushButton {
    background-color: #21262d;
    border: 1px solid #30363d;
    border-radius: 6px;
    padding: 7px 14px;
    color: #c9d1d9;
    font-weight: 500;
}
QPushButton:hover {
    background-color: #30363d;
    border-color: #58a6ff;
    color: #58a6ff;
}
QPushButton:pressed {
    background-color: #161b22;
}
QPushButton:disabled {
    color: #484f58;
    border-color: #21262d;
}
QPushButton#start_btn {
    background-color: #238636;
    border-color: #2ea043;
    color: #ffffff;
    font-weight: 700;
    font-size: 13px;
    padding: 9px 18px;
}
QPushButton#start_btn:hover {
    background-color: #2ea043;
}
QPushButton#start_btn:disabled {
    background-color: #1a3a1e;
    border-color: #1a3a1e;
    color: #3d6b41;
}
QPushButton#stop_btn {
    background-color: #b62324;
    border-color: #cf222e;
    color: #ffffff;
    font-weight: 700;
}
QPushButton#stop_btn:hover {
    background-color: #cf222e;
}
QProgressBar {
    border: 1px solid #30363d;
    border-radius: 4px;
    background-color: #161b22;
    text-align: center;
    color: #c9d1d9;
    height: 18px;
    font-size: 10px;
}
QProgressBar::chunk {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 #1f6feb, stop:0.5 #58a6ff, stop:1 #79c0ff);
    border-radius: 3px;
}
QTabWidget::pane {
    border: 1px solid #30363d;
    border-top: none;
    background-color: #161b22;
}
QTabBar::tab {
    background-color: #0d1117;
    border: 1px solid #30363d;
    border-bottom: none;
    padding: 7px 14px;
    color: #8b949e;
    margin-right: 2px;
    border-radius: 4px 4px 0 0;
    font-size: 11px;
    font-weight: 500;
}
QTabBar::tab:selected {
    background-color: #161b22;
    color: #58a6ff;
    border-color: #30363d;
    border-bottom-color: #161b22;
}
QTabBar::tab:hover:!selected {
    color: #c9d1d9;
    background-color: #21262d;
}
QTableWidget {
    background-color: #161b22;
    alternate-background-color: #1c2129;
    gridline-color: #21262d;
    border: none;
    selection-background-color: #1f6feb44;
    selection-color: #c9d1d9;
}
QHeaderView::section {
    background-color: #0d1117;
    border: none;
    border-right: 1px solid #30363d;
    border-bottom: 1px solid #30363d;
    padding: 6px 10px;
    color: #8b949e;
    font-weight: 600;
    font-size: 10px;
    letter-spacing: 0.5px;
    text-transform: uppercase;
}
QScrollBar:vertical {
    background: #0d1117;
    width: 8px;
    border-radius: 4px;
}
QScrollBar::handle:vertical {
    background: #30363d;
    border-radius: 4px;
    min-height: 30px;
}
QScrollBar::handle:vertical:hover {
    background: #58a6ff;
}
QScrollBar:horizontal {
    background: #0d1117;
    height: 8px;
}
QScrollBar::handle:horizontal {
    background: #30363d;
    border-radius: 4px;
}
QCheckBox {
    spacing: 8px;
    color: #c9d1d9;
}
QCheckBox::indicator {
    width: 14px;
    height: 14px;
    border-radius: 3px;
    border: 1px solid #30363d;
    background: #161b22;
}
QCheckBox::indicator:checked {
    background-color: #1f6feb;
    border-color: #58a6ff;
}
QLabel#section_label {
    color: #58a6ff;
    font-weight: 700;
    font-size: 11px;
    letter-spacing: 1px;
}
QLabel#mode_desc {
    color: #8b949e;
    font-size: 10px;
    padding: 4px 8px;
    border-left: 2px solid #30363d;
    margin-left: 4px;
}
QSplitter::handle {
    background-color: #30363d;
    width: 2px;
}
QFrame#separator {
    border: none;
    border-top: 1px solid #30363d;
    height: 1px;
}
"""

# ---------------------------------------------------------------------------
# Color constants
# ---------------------------------------------------------------------------

SEVERITY_DARK = {
    "critical": QColor("#ff7b72"),
    "high":     QColor("#f85149"),
    "medium":   QColor("#e3b341"),
    "low":      QColor("#3fb950"),
    "info":     QColor("#58a6ff"),
}

SEVERITY_BG_DARK = {
    "critical": QColor("#3d0000"),
    "high":     QColor("#2d0000"),
    "medium":   QColor("#2d1f00"),
    "low":      QColor("#002d00"),
    "info":     QColor("#001f3d"),
}

HTTP_STATUS_BG = {
    200: QColor("#003d1a"),
    204: QColor("#002d14"),
    301: QColor("#001f3d"),
    302: QColor("#001a36"),
    307: QColor("#001230"),
    401: QColor("#2d2000"),
    403: QColor("#2d1000"),
}

MODE_COLORS = {
    ReconMode.GHOST:      "#8b949e",
    ReconMode.PASSIVE:    "#3fb950",
    ReconMode.SILENT:     "#58a6ff",
    ReconMode.NORMAL:     "#e3b341",
    ReconMode.AGGRESSIVE: "#f85149",
    ReconMode.FULL_AUTO:  "#ff7b72",
}

MODE_ICONS = {
    ReconMode.GHOST:      "👻",
    ReconMode.PASSIVE:    "🔍",
    ReconMode.SILENT:     "🤫",
    ReconMode.NORMAL:     "⚡",
    ReconMode.AGGRESSIVE: "🔥",
    ReconMode.FULL_AUTO:  "☢",
}

# ---------------------------------------------------------------------------
# Main Window
# ---------------------------------------------------------------------------

class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("ReconSuite v1.0 — Security Inventory Platform")
        self.resize(1600, 960)
        self.current_report: Optional[dict] = None
        self.worker: Optional[ScanWorker] = None

        # Apply dark theme
        self.setStyleSheet(DARK_THEME)

        central = QWidget()
        self.setCentralWidget(central)
        root_layout = QVBoxLayout(central)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        # Top bar
        root_layout.addWidget(self._build_top_bar())

        # Main content
        content = QWidget()
        content_layout = QHBoxLayout(content)
        content_layout.setContentsMargins(12, 12, 12, 12)
        content_layout.setSpacing(12)

        # Status bar must be built BEFORE left panel so mode_status_label
        # exists when _on_mode_changed() is called during left panel init.
        status_bar = self._build_status_bar()

        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.addWidget(self._build_left_panel())
        splitter.addWidget(self._build_right_panel())
        splitter.setSizes([420, 1160])
        content_layout.addWidget(splitter)

        root_layout.addWidget(content)
        root_layout.addWidget(status_bar)

    # -----------------------------------------------------------------------
    # Top bar
    # -----------------------------------------------------------------------

    def _build_top_bar(self) -> QWidget:
        bar = QWidget()
        bar.setFixedHeight(52)
        bar.setStyleSheet("""
            background-color: #161b22;
            border-bottom: 1px solid #30363d;
        """)
        layout = QHBoxLayout(bar)
        layout.setContentsMargins(16, 0, 16, 0)

        # Logo
        logo = QLabel("⬡ RECON<span style='color:#58a6ff'>SUITE</span>")
        logo.setStyleSheet("font-size: 18px; font-weight: 900; letter-spacing: 3px; color: #c9d1d9;")
        logo.setTextFormat(Qt.TextFormat.RichText)

        version = QLabel("v1.0")
        version.setStyleSheet("color: #484f58; font-size: 11px; margin-left: 6px;")

        tagline = QLabel("Authorized Security Inventory Platform")
        tagline.setStyleSheet("color: #8b949e; font-size: 11px;")

        layout.addWidget(logo)
        layout.addWidget(version)
        layout.addStretch(1)
        layout.addWidget(tagline)

        # Auth badge
        self.auth_badge = QLabel("⚠ UNAUTHORIZED")
        self.auth_badge.setStyleSheet("""
            background-color: #2d1000;
            border: 1px solid #f85149;
            border-radius: 4px;
            padding: 3px 10px;
            color: #f85149;
            font-size: 10px;
            font-weight: 700;
            letter-spacing: 1px;
        """)
        layout.addWidget(self.auth_badge)

        return bar

    # -----------------------------------------------------------------------
    # Left panel
    # -----------------------------------------------------------------------

    def _build_left_panel(self) -> QWidget:
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        scroll.setStyleSheet("border: none;")

        widget = QWidget()
        layout = QVBoxLayout(widget)
        layout.setSpacing(10)
        layout.setContentsMargins(0, 0, 6, 0)

        # Target
        target_group = QGroupBox("Target")
        target_form = QFormLayout(target_group)
        self.target_input = QLineEdit()
        self.target_input.setPlaceholderText("example.com or https://example.com")
        target_form.addRow("Host / URL", self.target_input)

        self.proxy_input = QLineEdit()
        self.proxy_input.setPlaceholderText("http://proxy:8080 (optional)")
        target_form.addRow("Proxy", self.proxy_input)

        self.auth_checkbox = QCheckBox("I have written authorization to scan this target")
        self.auth_checkbox.setStyleSheet("color: #f85149; font-weight: 600;")
        self.auth_checkbox.stateChanged.connect(self._on_auth_changed)
        target_form.addRow(self.auth_checkbox)

        layout.addWidget(target_group)

        # Recon Mode
        mode_group = QGroupBox("Recon Mode")
        mode_layout = QVBoxLayout(mode_group)

        self.mode_combo = QComboBox()
        for mode in ReconMode:
            icon = MODE_ICONS[mode]
            label = f"{icon}  {mode.value.upper().replace('_', ' ')}"
            self.mode_combo.addItem(label, mode)
        self.mode_combo.setCurrentIndex(3)  # NORMAL default
        self.mode_combo.currentIndexChanged.connect(self._on_mode_changed)

        self.mode_desc_label = QLabel()
        self.mode_desc_label.setObjectName("mode_desc")
        self.mode_desc_label.setWordWrap(True)

        self.mode_risk_label = QLabel()
        self.mode_risk_label.setWordWrap(True)
        self.mode_risk_label.setStyleSheet("font-size: 10px; color: #484f58; padding: 2px 8px;")

        mode_layout.addWidget(self.mode_combo)
        mode_layout.addWidget(self.mode_desc_label)
        mode_layout.addWidget(self.mode_risk_label)
        layout.addWidget(mode_group)

        # Module toggles (overrides on top of mode profile)
        override_group = QGroupBox("Module Overrides")
        override_form = QFormLayout(override_group)
        self.cb_web_stack  = QCheckBox("Web stack detection")
        self.cb_nvd        = QCheckBox("NVD CVE correlation")
        self.cb_wpscan     = QCheckBox("WPScan")
        self.cb_ffuf       = QCheckBox("ffuf discovery")
        self.cb_passive    = QCheckBox("Passive OSINT (Shodan/crt.sh)")
        self.cb_dns        = QCheckBox("DNS enumeration")
        self.cb_headers    = QCheckBox("Security headers")
        override_form.addRow(self.cb_web_stack)
        override_form.addRow(self.cb_nvd)
        override_form.addRow(self.cb_wpscan)
        override_form.addRow(self.cb_ffuf)
        override_form.addRow(self.cb_passive)
        override_form.addRow(self.cb_dns)
        override_form.addRow(self.cb_headers)
        layout.addWidget(override_group)

        # Manual evidence
        manual_group = QGroupBox("Manual Evidence")
        manual_form = QFormLayout(manual_group)
        self.manual_server  = QLineEdit(); self.manual_server.setPlaceholderText("e.g. Apache/2.4.49")
        self.manual_cms     = QLineEdit(); self.manual_cms.setPlaceholderText("e.g. WordPress 6.4.3")
        self.manual_runtime = QLineEdit(); self.manual_runtime.setPlaceholderText("e.g. PHP 8.1.12")
        manual_form.addRow("Server",  self.manual_server)
        manual_form.addRow("CMS",     self.manual_cms)
        manual_form.addRow("Runtime", self.manual_runtime)
        layout.addWidget(manual_group)

        # Optional tools
        tools_group = QGroupBox("Local Tool Settings")
        tools_form = QFormLayout(tools_group)
        self.wpscan_token = QLineEdit(); self.wpscan_token.setPlaceholderText("WPScan API token")
        self.wpscan_token.setEchoMode(QLineEdit.EchoMode.Password)
        self.ffuf_wordlist = QLineEdit(); self.ffuf_wordlist.setPlaceholderText("Path to wordlist .txt")
        browse_btn = QPushButton("Browse…")
        browse_btn.clicked.connect(self._browse_wordlist)
        self.cb_ffuf_aggro = QCheckBox("ffuf aggressive mode")
        tools_form.addRow("WPScan Token", self.wpscan_token)
        tools_form.addRow("ffuf Wordlist", self.ffuf_wordlist)
        tools_form.addRow("", browse_btn)
        tools_form.addRow(self.cb_ffuf_aggro)
        layout.addWidget(tools_group)

        # Actions
        actions_group = QGroupBox("Actions")
        actions_layout = QVBoxLayout(actions_group)

        self.start_btn = QPushButton("▶  START SCAN")
        self.start_btn.setObjectName("start_btn")
        self.start_btn.clicked.connect(self.start_scan)

        self.stop_btn = QPushButton("■  STOP")
        self.stop_btn.setObjectName("stop_btn")
        self.stop_btn.clicked.connect(self.stop_scan)
        self.stop_btn.setEnabled(False)

        btn_row = QHBoxLayout()
        self.export_btn = QPushButton("⬇ Export JSON")
        self.export_btn.clicked.connect(self.export_report)
        self.export_btn.setEnabled(False)
        self.clear_btn = QPushButton("✕ Clear")
        self.clear_btn.clicked.connect(self.clear_results)
        btn_row.addWidget(self.export_btn)
        btn_row.addWidget(self.clear_btn)

        actions_layout.addWidget(self.start_btn)
        actions_layout.addWidget(self.stop_btn)
        actions_layout.addLayout(btn_row)
        layout.addWidget(actions_group)

        layout.addStretch(1)
        scroll.setWidget(widget)

        # Init mode UI
        self._on_mode_changed(3)
        return scroll

    # -----------------------------------------------------------------------
    # Right panel — log + tabs
    # -----------------------------------------------------------------------

    def _build_right_panel(self) -> QWidget:
        widget = QWidget()
        layout = QVBoxLayout(widget)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)

        # Summary bar
        self.summary_box = QTextEdit()
        self.summary_box.setReadOnly(True)
        self.summary_box.setPlaceholderText("Scan summary will appear here…")
        self.summary_box.setMaximumHeight(80)
        self.summary_box.setStyleSheet("""
            background-color: #161b22;
            border: 1px solid #30363d;
            border-radius: 6px;
            padding: 6px;
            color: #8b949e;
            font-size: 11px;
        """)
        layout.addWidget(self.summary_box)

        # Splitter: log | tabs
        vsplit = QSplitter(Qt.Orientation.Vertical)

        # Log
        log_widget = QWidget()
        log_layout = QVBoxLayout(log_widget)
        log_layout.setContentsMargins(0, 0, 0, 0)
        log_header = QLabel("◉ RUNTIME LOG")
        log_header.setObjectName("section_label")
        self.status_log = QPlainTextEdit()
        self.status_log.setReadOnly(True)
        self.status_log.setPlaceholderText("Scan output appears here in real-time…")
        self.status_log.setMaximumHeight(180)
        log_font = QFont("JetBrains Mono", 9)
        log_font.setStyleHint(QFont.StyleHint.Monospace)
        self.status_log.setFont(log_font)
        self.status_log.setStyleSheet("""
            background-color: #0d1117;
            border: 1px solid #30363d;
            border-radius: 6px;
            color: #3fb950;
        """)
        log_layout.addWidget(log_header)
        log_layout.addWidget(self.status_log)
        vsplit.addWidget(log_widget)

        # Results tabs
        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)

        self.ports_table    = self._make_table(["Port", "Protocol", "Service", "State", "Confidence"])
        self.tech_table     = self._make_table(["Product", "Version", "Evidence", "Confidence"])
        self.vuln_table     = self._make_table(["CVE", "Title", "Severity", "Status", "Evidence", "Reference"])
        self.osint_table    = self._make_table(["Source", "Category", "Key", "Value", "Severity", "Notes"])
        self.dns_table      = self._make_table(["Type", "Host", "Value", "TTL"])
        self.headers_table  = self._make_table(["Header", "Present", "Value", "Severity", "Notes"])
        self.ffuf_table     = self._make_table(["Path", "Status", "Length", "Content-Type", "Redirect", "Notes"])
        self.wpscan_table   = self._make_table(["Category", "Item", "Detail", "Severity", "Notes"])

        self.tabs.addTab(self.osint_table,   "🌐 OSINT")
        self.tabs.addTab(self.dns_table,     "🔎 DNS")
        self.tabs.addTab(self.headers_table, "🛡 Headers")
        self.tabs.addTab(self.ports_table,   "🔌 Ports")
        self.tabs.addTab(self.tech_table,    "🧩 Tech Stack")
        self.tabs.addTab(self.vuln_table,    "⚠ CVEs")
        self.tabs.addTab(self.ffuf_table,    "📂 ffuf Paths")
        self.tabs.addTab(self.wpscan_table,  "🔍 WPScan")

        vsplit.addWidget(self.tabs)
        vsplit.setSizes([180, 620])
        layout.addWidget(vsplit)

        return widget

    def _make_table(self, headers: List[str]) -> QTableWidget:
        t = QTableWidget(0, len(headers))
        t.setHorizontalHeaderLabels(headers)
        t.horizontalHeader().setStretchLastSection(True)
        t.setAlternatingRowColors(True)
        t.setWordWrap(True)
        t.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        t.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        return t

    # -----------------------------------------------------------------------
    # Status bar
    # -----------------------------------------------------------------------

    def _build_status_bar(self) -> QWidget:
        bar = QWidget()
        bar.setFixedHeight(32)
        bar.setStyleSheet("background-color: #161b22; border-top: 1px solid #30363d;")
        layout = QHBoxLayout(bar)
        layout.setContentsMargins(12, 0, 12, 0)

        self.status_label = QLabel("IDLE")
        self.status_label.setStyleSheet("color: #8b949e; font-size: 10px; font-weight: 700; letter-spacing: 1px;")
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setFixedWidth(200)
        self.progress_bar.setFixedHeight(12)
        self.mode_status_label = QLabel()
        self.mode_status_label.setStyleSheet("color: #484f58; font-size: 10px;")

        layout.addWidget(self.status_label)
        layout.addWidget(self.progress_bar)
        layout.addStretch(1)
        layout.addWidget(self.mode_status_label)

        return bar

    # -----------------------------------------------------------------------
    # Mode selector
    # -----------------------------------------------------------------------

    def _on_mode_changed(self, index: int) -> None:
        mode = self.mode_combo.itemData(index)
        if not mode:
            return
        profile = MODE_PROFILES[mode]
        color = MODE_COLORS[mode]
        icon = MODE_ICONS[mode]

        self.mode_desc_label.setText(f"{icon}  {profile['description']}")
        self.mode_desc_label.setStyleSheet(f"color: {color}; font-size: 10px; padding: 4px 8px; border-left: 2px solid {color};")

        risk_parts = []
        if profile["touches_target"]:
            risk_parts.append("Touches target")
        else:
            risk_parts.append("Zero active contact")
        risk_parts.append(f"Threads: {profile['threads']}")
        delay = profile["delay_range"]
        risk_parts.append(f"Delay: {delay[0]:.1f}–{delay[1]:.1f}s")
        if profile["ffuf"]:
            risk_parts.append(f"ffuf: {profile['ffuf_threads']}t/{profile['max_ffuf_time']}s")
        if profile["wpscan"]:
            risk_parts.append(f"WPScan: {profile['wpscan_throttle']}ms throttle")
        self.mode_risk_label.setText("  ·  ".join(risk_parts))

        # Sync checkboxes to profile
        self.cb_web_stack.setChecked(profile["tech_fingerprint"])
        self.cb_nvd.setChecked(profile["nvd_lookup"])
        self.cb_wpscan.setChecked(profile["wpscan"])
        self.cb_ffuf.setChecked(profile["ffuf"])
        self.cb_passive.setChecked(profile["passive_recon"])
        self.cb_dns.setChecked(profile["dns_enum"])
        self.cb_headers.setChecked(profile["header_probe"])

        self.mode_status_label.setText(f"{icon} {mode.value.upper()}")
        self.mode_status_label.setStyleSheet(f"color: {color}; font-size: 10px; font-weight: 700;")

    def _on_auth_changed(self, state: int) -> None:
        authorized = state == Qt.CheckState.Checked.value
        if authorized:
            self.auth_badge.setText("✓ AUTHORIZED")
            self.auth_badge.setStyleSheet("""
                background-color: #002d0d;
                border: 1px solid #3fb950;
                border-radius: 4px;
                padding: 3px 10px;
                color: #3fb950;
                font-size: 10px;
                font-weight: 700;
                letter-spacing: 1px;
            """)
        else:
            self.auth_badge.setText("⚠ UNAUTHORIZED")
            self.auth_badge.setStyleSheet("""
                background-color: #2d1000;
                border: 1px solid #f85149;
                border-radius: 4px;
                padding: 3px 10px;
                color: #f85149;
                font-size: 10px;
                font-weight: 700;
                letter-spacing: 1px;
            """)

    # -----------------------------------------------------------------------
    # Scan lifecycle
    # -----------------------------------------------------------------------

    def _confirm_authorization(self, target: str) -> bool:
        msg = QMessageBox(self)
        msg.setWindowTitle("⚠ Authorization Required")
        msg.setIcon(QMessageBox.Icon.Warning)
        msg.setText(
            f"<b style='color:#f85149'>You are about to scan: {target}</b><br><br>"
            "By proceeding you confirm all of the following:<br>"
            "• You are the owner of this target, OR<br>"
            "• You hold a signed written scope agreement for this assessment<br>"
            "• You understand unauthorized scanning may be illegal in your jurisdiction<br>"
            "• You accept full responsibility for any active testing performed<br><br>"
            "<b>Do you have explicit written authorization?</b>"
        )
        msg.setStyleSheet(DARK_THEME + " QMessageBox { min-width: 420px; }")
        msg.setStandardButtons(QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        msg.setDefaultButton(QMessageBox.StandardButton.No)
        return msg.exec() == QMessageBox.StandardButton.Yes

    def start_scan(self) -> None:
        target = self.target_input.text().strip()
        if not target:
            QMessageBox.warning(self, "Missing Target", "Enter a target host or URL first.")
            return

        if not self._confirm_authorization(target):
            return

        mode_idx = self.mode_combo.currentIndex()
        mode = self.mode_combo.itemData(mode_idx)

        self.start_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.export_btn.setEnabled(False)
        self.progress_bar.setValue(0)
        self.status_label.setText("SCANNING…")
        self.status_log.clear()
        self.summary_box.clear()
        for t in [self.ports_table, self.tech_table, self.vuln_table,
                  self.ffuf_table, self.wpscan_table, self.osint_table,
                  self.dns_table, self.headers_table]:
            t.setRowCount(0)

        # Reset tab labels
        for i, label in enumerate(["🌐 OSINT", "🔎 DNS", "🛡 Headers", "🔌 Ports",
                                    "🧩 Tech Stack", "⚠ CVEs", "📂 ffuf Paths", "🔍 WPScan"]):
            self.tabs.setTabText(i, label)

        manual_data = {
            "server":  self.manual_server.text().strip(),
            "cms":     self.manual_cms.text().strip(),
            "runtime": self.manual_runtime.text().strip(),
        }

        self.worker = ScanWorker(
            target=target,
            recon_mode=mode,
            detect_web_stack=self.cb_web_stack.isChecked() or None,
            correlate_known_issues=self.cb_nvd.isChecked() or None,
            manual_data=manual_data,
            enable_wpscan=self.cb_wpscan.isChecked() or None,
            wpscan_api_token=self.wpscan_token.text().strip(),
            enable_ffuf=self.cb_ffuf.isChecked() or None,
            ffuf_wordlist=self.ffuf_wordlist.text().strip(),
            proxy_url=self.proxy_input.text().strip(),
            authorized=self.auth_checkbox.isChecked(),
        )
        self.worker.progress_changed.connect(self.progress_bar.setValue)
        self.worker.log_message.connect(self._append_log)
        self.worker.finished_report.connect(self._handle_report)
        self.worker.failed.connect(self._handle_error)
        self.worker.start()

    def stop_scan(self) -> None:
        if self.worker and self.worker.isRunning():
            self.worker.terminate()
            self._append_log("[!] Scan stopped by user.")
            self.status_label.setText("STOPPED")
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)

    def _handle_report(self, report: dict) -> None:
        self.current_report = report
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.export_btn.setEnabled(True)
        self.status_label.setText("COMPLETE ✓")
        self.progress_bar.setValue(100)

        osint_count   = len(report.get("osint_findings", []))
        dns_count     = len(report.get("dns_records", []))
        header_count  = len(report.get("security_headers", []))
        port_count    = len(report.get("ports", []))
        tech_count    = len(report.get("technologies", []))
        vuln_count    = len(report.get("vulnerabilities", []))
        ffuf_count    = len(report.get("ffuf_paths", []))
        wpscan_count  = len(report.get("wpscan_findings", []))

        self.summary_box.setPlainText(
            f"TARGET: {report['target']}  |  MODE: {report['recon_mode'].upper()}  |  "
            f"START: {report['started_at']}  →  END: {report['completed_at']}\n"
            f"{report['summary']}"
        )

        self._populate_generic(self.ports_table,  report["ports"],           ["port","protocol","service","state","confidence"])
        self._populate_generic(self.tech_table,   report["technologies"],    ["product","version","evidence","confidence"])
        self._populate_vuln_table(report["vulnerabilities"])
        self._populate_osint_table(report.get("osint_findings", []))
        self._populate_dns_table(report.get("dns_records", []))
        self._populate_headers_table(report.get("security_headers", []))
        self._populate_ffuf_table(report.get("ffuf_paths", []))
        self._populate_wpscan_table(report.get("wpscan_findings", []))

        # Update tab labels
        counts = [osint_count, dns_count, header_count, port_count, tech_count, vuln_count, ffuf_count, wpscan_count]
        labels = ["🌐 OSINT", "🔎 DNS", "🛡 Headers", "🔌 Ports", "🧩 Tech Stack", "⚠ CVEs", "📂 ffuf", "🔍 WPScan"]
        for i, (label, count) in enumerate(zip(labels, counts)):
            self.tabs.setTabText(i, f"{label} ({count})")

        # Switch to most interesting tab
        if wpscan_count > 0:
            self.tabs.setCurrentIndex(7)
        elif vuln_count > 0 and report["vulnerabilities"][0].get("cve") != "N/A":
            self.tabs.setCurrentIndex(5)
        elif osint_count > 0:
            self.tabs.setCurrentIndex(0)

        self._append_log(f"[✓] Scan complete. {vuln_count} CVEs · {osint_count} OSINT · {ffuf_count} paths · {wpscan_count} WPScan")

    def _handle_error(self, message: str) -> None:
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.status_label.setText("FAILED ✗")
        self._append_log(f"[✗] Error: {message}")
        QMessageBox.critical(self, "Scan Failed", message)

    # -----------------------------------------------------------------------
    # Table population
    # -----------------------------------------------------------------------

    def _cell(self, text: str, bg: Optional[QColor] = None, fg: Optional[QColor] = None, bold: bool = False) -> QTableWidgetItem:
        item = QTableWidgetItem(str(text))
        if bg:
            item.setBackground(bg)
        if fg:
            item.setForeground(fg)
        if bold:
            f = item.font()
            f.setBold(True)
            item.setFont(f)
        return item

    def _populate_osint_table(self, rows: List[dict]) -> None:
        t = self.osint_table
        t.setRowCount(0)
        for i, row in enumerate(rows):
            t.insertRow(i)
            sev = row.get("severity", "info").lower()
            bg  = SEVERITY_BG_DARK.get(sev)
            fg  = SEVERITY_DARK.get(sev)
            t.setItem(i, 0, self._cell(row.get("source", ""), bg=QColor("#1c2129")))
            t.setItem(i, 1, self._cell(row.get("category", ""), bg=QColor("#1c2129")))
            t.setItem(i, 2, self._cell(row.get("key", "")))
            t.setItem(i, 3, self._cell(row.get("value", "")[:100]))
            t.setItem(i, 4, self._cell(sev, bg=bg, fg=fg, bold=True))
            t.setItem(i, 5, self._cell(row.get("notes", "")[:120]))
        t.resizeColumnsToContents()

    def _populate_dns_table(self, rows: List[dict]) -> None:
        t = self.dns_table
        t.setRowCount(0)
        rtype_colors = {
            "A": QColor("#001f3d"), "AAAA": QColor("#001530"),
            "MX": QColor("#002d00"), "TXT": QColor("#2d1f00"),
            "NS": QColor("#1a1a2d"), "CNAME": QColor("#2d001a"),
            "SOA": QColor("#1a2d00"),
        }
        for i, row in enumerate(rows):
            t.insertRow(i)
            rtype = row.get("type", "")
            bg = rtype_colors.get(rtype, QColor("#1c2129"))
            t.setItem(i, 0, self._cell(rtype, bg=bg, fg=QColor("#58a6ff"), bold=True))
            t.setItem(i, 1, self._cell(row.get("host", "")))
            t.setItem(i, 2, self._cell(row.get("value", "")[:200]))
            t.setItem(i, 3, self._cell(row.get("ttl", "")))
        t.resizeColumnsToContents()

    def _populate_headers_table(self, rows: List[dict]) -> None:
        t = self.headers_table
        t.setRowCount(0)
        for i, row in enumerate(rows):
            t.insertRow(i)
            present = row.get("present", "✗")
            sev     = row.get("severity", "info").lower()
            bg      = QColor("#002d0d") if present == "✓" else SEVERITY_BG_DARK.get(sev, QColor("#1c2129"))
            fg_pres = QColor("#3fb950") if present == "✓" else QColor("#f85149")
            t.setItem(i, 0, self._cell(row.get("header", ""), bold=True))
            t.setItem(i, 1, self._cell(present, bg=bg, fg=fg_pres, bold=True))
            t.setItem(i, 2, self._cell(row.get("value", "")[:80]))
            sev_fg = SEVERITY_DARK.get(sev)
            sev_bg = SEVERITY_BG_DARK.get(sev)
            t.setItem(i, 3, self._cell(sev, bg=sev_bg, fg=sev_fg, bold=True))
            t.setItem(i, 4, self._cell(row.get("notes", "")))
        t.resizeColumnsToContents()

    def _populate_vuln_table(self, rows: List[dict]) -> None:
        t = self.vuln_table
        t.setRowCount(0)
        for i, row in enumerate(rows):
            t.insertRow(i)
            sev = row.get("severity", "info").lower()
            bg  = SEVERITY_BG_DARK.get(sev)
            fg  = SEVERITY_DARK.get(sev)
            cve = row.get("cve", "N/A")
            t.setItem(i, 0, self._cell(cve, fg=QColor("#58a6ff"), bold=True))
            t.setItem(i, 1, self._cell(row.get("title", "")[:160]))
            t.setItem(i, 2, self._cell(sev, bg=bg, fg=fg, bold=True))
            t.setItem(i, 3, self._cell(row.get("status", "")))
            t.setItem(i, 4, self._cell(row.get("evidence", "")[:100]))
            t.setItem(i, 5, self._cell(row.get("exploit_reference", "")[:80]))
        t.resizeColumnsToContents()

    def _populate_ffuf_table(self, rows: List[dict]) -> None:
        t = self.ffuf_table
        t.setRowCount(0)
        for i, row in enumerate(rows):
            t.insertRow(i)
            status = int(row.get("status_code", 0))
            status_bg = HTTP_STATUS_BG.get(status, QColor("#1c2129"))
            t.setItem(i, 0, self._cell(row.get("path", "")))
            t.setItem(i, 1, self._cell(str(status), bg=status_bg, fg=QColor("#c9d1d9"), bold=True))
            t.setItem(i, 2, self._cell(row.get("content_length", "")))
            t.setItem(i, 3, self._cell(row.get("content_type", "")[:50]))
            t.setItem(i, 4, self._cell(row.get("redirect_location", "")[:80]))
            notes = row.get("notes", "")
            note_bg = QColor("#2d2000") if "⚠" in notes else None
            t.setItem(i, 5, self._cell(notes, bg=note_bg))
        t.resizeColumnsToContents()
        t.setColumnWidth(5, 300)

    def _populate_wpscan_table(self, rows: List[dict]) -> None:
        t = self.wpscan_table
        t.setRowCount(0)
        icons = {"xmlrpc": "⚡", "plugin": "🔌", "theme": "🎨", "core": "🏗",
                 "user": "👤", "config": "⚙", "interesting": "🔎"}
        for i, row in enumerate(rows):
            t.insertRow(i)
            sev = row.get("severity", "info").lower()
            bg  = SEVERITY_BG_DARK.get(sev)
            fg  = SEVERITY_DARK.get(sev)
            cat = row.get("category", "")
            icon = icons.get(cat, "•")
            t.setItem(i, 0, self._cell(f"{icon} {cat}", bg=QColor("#1c2129")))
            row_bg = QColor("#2d0000") if sev in ("critical", "high") else None
            t.setItem(i, 1, self._cell(row.get("item", ""), bg=row_bg))
            t.setItem(i, 2, self._cell(row.get("detail", "")[:100]))
            t.setItem(i, 3, self._cell(sev, bg=bg, fg=fg, bold=True))
            t.setItem(i, 4, self._cell(row.get("notes", "")[:200]))
        t.resizeColumnsToContents()
        t.setColumnWidth(4, 350)

    def _populate_generic(self, t: QTableWidget, rows: List[dict], fields: List[str]) -> None:
        t.setRowCount(0)
        sev_bg  = {"critical": QColor("#3d0000"), "high": QColor("#2d0000"),
                   "medium": QColor("#2d1f00"), "low": QColor("#002d00"), "info": QColor("#001f3d")}
        sev_fg  = {"critical": QColor("#ff7b72"), "high": QColor("#f85149"),
                   "medium": QColor("#e3b341"), "low": QColor("#3fb950"), "info": QColor("#58a6ff")}
        conf_bg = {"high": QColor("#002d0d"), "medium": QColor("#2d2000"), "low": QColor("#1c2129")}
        state_bg= {"open": QColor("#002d0d"), "not observed": QColor("#1c2129")}

        for i, row_data in enumerate(rows):
            t.insertRow(i)
            for j, field in enumerate(fields):
                val = str(row_data.get(field, ""))
                text_low = val.strip().lower()
                item = QTableWidgetItem(val)
                if field == "severity" and text_low in sev_bg:
                    item.setBackground(sev_bg[text_low])
                    item.setForeground(sev_fg[text_low])
                    f = item.font(); f.setBold(True); item.setFont(f)
                elif field == "confidence" and text_low in conf_bg:
                    item.setBackground(conf_bg[text_low])
                elif field == "state" and text_low in state_bg:
                    item.setBackground(state_bg[text_low])
                t.setItem(i, j, item)
        t.resizeColumnsToContents()

    # -----------------------------------------------------------------------
    # Utilities
    # -----------------------------------------------------------------------

    def _browse_wordlist(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Select Wordlist", "", "Text Files (*.txt);;All Files (*)")
        if path:
            self.ffuf_wordlist.setText(path)

    def export_report(self) -> None:
        if not self.current_report:
            QMessageBox.information(self, "No Report", "Run a scan first.")
            return
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        path, _ = QFileDialog.getSaveFileName(
            self, "Export Report",
            f"recon_{self.current_report.get('target','target')}_{ts}.json",
            "JSON Files (*.json)",
        )
        if not path:
            return
        with open(path, "w", encoding="utf-8") as f:
            json.dump(self.current_report, f, indent=2)
        QMessageBox.information(self, "Exported", f"Report saved:\n{path}")

    def clear_results(self) -> None:
        self.current_report = None
        self.progress_bar.setValue(0)
        self.status_label.setText("IDLE")
        self.status_log.clear()
        self.summary_box.clear()
        for t in [self.ports_table, self.tech_table, self.vuln_table,
                  self.ffuf_table, self.wpscan_table, self.osint_table,
                  self.dns_table, self.headers_table]:
            t.setRowCount(0)
        for i, label in enumerate(["🌐 OSINT", "🔎 DNS", "🛡 Headers", "🔌 Ports",
                                    "🧩 Tech Stack", "⚠ CVEs", "📂 ffuf", "🔍 WPScan"]):
            self.tabs.setTabText(i, label)
        self.export_btn.setEnabled(False)

    def _append_log(self, message: str) -> None:
        ts = datetime.now().strftime("%H:%M:%S")

        # Color-code log entries
        if "[✓]" in message or "complete" in message.lower():
            color = "#3fb950"
        elif "[✗]" in message or "error" in message.lower() or "failed" in message.lower():
            color = "#f85149"
        elif "⚠" in message or "warn" in message.lower():
            color = "#e3b341"
        elif "Phase" in message or "───" in message:
            color = "#58a6ff"
        elif "[WPScan]" in message:
            color = "#bc8cff"
        elif "[ffuf]" in message:
            color = "#79c0ff"
        elif "[OSINT" in message or "[DNS]" in message:
            color = "#56d364"
        elif "[NVD]" in message:
            color = "#e3b341"
        else:
            color = "#8b949e"

        cursor = self.status_log.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.End)
        fmt = QTextCharFormat()
        fmt.setForeground(QColor(color))
        cursor.setCharFormat(fmt)
        cursor.insertText(f"[{ts}] {message}\n")
        self.status_log.setTextCursor(cursor)
        self.status_log.ensureCursorVisible()


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    app = QApplication(sys.argv)
    app.setApplicationName("ReconSuite")
    app.setApplicationVersion("1.0")
    window = MainWindow()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()