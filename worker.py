"""
worker.py — QThread worker for ReconSuite
"""
from __future__ import annotations

from dataclasses import asdict
from typing import Optional

from PySide6.QtCore import QThread, Signal

from engine import ScannerEngine, ReconMode


class ScanWorker(QThread):
    progress_changed = Signal(int)
    log_message      = Signal(str)
    finished_report  = Signal(dict)
    failed           = Signal(str)

    def __init__(
        self,
        target: str,
        recon_mode: ReconMode,
        detect_web_stack: Optional[bool],
        correlate_known_issues: Optional[bool],
        manual_data: Optional[dict] = None,
        enable_wpscan: Optional[bool] = None,
        wpscan_api_token: str = "",
        enable_ffuf: Optional[bool] = None,
        ffuf_wordlist: str = "",
        proxy_url: str = "",
        authorized: bool = False,
    ):
        super().__init__()
        self.target                = target
        self.recon_mode            = recon_mode
        self.detect_web_stack      = detect_web_stack
        self.correlate_known_issues = correlate_known_issues
        self.manual_data           = manual_data or {}
        self.enable_wpscan         = enable_wpscan
        self.wpscan_api_token      = wpscan_api_token
        self.enable_ffuf           = enable_ffuf
        self.ffuf_wordlist         = ffuf_wordlist
        self.proxy_url             = proxy_url
        self.authorized            = authorized

    def run(self) -> None:
        try:
            engine = ScannerEngine(
                target=self.target,
                recon_mode=self.recon_mode,
                detect_web_stack=self.detect_web_stack,
                correlate_known_issues=self.correlate_known_issues,
                manual_data=self.manual_data,
                enable_wpscan=self.enable_wpscan,
                wpscan_api_token=self.wpscan_api_token,
                enable_ffuf=self.enable_ffuf,
                ffuf_wordlist=self.ffuf_wordlist,
                proxy_url=self.proxy_url,
                authorized=self.authorized,
            )
            report = engine.run(self.progress_changed.emit, self.log_message.emit)
            self.finished_report.emit(asdict(report))
        except Exception as exc:
            self.failed.emit(str(exc))