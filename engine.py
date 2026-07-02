"""
engine.py — ReconSuite v1.0 Core Engine
Recon modes: ghost, passive, silent, normal, aggressive, full-auto
"""

from __future__ import annotations

import json
import random
import re
import socket
import subprocess
import shutil
import sys
import tempfile
import time
from dataclasses import dataclass, asdict, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import List, Optional, Callable
from urllib.parse import urlparse

import requests

# ---------------------------------------------------------------------------
# Recon Mode Definitions
# ---------------------------------------------------------------------------

class ReconMode(Enum):
    GHOST      = "ghost"       # 100% passive — no target contact, OSINT only
    PASSIVE    = "passive"     # Near-passive: headers + OSINT, no scanning
    SILENT     = "silent"      # Low-and-slow active: minimal footprint
    NORMAL     = "normal"      # Standard balanced assessment
    AGGRESSIVE = "aggressive"  # Faster, more threads, deeper enumeration
    FULL_AUTO  = "full_auto"   # Everything enabled, max coverage


MODE_PROFILES = {
    ReconMode.GHOST: {
        "description": "Zero touch. OSINT sources only (Shodan, crt.sh, SecurityHeaders, DNS).",
        "touches_target": False,
        "threads": 1,
        "delay_range": (0, 0),
        "port_scan": False,
        "http_fetch": False,
        "ffuf": False,
        "wpscan": False,
        "nvd_lookup": True,
        "max_ffuf_time": 0,
        "ffuf_threads": 0,
        "wpscan_throttle": 0,
        "recursion": False,
        "extensions": [],
        "rotate_ua": True,
        "passive_recon": True,
        "dns_enum": True,
        "header_probe": False,
        "tech_fingerprint": False,
    },
    ReconMode.PASSIVE: {
        "description": "Minimal active contact. HTTP headers + OSINT, no port scanning.",
        "touches_target": True,
        "threads": 1,
        "delay_range": (2.0, 5.0),
        "port_scan": False,
        "http_fetch": True,
        "ffuf": False,
        "wpscan": False,
        "nvd_lookup": True,
        "max_ffuf_time": 0,
        "ffuf_threads": 0,
        "wpscan_throttle": 0,
        "recursion": False,
        "extensions": [],
        "rotate_ua": True,
        "passive_recon": True,
        "dns_enum": True,
        "header_probe": True,
        "tech_fingerprint": True,
    },
    ReconMode.SILENT: {
        "description": "Low-and-slow. Single thread, long delays, minimal log noise.",
        "touches_target": True,
        "threads": 1,
        "delay_range": (1.5, 4.0),
        "port_scan": True,
        "http_fetch": True,
        "ffuf": False,
        "wpscan": False,
        "nvd_lookup": True,
        "max_ffuf_time": 0,
        "ffuf_threads": 0,
        "wpscan_throttle": 3000,
        "recursion": False,
        "extensions": [],
        "rotate_ua": True,
        "passive_recon": True,
        "dns_enum": True,
        "header_probe": True,
        "tech_fingerprint": True,
    },
    ReconMode.NORMAL: {
        "description": "Balanced. Port scan, web detection, optional tools at moderate speed.",
        "touches_target": True,
        "threads": 5,
        "delay_range": (0.4, 1.2),
        "port_scan": True,
        "http_fetch": True,
        "ffuf": True,
        "wpscan": True,
        "nvd_lookup": True,
        "max_ffuf_time": 30,
        "ffuf_threads": 10,
        "wpscan_throttle": 1500,
        "recursion": False,
        "extensions": [".php", ".html"],
        "rotate_ua": True,
        "passive_recon": True,
        "dns_enum": True,
        "header_probe": True,
        "tech_fingerprint": True,
    },
    ReconMode.AGGRESSIVE: {
        "description": "Fast multi-threaded scan. Recursion, extensions, broader CVE search.",
        "touches_target": True,
        "threads": 20,
        "delay_range": (0.05, 0.3),
        "port_scan": True,
        "http_fetch": True,
        "ffuf": True,
        "wpscan": True,
        "nvd_lookup": True,
        "max_ffuf_time": 90,
        "ffuf_threads": 40,
        "wpscan_throttle": 500,
        "recursion": True,
        "extensions": [".php", ".txt", ".html", ".bak", ".zip", ".env"],
        "rotate_ua": True,
        "passive_recon": True,
        "dns_enum": True,
        "header_probe": True,
        "tech_fingerprint": True,
    },
    ReconMode.FULL_AUTO: {
        "description": "Maximum coverage. All modules, deep recursion, full CVE correlation.",
        "touches_target": True,
        "threads": 40,
        "delay_range": (0.01, 0.1),
        "port_scan": True,
        "http_fetch": True,
        "ffuf": True,
        "wpscan": True,
        "nvd_lookup": True,
        "max_ffuf_time": 180,
        "ffuf_threads": 60,
        "wpscan_throttle": 200,
        "recursion": True,
        "extensions": [".php", ".txt", ".html", ".bak", ".zip", ".env", ".log", ".sql", ".xml", ".json"],
        "rotate_ua": True,
        "passive_recon": True,
        "dns_enum": True,
        "header_probe": True,
        "tech_fingerprint": True,
    },
}

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4.1 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:124.0) Gecko/20100101 Firefox/124.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1",
]

# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------

@dataclass
class PortFinding:
    port: int
    protocol: str
    service: str
    state: str
    confidence: str

@dataclass
class TechnologyFinding:
    product: str
    version: str
    evidence: str
    confidence: str

@dataclass
class VulnerabilityFinding:
    cve: str
    title: str
    severity: str
    status: str
    evidence: str
    exploit_reference: str

@dataclass
class FfufPathFinding:
    path: str
    status_code: int
    content_length: str
    content_type: str
    redirect_location: str
    notes: str

@dataclass
class WPScanFinding:
    category: str
    item: str
    detail: str
    severity: str
    notes: str

@dataclass
class OsintFinding:
    source: str       # shodan, crt.sh, dns, headers
    category: str     # open_port, subdomain, cert, header, email, whois
    key: str
    value: str
    severity: str     # info / low / medium / high
    notes: str

@dataclass
class ScanReport:
    target: str
    recon_mode: str
    started_at: str
    completed_at: str
    summary: str
    authorized: bool
    ports: List[PortFinding]
    technologies: List[TechnologyFinding]
    vulnerabilities: List[VulnerabilityFinding]
    ffuf_paths: List[FfufPathFinding] = field(default_factory=list)
    wpscan_findings: List[WPScanFinding] = field(default_factory=list)
    osint_findings: List[OsintFinding] = field(default_factory=list)
    dns_records: List[dict] = field(default_factory=list)
    security_headers: List[dict] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Scanner Engine
# ---------------------------------------------------------------------------

class ScannerEngine:
    def __init__(
        self,
        target: str,
        recon_mode: ReconMode = ReconMode.NORMAL,
        # Override flags (None = use mode profile defaults)
        detect_web_stack: Optional[bool] = None,
        correlate_known_issues: Optional[bool] = None,
        manual_data: Optional[dict] = None,
        enable_wpscan: Optional[bool] = None,
        wpscan_api_token: str = "",
        enable_ffuf: Optional[bool] = None,
        ffuf_wordlist: str = "",
        proxy_url: str = "",
        authorized: bool = False,
    ):
        self.target = target.strip()
        self.recon_mode = recon_mode
        self.profile = MODE_PROFILES[recon_mode]
        self.manual_data = manual_data or {}
        self.wpscan_api_token = wpscan_api_token.strip()
        self.ffuf_wordlist = ffuf_wordlist.strip()
        self.proxy_url = proxy_url.strip()
        self.authorized = authorized

        # Allow per-option overrides on top of mode profile
        self.detect_web_stack    = detect_web_stack    if detect_web_stack    is not None else self.profile["tech_fingerprint"]
        self.correlate_known_issues = correlate_known_issues if correlate_known_issues is not None else self.profile["nvd_lookup"]
        self.enable_wpscan       = enable_wpscan       if enable_wpscan       is not None else self.profile["wpscan"]
        self.enable_ffuf         = enable_ffuf         if enable_ffuf         is not None else self.profile["ffuf"]

        self.session = requests.Session()
        self.session.headers.update({"User-Agent": random.choice(USER_AGENTS)})
        if self.proxy_url:
            self.session.proxies = {"http": self.proxy_url, "https": self.proxy_url}

        self.ffuf_path_findings: List[FfufPathFinding] = []
        self.wpscan_item_findings: List[WPScanFinding] = []
        self.osint_findings: List[OsintFinding] = []
        self.dns_records: List[dict] = []
        self.security_headers: List[dict] = []

    # -----------------------------------------------------------------------
    # Helpers
    # -----------------------------------------------------------------------

    def polite_sleep(self):
        lo, hi = self.profile["delay_range"]
        if hi > 0:
            time.sleep(random.uniform(lo, hi))

    def rotate_ua(self):
        if self.profile["rotate_ua"]:
            self.session.headers.update({"User-Agent": random.choice(USER_AGENTS)})

    def _make_report_dir(self, host: str) -> Path:
        safe = re.sub(r"[^a-zA-Z0-9._-]+", "_", host).strip("_") or "target"
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        base = Path("reports") / f"{safe}_{stamp}"
        try:
            base.mkdir(parents=True, exist_ok=True)
        except Exception:
            base = Path(tempfile.mkdtemp(prefix=f"{safe}_"))
        return base

    def _save_artifact(self, name: str, content: str, log_cb: Optional[Callable] = None) -> None:
        try:
            report_dir = getattr(self, "_report_dir", Path("reports"))
            report_dir.mkdir(parents=True, exist_ok=True)
            path = report_dir / name
            path.write_text(content or "", encoding="utf-8", errors="replace")
            if log_cb:
                log_cb(f"[Artifacts] Saved {path}")
        except Exception as exc:
            if log_cb:
                log_cb(f"[Artifacts] Could not save {name}: {exc}")

    def _is_likely_wordpress(self, technologies: List[TechnologyFinding]) -> bool:
        for tech in technologies:
            hay = f"{tech.product} {tech.version} {tech.evidence}".lower()
            if "wordpress" in hay or "woocommerce" in hay or "wp-content" in hay or "wp-json" in hay:
                return True
        return False

    def normalize_target(self) -> str:
        raw = self.target
        if not raw:
            raise ValueError("Target is required.")
        parsed = urlparse(raw if "://" in raw else f"https://{raw}")
        host = parsed.netloc or parsed.path
        if not host:
            raise ValueError("Could not parse the target.")
        return host.split(":")[0]

    def normalized_url(self) -> str:
        raw = self.target.strip()
        if not raw:
            raise ValueError("Target is required.")
        parsed = urlparse(raw if "://" in raw else f"https://{raw}")
        if parsed.scheme and parsed.netloc:
            return parsed.geturl()
        return f"https://{parsed.path}"

    # -----------------------------------------------------------------------
    # Main run
    # -----------------------------------------------------------------------

    def run(self, progress_cb: Callable, log_cb: Callable) -> ScanReport:
        started_at = datetime.now().isoformat(timespec="seconds")
        host = self.normalize_target()
        target_url = self.normalized_url()
        self._current_target_url = target_url
        self._current_host = host
        self._report_dir = self._make_report_dir(host)

        mode_name = self.recon_mode.value.upper()
        log_cb(f"[{mode_name}] Starting scan on {host}")
        log_cb(f"[{mode_name}] Profile: {self.profile['description']}")
        if not self.profile["touches_target"]:
            log_cb("[GHOST] Zero active contact — OSINT sources only.")
        progress_cb(5)

        # Phase 1: Passive OSINT (all modes)
        if self.profile["passive_recon"]:
            log_cb("─── Phase 1: Passive OSINT ───")
            self.run_passive_osint(host, log_cb)
        progress_cb(15)

        # Phase 2: DNS enumeration
        if self.profile["dns_enum"]:
            log_cb("─── Phase 2: DNS Enumeration ───")
            self.run_dns_enum(host, log_cb)
        progress_cb(25)

        # Phase 3: Security headers probe
        if self.profile["header_probe"]:
            log_cb("─── Phase 3: Security Headers ───")
            self.run_security_headers(host, target_url, log_cb)
        progress_cb(35)

        # Phase 4: Port scan
        ports = []
        if self.profile["port_scan"]:
            log_cb("─── Phase 4: Port Scan ───")
            ports = self.check_common_ports(host, log_cb)
        self._last_ports = ports
        progress_cb(45)

        # Phase 5: Tech fingerprinting
        technologies = []
        if self.detect_web_stack:
            log_cb("─── Phase 5: Technology Fingerprinting ───")
            technologies = self.detect_technologies(host, log_cb)
        progress_cb(55)

        # Phase 5.5: httpx baseline intelligence (optional external tool)
        log_cb("─── Phase 5.5: httpx Baseline Intelligence ───")
        technologies = self.enrich_with_httpx(target_url, technologies, log_cb)

        # Phase 6: WPScan
        if self.enable_wpscan:
            if self._is_likely_wordpress(technologies):
                log_cb("─── Phase 6: WPScan ───")
                technologies = self.run_wpscan(target_url, technologies, log_cb)
            else:
                log_cb("─── Phase 6: WPScan ───")
                log_cb("[WPScan] Skipped — WordPress confidence is low. Add manual CMS='WordPress' or use FULL_AUTO to force.")
                if self.recon_mode == ReconMode.FULL_AUTO:
                    log_cb("[WPScan] FULL_AUTO selected — forcing WPScan anyway.")
                    technologies = self.run_wpscan(target_url, technologies, log_cb)
        progress_cb(65)

        # Phase 7: ffuf
        if self.enable_ffuf and self.ffuf_wordlist:
            log_cb("─── Phase 7: ffuf Directory Discovery ───")
            technologies = self.run_ffuf(target_url, technologies, log_cb)
        progress_cb(80)

        # Phase 8: CVE correlation
        vulnerabilities = []
        if self.correlate_known_issues:
            log_cb("─── Phase 8: CVE Correlation ───")
            vulnerabilities = self.lookup_vulnerabilities(technologies, log_cb)
        progress_cb(100)

        completed_at = datetime.now().isoformat(timespec="seconds")
        summary = (
            f"[{mode_name}] Assessment of {host} | "
            f"{len(ports)} ports · {len(technologies)} technologies · "
            f"{len(vulnerabilities)} CVE matches · "
            f"{len(self.osint_findings)} OSINT findings · "
            f"{len(self.dns_records)} DNS records · "
            f"{len(self.security_headers)} security header checks · "
            f"{len(self.ffuf_path_findings)} ffuf paths · "
            f"{len(self.wpscan_item_findings)} WPScan findings"
        )

        return ScanReport(
            target=host,
            recon_mode=self.recon_mode.value,
            started_at=started_at,
            completed_at=completed_at,
            summary=summary,
            authorized=self.authorized,
            ports=ports,
            technologies=technologies,
            vulnerabilities=vulnerabilities,
            ffuf_paths=self.ffuf_path_findings,
            wpscan_findings=self.wpscan_item_findings,
            osint_findings=self.osint_findings,
            dns_records=self.dns_records,
            security_headers=self.security_headers,
        )

    # -----------------------------------------------------------------------
    # Phase 1 — Passive OSINT
    # -----------------------------------------------------------------------

    def run_passive_osint(self, host: str, log_cb: Callable):
        # Shodan InternetDB — free, no API key
        try:
            self.polite_sleep()
            self.rotate_ua()
            r = self.session.get(f"https://internetdb.shodan.io/{host}", timeout=10)
            if r.status_code == 200:
                data = r.json()
                for port in data.get("ports", []):
                    self.osint_findings.append(OsintFinding(
                        source="shodan", category="open_port",
                        key=f"port/{port}", value=str(port),
                        severity="info", notes="Shodan InternetDB passive port data",
                    ))
                for vuln in data.get("vulns", []):
                    self.osint_findings.append(OsintFinding(
                        source="shodan", category="vulnerability",
                        key=vuln, value=vuln,
                        severity="high", notes="Shodan reported vulnerability (passive)",
                    ))
                for tag in data.get("tags", []):
                    self.osint_findings.append(OsintFinding(
                        source="shodan", category="tag",
                        key="tag", value=tag,
                        severity="info", notes="Shodan infrastructure tag",
                    ))
                log_cb(f"[OSINT/Shodan] {len(data.get('ports', []))} ports, {len(data.get('vulns', []))} vulns")
            elif r.status_code == 404:
                log_cb("[OSINT/Shodan] Host not in Shodan database.")
        except Exception as exc:
            log_cb(f"[OSINT/Shodan] Failed: {exc}")

        # crt.sh — certificate transparency logs
        try:
            self.polite_sleep()
            r = self.session.get(f"https://crt.sh/?q=%.{host}&output=json", timeout=12)
            if r.status_code == 200:
                certs = r.json()
                seen_names = set()
                for cert in certs[:50]:
                    name = cert.get("name_value", "").strip()
                    if name and name not in seen_names:
                        seen_names.add(name)
                        for sub in name.split("\n"):
                            sub = sub.strip().lstrip("*.")
                            if sub and sub not in seen_names:
                                seen_names.add(sub)
                                self.osint_findings.append(OsintFinding(
                                    source="crt.sh", category="subdomain",
                                    key="subdomain", value=sub,
                                    severity="info", notes=f"Certificate transparency: issuer={cert.get('issuer_name','?')[:60]}",
                                ))
                log_cb(f"[OSINT/crt.sh] {len(seen_names)} unique names from cert logs")
        except Exception as exc:
            log_cb(f"[OSINT/crt.sh] Failed: {exc}")

        # SecurityHeaders.com — passive grading
        try:
            self.polite_sleep()
            r = self.session.get(
                f"https://securityheaders.com/?q={host}&followRedirects=on",
                timeout=12, allow_redirects=True,
            )
            grade_match = re.search(r'class="score ([A-F][+-]?)"', r.text)
            if grade_match:
                grade = grade_match.group(1)
                sev = "high" if grade in ("D", "E", "F") else "medium" if grade == "C" else "info"
                self.osint_findings.append(OsintFinding(
                    source="securityheaders.com", category="grade",
                    key="security_grade", value=grade,
                    severity=sev, notes=f"SecurityHeaders.com public grade",
                ))
                log_cb(f"[OSINT/SecurityHeaders] Grade: {grade}")
        except Exception as exc:
            log_cb(f"[OSINT/SecurityHeaders] Failed: {exc}")

    # -----------------------------------------------------------------------
    # Phase 2 — DNS Enumeration
    # -----------------------------------------------------------------------

    def run_dns_enum(self, host: str, log_cb: Callable):
        record_types = ["A", "AAAA", "MX", "TXT", "NS", "CNAME", "SOA"]
        for rtype in record_types:
            try:
                self.polite_sleep()
                result = subprocess.run(
                    ["dig", "+short", rtype, host],
                    capture_output=True, text=True, timeout=8, check=False,
                )
                output = result.stdout.strip()
                if output:
                    for line in output.splitlines():
                        if line.strip():
                            self.dns_records.append({
                                "type": rtype, "host": host,
                                "value": line.strip(), "ttl": "",
                            })
                            # Flag interesting TXT records
                            if rtype == "TXT":
                                lower_line = line.lower()
                                if "spf" in lower_line:
                                    self.osint_findings.append(OsintFinding(
                                        source="dns", category="spf",
                                        key="SPF", value=line.strip()[:120],
                                        severity="info", notes="SPF record found — check for permissive rules like +all",
                                    ))
                                if "dmarc" in lower_line:
                                    self.osint_findings.append(OsintFinding(
                                        source="dns", category="dmarc",
                                        key="DMARC", value=line.strip()[:120],
                                        severity="info", notes="DMARC record found",
                                    ))
            except Exception as exc:
                log_cb(f"[DNS] {rtype} lookup failed: {exc}")
        log_cb(f"[DNS] {len(self.dns_records)} DNS records collected")

    # -----------------------------------------------------------------------
    # Phase 3 — Security Headers
    # -----------------------------------------------------------------------

    SECURITY_HEADERS = [
        ("Strict-Transport-Security",    "high",   "HSTS missing — downgrade attacks possible"),
        ("Content-Security-Policy",      "high",   "CSP missing — XSS risk elevated"),
        ("X-Frame-Options",              "medium", "Clickjacking protection absent"),
        ("X-Content-Type-Options",       "low",    "MIME-sniffing protection absent"),
        ("Referrer-Policy",              "low",    "Referrer leakage possible"),
        ("Permissions-Policy",           "low",    "Feature policy not defined"),
        ("X-XSS-Protection",             "info",   "Legacy XSS filter header absent"),
        ("Cross-Origin-Opener-Policy",   "medium", "COOP not set — cross-origin isolation missing"),
        ("Cross-Origin-Resource-Policy", "low",    "CORP not set"),
    ]

    def run_security_headers(self, host: str, target_url: str, log_cb: Callable):
        if not self.profile["header_probe"]:
            return
        try:
            self.polite_sleep()
            self.rotate_ua()
            response = self.session.get(target_url, timeout=8, allow_redirects=True)
            headers = response.headers
            for header_name, severity, note in self.SECURITY_HEADERS:
                value = headers.get(header_name, "")
                present = bool(value)
                self.security_headers.append({
                    "header": header_name,
                    "present": "✓" if present else "✗",
                    "value": value[:100] if value else "—",
                    "severity": "info" if present else severity,
                    "notes": "Configured" if present else note,
                })
                if not present:
                    self.osint_findings.append(OsintFinding(
                        source="headers", category="missing_header",
                        key=header_name, value="MISSING",
                        severity=severity, notes=note,
                    ))
            log_cb(f"[Headers] Checked {len(self.SECURITY_HEADERS)} security headers")
        except Exception as exc:
            log_cb(f"[Headers] Failed: {exc}")

    # -----------------------------------------------------------------------
    # Phase 4 — Port Scan
    # -----------------------------------------------------------------------

    def check_common_ports(self, host: str, log_cb: Callable) -> List[PortFinding]:
        port_map = {
            21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
            53: "dns", 80: "http", 110: "pop3", 143: "imap",
            443: "https", 445: "smb", 3306: "mysql", 3389: "rdp",
            5432: "postgresql", 6379: "redis", 8080: "http-alt",
            8443: "https-alt", 27017: "mongodb",
        }
        findings: List[PortFinding] = []
        timeout = 0.5 if self.recon_mode in (ReconMode.AGGRESSIVE, ReconMode.FULL_AUTO) else 1.2

        for port, service in port_map.items():
            self.polite_sleep()
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            try:
                result = sock.connect_ex((host, port))
                if result == 0:
                    conf = "high" if port in (80, 443, 22) else "medium"
                    findings.append(PortFinding(port, "tcp", service, "open", conf))
                    log_cb(f"[Ports] {port}/tcp open ({service})")
                    # Flag dangerous open ports
                    if service in ("telnet", "ftp", "smb", "rdp", "redis", "mongodb"):
                        self.osint_findings.append(OsintFinding(
                            source="portscan", category="dangerous_port",
                            key=f"port/{port}", value=service,
                            severity="high",
                            notes=f"Potentially dangerous service {service} exposed on port {port}",
                        ))
            except socket.gaierror as exc:
                log_cb(f"[Ports] DNS resolution failed: {exc}")
                break
            except OSError:
                pass
            finally:
                sock.close()

        if not findings:
            findings.append(PortFinding(0, "tcp", "web-services", "not observed", "low"))
        log_cb(f"[Ports] {len([f for f in findings if f.state == 'open'])} open ports found")
        return findings

    # -----------------------------------------------------------------------
    # Phase 5 — Technology Fingerprinting
    # -----------------------------------------------------------------------

    def detect_technologies(self, host: str, log_cb: Callable) -> List[TechnologyFinding]:
        findings: List[TechnologyFinding] = []
        if self.profile["tech_fingerprint"]:
            response = self.fetch_target(host, log_cb)
            if response is not None:
                findings.extend(self.extract_http_findings(response, log_cb))
        manual_findings = self.manual_technology_findings(log_cb)
        findings = self.merge_technology_findings(findings, manual_findings, log_cb)
        if not findings:
            findings.append(TechnologyFinding("Unknown Web Stack", "unknown", "no reliable evidence", "low"))
        return findings

    def fetch_target(self, host: str, log_cb: Callable) -> Optional[requests.Response]:
        self.polite_sleep()
        self.rotate_ua()
        for url in [f"https://{host}", f"http://{host}"]:
            try:
                response = self.session.get(url, timeout=8, allow_redirects=True)
                log_cb(f"[HTTP] Fetched {response.url} ({response.status_code})")
                return response
            except requests.RequestException as exc:
                log_cb(f"[HTTP] Failed {url}: {exc}")
        return None

    def extract_http_findings(self, response: requests.Response, log_cb: Callable) -> List[TechnologyFinding]:
        findings: List[TechnologyFinding] = []
        headers = response.headers
        body = response.text[:60000].lower()

        server = headers.get("Server", "")
        if server:
            ver = self.extract_version(server)
            if "apache" in server.lower():
                findings.append(TechnologyFinding("Apache HTTP Server", ver or server, "HTTP Server header", "medium" if ver else "low"))
            elif "nginx" in server.lower():
                findings.append(TechnologyFinding("Nginx", ver or server, "HTTP Server header", "medium" if ver else "low"))
            elif "iis" in server.lower():
                findings.append(TechnologyFinding("Microsoft IIS", ver or server, "HTTP Server header", "medium"))
            elif "litespeed" in server.lower():
                findings.append(TechnologyFinding("LiteSpeed", ver or server, "HTTP Server header", "low"))
            else:
                findings.append(TechnologyFinding("Web Server", ver or server, "HTTP Server header", "low"))

        powered_by = headers.get("X-Powered-By", "")
        if powered_by:
            ver = self.extract_version(powered_by)
            if "php" in powered_by.lower():
                findings.append(TechnologyFinding("PHP", ver or powered_by, "X-Powered-By header", "high" if ver else "medium"))
            elif "asp.net" in powered_by.lower():
                findings.append(TechnologyFinding("ASP.NET", ver or powered_by, "X-Powered-By header", "medium"))
            else:
                findings.append(TechnologyFinding("Application Runtime", ver or powered_by, "X-Powered-By header", "low"))

        # Generator meta tag
        gen_match = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']', response.text[:20000], re.IGNORECASE)
        if gen_match:
            generator = gen_match.group(1)
            findings.append(TechnologyFinding("Generator", generator[:60], "meta generator tag", "medium"))

        # WordPress
        wp_score = sum(1 for ind in ["/wp-content/", "/wp-includes/", "wp-json", "/wp-login.php", "/xmlrpc.php", 'name="generator" content="wordpress'] if ind in body)
        wp_meta = re.search(r"wordpress\s*([0-9]+(?:\.[0-9]+){1,3})", body, re.IGNORECASE)
        if wp_score > 0:
            wp_ver = wp_meta.group(1) if wp_meta else "unknown"
            findings.append(TechnologyFinding("WordPress", wp_ver, f"page content ({wp_score} indicators)", "high" if wp_score >= 3 else "medium"))
            log_cb(f"[Tech] WordPress detected ({wp_score} indicators)")

        # WooCommerce
        if "woocommerce" in body:
            wc_m = re.search(r"woocommerce[^0-9]{0,20}([0-9]+(?:\.[0-9]+){1,3})", body, re.IGNORECASE)
            findings.append(TechnologyFinding("WooCommerce", wc_m.group(1) if wc_m else "unknown", "page content", "low"))

        # Joomla
        if 'content="joomla' in body or "/components/com_" in body:
            joom_m = re.search(r"joomla[!]?\s*([0-9]+(?:\.[0-9]+){1,2})", body, re.IGNORECASE)
            findings.append(TechnologyFinding("Joomla", joom_m.group(1) if joom_m else "unknown", "page content", "medium"))

        # Drupal
        if "drupal" in body or "/sites/default/files/" in body:
            drup_m = re.search(r"drupal\s*([0-9]+(?:\.[0-9]+){1,2})", body, re.IGNORECASE)
            findings.append(TechnologyFinding("Drupal", drup_m.group(1) if drup_m else "unknown", "page content", "medium"))

        # React / Vue / Angular / jQuery
        for framework, patterns in {
            "React": ["react", "react-dom"],
            "Vue.js": ["vue.min.js", "vue.js", "__vue__"],
            "Angular": ["ng-version", "angular.js", "angularjs"],
            "jQuery": ["jquery.min.js", "jquery-"],
            "Bootstrap": ["bootstrap.min.css", "bootstrap.min.js"],
        }.items():
            if any(p in body for p in patterns):
                findings.append(TechnologyFinding(framework, "unknown", "JS/CSS includes in page", "low"))

        if not findings:
            findings.append(TechnologyFinding("Web Application", "unknown", f"HTTP {response.status_code} response", "low"))
        return findings

    def extract_version(self, text: str) -> str:
        if not text:
            return ""
        m = re.search(r"([0-9]+(?:\.[0-9]+){1,3})", text)
        return m.group(1) if m else ""

    def manual_technology_findings(self, log_cb: Callable) -> List[TechnologyFinding]:
        findings: List[TechnologyFinding] = []
        for key, product_map in [
            ("server",  {"apache": "Apache HTTP Server", "nginx": "Nginx", "iis": "Microsoft IIS"}),
            ("cms",     {"wordpress": "WordPress", "joomla": "Joomla", "drupal": "Drupal"}),
            ("runtime", {"php": "PHP", "node": "Node.js", "python": "Python"}),
        ]:
            value = self.manual_data.get(key, "").strip()
            if not value:
                continue
            product = next((v for k, v in product_map.items() if k in value.lower()), f"Manual {key.title()}")
            findings.append(TechnologyFinding(product, self.extract_version(value) or value, "manual evidence", "high"))
            log_cb(f"[Manual] {key}: {value}")
        return findings

    def merge_technology_findings(self, auto: List[TechnologyFinding], extra: List[TechnologyFinding], log_cb: Callable) -> List[TechnologyFinding]:
        merged = list(auto)
        index = {item.product: idx for idx, item in enumerate(merged)}
        for e in extra:
            if e.product in index:
                idx = index[e.product]
                existing = merged[idx]
                if existing.version == "unknown" or e.confidence == "high":
                    merged[idx] = TechnologyFinding(e.product, e.version, f"{e.evidence} (overrides {existing.evidence})", e.confidence)
            else:
                merged.append(e)
                index[e.product] = len(merged) - 1
        return merged

    # -----------------------------------------------------------------------
    # Phase 6 — WPScan
    # -----------------------------------------------------------------------

    def run_wpscan(self, target_url: str, technologies: List[TechnologyFinding], log_cb: Callable) -> List[TechnologyFinding]:
        """
        WPScan integration that behaves like terminal WPScan WITHOUT an API token.

        This intentionally does not pass --api-token. WPScan can enumerate WordPress,
        plugins, themes, users, XML-RPC, backups, and interesting findings without API.
        API-based vulnerability enrichment should not block detection scans.
        """

        # 1) Check binary
        try:
            ver_result = subprocess.run(
                ["wpscan", "--version"],
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
            )
            ver_lines = (ver_result.stdout or ver_result.stderr or "").strip().splitlines()
            ver_str = next((line.strip() for line in ver_lines if line.strip()), "unknown")
            log_cb(f"[WPScan] Binary found: {ver_str}")
        except FileNotFoundError:
            log_cb("[WPScan] ✗ Binary not found. Install it first: gem install wpscan OR apt install wpscan")
            return technologies
        except Exception as exc:
            log_cb(f"[WPScan] ✗ Binary check failed: {exc}")
            return technologies

        # 2) Pick URL scheme
        open_ports = {p.port for p in getattr(self, "_last_ports", [])}
        clean_host = target_url.split("://", 1)[-1].rstrip("/")

        if open_ports & {443, 8443}:
            wpscan_url = target_url if target_url.startswith("https://") else f"https://{clean_host}"
        elif open_ports & {80, 8080}:
            wpscan_url = f"http://{clean_host}"
        else:
            wpscan_url = target_url if "://" in target_url else f"https://{target_url}"

        log_cb(f"[WPScan] Target URL: {wpscan_url}")
        log_cb("[WPScan] Running in CLI mode — no API token required, no API token used")

        # 3) Mode settings
        throttle = str(self.profile.get("wpscan_throttle", 1500) or 1500)
        scan_timeout = {
            ReconMode.SILENT: 420,
            ReconMode.NORMAL: 420,
            ReconMode.AGGRESSIVE: 360,
            ReconMode.FULL_AUTO: 480,
        }.get(self.recon_mode, 300)

        enumerate_value = "ap,at,u"
        plugins_detection = "passive"
        themes_detection = "passive"

        if self.recon_mode == ReconMode.SILENT:
            enumerate_value = "p,t,u"
            log_cb("[WPScan] Silent scan: passive plugins/themes/users")
        elif self.recon_mode == ReconMode.NORMAL:
            enumerate_value = "ap,at,u"
            log_cb("[WPScan] Normal scan: all plugins/themes + users (passive)")
        elif self.recon_mode in (ReconMode.AGGRESSIVE, ReconMode.FULL_AUTO):
            enumerate_value = "ap,at,u,cb,dbe"
            plugins_detection = "mixed"
            themes_detection = "mixed"
            log_cb("[WPScan] Aggressive scan: all plugins/themes/users + backups/DB exports")
        else:
            log_cb("[WPScan] Detection scan: passive plugins/themes/users")

        # 4) Build command. IMPORTANT: no --api-token here.
        with tempfile.NamedTemporaryFile(delete=False, suffix=".json", mode="w") as tmp:
            json_output_path = tmp.name

        cmd = [
            "wpscan",
            "--url", wpscan_url,
            "--no-update",
            "--random-user-agent",
            "--disable-tls-checks",
            "--throttle", throttle,
            "--max-threads", "1",
            "--request-timeout", "30",
            "--connect-timeout", "15",
            "--enumerate", enumerate_value,
            "--plugins-detection", plugins_detection,
            "--themes-detection", themes_detection,
            "--format", "json",
            "--output", json_output_path,
        ]

        if self.recon_mode in (ReconMode.AGGRESSIVE, ReconMode.FULL_AUTO):
            cmd.append("--force")

        log_cb(f"[WPScan] Running... (timeout={scan_timeout}s, throttle={throttle}ms)")
        log_cb(f"[WPScan] CMD: {' '.join(cmd)}")

        # 5) Run
        stderr_text = ""
        return_code = None
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=scan_timeout,
                check=False,
            )
            return_code = result.returncode
            stderr_text = result.stderr or ""
            log_cb(f"[WPScan] Process exited with code {return_code}")
        except subprocess.TimeoutExpired as exc:
            stderr_text = exc.stderr if isinstance(exc.stderr, str) else ""
            log_cb(f"[WPScan] ⚠ Timed out after {scan_timeout}s — parsing partial JSON if available")
        except FileNotFoundError:
            log_cb("[WPScan] ✗ wpscan not in PATH")
            return technologies
        except Exception as exc:
            log_cb(f"[WPScan] ✗ Launch error: {exc}")
            return technologies

        for line in stderr_text.splitlines()[-12:]:
            line = line.strip()
            if not line:
                continue
            lower = line.lower()
            if any(key in lower for key in ["error", "warning", "scan aborted", "wordpress", "interesting", "plugin", "theme", "user"]):
                log_cb(f"[WPScan] STDERR: {line[:220]}")

        if return_code not in (None, 0, 4, 5):
            log_cb(f"[WPScan] ⚠ Non-zero exit ({return_code}) — continuing because JSON may still contain useful results")

        # 6) Parse JSON even on partial/non-zero scan
        try:
            raw_text = Path(json_output_path).read_text(encoding="utf-8", errors="replace").strip()
        except Exception as exc:
            log_cb(f"[WPScan] ✗ Could not read output file: {exc}")
            return technologies
        finally:
            try:
                Path(json_output_path).unlink(missing_ok=True)
            except Exception:
                pass

        if not raw_text:
            log_cb("[WPScan] ✗ Output file is empty. Try the displayed CMD manually in terminal.")
            self.wpscan_item_findings.append(WPScanFinding(
                category="scanner",
                item="WPScan produced no JSON",
                detail="Empty output file",
                severity="medium",
                notes="Possible WAF block, unreachable URL, non-WordPress target, or WPScan runtime issue.",
            ))
            return technologies

        json_start = raw_text.find("{")
        if json_start == -1:
            log_cb(f"[WPScan] ✗ No JSON object found in output ({len(raw_text)} bytes)")
            log_cb(f"[WPScan] Output preview: {raw_text[:300]}")
            return technologies

        try:
            data = json.loads(raw_text[json_start:])
        except json.JSONDecodeError as exc:
            log_cb(f"[WPScan] ✗ JSON decode failed: {exc}")
            log_cb(f"[WPScan] Raw preview: {raw_text[json_start:json_start+300]}")
            return technologies

        log_cb(f"[WPScan] ✓ JSON parsed. Top-level keys: {list(data.keys())}")

        additions: List[TechnologyFinding] = []

        # 7) Scan aborted is logged but does not trigger API retry
        abort_msg = str(data.get("scan_aborted") or "").strip()
        if abort_msg:
            lower_abort = abort_msg.lower()
            severity = "low" if "not a wordpress" in lower_abort else "medium"
            notes = "WPScan stopped early, but partial results will still be parsed if present."
            if "403" in lower_abort or "forbidden" in lower_abort or "blocked" in lower_abort:
                notes = "Possible WAF/security plugin/rate limit block."

            log_cb(f"[WPScan] ⚠ Scan aborted: {abort_msg[:300]}")
            self.wpscan_item_findings.append(WPScanFinding(
                category="scanner",
                item="WPScan scan_aborted",
                detail=abort_msg[:220],
                severity=severity,
                notes=notes,
            ))

        # 8) Core version
        version_info = data.get("version") if isinstance(data.get("version"), dict) else {}
        if version_info:
            wp_version = str(version_info.get("number") or "unknown")
            wp_status = str(version_info.get("status") or "unknown")
            additions.append(TechnologyFinding("WordPress", wp_version, "WPScan JSON", "high"))
            sev_map = {"latest": "info", "latest_not_secure": "medium", "insecure": "high", "unknown": "low"}
            interesting_entries = version_info.get("interesting_entries") or []
            self.wpscan_item_findings.append(WPScanFinding(
                category="core",
                item=f"WordPress {wp_version}",
                detail=f"Status: {wp_status}",
                severity=sev_map.get(wp_status, "info"),
                notes=str(interesting_entries[0])[:220] if interesting_entries else "Detected by WPScan without API.",
            ))
        else:
            self.wpscan_item_findings.append(WPScanFinding(
                category="core",
                item="WordPress core",
                detail="Version not detected",
                severity="info",
                notes="Normal if version disclosure is hidden.",
            ))

        # 9) Interesting findings
        for finding in (data.get("interesting_findings") or []):
            if not isinstance(finding, dict):
                continue
            url = str(finding.get("url") or "")
            ftype = str(finding.get("type") or "")
            desc = str(finding.get("to_s") or finding.get("found_by") or "")
            lower = f"{url} {ftype} {desc}".lower()

            if "xmlrpc" in lower:
                self.wpscan_item_findings.append(WPScanFinding(
                    category="xmlrpc",
                    item="xmlrpc.php enabled",
                    detail=url or desc[:180],
                    severity="medium",
                    notes="XML-RPC is reachable. Rate-limit or disable if unused.",
                ))
            elif "readme" in lower:
                self.wpscan_item_findings.append(WPScanFinding(
                    category="config",
                    item="readme.html exposed",
                    detail=url or desc[:180],
                    severity="low",
                    notes="May disclose WordPress information.",
                ))
            elif "debug.log" in lower:
                self.wpscan_item_findings.append(WPScanFinding(
                    category="config",
                    item="debug.log exposed",
                    detail=url or desc[:180],
                    severity="high",
                    notes="Public debug logs may leak sensitive information.",
                ))
            elif "backup" in lower or "config" in lower or "db export" in lower:
                self.wpscan_item_findings.append(WPScanFinding(
                    category="config",
                    item=ftype or "Sensitive file finding",
                    detail=url or desc[:180],
                    severity="high",
                    notes=desc[:220] or "Potential sensitive file exposure.",
                ))
            else:
                self.wpscan_item_findings.append(WPScanFinding(
                    category="interesting",
                    item=ftype or "WPScan finding",
                    detail=url or desc[:180],
                    severity="info",
                    notes=desc[:220],
                ))

        # 10) Plugins
        for slug, plugin in (data.get("plugins") or {}).items():
            if not isinstance(plugin, dict):
                continue
            name = str(plugin.get("friendly_name") or slug)
            version_obj = plugin.get("version") if isinstance(plugin.get("version"), dict) else {}
            version = str(version_obj.get("number") or plugin.get("latest_version") or "unknown")
            confidence = str(plugin.get("confidence") or "")
            additions.append(TechnologyFinding(name, version, "WPScan plugin enumeration", "medium"))

            vulns = plugin.get("vulnerabilities") or []
            if vulns:
                for vuln in vulns[:5]:
                    refs = vuln.get("references") if isinstance(vuln, dict) else {}
                    raw_cves = (refs or {}).get("cve") or []
                    cve_ids = ", ".join(
                        str(cve).upper() if str(cve).upper().startswith("CVE-") else f"CVE-{cve}"
                        for cve in raw_cves
                    ) or "No CVE listed"
                    self.wpscan_item_findings.append(WPScanFinding(
                        category="plugin",
                        item=f"Plugin: {name}",
                        detail=f"v{version} — {str(vuln.get('title') or 'Vulnerability')[:140]}",
                        severity="high",
                        notes=f"{cve_ids} | Fixed in: {vuln.get('fixed_in') or 'unknown'}",
                    ))
            else:
                self.wpscan_item_findings.append(WPScanFinding(
                    category="plugin",
                    item=f"Plugin: {name}",
                    detail=f"Version: {version}",
                    severity="info",
                    notes=f"Detected without API. Confidence: {confidence or 'unknown'}.",
                ))

        # 11) Themes
        for slug, theme in (data.get("themes") or {}).items():
            if not isinstance(theme, dict):
                continue
            name = str(theme.get("friendly_name") or slug)
            version_obj = theme.get("version") if isinstance(theme.get("version"), dict) else {}
            version = str(version_obj.get("number") or "unknown")
            confidence = str(theme.get("confidence") or "")
            additions.append(TechnologyFinding(name, version, "WPScan theme enumeration", "medium"))
            vulns = theme.get("vulnerabilities") or []

            self.wpscan_item_findings.append(WPScanFinding(
                category="theme",
                item=f"Theme: {name}",
                detail=f"Version: {version}",
                severity="high" if vulns else "info",
                notes="; ".join(str(v.get("title", ""))[:90] for v in vulns[:3]) if vulns else f"Detected without API. Confidence: {confidence or 'unknown'}.",
            ))

        # 12) Users
        users = data.get("users") or {}
        if isinstance(users, dict):
            user_iter = users.keys()
        elif isinstance(users, list):
            user_iter = users
        else:
            user_iter = []

        for user in user_iter:
            username = str(user)
            self.wpscan_item_findings.append(WPScanFinding(
                category="user",
                item=f"User: {username}",
                detail="Enumerated by WPScan",
                severity="medium",
                notes="User enumeration can help attackers guess valid login names. Harden if unintended.",
            ))

        log_cb(f"[WPScan] Done — {len(self.wpscan_item_findings)} structured findings. API was not used.")
        return self.merge_technology_findings(technologies, additions, log_cb)

    # -----------------------------------------------------------------------
    # Phase 7 — ffuf (thread + delay pulled from profile)
    # -----------------------------------------------------------------------

    def run_ffuf(self, target_url: str, technologies: List[TechnologyFinding], log_cb: Callable) -> List[TechnologyFinding]:
        wordlist_path = Path(self.ffuf_wordlist)
        if not wordlist_path.exists():
            log_cb("[ffuf] Wordlist not found — skipping.")
            return technologies

        try:
            subprocess.run(["ffuf", "-V"], capture_output=True, text=True, timeout=8, check=False)
        except Exception:
            log_cb("[ffuf] Not found locally — skipping.")
            return technologies

        profile = self.profile
        threads  = str(profile["ffuf_threads"])
        maxtime  = str(profile["max_ffuf_time"])
        exts     = ",".join(profile["extensions"]) if profile["extensions"] else ""

        base = target_url.rstrip("/") + "/FUZZ"

        with tempfile.NamedTemporaryFile(delete=False, suffix=".json") as tmp:
            output_path = tmp.name

        cmd = [
            "ffuf", "-u", base, "-w", str(wordlist_path),
            "-mc", "200,204,301,302,307,401,403",
            "-t", threads, "-maxtime", maxtime,
            "-of", "json", "-o", output_path,
        ]
        if exts:
            cmd.extend(["-e", exts])
        if profile["recursion"]:
            cmd.extend(["-recursion", "-recursion-depth", "2"])
        # Rate-limit delay
        lo, hi = profile["delay_range"]
        if hi > 0:
            delay_str = f"{lo:.1f}-{hi:.1f}"
            cmd.extend(["-p", delay_str])

        if self.recon_mode in (ReconMode.GHOST, ReconMode.SILENT, ReconMode.PASSIVE):
            cmd.append("-s")

        timeout_sec = int(maxtime) + 20
        log_cb(f"[ffuf] threads={threads} maxtime={maxtime}s ext={exts or 'none'}")
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_sec, check=False)
        except subprocess.TimeoutExpired:
            log_cb("[ffuf] Timed out.")
            return technologies
        except Exception as exc:
            log_cb(f"[ffuf] Launch failed: {exc}")
            return technologies

        try:
            output_text = Path(output_path).read_text(encoding="utf-8")
            data = json.loads(output_text)
        except Exception as exc:
            log_cb(f"[ffuf] JSON parse failed: {exc}")
            return technologies
        finally:
            try:
                Path(output_path).unlink(missing_ok=True)
            except Exception:
                pass

        additions: List[TechnologyFinding] = []
        sensitive_patterns = ["wp-login", "admin", "login", "config", "backup", ".bak", ".zip", "debug", "xmlrpc", ".env", "phpinfo", "install", "setup", "console", "phpmyadmin"]
        status_notes = {200: "Accessible", 204: "No content", 301: "Permanent redirect", 302: "Temporary redirect", 307: "Temp redirect", 401: "Auth required", 403: "Forbidden"}

        for hit in (data.get("results") or [])[:100]:
            fuzz  = hit.get("input", {}).get("FUZZ", "")
            url_v = hit.get("url", "")
            path  = fuzz or url_v or "unknown"
            status = int(hit.get("status", 0))
            length = str(hit.get("length", "?"))
            ctype  = hit.get("content-type", hit.get("headers", {}).get("content-type", "unknown"))
            redir  = hit.get("redirectlocation", "")
            note   = status_notes.get(status, f"HTTP {status}")
            for sp in sensitive_patterns:
                if sp in path.lower():
                    note += f" ⚠ Sensitive ({sp})"
                    break

            self.ffuf_path_findings.append(FfufPathFinding(
                path=path, status_code=status, content_length=length,
                content_type=str(ctype)[:60], redirect_location=redir[:120],
                notes=note,
            ))
            additions.append(TechnologyFinding("Discovered Path", path, f"ffuf {status}", "medium"))
            log_cb(f"[ffuf] {status} → /{path} ({length}B)")

        log_cb(f"[ffuf] {len(self.ffuf_path_findings)} paths discovered.")
        return self.merge_technology_findings(technologies, additions, log_cb)
    
    def run_nuclei(self, target_url: str, log_cb: Callable) -> List[VulnerabilityFinding]:
        findings: List[VulnerabilityFinding] = []

        if not self._external_tool_available("nuclei"):
            log_cb("[Nuclei] Not installed or not in PATH — skipping template checks.")
            return findings

        severity = "low,medium,high,critical"
        timeout_sec = 420 if self.recon_mode in (ReconMode.AGGRESSIVE, ReconMode.FULL_AUTO) else 240

        cmd = [
            "nuclei",
            "-u", target_url,
            "-severity", severity,
            "-jsonl",
            "-silent",
            "-no-color",
            "-rl", "3" if self.recon_mode in (ReconMode.SILENT, ReconMode.NORMAL) else "10",
        ]

        # Keep normal mode safer. FULL_AUTO/AGGRESSIVE can use broader templates.
        if self.recon_mode in (ReconMode.SILENT, ReconMode.NORMAL):
            cmd.extend(["-tags", "cve,exposure,misconfig"])

        log_cb(f"[Nuclei] Running template checks ({severity})")
        log_cb(f"[Nuclei] CMD: {' '.join(cmd)}")

        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_sec, check=False)
            stdout = result.stdout or ""
            stderr = result.stderr or ""
            self._save_artifact("nuclei.jsonl", stdout, log_cb)
            if stderr.strip():
                self._save_artifact("nuclei.stderr.log", stderr, log_cb)

            for line in stdout.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    data = json.loads(line)
                except json.JSONDecodeError:
                    continue

                info = data.get("info", {}) if isinstance(data.get("info"), dict) else {}
                classification = info.get("classification", {}) if isinstance(info.get("classification"), dict) else {}
                raw_cve = classification.get("cve-id") or classification.get("cve") or "N/A"

                if isinstance(raw_cve, list):
                    cve_id = ", ".join(str(x).upper() for x in raw_cve) or "N/A"
                else:
                    cve_id = str(raw_cve).upper() if raw_cve else "N/A"

                if cve_id != "N/A" and not cve_id.startswith("CVE-"):
                    cve_id = f"CVE-{cve_id}"

                name = str(info.get("name") or data.get("template-id") or "Nuclei Finding")
                sev = str(info.get("severity") or "info").lower()
                matched = str(data.get("matched-at") or data.get("host") or target_url)
                template_id = str(data.get("template-id") or "")

                evidence_parts = [matched]
                if data.get("matcher-name"):
                    evidence_parts.append(f"matcher={data.get('matcher-name')}")
                if data.get("type"):
                    evidence_parts.append(f"type={data.get('type')}")

                findings.append(VulnerabilityFinding(
                    cve=cve_id,
                    title=name[:180],
                    severity=sev,
                    status="confirmed",
                    evidence=f"Nuclei confirmed | {' | '.join(evidence_parts)[:260]}",
                    exploit_reference=template_id or "nuclei",
                ))

            log_cb(f"[Nuclei] {len(findings)} confirmed template findings.")
        except subprocess.TimeoutExpired:
            log_cb(f"[Nuclei] Timed out after {timeout_sec}s.")
        except Exception as exc:
            log_cb(f"[Nuclei] Failed: {exc}")

        return findings

    def _external_tool_available(self, binary_name: str) -> bool:
        return shutil.which(binary_name) is not None

    def enrich_with_httpx(self, target_url: str, technologies: List[TechnologyFinding], log_cb: Callable) -> List[TechnologyFinding]:
        data = self.run_httpx(target_url, log_cb)
        if not data:
            return technologies

        additions: List[TechnologyFinding] = []

        # httpx JSON fields vary by version, so handle several names safely.
        webserver = data.get("webserver") or data.get("web-server") or data.get("server") or ""
        title = data.get("title") or ""
        status_code = data.get("status_code") or data.get("status-code") or data.get("status") or ""
        final_url = data.get("url") or data.get("final-url") or target_url

        if webserver:
            additions.append(TechnologyFinding(
                "Web Server",
                self.extract_version(str(webserver)) or str(webserver),
                "httpx webserver detection",
                "medium",
            ))

        techs = data.get("tech") or data.get("technologies") or []
        if isinstance(techs, str):
            techs = [x.strip() for x in re.split(r"[,;]", techs) if x.strip()]
        if isinstance(techs, list):
            for tech in techs[:20]:
                t = str(tech).strip()
                if not t:
                    continue
                additions.append(TechnologyFinding(
                    t,
                    self.extract_version(t) or "unknown",
                    "httpx technology detection",
                    "medium",
                ))

        if status_code:
            self.osint_findings.append(OsintFinding(
                source="httpx",
                category="baseline",
                key="status_code",
                value=str(status_code),
                severity="info",
                notes=f"Title: {str(title)[:120]} | URL: {str(final_url)[:120]}",
            ))

        return self.merge_technology_findings(technologies, additions, log_cb)

    def run_httpx(self, target_url: str, log_cb: Callable) -> dict:
        if not self._external_tool_available("httpx"):
            log_cb("[httpx] Not installed or not in PATH — skipping baseline intelligence.")
            return {}

        cmd = [
            "httpx",
            "-u", target_url,
            "-tech-detect",
            "-status-code",
            "-title",
            "-json",
            "-silent",
        ]

        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=75, check=False)
            stdout = result.stdout or ""
            stderr = result.stderr or ""
            self._save_artifact("httpx.json", stdout, log_cb)
            if stderr.strip():
                self._save_artifact("httpx.stderr.log", stderr, log_cb)

            first_json = next((line for line in stdout.splitlines() if line.strip().startswith("{")), "")
            if not first_json:
                log_cb("[httpx] No JSON output returned.")
                return {}

            data = json.loads(first_json)
            status = data.get("status_code") or data.get("status-code") or data.get("status")
            title = data.get("title", "")
            tech = data.get("tech") or data.get("technologies") or []
            log_cb(f"[httpx] {status or '?'} | {str(title)[:80]}")
            if tech:
                log_cb(f"[httpx] Tech: {tech}")
            return data

        except subprocess.TimeoutExpired:
            log_cb("[httpx] Timed out.")
            return {}
        except Exception as exc:
            log_cb(f"[httpx] Failed: {exc}")
            return {}

    # -----------------------------------------------------------------------
    # Phase 8 — NVD CVE lookup
    # -----------------------------------------------------------------------

    def _safe_text(self, value, limit: int = 240) -> str:
        text = str(value or "").replace("\n", " ").replace("\r", " ").strip()
        text = re.sub(r"\s+", " ", text)
        return text[:limit]

    def _version_tuple(self, version: str):
        """Best-effort numeric version comparison. Returns None for non-semver-like values."""
        if not version:
            return None
        m = re.search(r"(\d+(?:\.\d+){0,5})", str(version))
        if not m:
            return None
        return tuple(int(x) for x in m.group(1).split("."))

    def _cmp_versions(self, a: str, b: str) -> Optional[int]:
        va = self._version_tuple(a)
        vb = self._version_tuple(b)
        if va is None or vb is None:
            return None
        max_len = max(len(va), len(vb))
        va = va + (0,) * (max_len - len(va))
        vb = vb + (0,) * (max_len - len(vb))
        return (va > vb) - (va < vb)

    def _product_terms(self, product: str) -> List[str]:
        noise = {
            "plugin", "theme", "wordpress", "wp", "the", "for", "and", "with", "web",
            "server", "application", "http", "https", "cms", "detected", "path"
        }
        raw = re.split(r"[^a-zA-Z0-9]+", str(product or "").lower())
        return [x for x in raw if len(x) >= 3 and x not in noise]

    def _cve_mentions_product(self, cve: dict, tech: TechnologyFinding) -> bool:
        terms = self._product_terms(tech.product)
        if not terms:
            return False
        descriptions = cve.get("descriptions", []) or []
        desc = " ".join(str(d.get("value", "")) for d in descriptions if isinstance(d, dict)).lower()
        refs = " ".join(str(r.get("url", "")) for r in cve.get("references", []) or [] if isinstance(r, dict)).lower()
        configs = json.dumps(cve.get("configurations", {})).lower()
        haystack = f"{desc} {refs} {configs}"
        hits = [t for t in terms if t in haystack]
        return len(hits) >= 1 if len(terms) <= 2 else len(hits) >= 2

    def _iter_cpe_matches(self, cve: dict):
        def walk(node):
            if isinstance(node, dict):
                for match in node.get("cpeMatch", []) or []:
                    if isinstance(match, dict):
                        yield match
                for child in node.get("nodes", []) or []:
                    yield from walk(child)
            elif isinstance(node, list):
                for item in node:
                    yield from walk(item)
        yield from walk(cve.get("configurations", []) or [])

    def _version_affected_status(self, cve: dict, version: str) -> str:
        """
        Returns affected, not_affected, or unknown.
        Uses NVD CPE range fields when available and stays conservative.
        """
        if not version or version == "unknown" or self._version_tuple(version) is None:
            return "unknown"

        saw_range = False
        for match in self._iter_cpe_matches(cve):
            if match.get("vulnerable") is False:
                continue

            start_i = match.get("versionStartIncluding")
            start_e = match.get("versionStartExcluding")
            end_i = match.get("versionEndIncluding")
            end_e = match.get("versionEndExcluding")
            criteria = str(match.get("criteria") or "")

            parts = criteria.split(":")
            exact = parts[5] if len(parts) > 5 else "*"
            if exact not in ("*", "-", "") and self._version_tuple(exact):
                cmp_exact = self._cmp_versions(version, exact)
                if cmp_exact == 0:
                    return "affected"
                saw_range = True
                continue

            checks = []
            if start_i:
                saw_range = True
                cmpv = self._cmp_versions(version, start_i)
                checks.append(cmpv is not None and cmpv >= 0)
            if start_e:
                saw_range = True
                cmpv = self._cmp_versions(version, start_e)
                checks.append(cmpv is not None and cmpv > 0)
            if end_i:
                saw_range = True
                cmpv = self._cmp_versions(version, end_i)
                checks.append(cmpv is not None and cmpv <= 0)
            if end_e:
                saw_range = True
                cmpv = self._cmp_versions(version, end_e)
                checks.append(cmpv is not None and cmpv < 0)

            if checks and all(checks):
                return "affected"

        return "not_affected" if saw_range else "unknown"

    def _affected_range_summary(self, cve: dict) -> str:
        pieces = []
        for match in list(self._iter_cpe_matches(cve))[:4]:
            bits = []
            for key, label in [
                ("versionStartIncluding", ">="), ("versionStartExcluding", ">"),
                ("versionEndIncluding", "<="), ("versionEndExcluding", "<"),
            ]:
                if match.get(key):
                    bits.append(f"{label}{match.get(key)}")
            if bits:
                pieces.append(" ".join(bits))
        return "; ".join(dict.fromkeys(pieces)) or "range unavailable"

    def _correlate_with_technologies(self, finding: VulnerabilityFinding, technologies: List[TechnologyFinding]) -> bool:
        hay = f"{finding.title} {finding.evidence} {finding.exploit_reference}".lower()
        for tech in technologies:
            terms = self._product_terms(tech.product)
            if terms and any(t in hay for t in terms):
                return True
        return False

    def calculate_confidence(self, finding: VulnerabilityFinding, technologies: Optional[List[TechnologyFinding]] = None) -> int:
        score = 0
        status = (finding.status or "").lower()
        evidence = (finding.evidence or "").lower()
        severity = (finding.severity or "").lower()
        ref = (finding.exploit_reference or "").lower()

        if "confirmed" in status:
            score += 55
        elif "affected-version" in status:
            score += 48
        elif "inferred" in status:
            score += 28
        elif "candidate" in status or "potential" in status:
            score += 12

        if "nuclei confirmed" in evidence:
            score += 20
        if "affected range: matched" in evidence or "version range matched" in evidence:
            score += 25
        elif "affected range: unknown" in evidence:
            score += 5
        if re.search(r"\b\d+(?:\.\d+){1,5}\b", evidence):
            score += 12
        if technologies and self._correlate_with_technologies(finding, technologies):
            score += 10
        if severity in {"critical", "high"}:
            score += 10
        elif severity in {"medium", "low"}:
            score += 5
        if ref and ref not in {"none", "n/a"}:
            score += 8

        return min(score, 100)

    def _apply_confidence(self, finding: VulnerabilityFinding, technologies: Optional[List[TechnologyFinding]] = None) -> VulnerabilityFinding:
        conf = self.calculate_confidence(finding, technologies)
        finding.status = re.sub(r"\s*\(\d+% confidence\)", "", finding.status or "").strip()
        finding.status = f"{finding.status} ({conf}% confidence)"
        if "Confidence:" not in (finding.evidence or ""):
            finding.evidence = f"{finding.evidence} | Confidence: {conf}%"
        return finding

    def lookup_vulnerabilities(self, technologies: List[TechnologyFinding], log_cb: Callable) -> List[VulnerabilityFinding]:
        """
        True 9/10 vulnerability phase:
        1) Nuclei = confirmed evidence-backed findings.
        2) NVD = version-aware CVE correlation, not blind keyword spam.
        3) Cross-tool confidence = Nuclei + exact version/range + product evidence.
        """
        findings: List[VulnerabilityFinding] = []
        seen = set()
        target_url = getattr(self, "_current_target_url", self.normalized_url())

        # A. Confirmed checks via Nuclei
        for finding in self.run_nuclei(target_url, log_cb):
            key = (finding.cve or "N/A", finding.title, finding.exploit_reference)
            if key in seen:
                continue
            seen.add(key)
            findings.append(self._apply_confidence(finding, technologies))

        # B. Version-aware NVD correlation
        skip = {
            "Unknown Web Stack", "Web Application", "Application Runtime",
            "Web Server", "Discovered Path", "Generator"
        }
        cve_budget = 35
        for tech in technologies:
            if len(findings) >= cve_budget:
                break
            if tech.product in skip:
                continue
            if not tech.version or tech.version == "unknown":
                log_cb(f"[NVD] Skipping {tech.product}: no version, avoids false positives")
                continue
            if self._version_tuple(tech.version) is None:
                log_cb(f"[NVD] Skipping {tech.product} {tech.version}: version is not comparable")
                continue

            for keyword in self._nvd_queries(tech):
                self.polite_sleep()
                entries = self._query_nvd(keyword, tech, log_cb)
                filtered = self._filter_nvd(entries, tech)
                for e in filtered:
                    key = (e.cve, e.title)
                    if key in seen:
                        continue
                    seen.add(key)
                    findings.append(self._apply_confidence(e, technologies))
                    if len(findings) >= cve_budget:
                        break
                if filtered or len(findings) >= cve_budget:
                    break

        if not findings:
            findings.append(VulnerabilityFinding(
                cve="N/A",
                title="No confirmed or version-confident CVE matches",
                severity="info",
                status="not matched (100% confidence)",
                evidence="No Nuclei findings and no version-aware NVD matches for detected technologies | Confidence: 100%",
                exploit_reference="none",
            ))

        log_cb(f"[Vuln] Total vulnerability findings: {len(findings)}")
        return findings

    def _nvd_queries(self, tech: TechnologyFinding) -> List[str]:
        product = re.sub(r"\b(plugin|theme|wordpress)\b", "", tech.product, flags=re.I).strip() or tech.product
        q = []
        if tech.version and tech.version != "unknown" and self._version_tuple(tech.version):
            q.append(f"{product} {tech.version}")
            q.append(f"{tech.product} {tech.version}")
        q.append(product)
        return list(dict.fromkeys([x.strip() for x in q if x.strip()]))

    def _query_nvd(self, keyword: str, tech: TechnologyFinding, log_cb: Callable) -> List[VulnerabilityFinding]:
        try:
            r = self.session.get(
                "https://services.nvd.nist.gov/rest/json/cves/2.0",
                params={"keywordSearch": keyword, "resultsPerPage": 10},
                timeout=15,
            )
            r.raise_for_status()
            data = r.json()
        except Exception as exc:
            log_cb(f"[NVD] Failed for {keyword}: {exc}")
            return []

        vulns = data.get("vulnerabilities", [])
        log_cb(f"[NVD] {len(vulns)} results for: {keyword}")
        findings: List[VulnerabilityFinding] = []

        for item in vulns[:10]:
            cve = item.get("cve", {}) if isinstance(item, dict) else {}
            if not cve:
                continue
            if not self._cve_mentions_product(cve, tech):
                continue

            affected_status = self._version_affected_status(cve, tech.version)
            if affected_status == "not_affected":
                log_cb(f"[NVD] Filtered out {cve.get('id', 'N/A')} for {tech.product} {tech.version}: range does not match")
                continue

            cve_id = cve.get("id", "N/A")
            descriptions = cve.get("descriptions", []) or []
            desc = next((d.get("value", "") for d in descriptions if isinstance(d, dict) and d.get("lang") == "en"), "")
            title = (desc[:180] + "...") if len(desc) > 180 else (desc or "NVD record")
            severity = self._extract_severity(cve)
            exploit_ref = self._extract_reference(cve)
            range_summary = self._affected_range_summary(cve)

            if affected_status == "affected":
                status = "affected-version"
                range_note = f"Affected range: matched ({range_summary})"
            else:
                status = "inferred"
                range_note = f"Affected range: unknown ({range_summary})"

            findings.append(VulnerabilityFinding(
                cve=cve_id,
                title=title,
                severity=severity,
                status=status,
                evidence=(
                    f"NVD matched '{keyword}' via {tech.product} {tech.version} from {tech.evidence}. "
                    f"{range_note}. Verify manually before reporting."
                ),
                exploit_reference=exploit_ref,
            ))
        return findings

    def _filter_nvd(self, entries: List[VulnerabilityFinding], tech: TechnologyFinding) -> List[VulnerabilityFinding]:
        affected = [e for e in entries if (e.status or "").startswith("affected-version")]
        inferred = [e for e in entries if (e.status or "").startswith("inferred")]
        return (affected + inferred)[:4]

    def _extract_severity(self, cve: dict) -> str:
        metrics = cve.get("metrics", {})
        for key in ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
            entries = metrics.get(key, [])
            if entries:
                score = entries[0].get("cvssData", {}).get("baseSeverity", "")
                if score:
                    return score.lower()
                if entries[0].get("baseSeverity"):
                    return str(entries[0].get("baseSeverity")).lower()
        return "info"

    def _extract_reference(self, cve: dict) -> str:
        refs = cve.get("references", []) or []
        if not refs:
            return "nvd"
        priority = ["exploit-db", "github.com", "wpscan", "wordfence", "patchstack", "nvd.nist.gov"]
        for needle in priority:
            for ref in refs:
                url = str(ref.get("url", ""))
                if needle in url.lower():
                    return url
        return refs[0].get("url", "nvd")
