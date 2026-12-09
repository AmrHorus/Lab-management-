#!/usr/bin/env python3
"""
HORUS LAB GUARDIAN 2.0 (v2.1 — Hardened Enrollment, Revocation, AppLocker/WDAC & LAN Testing)
Windows 11 Computer-Lab Management and Protection System (Single-File Architecture)

Modes:
  --teacher   Launch Teacher Console (PySide6 GUI + Mutual-TLS Command & Control Server)
  --student   Launch Student Agent (PySide6 Tray/Status GUI + Mutual-TLS Client)
  --init-lab  Generate self-signed Lab Root CA, Teacher Server Cert, and One-Time Enrollment Token
  --test      Run built-in automated & real LAN socket verification suite
"""

from __future__ import annotations

import argparse
import base64
import ctypes
import ctypes.wintypes
import datetime
import hashlib
import hmac
import importlib.util
import ipaddress
import json
import os
import platform
import re
import secrets
import shutil
import socket
import sqlite3
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

REQUIRED_PACKAGES = {
    "PySide6": "PySide6>=6.6.0",
    "cryptography": "cryptography>=42.0.0",
    "psutil": "psutil>=5.9.0",
}


def check_dependencies(auto_install: bool = False) -> Tuple[bool, List[str]]:
    missing = []
    for mod_name, pip_spec in REQUIRED_PACKAGES.items():
        if importlib.util.find_spec(mod_name) is None:
            missing.append(pip_spec)
    if missing and auto_install:
        try:
            subprocess.check_call([sys.executable, "-m", "pip", "install", *missing])
            missing = [
                spec for mod, spec in REQUIRED_PACKAGES.items()
                if importlib.util.find_spec(mod) is None
            ]
        except Exception as exc:
            print(f"[HORUS] Automatic installation failed: {exc}", file=sys.stderr)
    return len(missing) == 0, missing


if "--check-deps" in sys.argv:
    ok, missing_pkgs = check_dependencies(auto_install="--auto-install" in sys.argv)
    if ok:
        print("All required dependencies are installed.")
        sys.exit(0)
    print("Missing dependencies:", ", ".join(missing_pkgs))
    sys.exit(1)

DEPS_OK, MISSING_DEPS = check_dependencies(auto_install=False)
if not DEPS_OK:
    print("Missing dependencies:", ", ".join(MISSING_DEPS))
    sys.exit(1)

import psutil
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from PySide6.QtCore import QObject, Qt, QTimer, Signal
from PySide6.QtGui import QAction, QColor, QFont, QIcon, QPainter, QPixmap
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QSpinBox,
    QSplitter,
    QStackedWidget,
    QStatusBar,
    QSystemTrayIcon,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

APP_NAME = "HORUS LAB GUARDIAN 2.0"
APP_VERSION = "2.1.0"
PROTOCOL_VERSION = 3

DEFAULT_PORT = 29410
DEFAULT_HEARTBEAT_SEC = 10
DEFAULT_RECONNECT_SEC = 5
DEFAULT_CONN_TIMEOUT_SEC = 12
OFFLINE_THRESHOLD_SEC = 32

DEFAULT_TOKEN_TTL_SEC = 900
MAX_ENROLL_FAILS_PER_IP = 8
ENROLL_LOCKOUT_SEC = 300

MAX_JSON_FRAME_BYTES = 2 * 1024 * 1024
MAX_FILE_TRANSFER_BYTES = 100 * 1024 * 1024
FILE_CHUNK_SIZE = 64 * 1024
REPLAY_WINDOW_SEC = 120
RATE_LIMIT_MAX_MSGS = 60
RATE_LIMIT_WINDOW_SEC = 10

IS_WINDOWS = platform.system().lower() == "windows"


def get_app_data_dir(role: str = "shared") -> Path:
    if IS_WINDOWS:
        base = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "HorusLabGuardian"
        try:
            base.mkdir(parents=True, exist_ok=True)
            test_file = base / ".write_test"
            test_file.write_text("ok", encoding="utf-8")
            test_file.unlink(missing_ok=True)
        except Exception:
            base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local")) / "HorusLabGuardian"
    else:
        base = Path.home() / ".horus_lab_guardian"
    target = base / role
    target.mkdir(parents=True, exist_ok=True)
    return target


def get_student_downloads_dir() -> Path:
    docs = Path.home() / "Documents" / "HorusLabFiles"
    docs.mkdir(parents=True, exist_ok=True)
    return docs


class DPAPIProtector:
    @staticmethod
    def protect(raw_bytes: bytes, entropy: bytes = b"HorusLabGuardian2.1") -> bytes:
        if not IS_WINDOWS:
            return b"PLAIN:" + base64.b64encode(raw_bytes)

        class DATA_BLOB(ctypes.Structure):
            _fields_ = [
                ("cbData", ctypes.wintypes.DWORD),
                ("pbData", ctypes.POINTER(ctypes.c_char)),
            ]

        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32

        in_buf = ctypes.create_string_buffer(raw_bytes, len(raw_bytes))
        in_blob = DATA_BLOB(len(raw_bytes), in_buf)

        ent_buf = ctypes.create_string_buffer(entropy, len(entropy))
        ent_blob = DATA_BLOB(len(entropy), ent_buf)

        out_blob = DATA_BLOB()
        ok = crypt32.CryptProtectData(
            ctypes.byref(in_blob),
            "HorusLabGuardianSecret",
            ctypes.byref(ent_blob),
            None,
            None,
            0x1,
            ctypes.byref(out_blob),
        )
        if not ok:
            raise OSError(f"CryptProtectData failed: {ctypes.GetLastError()}")
        try:
            protected = ctypes.string_at(out_blob.pbData, out_blob.cbData)
            return b"DPAPI:" + base64.b64encode(protected)
        finally:
            kernel32.LocalFree(out_blob.pbData)

    @staticmethod
    def unprotect(stored_bytes: bytes, entropy: bytes = b"HorusLabGuardian2.1") -> bytes:
        if stored_bytes.startswith(b"PLAIN:"):
            return base64.b64decode(stored_bytes[6:])
        if not stored_bytes.startswith(b"DPAPI:"):
            return stored_bytes
        if not IS_WINDOWS:
            raise RuntimeError("Cannot decrypt Windows DPAPI blob on non-Windows OS.")

        raw_cipher = base64.b64decode(stored_bytes[6:])

        class DATA_BLOB(ctypes.Structure):
            _fields_ = [
                ("cbData", ctypes.wintypes.DWORD),
                ("pbData", ctypes.POINTER(ctypes.c_char)),
            ]

        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32

        in_buf = ctypes.create_string_buffer(raw_cipher, len(raw_cipher))
        in_blob = DATA_BLOB(len(raw_cipher), in_buf)

        ent_buf = ctypes.create_string_buffer(entropy, len(entropy))
        ent_blob = DATA_BLOB(len(entropy), ent_buf)

        out_blob = DATA_BLOB()
        ok = crypt32.CryptUnprotectData(
            ctypes.byref(in_blob),
            None,
            ctypes.byref(ent_blob),
            None,
            None,
            0x1,
            ctypes.byref(out_blob),
        )
        if not ok:
            raise OSError(f"CryptUnprotectData failed: {ctypes.GetLastError()}")
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            kernel32.LocalFree(out_blob.pbData)


def is_admin() -> bool:
    if IS_WINDOWS:
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return os.geteuid() == 0 if hasattr(os, "geteuid") else False


def get_logged_in_user() -> str:
    try:
        user = os.environ.get("USERNAME") or os.environ.get("USER") or ""
        if IS_WINDOWS:
            for proc in psutil.process_iter(["name", "username"]):
                if (proc.info.get("name") or "").lower() == "explorer.exe":
                    uname = proc.info.get("username")
                    if uname:
                        return uname.split("\\")[-1]
        return user or "Unknown"
    except Exception:
        return os.environ.get("USERNAME", "Unknown")


@dataclass
class WindowsVersionInfo:
    is_windows: bool
    is_windows_11: bool
    build_number: int
    display_version: str
    edition: str
    supports_applocker_natively: bool
    supports_wdac: bool
    summary: str


def inspect_windows_version() -> WindowsVersionInfo:
    if not IS_WINDOWS:
        return WindowsVersionInfo(
            is_windows=False,
            is_windows_11=False,
            build_number=0,
            display_version="N/A",
            edition=platform.system(),
            supports_applocker_natively=False,
            supports_wdac=False,
            summary=f"Non-Windows ({platform.system()} {platform.release()})",
        )

    ver_str = platform.version()
    build = 0
    try:
        build = int(ver_str.split(".")[-1])
    except Exception:
        build = 0

    display_ver = ""
    edition = "Unknown"
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as k:
            try:
                display_ver = str(winreg.QueryValueEx(k, "DisplayVersion")[0])
            except FileNotFoundError:
                display_ver = ""
            try:
                edition = str(winreg.QueryValueEx(k, "EditionID")[0])
            except FileNotFoundError:
                edition = platform.win32_edition() if hasattr(platform, "win32_edition") else "Windows"
    except Exception:
        edition = platform.win32_edition() if hasattr(platform, "win32_edition") else "Windows"

    is_win11 = build >= 22000
    ed_upper = edition.upper()
    native_applocker = is_win11 and any(tag in ed_upper for tag in ("ENTERPRISE", "EDUCATION"))
    supports_wdac = is_win11 and any(tag in ed_upper for tag in ("PRO", "ENTERPRISE", "EDUCATION", "WORKSTATION"))

    base_name = f"Windows 11 {display_ver}".strip() if is_win11 else f"Windows {platform.release()} {display_ver}".strip()
    summary = f"{base_name} [{edition}] (Build {build})"
    return WindowsVersionInfo(
        is_windows=True,
        is_windows_11=is_win11,
        build_number=build,
        display_version=display_ver,
        edition=edition,
        supports_applocker_natively=native_applocker,
        supports_wdac=supports_wdac,
        summary=summary,
    )


def get_os_description() -> str:
    return inspect_windows_version().summary


def sanitize_filename(filename: str) -> str:
    base = os.path.basename(filename).strip()
    base = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", base)
    if not base or base in {".", ".."}:
        base = f"received_file_{int(time.time())}.bin"
    return base[:180]


def resolve_unique_filepath(directory: Path, filename: str) -> Path:
    safe_name = sanitize_filename(filename)
    candidate = directory / safe_name
    if not candidate.exists():
        return candidate
    stem = candidate.stem
    suffix = candidate.suffix
    counter = 1
    while True:
        alt = directory / f"{stem} ({counter}){suffix}"
        if not alt.exists():
            return alt
        counter += 1


@dataclass
class NetworkInfo:
    interface_name: str = "Unknown"
    local_ipv4: str = "127.0.0.1"
    netmask: str = "255.255.255.0"
    cidr: str = "127.0.0.0/24"
    gateway_ipv4: str = "Unavailable"
    is_ethernet: bool = False
    is_up: bool = False


class NetworkInspector:
    @staticmethod
    def list_ipv4_interfaces() -> List[NetworkInfo]:
        results: List[NetworkInfo] = []
        stats = psutil.net_if_stats()
        addrs = psutil.net_if_addrs()
        gateways = NetworkInspector.detect_default_gateways()

        for iface, addr_list in addrs.items():
            st = stats.get(iface)
            is_up = bool(st.isup) if st else False
            lower_name = iface.lower()
            is_eth = any(k in lower_name for k in ("ethernet", "eth", "lan", "enp", "eno"))
            for snic in addr_list:
                if snic.family == socket.AF_INET and not snic.address.startswith("127."):
                    ip = snic.address
                    mask = snic.netmask or "255.255.255.0"
                    try:
                        cidr = str(ipaddress.IPv4Interface(f"{ip}/{mask}").network)
                    except Exception:
                        cidr = f"{ip}/24"
                    gw = gateways.get(iface) or gateways.get("default", "Unavailable")
                    results.append(
                        NetworkInfo(
                            interface_name=iface,
                            local_ipv4=ip,
                            netmask=mask,
                            cidr=cidr,
                            gateway_ipv4=gw,
                            is_ethernet=is_eth,
                            is_up=is_up,
                        )
                    )
        results.sort(key=lambda x: (not x.is_up, not x.is_ethernet, x.interface_name))
        return results

    @staticmethod
    def detect_default_gateways() -> Dict[str, str]:
        gws: Dict[str, str] = {}
        if IS_WINDOWS:
            try:
                out = subprocess.check_output(
                    ["route", "print", "-4", "0.0.0.0"],
                    text=True,
                    stderr=subprocess.DEVNULL,
                    timeout=4,
                )
                for line in out.splitlines():
                    parts = line.split()
                    if len(parts) >= 4 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
                        gw_ip = parts[2]
                        if_ip = parts[3]
                        gws["default"] = gw_ip
                        gws[if_ip] = gw_ip
            except Exception:
                pass
        else:
            try:
                with open("/proc/net/route", "r", encoding="utf-8") as fh:
                    for line in fh.readlines()[1:]:
                        fields = line.strip().split()
                        if len(fields) >= 3 and fields[1] == "00000000":
                            gw_ip = socket.inet_ntoa(struct.pack("<L", int(fields[2], 16)))
                            gws[fields[0]] = gw_ip
                            gws["default"] = gw_ip
            except Exception:
                pass
        return gws

    @staticmethod
    def get_primary_lan_info() -> NetworkInfo:
        ifaces = NetworkInspector.list_ipv4_interfaces()
        return ifaces[0] if ifaces else NetworkInfo()

    @staticmethod
    def check_tcp_reachability(host: str, port: int, timeout: float = 2.5) -> Tuple[bool, float, str]:
        t0 = time.perf_counter()
        try:
            with socket.create_connection((host, port), timeout=timeout):
                ms = (time.perf_counter() - t0) * 1000.0
                return True, round(ms, 1), f"Reachable ({ms:.1f} ms)"
        except Exception as exc:
            ms = (time.perf_counter() - t0) * 1000.0
            return False, round(ms, 1), str(exc)

    @staticmethod
    def ping_host(host: str, timeout_ms: int = 1200) -> Tuple[bool, str]:
        if not host or host == "Unavailable":
            return False, "No gateway IP detected"
        cmd = ["ping", "-n", "1", "-w", str(timeout_ms), host] if IS_WINDOWS else ["ping", "-c", "1", "-W", "1", host]
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=3)
            if res.returncode == 0:
                return True, f"Router {host} responded to ICMP echo"
            return False, f"Router {host} did not respond to ping"
        except Exception as exc:
            return False, f"Ping error: {exc}"


class RouterIntegrationAdapter:
    SUPPORTED_PROFILES = [
        "Standard LAN Router (Generic IPv4 — Zero Router Config)",
        "MikroTik RouterOS REST API (HTTPS)",
        "OpenWrt / LuCI ubus RPC",
        "Cisco IOS XE RESTCONF",
        "Generic HTTP/SSH Admin Gateway (Manual/Guided)",
    ]

    def __init__(self, profile: str = SUPPORTED_PROFILES[0], gateway_ip: str = "", enabled: bool = False):
        self.profile = profile
        self.gateway_ip = gateway_ip
        self.enabled = enabled

    def describe_capabilities(self) -> Dict[str, Any]:
        return {
            "profile": self.profile,
            "gateway_ip": self.gateway_ip,
            "api_automation_enabled": self.enabled,
            "lan_mediation": "Active (Standard IPv4 TCP/mTLS over Ethernet)",
            "requires_port_forwarding": False,
        }


def compute_cert_sha256_fingerprint(pem_str: str) -> str:
    cert = x509.load_pem_x509_certificate(pem_str.encode("utf-8"))
    return cert.fingerprint(hashes.SHA256()).hex()


class PKIManager:
    def __init__(self, storage_dir: Path):
        self.storage_dir = storage_dir
        self.pki_dir = storage_dir / "pki"
        self.pki_dir.mkdir(parents=True, exist_ok=True)

        self.ca_cert_path = self.pki_dir / "horus_lab_ca.crt"
        self.ca_key_path = self.pki_dir / "horus_lab_ca.key.dpapi"
        self.server_cert_path = self.pki_dir / "teacher_server.crt"
        self.server_key_path = self.pki_dir / "teacher_server.key.dpapi"
        self.tokens_path = self.pki_dir / "enrollment_tokens.json.dpapi"
        self.revoked_serials_path = self.pki_dir / "revoked_serials.json"
        self._lock = threading.RLock()

    def is_initialized(self) -> bool:
        return (
            self.ca_cert_path.exists()
            and self.ca_key_path.exists()
            and self.server_cert_path.exists()
            and self.server_key_path.exists()
        )

    def _load_tokens(self) -> List[Dict[str, Any]]:
        if not self.tokens_path.exists():
            return []
        try:
            raw = DPAPIProtector.unprotect(self.tokens_path.read_bytes())
            data = json.loads(raw.decode("utf-8"))
            return data if isinstance(data, list) else []
        except Exception:
            return []

    def _save_tokens(self, tokens: List[Dict[str, Any]]) -> None:
        raw = json.dumps(tokens, indent=2).encode("utf-8")
        self.tokens_path.write_bytes(DPAPIProtector.protect(raw))

    def issue_one_time_token(self, ttl_sec: int = DEFAULT_TOKEN_TTL_SEC, label: str = "Enrollment") -> Tuple[str, float]:
        with self._lock:
            token = secrets.token_urlsafe(24)
            token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
            now = time.time()
            expires_at = now + max(10, int(ttl_sec))
            tokens = self._load_tokens()
            tokens.append({
                "token_hash": token_hash,
                "label": label,
                "created_at": now,
                "expires_at": expires_at,
                "used": False,
                "used_at": None,
                "used_by_uuid": None,
            })
            self._save_tokens(tokens)
            return token, expires_at

    def consume_one_time_token(self, token: str, device_uuid: str) -> Tuple[bool, str]:
        if not token:
            return False, "Enrollment token is empty."
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        now = time.time()
        with self._lock:
            tokens = self._load_tokens()
            for entry in tokens:
                if hmac.compare_digest(str(entry.get("token_hash", "")), token_hash):
                    if entry.get("used"):
                        return False, "Enrollment token has already been used (single-use policy)."
                    if now > float(entry.get("expires_at", 0)):
                        return False, "Enrollment token has expired."
                    entry["used"] = True
                    entry["used_at"] = now
                    entry["used_by_uuid"] = device_uuid
                    self._save_tokens(tokens)
                    return True, "Token accepted and consumed."
            return False, "Invalid or unknown enrollment token."

    def list_token_statuses(self) -> List[Dict[str, Any]]:
        now = time.time()
        with self._lock:
            out = []
            for t in self._load_tokens():
                exp = float(t.get("expires_at", 0))
                if t.get("used"):
                    state = "USED"
                elif now > exp:
                    state = "EXPIRED"
                else:
                    state = f"ACTIVE ({int(exp - now)}s left)"
                out.append({
                    "label": t.get("label", "Enrollment"),
                    "state": state,
                    "used_by": (t.get("used_by_uuid") or "-")[:8],
                    "expires_at": datetime.datetime.fromtimestamp(exp).strftime("%H:%M:%S") if exp else "-",
                })
            return out

    def get_revoked_serials(self) -> set[str]:
        if not self.revoked_serials_path.exists():
            return set()
        try:
            data = json.loads(self.revoked_serials_path.read_text(encoding="utf-8"))
            return {str(s) for s in data} if isinstance(data, list) else set()
        except Exception:
            return set()

    def revoke_certificate_serial(self, serial_str: str) -> None:
        if not serial_str:
            return
        with self._lock:
            s = self.get_revoked_serials()
            s.add(str(serial_str).upper())
            self.revoked_serials_path.write_text(json.dumps(sorted(s), indent=2), encoding="utf-8")

    def is_serial_revoked(self, serial_str: str) -> bool:
        return str(serial_str).upper() in self.get_revoked_serials()

    def initialize_lab_pki(self, server_ips: Optional[List[str]] = None, force: bool = False) -> Tuple[str, float]:
        with self._lock:
            if not self.is_initialized() or force:
                now = datetime.datetime.now(datetime.timezone.utc)
                ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
                ca_name = x509.Name([
                    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Horus Lab Guardian 2.0"),
                    x509.NameAttribute(NameOID.COMMON_NAME, "Horus Lab Root CA"),
                ])
                ca_cert = (
                    x509.CertificateBuilder()
                    .subject_name(ca_name)
                    .issuer_name(ca_name)
                    .public_key(ca_key.public_key())
                    .serial_number(x509.random_serial_number())
                    .not_valid_before(now - datetime.timedelta(minutes=5))
                    .not_valid_after(now + datetime.timedelta(days=3650))
                    .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                    .add_extension(
                        x509.KeyUsage(
                            digital_signature=True,
                            content_commitment=False,
                            key_encipherment=False,
                            data_encipherment=False,
                            key_agreement=False,
                            key_cert_sign=True,
                            crl_sign=True,
                            encipher_only=False,
                            decipher_only=False,
                        ),
                        critical=True,
                    )
                    .sign(ca_key, hashes.SHA256())
                )
                self.ca_cert_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
                ca_key_pem = ca_key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                )
                self.ca_key_path.write_bytes(DPAPIProtector.protect(ca_key_pem))
            self.issue_server_certificate(server_ips or [])
            return self.issue_one_time_token(DEFAULT_TOKEN_TTL_SEC, "Lab Enrollment Token")

    def issue_server_certificate(self, server_ips: List[str]) -> None:
        ca_cert = x509.load_pem_x509_certificate(self.ca_cert_path.read_bytes())
        ca_key = serialization.load_pem_private_key(
            DPAPIProtector.unprotect(self.ca_key_path.read_bytes()),
            password=None,
        )
        now = datetime.datetime.now(datetime.timezone.utc)
        srv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        srv_name = x509.Name([
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Horus Lab Guardian 2.0"),
            x509.NameAttribute(NameOID.COMMON_NAME, "horus-teacher-server"),
        ])

        san_entries: List[x509.GeneralName] = [
            x509.DNSName("horus-teacher-server"),
            x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
        ]
        for iface in NetworkInspector.list_ipv4_interfaces():
            try:
                san_entries.append(x509.IPAddress(ipaddress.IPv4Address(iface.local_ipv4)))
            except Exception:
                pass
        for ip_str in server_ips:
            try:
                san_entries.append(x509.IPAddress(ipaddress.IPv4Address(ip_str)))
            except Exception:
                pass

        srv_cert = (
            x509.CertificateBuilder()
            .subject_name(srv_name)
            .issuer_name(ca_cert.subject)
            .public_key(srv_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=1825))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(ca_key, hashes.SHA256())
        )
        self.server_cert_path.write_bytes(srv_cert.public_bytes(serialization.Encoding.PEM))
        srv_key_pem = srv_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        self.server_key_path.write_bytes(DPAPIProtector.protect(srv_key_pem))

    def get_ca_cert_pem(self) -> str:
        return self.ca_cert_path.read_text(encoding="utf-8")

    def sign_student_csr(self, csr_pem: str, expected_device_uuid: str) -> Tuple[str, str]:
        csr = x509.load_pem_x509_csr(csr_pem.encode("utf-8"))
        if not csr.is_signature_valid:
            raise ValueError("Invalid CSR signature.")
        cn_attrs = csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        if not cn_attrs or cn_attrs[0].value != f"student-{expected_device_uuid}":
            raise ValueError("CSR Common Name does not match claimed device UUID.")

        ca_cert = x509.load_pem_x509_certificate(self.ca_cert_path.read_bytes())
        ca_key = serialization.load_pem_private_key(
            DPAPIProtector.unprotect(self.ca_key_path.read_bytes()),
            password=None,
        )
        now = datetime.datetime.now(datetime.timezone.utc)
        serial_num = x509.random_serial_number()
        client_cert = (
            x509.CertificateBuilder()
            .subject_name(csr.subject)
            .issuer_name(ca_cert.subject)
            .public_key(csr.public_key())
            .serial_number(serial_num)
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=1095))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .sign(ca_key, hashes.SHA256())
        )
        return client_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8"), format(serial_num, "x").upper()

    def _load_server_cert_and_key_to_ctx(self, ctx: ssl.SSLContext) -> None:
        srv_key_pem = DPAPIProtector.unprotect(self.server_key_path.read_bytes())
        tmp_key = tempfile.NamedTemporaryFile(delete=False, suffix=".pem")
        try:
            tmp_key.write(srv_key_pem)
            tmp_key.flush()
            tmp_key.close()
            ctx.load_cert_chain(certfile=str(self.server_cert_path), keyfile=tmp_key.name)
        finally:
            try:
                os.unlink(tmp_key.name)
            except Exception:
                pass

    def build_teacher_ssl_context(self) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cafile=str(self.ca_cert_path))
        self._load_server_cert_and_key_to_ctx(ctx)
        return ctx

    def build_enrollment_ssl_context(self) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.verify_mode = ssl.CERT_NONE
        self._load_server_cert_and_key_to_ctx(ctx)
        return ctx


class StudentIdentityStore:
    def __init__(self, storage_dir: Path):
        self.storage_dir = storage_dir
        self.uuid_path = storage_dir / "device_uuid.txt"
        self.ca_cert_path = storage_dir / "lab_ca.crt"
        self.client_cert_path = storage_dir / "student_client.crt"
        self.client_key_path = storage_dir / "student_client.key.dpapi"
        self.config_path = storage_dir / "agent_config.json"

    def get_or_create_uuid(self) -> str:
        if self.uuid_path.exists():
            val = self.uuid_path.read_text(encoding="utf-8").strip()
            if val:
                return val
        new_id = str(uuid.uuid4())
        self.uuid_path.write_text(new_id, encoding="utf-8")
        return new_id

    def has_enrolled_certs(self) -> bool:
        return (
            self.ca_cert_path.exists()
            and self.client_cert_path.exists()
            and self.client_key_path.exists()
        )

    def clear_enrolled_certs(self) -> None:
        for p in (self.client_cert_path, self.client_key_path):
            try:
                p.unlink(missing_ok=True)
            except Exception:
                pass

    def create_csr(self, device_uuid: str) -> str:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        key_pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        self.client_key_path.write_bytes(DPAPIProtector.protect(key_pem))
        csr = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(
                x509.Name([
                    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Horus Lab Guardian 2.0"),
                    x509.NameAttribute(NameOID.COMMON_NAME, f"student-{device_uuid}"),
                ])
            )
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .sign(key, hashes.SHA256())
        )
        return csr.public_bytes(serialization.Encoding.PEM).decode("utf-8")

    def save_enrolled_certs(self, ca_pem: str, client_cert_pem: str) -> None:
        self.ca_cert_path.write_text(ca_pem, encoding="utf-8")
        self.client_cert_path.write_text(client_cert_pem, encoding="utf-8")

    def build_enrollment_verify_context(self, cfg: Dict[str, Any]) -> Tuple[ssl.SSLContext, bool]:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.check_hostname = False
        if self.ca_cert_path.exists():
            ctx.verify_mode = ssl.CERT_REQUIRED
            ctx.load_verify_locations(cafile=str(self.ca_cert_path))
            return ctx, True
        ca_pem_path_str = str(cfg.get("lab_ca_path", "")).strip()
        if ca_pem_path_str and Path(ca_pem_path_str).exists():
            ctx.verify_mode = ssl.CERT_REQUIRED
            ctx.load_verify_locations(cafile=ca_pem_path_str)
            return ctx, True
        ctx.verify_mode = ssl.CERT_NONE
        return ctx, False

    def build_student_ssl_context(self) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cafile=str(self.ca_cert_path))
        key_pem = DPAPIProtector.unprotect(self.client_key_path.read_bytes())
        tmp_key = tempfile.NamedTemporaryFile(delete=False, suffix=".pem")
        try:
            tmp_key.write(key_pem)
            tmp_key.flush()
            tmp_key.close()
            ctx.load_cert_chain(certfile=str(self.client_cert_path), keyfile=tmp_key.name)
        finally:
            try:
                os.unlink(tmp_key.name)
            except Exception:
                pass
        return ctx

    def load_config(self) -> Dict[str, Any]:
        defaults = {
            "teacher_ip": "192.168.1.10",
            "port": DEFAULT_PORT,
            "heartbeat_interval": DEFAULT_HEARTBEAT_SEC,
            "reconnect_interval": DEFAULT_RECONNECT_SEC,
            "connect_timeout": DEFAULT_CONN_TIMEOUT_SEC,
            "enrollment_token": "",
            "lab_ca_path": "",
            "pinned_server_sha256": "",
        }
        if self.config_path.exists():
            try:
                data = json.loads(self.config_path.read_text(encoding="utf-8"))
                defaults.update(data)
            except Exception:
                pass
        return defaults

    def save_config(self, cfg: Dict[str, Any]) -> None:
        self.config_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")