"""Persistent configuration management for CYBERSCOPE.

Stores non-sensitive application preferences, scope allowlist rules, and
conservative rate-limiting defaults in ``config/cyberscope_config.json``.
"""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import List

BASE_DIR = Path(__file__).resolve().parent.parent
CONFIG_DIR = BASE_DIR / "config"
CONFIG_FILE = CONFIG_DIR / "cyberscope_config.json"
REPORTS_DIR = BASE_DIR / "reports"
LOGS_DIR = BASE_DIR / "logs"
DB_PATH = BASE_DIR / "database" / "cyberscope.db"


@dataclass
class AppConfig:
    """Application settings with safe, conservative defaults."""

    # Ethical & scope controls
    allow_private_networks: bool = False
    enforce_scope_allowlist: bool = False
    scope_allowlist: List[str] = field(default_factory=list)
    require_auth_confirmation: bool = True

    # Conservative scanning defaults
    request_timeout_sec: float = 6.0
    rate_limit_delay_sec: float = 0.25
    max_port_workers: int = 4
    default_ports: str = "21,22,25,53,80,110,143,443,445,465,587,993,995,3306,3389,5432,6379,8000,8080,8443"
    enable_nmap_if_available: bool = True
    enable_external_osint: bool = True  # crt.sh passive CT & ip-api geolocation
    user_agent: str = "CYBERSCOPE-Authorized-Security-Audit/1.0 (Non-Destructive)"
    verify_ssl_for_http: bool = True

    # Geolocation API (optional legitimate public endpoint; no key required for basic ip-api)
    geolocation_enabled: bool = True
    geolocation_timeout_sec: float = 5.0

    # UI / Accessibility
    reduced_motion: bool = False
    accent_color: str = "#2B8CFF"
    analyst_name: str = "Security Analyst"
    organization_name: str = "CyberScope Research Lab"

    # Local API
    api_host: str = "127.0.0.1"
    api_port: int = 8765

    def ensure_directories(self) -> None:
        """Create runtime directories if they do not exist."""
        for directory in (CONFIG_DIR, REPORTS_DIR, LOGS_DIR, DB_PATH.parent):
            directory.mkdir(parents=True, exist_ok=True)


def load_config(path: Path = CONFIG_FILE) -> AppConfig:
    """Load configuration from disk, falling back to safe defaults."""
    cfg = AppConfig()
    cfg.ensure_directories()
    if path.exists():
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                valid_fields = cfg.__dataclass_fields__.keys()
                filtered = {k: v for k, v in raw.items() if k in valid_fields}
                cfg = AppConfig(**filtered)
                # Enforce loopback binding for optional local API unless overridden carefully
                if cfg.api_host not in ("127.0.0.1", "localhost", "::1"):
                    cfg.api_host = "127.0.0.1"
                # Clamp unsafe extremes
                cfg.request_timeout_sec = max(1.0, min(30.0, float(cfg.request_timeout_sec)))
                cfg.rate_limit_delay_sec = max(0.05, min(10.0, float(cfg.rate_limit_delay_sec)))
                cfg.max_port_workers = max(1, min(16, int(cfg.max_port_workers)))
        except (OSError, json.JSONDecodeError, TypeError, ValueError):
            pass
    return cfg


def save_config(cfg: AppConfig, path: Path = CONFIG_FILE) -> None:
    """Persist configuration safely to JSON."""
    cfg.ensure_directories()
    tmp_path = path.with_suffix(".tmp")
    tmp_path.write_text(json.dumps(asdict(cfg), indent=2), encoding="utf-8")
    os.replace(tmp_path, path)
