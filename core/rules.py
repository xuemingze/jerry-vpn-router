"""Domain rule matching and persistent JSON/text configuration."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Set

VALID_APP_POLICIES = ("VPN", "LOCAL_PROXY", "GEOIP")


def normalize_app_name(raw: str) -> str:
    """Normalize a user-entered app/process name to clean lowercase '*.exe'."""
    s = (raw or "").strip().strip('"').strip("'")
    if not s:
        return ""
    s = Path(s).name.lower()
    if not s.endswith(".exe"):
        s += ".exe"
    return s

DEFAULT_WHITELIST = [
    "muse.ai",
    "musecdn.net",
    "musecdn2.com",
]

DEFAULT_DIRECT = [
    "localhost",
    "local",
    "lan",
    "home.arpa",
    "223.5.5.5",
    "223.6.6.6",
    "119.29.29.29",
]


def normalize_rule(raw: str) -> str:
    """Normalize a user-entered domain/wildcard rule to a clean lowercase host pattern."""
    s = raw.strip().lower()
    if not s or s.startswith("#"):
        return ""
    # Strip scheme if user pasted a URL like https://muse.ai/foo
    if "://" in s:
        s = s.split("://", 1)[1]
    s = s.split("/", 1)[0]
    s = s.split(":", 1)[0]
    # Strip leading wildcard formats (*.muse.ai or .muse.ai -> muse.ai)
    while s.startswith("*."):
        s = s[2:]
    s = s.lstrip(".")
    return s.strip()


class DomainMatcher:
    """Exact + suffix domain matcher: 'muse.ai' matches 'muse.ai' and '*.muse.ai'."""

    def __init__(self, rules: List[str] | None = None) -> None:
        self._domains: Set[str] = set()
        if rules:
            self.set_rules(rules)

    def set_rules(self, rules: List[str]) -> None:
        cleaned: Set[str] = set()
        for r in rules:
            norm = normalize_rule(r)
            if norm:
                cleaned.add(norm)
        self._domains = cleaned

    def matches(self, host: str) -> bool:
        h = host.strip().lower().rstrip(".")
        if not h or not self._domains:
            return False
        if h in self._domains:
            return True
        # Walk parent labels: a.b.muse.ai -> b.muse.ai -> muse.ai
        idx = h.find(".")
        while idx != -1:
            parent = h[idx + 1 :]
            if parent in self._domains:
                return True
            idx = h.find(".", idx + 1)
        return False

    @property
    def rules(self) -> List[str]:
        return sorted(self._domains)


@dataclass
class RouterConfig:
    mode: str = "whitelist"  # "whitelist" or "geoip"
    listen_host: str = "127.0.0.1"
    listen_port: int = 17890
    auto_sysproxy: bool = True
    guard_sysproxy: bool = True
    minimize_to_tray: bool = True
    local_proxy_enabled: bool = False
    local_proxy_url: str = "http://127.0.0.1:7891"
    custom_client_exe: str = ""
    app_rules: Dict[str, str] = field(default_factory=dict)
    whitelist: List[str] = field(default_factory=lambda: list(DEFAULT_WHITELIST))
    direct: List[str] = field(default_factory=lambda: list(DEFAULT_DIRECT))
    geoip_updated_at: str = ""

    @classmethod
    def load(cls, path: Path) -> "RouterConfig":
        if not path.exists():
            cfg = cls()
            cfg.save(path)
            return cfg
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return cls()
        cfg = cls()
        if data.get("mode") in ("whitelist", "geoip"):
            cfg.mode = data["mode"]
        if isinstance(data.get("listen_port"), int) and 1024 <= data["listen_port"] <= 65535:
            cfg.listen_port = data["listen_port"]
        if isinstance(data.get("auto_sysproxy"), bool):
            cfg.auto_sysproxy = data["auto_sysproxy"]
        if isinstance(data.get("guard_sysproxy"), bool):
            cfg.guard_sysproxy = data["guard_sysproxy"]
        if isinstance(data.get("minimize_to_tray"), bool):
            cfg.minimize_to_tray = data["minimize_to_tray"]
        if isinstance(data.get("local_proxy_enabled"), bool):
            cfg.local_proxy_enabled = data["local_proxy_enabled"]
        if isinstance(data.get("local_proxy_url"), str) and data["local_proxy_url"].strip():
            cfg.local_proxy_url = data["local_proxy_url"].strip()
        if isinstance(data.get("custom_client_exe"), str):
            cfg.custom_client_exe = data["custom_client_exe"].strip()
        if isinstance(data.get("app_rules"), dict):
            cleaned_apps: Dict[str, str] = {}
            for k, v in data["app_rules"].items():
                nk = normalize_app_name(str(k))
                nv = str(v or "").upper()
                if nv == "DIRECT":
                    nv = "GEOIP"  # Migrate legacy DIRECT safely to GeoIP CN-direct
                if nk and nv in VALID_APP_POLICIES:
                    cleaned_apps[nk] = nv
            cfg.app_rules = cleaned_apps
        if isinstance(data.get("whitelist"), list):
            cfg.whitelist = [normalize_rule(x) for x in data["whitelist"] if normalize_rule(x)]
        if isinstance(data.get("direct"), list):
            cfg.direct = [normalize_rule(x) for x in data["direct"] if normalize_rule(x)]
        if isinstance(data.get("geoip_updated_at"), str):
            cfg.geoip_updated_at = data["geoip_updated_at"]
        return cfg

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "mode": self.mode,
            "listen_host": self.listen_host,
            "listen_port": self.listen_port,
            "auto_sysproxy": self.auto_sysproxy,
            "guard_sysproxy": self.guard_sysproxy,
            "minimize_to_tray": self.minimize_to_tray,
            "local_proxy_enabled": self.local_proxy_enabled,
            "local_proxy_url": self.local_proxy_url,
            "custom_client_exe": self.custom_client_exe,
            "app_rules": self.app_rules,
            "whitelist": self.whitelist,
            "direct": self.direct,
            "geoip_updated_at": self.geoip_updated_at,
        }
        content = json.dumps(payload, ensure_ascii=False, indent=2)
        tmp = path.with_suffix(".tmp")
        try:
            tmp.write_text(content, encoding="utf-8")
            tmp.replace(path)
        except OSError:
            # Fallback to direct write if AV / file-lock blocks atomic rename
            try:
                path.write_text(content, encoding="utf-8")
            except OSError:
                pass
            finally:
                try:
                    if tmp.exists():
                        tmp.unlink()
                except OSError:
                    pass
