"""Fast IPv4 GeoIP CIDR matcher and Hackl0us/GeoIP2-CN updater."""

from __future__ import annotations

import bisect
import ipaddress
import ssl
import urllib.request
from pathlib import Path
from typing import Iterable, List, Tuple

GEOIP_CN_URLS = [
    "https://cdn.jsdelivr.net/gh/Hackl0us/GeoIP2-CN@release/CN-ip-cidr.txt",
    "https://raw.githubusercontent.com/Hackl0us/GeoIP2-CN/release/CN-ip-cidr.txt",
]

# RFC1918 / Loopback / Link-Local / CGNAT / Multicast / Broadcast
PRIVATE_NETS = [
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("224.0.0.0/4"),
    ipaddress.IPv4Network("240.0.0.0/4"),
]

FAKE_IP_NET = ipaddress.IPv4Network("198.18.0.0/15")


def is_fake_ip(ip_str: str) -> bool:
    """Return True if ip_str falls inside Clash/Mihomo Fake-IP range (198.18.0.0/15)."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in FAKE_IP_NET


def is_private_ip(ip_str: str) -> bool:
    """Return True if ip_str is a private, loopback, or link-local IP."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if isinstance(ip_obj, ipaddress.IPv6Address):
        return ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local
    return any(ip_obj in net for net in PRIVATE_NETS)


class GeoIPMatcher:
    """O(log N) IPv4 CIDR matcher using merged sorted intervals."""

    def __init__(self) -> None:
        self._starts: List[int] = []
        self._ends: List[int] = []
        self.raw_count: int = 0
        self.merged_count: int = 0

    def load_lines(self, lines: Iterable[str]) -> Tuple[int, int]:
        intervals: List[Tuple[int, int]] = []
        raw = 0
        for raw_line in lines:
            line = raw_line.strip()
            if not line or line.startswith("#") or line.startswith("//"):
                continue
            # Support inline comments or trailing tokens
            token = line.split()[0].strip(",")
            try:
                net = ipaddress.IPv4Network(token, strict=False)
            except ValueError:
                continue
            raw += 1
            intervals.append((int(net.network_address), int(net.broadcast_address)))

        intervals.sort()
        merged: List[Tuple[int, int]] = []
        for start, end in intervals:
            if merged and start <= merged[-1][1] + 1:
                if end > merged[-1][1]:
                    merged[-1] = (merged[-1][0], end)
            else:
                merged.append((start, end))

        self._starts = [iv[0] for iv in merged]
        self._ends = [iv[1] for iv in merged]
        self.raw_count = raw
        self.merged_count = len(merged)
        return self.raw_count, self.merged_count

    def load_file(self, path: Path) -> Tuple[int, int]:
        if not path.exists():
            self._starts = []
            self._ends = []
            self.raw_count = 0
            self.merged_count = 0
            return 0, 0
        text = path.read_text(encoding="utf-8", errors="ignore")
        return self.load_lines(text.splitlines())

    def contains(self, ip_str: str) -> bool:
        try:
            ip_obj = ipaddress.IPv4Address(ip_str)
        except ValueError:
            return False
        ip_int = int(ip_obj)
        idx = bisect.bisect_right(self._starts, ip_int) - 1
        return idx >= 0 and ip_int <= self._ends[idx]


def download_geoip_cn(target_path: Path, upstream_proxy: str | None = None, timeout: int = 15) -> Tuple[int, str]:
    """Download latest Hackl0us/GeoIP2-CN CN-ip-cidr.txt and save atomically.

    Tries direct connection first, then optional upstream proxy if provided.
    Returns (valid_cidr_count, source_url).
    """
    handlers_list = [urllib.request.ProxyHandler({})]
    if upstream_proxy:
        handlers_list.append(
            urllib.request.ProxyHandler({"http": upstream_proxy, "https": upstream_proxy})
        )

    last_err: Exception | None = None
    ctx = ssl.create_default_context()

    for handler in handlers_list:
        opener = urllib.request.build_opener(handler, urllib.request.HTTPSHandler(context=ctx))
        for url in GEOIP_CN_URLS:
            try:
                req = urllib.request.Request(
                    url,
                    headers={"User-Agent": "ResidentialVPN-Router/1.0"},
                )
                with opener.open(req, timeout=timeout) as resp:
                    content = resp.read().decode("utf-8", errors="ignore")
                valid_lines: List[str] = []
                for line in content.splitlines():
                    s = line.strip()
                    if not s or s.startswith("#"):
                        continue
                    try:
                        ipaddress.IPv4Network(s, strict=False)
                        valid_lines.append(s)
                    except ValueError:
                        continue
                if len(valid_lines) < 1000:
                    raise ValueError(f"Downloaded CIDR list too small ({len(valid_lines)} lines)")
                target_path.parent.mkdir(parents=True, exist_ok=True)
                tmp = target_path.with_suffix(".tmp")
                tmp.write_text("\n".join(valid_lines) + "\n", encoding="utf-8")
                tmp.replace(target_path)
                return len(valid_lines), url
            except Exception as exc:
                last_err = exc
                continue

    raise RuntimeError(f"更新 GeoIP2-CN 失败: {last_err}")
