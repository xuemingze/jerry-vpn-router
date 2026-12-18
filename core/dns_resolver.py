"""Real-IP DNS resolver with Clash Fake-IP (198.18.0.0/15) bypass via direct DoH."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import socket
import ssl
import time
import urllib.parse
import urllib.request
from typing import Dict, List, Tuple

from core.geoip import is_fake_ip

DOH_ENDPOINTS = [
    "https://223.5.5.5/resolve?name={host}&type=A",
    "https://223.6.6.6/resolve?name={host}&type=A",
]
DNSPOD_HTTP_ENDPOINT = "http://119.29.29.29/d?dn={host}"


def _resolve_via_doh_sync(host: str, timeout: float = 3.0) -> Tuple[List[str], int]:
    """Query AliDNS JSON DoH directly (bypassing any Windows system proxy)."""
    quoted = urllib.parse.quote(host, safe="")
    ctx = ssl.create_default_context()
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=ctx),
    )

    for tmpl in DOH_ENDPOINTS:
        url = tmpl.format(host=quoted)
        try:
            req = urllib.request.Request(url, headers={"Accept": "application/dns-json"})
            with opener.open(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="ignore"))
            answers = data.get("Answer") or []
            ips: List[str] = []
            min_ttl = 600
            for ans in answers:
                if ans.get("type") == 1:  # A record
                    ip = str(ans.get("data", "")).strip()
                    try:
                        ipaddress.IPv4Address(ip)
                        ips.append(ip)
                        ttl = int(ans.get("TTL", 300))
                        if ttl > 0:
                            min_ttl = min(min_ttl, ttl)
                    except ValueError:
                        continue
            if ips:
                return ips, max(120, min(min_ttl, 1800))
        except Exception:
            continue

    # Fallback: DNSPod HTTP DNS (119.29.29.29)
    try:
        url = DNSPOD_HTTP_ENDPOINT.format(host=quoted)
        with opener.open(url, timeout=timeout) as resp:
            text = resp.read().decode("utf-8", errors="ignore").strip()
        ips = []
        for token in text.split(";"):
            token = token.strip()
            try:
                ipaddress.IPv4Address(token)
                ips.append(token)
            except ValueError:
                continue
        if ips:
            return ips, 300
    except Exception:
        pass

    return [], 60


def _resolve_system_ipv4_sync(host: str) -> List[str]:
    """Resolve IPv4 via OS resolver; returns empty if only Fake-IP is returned."""
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)
    except OSError:
        return []
    ips: List[str] = []
    for info in infos:
        ip = info[4][0]
        if ip not in ips:
            ips.append(ip)
    return ips


class RealIPResolver:
    """Async cached real-IPv4 resolver for GeoIP classification.

    Detects Clash/Mihomo Fake-IP (198.18.0.0/15) automatically and falls back
    to direct AliDNS DoH (223.5.5.5) so GeoIP routing stays accurate under TUN mode.
    """

    def __init__(self, max_cache: int = 4096) -> None:
        self._cache: Dict[str, Tuple[List[str], float]] = {}
        self._inflight: Dict[str, asyncio.Future[List[str]]] = {}
        self._max_cache = max_cache

    def clear_cache(self) -> None:
        self._cache.clear()

    async def resolve_ipv4(self, host: str) -> List[str]:
        key = host.strip().lower().rstrip(".")
        if not key:
            return []

        # Fast path: already an IP literal
        try:
            ip_obj = ipaddress.ip_address(key)
            return [str(ip_obj)] if isinstance(ip_obj, ipaddress.IPv4Address) else []
        except ValueError:
            pass

        now = time.monotonic()
        cached = self._cache.get(key)
        if cached and cached[1] > now:
            return cached[0]

        # Deduplicate concurrent lookups for the same domain
        existing = self._inflight.get(key)
        if existing is not None:
            return await existing

        loop = asyncio.get_running_loop()
        fut: asyncio.Future[List[str]] = loop.create_future()
        self._inflight[key] = fut

        try:
            ips, ttl = await asyncio.to_thread(self._resolve_sync, key)
            if len(self._cache) >= self._max_cache:
                # Evict expired entries first, then oldest quarter
                self._cache = {k: v for k, v in self._cache.items() if v[1] > now}
                if len(self._cache) >= self._max_cache:
                    for k in list(self._cache.keys())[: self._max_cache // 4]:
                        self._cache.pop(k, None)
            self._cache[key] = (ips, time.monotonic() + ttl)
            if not fut.done():
                fut.set_result(ips)
            return ips
        except Exception:
            if not fut.done():
                fut.set_result([])
            return []
        finally:
            self._inflight.pop(key, None)

    def _resolve_sync(self, host: str) -> Tuple[List[str], int]:
        sys_ips = _resolve_system_ipv4_sync(host)
        real_sys_ips = [ip for ip in sys_ips if not is_fake_ip(ip) and ip != "0.0.0.0"]
        if real_sys_ips:
            return real_sys_ips, 300
        # System DNS returned Clash Fake-IP (198.18.x.x) or failed -> use direct AliDNS DoH
        return _resolve_via_doh_sync(host)
