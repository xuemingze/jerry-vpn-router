"""Asyncio HTTP/HTTPS (CONNECT) split-routing proxy server for Residential VPN."""

from __future__ import annotations

import asyncio
import base64
import ipaddress
import queue
import socket
import struct
import threading
import time
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from core.apps_manager import format_local_proxy_url, parse_local_proxy_url
from core.dns_resolver import RealIPResolver
from core.geoip import GeoIPMatcher, is_private_ip
from core.network_cleanup import deep_clear_windows_proxy, sanitize_rvpn_proxy_backup
from core.rules import VALID_APP_POLICIES, DomainMatcher, RouterConfig, normalize_app_name
from core.win_sysproxy import (
    detect_residential_vpn_proxy,
    get_system_proxy,
    lookup_local_client_process,
    set_system_proxy,
)

HEADER_END = b"\r\n\r\n"
MAX_HEADER_BYTES = 65536
RELAY_CHUNK = 65536


@dataclass
class RouteEvent:
    timestamp: str
    host: str
    port: int
    action: str  # "VPN", "LOCAL_PROXY", "DIRECT", "INFO", "WARN", "ERROR"
    reason: str
    process_name: str = ""


@dataclass
class EngineStats:
    running: bool
    mode: str
    listen_addr: str
    upstream_addr: Optional[str]
    upstream_pid: Optional[int]
    geoip_raw_count: int
    geoip_merged_count: int
    vpn_requests: int
    direct_requests: int
    error_requests: int
    active_connections: int
    sysproxy_active: bool
    bytes_up: int = 0
    bytes_down: int = 0
    started_at: float = 0.0
    local_proxy_requests: int = 0
    local_proxy_addr: Optional[str] = None


def _parse_host_port(authority: str, default_port: int) -> Tuple[str, int]:
    authority = authority.strip()
    if authority.startswith("["):
        end = authority.find("]")
        if end != -1:
            host = authority[1:end]
            rest = authority[end + 1 :]
            if rest.startswith(":") and rest[1:].isdigit():
                return host, int(rest[1:])
            return host, default_port
    if ":" in authority:
        host, port_s = authority.rsplit(":", 1)
        if port_s.isdigit():
            return host, int(port_s)
    return authority, default_port


def _is_ipv4_literal(host: str) -> bool:
    try:
        ipaddress.IPv4Address(host)
        return True
    except ValueError:
        return False


class SplitProxyEngine:
    """Thread-safe asyncio split-routing proxy engine."""

    def __init__(
        self,
        config: RouterConfig,
        geoip_path: Path,
        manage_sysproxy: bool = True,
    ) -> None:
        self.config = config
        self.geoip_path = geoip_path
        self.manage_sysproxy = manage_sysproxy

        self.geoip = GeoIPMatcher()
        self.geoip.load_file(geoip_path)

        self.whitelist = DomainMatcher(config.whitelist)
        self.direct = DomainMatcher(config.direct)
        self.resolver = RealIPResolver()

        self.events: queue.SimpleQueue[RouteEvent] = queue.SimpleQueue()

        self._lock = threading.Lock()
        self._mode: str = config.mode
        self._guard_sysproxy: bool = config.guard_sysproxy
        self._upstream_host: Optional[str] = None
        self._upstream_port: Optional[int] = None
        self._upstream_pid: Optional[int] = None

        self._local_proxy_enabled: bool = False
        self._local_proxy_tuple: Optional[Tuple[str, str, int, str, str]] = None
        self._apply_local_proxy_locked(config.local_proxy_enabled, config.local_proxy_url)

        self._app_rules: Dict[str, str] = {
            normalize_app_name(k): v
            for k, v in (config.app_rules or {}).items()
            if normalize_app_name(k) and v in VALID_APP_POLICIES
        }
        self._recent_apps: List[str] = []

        self._vpn_count = 0
        self._local_proxy_count = 0
        self._direct_count = 0
        self._error_count = 0
        self._active_conns = 0
        self._bytes_up = 0
        self._bytes_down = 0
        self._started_at = 0.0
        self._running = False
        self._sysproxy_applied = False

        self._thread: Optional[threading.Thread] = None
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._server: Optional[asyncio.AbstractServer] = None
        self._stop_event: Optional[asyncio.Event] = None
        self._started_signal = threading.Event()
        self._start_error: Optional[Exception] = None

    def _emit(self, host: str, port: int, action: str, reason: str, process_name: str = "") -> None:
        ts = time.strftime("%H:%M:%S")
        self.events.put(
            RouteEvent(
                timestamp=ts,
                host=host,
                port=port,
                action=action,
                reason=reason,
                process_name=process_name,
            )
        )

    def _record_recent_app(self, process_name: str) -> None:
        if not process_name:
            return
        low = process_name.lower()
        # Exclude Jerry Router itself from recent apps chips
        if "jerry" in low or low in ("python.exe", "pythonw.exe"):
            return
        with self._lock:
            if low in self._recent_apps:
                self._recent_apps.remove(low)
            self._recent_apps.insert(0, low)
            if len(self._recent_apps) > 20:
                self._recent_apps = self._recent_apps[:20]

    def get_recent_apps(self) -> List[str]:
        with self._lock:
            return list(self._recent_apps)

    def get_app_rules(self) -> Dict[str, str]:
        with self._lock:
            return dict(self._app_rules)

    def set_app_rule(self, app_name: str, policy: str) -> Tuple[bool, str]:
        norm = normalize_app_name(app_name)
        pol = (policy or "").upper()
        if not norm:
            return False, "应用名称无效"
        if pol not in VALID_APP_POLICIES:
            return False, f"无效策略：{pol}"
        with self._lock:
            self._app_rules[norm] = pol
            self.config.app_rules = dict(self._app_rules)
        policy_cn = {
            "VPN": "住宅 VPN",
            "LOCAL_PROXY": "Clash/PPVPN 协同代理",
            "GEOIP": "大陆 IP 直连 (GeoIP)",
        }[pol]
        self._emit("应用分流", 0, "INFO", f"已设置 {norm} → {policy_cn}")
        return True, norm

    def remove_app_rule(self, app_name: str) -> None:
        norm = normalize_app_name(app_name)
        with self._lock:
            removed = self._app_rules.pop(norm, None)
            self.config.app_rules = dict(self._app_rules)
        if removed:
            self._emit("应用分流", 0, "INFO", f"已移除 {norm} 的应用规则（恢复跟随全局模式）")

    def set_mode(self, mode: str) -> None:
        if mode not in ("whitelist", "geoip"):
            return
        with self._lock:
            self._mode = mode
            self.config.mode = mode
        label = "白名单模式（仅指定站点走住宅VPN）" if mode == "whitelist" else "大陆 IP 直连模式（GeoIP2-CN）"
        self._emit("系统", 0, "INFO", f"已切换至：{label}")

    def set_guard_sysproxy(self, enabled: bool) -> None:
        with self._lock:
            self._guard_sysproxy = enabled
            self.config.guard_sysproxy = enabled

    def _apply_local_proxy_locked(self, enabled: bool, url: str) -> Tuple[bool, str]:
        parsed = parse_local_proxy_url(url)
        if enabled:
            if not parsed:
                self._local_proxy_enabled = False
                self._local_proxy_tuple = None
                return False, "本地代理地址格式无效"
            scheme, host, port, user, pwd = parsed
            if host in ("127.0.0.1", "localhost", "::1") and port == self.config.listen_port:
                self._local_proxy_enabled = False
                self._local_proxy_tuple = None
                return False, f"不能指向本工具自身端口 ({port})"
            self._local_proxy_enabled = True
            self._local_proxy_tuple = parsed
            formatted = format_local_proxy_url(scheme, host, port, user, pwd)
            self.config.local_proxy_enabled = True
            self.config.local_proxy_url = formatted
            return True, formatted
        self._local_proxy_enabled = False
        self._local_proxy_tuple = parsed
        self.config.local_proxy_enabled = False
        if parsed:
            self.config.local_proxy_url = format_local_proxy_url(*parsed)
        return True, ""

    def set_local_proxy(self, enabled: bool, url: str) -> Tuple[bool, str]:
        with self._lock:
            ok, info = self._apply_local_proxy_locked(enabled, url)
        if ok:
            if enabled:
                self._emit("系统", 0, "INFO", f"已启用本地代理协同：{info}（白名单外流量将转发至此代理）")
            else:
                self._emit("系统", 0, "INFO", "已关闭本地代理协同（白名单外流量恢复直连 / TUN）")
        return ok, info

    def update_rules(self, whitelist: List[str], direct: List[str]) -> None:
        with self._lock:
            self.whitelist.set_rules(whitelist)
            self.direct.set_rules(direct)
            self.config.whitelist = self.whitelist.rules
            self.config.direct = self.direct.rules
        self._emit(
            "系统",
            0,
            "INFO",
            f"规则已热更新：白名单 {len(self.whitelist.rules)} 条，直连名单 {len(self.direct.rules)} 条",
        )

    def reload_geoip(self) -> Tuple[int, int]:
        raw, merged = self.geoip.load_file(self.geoip_path)
        self.resolver.clear_cache()
        self._emit("系统", 0, "INFO", f"GeoIP2-CN 已重载：{raw} 条 CIDR（合并为 {merged} 个区间）")
        return raw, merged

    def refresh_upstream_now(self) -> Optional[Tuple[str, int, int]]:
        detected = detect_residential_vpn_proxy()
        with self._lock:
            prev = (self._upstream_host, self._upstream_port)
            if detected:
                self._upstream_host, self._upstream_port, self._upstream_pid = detected
            else:
                self._upstream_host = None
                self._upstream_port = None
                self._upstream_pid = None
            curr = (self._upstream_host, self._upstream_port)

        if curr != prev:
            if detected:
                self._emit("ResidentialVPN", detected[1], "INFO", f"已检测到住宅 VPN 代理端口 127.0.0.1:{detected[1]} (PID {detected[2]})")
            else:
                self._emit("ResidentialVPN", 0, "WARN", "未检测到运行中的 Residential VPN 代理端口，请确认已在 VPN 内点击连接")
        return detected

    def get_stats(self) -> EngineStats:
        with self._lock:
            up = f"{self._upstream_host}:{self._upstream_port}" if self._upstream_port else None
            lp = (
                f"{self._local_proxy_tuple[0]}://{self._local_proxy_tuple[1]}:{self._local_proxy_tuple[2]}"
                if (self._local_proxy_enabled and self._local_proxy_tuple)
                else None
            )
            return EngineStats(
                running=self._running,
                mode=self._mode,
                listen_addr=f"{self.config.listen_host}:{self.config.listen_port}",
                upstream_addr=up,
                upstream_pid=self._upstream_pid,
                geoip_raw_count=self.geoip.raw_count,
                geoip_merged_count=self.geoip.merged_count,
                vpn_requests=self._vpn_count,
                direct_requests=self._direct_count,
                error_requests=self._error_count,
                active_connections=self._active_conns,
                sysproxy_active=self._sysproxy_applied,
                bytes_up=self._bytes_up,
                bytes_down=self._bytes_down,
                started_at=self._started_at,
                local_proxy_requests=self._local_proxy_count,
                local_proxy_addr=lp,
            )

    def start(self) -> None:
        if self._running:
            return
        self._started_signal.clear()
        self._start_error = None
        self._thread = threading.Thread(target=self._run_loop_thread, name="SplitProxyLoop", daemon=True)
        self._thread.start()
        self._started_signal.wait(timeout=5.0)
        if self._start_error is not None:
            raise self._start_error

    def stop(self) -> None:
        if not self._running and self._thread is None:
            return
        if self._loop and self._stop_event:
            self._loop.call_soon_threadsafe(self._stop_event.set)
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3.0)
        self._thread = None
        if self.manage_sysproxy and self._sysproxy_applied:
            try:
                deep_clear_windows_proxy()
            except Exception:
                pass
            self._sysproxy_applied = False
            self._emit("系统代理", 0, "INFO", "已彻底清空 Windows 系统代理并刷新网络")

    def _run_loop_thread(self) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        self._loop = loop
        try:
            loop.run_until_complete(self._serve_forever())
        except Exception as exc:
            self._start_error = exc
            self._started_signal.set()
        finally:
            try:
                pending = asyncio.all_tasks(loop)
                for task in pending:
                    task.cancel()
                if pending:
                    loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
            except Exception:
                pass
            loop.close()
            self._loop = None
            self._running = False

    async def _serve_forever(self) -> None:
        self._stop_event = asyncio.Event()
        self.refresh_upstream_now()

        self._server = await asyncio.start_server(
            self._handle_client,
            host=self.config.listen_host,
            port=self.config.listen_port,
            backlog=256,
        )
        self._running = True
        self._started_at = time.time()

        if self.manage_sysproxy and self.config.auto_sysproxy:
            try:
                set_system_proxy(self.config.listen_host, self.config.listen_port)
                self._sysproxy_applied = True
                self._emit(
                    "系统代理",
                    self.config.listen_port,
                    "INFO",
                    f"已接管 Windows 系统代理 -> {self.config.listen_host}:{self.config.listen_port}",
                )
            except Exception as exc:
                self._emit("系统代理", 0, "ERROR", f"设置系统代理失败: {exc}")

        self._started_signal.set()
        self._emit(
            "系统",
            self.config.listen_port,
            "INFO",
            f"分流代理已启动（GeoIP2-CN: {self.geoip.raw_count} 条，模式: {'白名单' if self._mode == 'whitelist' else '大陆IP直连'}）",
        )

        watcher_task = asyncio.create_task(self._watcher_loop())
        try:
            await self._stop_event.wait()
        finally:
            watcher_task.cancel()
            try:
                await watcher_task
            except asyncio.CancelledError:
                pass
            if self._server is not None:
                self._server.close()
                await self._server.wait_closed()
                self._server = None
            self._running = False

    async def _watcher_loop(self) -> None:
        expected = f"{self.config.listen_host}:{self.config.listen_port}"
        while True:
            await asyncio.sleep(2.0)
            await asyncio.to_thread(self.refresh_upstream_now)
            await asyncio.to_thread(sanitize_rvpn_proxy_backup, self.config.listen_port)
            if self.manage_sysproxy and self.config.auto_sysproxy and not self._sysproxy_applied:
                try:
                    await asyncio.to_thread(
                        set_system_proxy, self.config.listen_host, self.config.listen_port
                    )
                    self._sysproxy_applied = True
                    self._emit(
                        "系统代理",
                        self.config.listen_port,
                        "INFO",
                        f"已重新接管 Windows 系统代理 -> {expected}",
                    )
                except Exception:
                    pass
            elif self.manage_sysproxy and self._sysproxy_applied and self._guard_sysproxy:
                state = await asyncio.to_thread(get_system_proxy)
                if not state.enabled or state.server.lower() != expected.lower():
                    try:
                        await asyncio.to_thread(
                            set_system_proxy, self.config.listen_host, self.config.listen_port
                        )
                        self._emit(
                            "系统代理",
                            self.config.listen_port,
                            "INFO",
                            f"检测到系统代理被改动（原: {state.server or '未启用'}），已自动拉回分流代理 {expected}",
                        )
                    except Exception:
                        pass

    async def _decide_geoip(self, clean_host: str, prefix: str = "") -> Tuple[str, str]:
        if _is_ipv4_literal(clean_host):
            if self.geoip.contains(clean_host):
                return "DIRECT", f"{prefix}大陆IP {clean_host}"
            return "VPN", f"{prefix}海外IP {clean_host}"

        ips = await self.resolver.resolve_ipv4(clean_host)
        if not ips:
            return "VPN", f"{prefix}DNS兜底走VPN"

        for ip in ips:
            if is_private_ip(ip) or self.geoip.contains(ip):
                return "DIRECT", f"{prefix}大陆IP {ip}"

        return "VPN", f"{prefix}海外IP {ips[0]}"

    async def decide_route(self, host: str, process_name: str = "") -> Tuple[str, str]:
        """Decide whether host goes to 'VPN', 'LOCAL_PROXY', or 'DIRECT', honoring per-app rules first."""
        clean_host = host.strip().lower().rstrip(".")
        proc_low = (process_name or "").strip().lower()

        if not clean_host or is_private_ip(clean_host):
            return "DIRECT", "局域网/本地地址"

        with self._lock:
            mode = self._mode
            is_direct_rule = self.direct.matches(clean_host)
            is_whitelist_rule = self.whitelist.matches(clean_host)
            lp_enabled = self._local_proxy_enabled
            lp_tuple = self._local_proxy_tuple
            app_policy = self._app_rules.get(proc_low) if proc_low else None

        if is_direct_rule:
            return "DIRECT", "直连名单"

        # Per-application rule takes priority over global URL mode
        if app_policy:
            if app_policy == "VPN":
                return "VPN", f"应用规则({proc_low})→住宅VPN"
            if app_policy == "LOCAL_PROXY":
                if lp_tuple:
                    return "LOCAL_PROXY", f"应用规则({proc_low})→{lp_tuple[0]}://{lp_tuple[1]}:{lp_tuple[2]}"
                return "DIRECT", f"应用规则({proc_low})未配协同代理→直连"
            if app_policy == "GEOIP":
                if is_whitelist_rule:
                    return "VPN", f"应用GeoIP+白名单({proc_low})"
                return await self._decide_geoip(clean_host, prefix=f"应用GeoIP({proc_low}) ")

        if is_whitelist_rule:
            return "VPN", "白名单"

        if mode == "whitelist":
            if lp_enabled and lp_tuple:
                return "LOCAL_PROXY", f"本地代理 {lp_tuple[0]}://{lp_tuple[1]}:{lp_tuple[2]}"
            return "DIRECT", "非白名单"

        return await self._decide_geoip(clean_host)

    async def _open_upstream(self) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        with self._lock:
            up_host, up_port = self._upstream_host, self._upstream_port

        if not up_host or not up_port:
            detected = await asyncio.to_thread(self.refresh_upstream_now)
            if not detected:
                raise ConnectionError("Residential VPN 未运行或未连接")
            up_host, up_port = detected[0], detected[1]

        try:
            return await asyncio.wait_for(asyncio.open_connection(up_host, up_port), timeout=8.0)
        except OSError:
            # Port may have changed after VPN reconnect/country switch -> refresh once & retry
            detected = await asyncio.to_thread(self.refresh_upstream_now)
            if detected and (detected[0], detected[1]) != (up_host, up_port):
                return await asyncio.wait_for(
                    asyncio.open_connection(detected[0], detected[1]), timeout=8.0
                )
            raise

    async def _handle_client(
        self, client_reader: asyncio.StreamReader, client_writer: asyncio.StreamWriter
    ) -> None:
        with self._lock:
            self._active_conns += 1
        try:
            # Identify owning local Windows process (.exe) for per-app routing & logging
            process_name = ""
            peer = client_writer.get_extra_info("peername")
            if peer and len(peer) >= 2 and isinstance(peer[1], int):
                _, process_name = lookup_local_client_process(peer[1], self.config.listen_port)
                if process_name:
                    self._record_recent_app(process_name)

            raw_head = await self._read_http_header(client_reader)
            if not raw_head:
                return

            first_line_end = raw_head.find(b"\r\n")
            if first_line_end == -1:
                return
            request_line = raw_head[:first_line_end].decode("latin-1", errors="ignore")
            parts = request_line.split()
            if len(parts) < 3:
                return
            method, target, version = parts[0].upper(), parts[1], parts[2]

            if method == "CONNECT":
                host, port = _parse_host_port(target, 443)
                await self._handle_connect(client_reader, client_writer, host, port, process_name)
            else:
                await self._handle_plain_http(
                    client_reader,
                    client_writer,
                    method,
                    target,
                    version,
                    raw_head[first_line_end + 2 :],
                    process_name,
                )
        except Exception:
            pass
        finally:
            with self._lock:
                self._active_conns = max(0, self._active_conns - 1)
            await self._safe_close(client_writer)

    async def _read_http_header(self, reader: asyncio.StreamReader) -> bytes:
        buf = bytearray()
        while len(buf) < MAX_HEADER_BYTES:
            try:
                chunk = await asyncio.wait_for(reader.readuntil(HEADER_END), timeout=15.0)
                return bytes(chunk)
            except asyncio.LimitOverrunError:
                return b""
            except (asyncio.IncompleteReadError, asyncio.TimeoutError, OSError):
                return b""
        return b""

    async def _open_socks5_tunnel(
        self,
        proxy_host: str,
        proxy_port: int,
        target_host: str,
        target_port: int,
        username: str = "",
        password: str = "",
    ) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        """Open a TCP tunnel to target_host:target_port through an upstream SOCKS5 proxy (RFC 1928 + RFC 1929)."""
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(proxy_host, proxy_port), timeout=8.0
        )
        try:
            if username or password:
                writer.write(b"\x05\x02\x00\x02")
            else:
                writer.write(b"\x05\x01\x00")
            await writer.drain()
            greeting = await asyncio.wait_for(reader.readexactly(2), timeout=5.0)
            if greeting[0] != 5 or greeting[1] not in (0, 2):
                raise ConnectionError(f"SOCKS5 认证握手失败 (method=0x{greeting[1]:02x})")

            if greeting[1] == 2:
                ub = username.encode("utf-8")
                pb = password.encode("utf-8")
                writer.write(b"\x01" + bytes([len(ub)]) + ub + bytes([len(pb)]) + pb)
                await writer.drain()
                auth_rep = await asyncio.wait_for(reader.readexactly(2), timeout=5.0)
                if auth_rep[1] != 0:
                    raise ConnectionError("SOCKS5 用户名或密码认证失败")

            try:
                ip_obj = ipaddress.ip_address(target_host)
                if isinstance(ip_obj, ipaddress.IPv4Address):
                    addr_part = b"\x01" + socket.inet_aton(target_host)
                else:
                    addr_part = b"\x04" + socket.inet_pton(socket.AF_INET6, target_host)
            except ValueError:
                host_bytes = target_host.encode("idna")
                if len(host_bytes) > 255:
                    raise ConnectionError("目标域名过长")
                addr_part = b"\x03" + bytes([len(host_bytes)]) + host_bytes

            req = b"\x05\x01\x00" + addr_part + struct.pack("!H", target_port)
            writer.write(req)
            await writer.drain()

            hdr = await asyncio.wait_for(reader.readexactly(4), timeout=10.0)
            if hdr[0] != 5 or hdr[1] != 0:
                raise ConnectionError(f"SOCKS5 代理拒绝连接 (rep={hdr[1]})")
            atyp = hdr[3]
            if atyp == 1:
                await asyncio.wait_for(reader.readexactly(6), timeout=5.0)
            elif atyp == 3:
                dlen = (await asyncio.wait_for(reader.readexactly(1), timeout=5.0))[0]
                await asyncio.wait_for(reader.readexactly(dlen + 2), timeout=5.0)
            elif atyp == 4:
                await asyncio.wait_for(reader.readexactly(18), timeout=5.0)
            else:
                raise ConnectionError(f"SOCKS5 返回未知地址类型 ({atyp})")

            return reader, writer
        except Exception:
            await self._safe_close(writer)
            raise

    @staticmethod
    def _basic_proxy_auth_header(username: str, password: str) -> str:
        if not (username or password):
            return ""
        tok = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
        return f"Proxy-Authorization: Basic {tok}\r\n"

    async def _handle_connect(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        host: str,
        port: int,
        process_name: str = "",
    ) -> None:
        action, reason = await self.decide_route(host, process_name)

        if action == "LOCAL_PROXY":
            with self._lock:
                lp = self._local_proxy_tuple
            if lp:
                scheme, lp_host, lp_port, lp_user, lp_pwd = lp
                try:
                    if scheme == "socks5":
                        up_reader, up_writer = await self._open_socks5_tunnel(
                            lp_host, lp_port, host, port, lp_user, lp_pwd
                        )
                        try:
                            client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                            await client_writer.drain()
                            with self._lock:
                                self._local_proxy_count += 1
                            self._emit(host, port, "LOCAL_PROXY", reason, process_name)
                            await self._relay(client_reader, client_writer, up_reader, up_writer)
                            return
                        finally:
                            await self._safe_close(up_writer)
                    else:
                        up_reader, up_writer = await asyncio.wait_for(
                            asyncio.open_connection(lp_host, lp_port), timeout=8.0
                        )
                        try:
                            auth_hdr = self._basic_proxy_auth_header(lp_user, lp_pwd)
                            connect_req = (
                                f"CONNECT {host}:{port} HTTP/1.1\r\n"
                                f"Host: {host}:{port}\r\n"
                                f"{auth_hdr}"
                                f"Proxy-Connection: Keep-Alive\r\n\r\n"
                            ).encode("latin-1")
                            up_writer.write(connect_req)
                            await up_writer.drain()
                            up_head = await self._read_http_header(up_reader)
                            if not up_head:
                                raise ConnectionError("本地代理未返回响应")
                            client_writer.write(up_head)
                            await client_writer.drain()
                            status_line = up_head.split(b"\r\n", 1)[0].decode("latin-1", errors="ignore")
                            if " 200 " in f" {status_line} ":
                                with self._lock:
                                    self._local_proxy_count += 1
                                self._emit(host, port, "LOCAL_PROXY", reason, process_name)
                                await self._relay(client_reader, client_writer, up_reader, up_writer)
                            else:
                                with self._lock:
                                    self._error_count += 1
                                self._emit(host, port, "ERROR", f"本地代理拒绝: {status_line}", process_name)
                            return
                        finally:
                            await self._safe_close(up_writer)
                except OSError:
                    self._emit(host, port, "WARN", f"本地代理 {lp_host}:{lp_port} 未运行，已回退直连", process_name)
                    action, reason = "DIRECT", "本地代理离线回退"
                except Exception as exc:
                    with self._lock:
                        self._error_count += 1
                    self._emit(host, port, "ERROR", f"本地代理隧道异常: {exc}", process_name)
                    return

        if action == "VPN":
            try:
                up_reader, up_writer = await self._open_upstream()
            except Exception as exc:
                with self._lock:
                    self._error_count += 1
                self._emit(host, port, "ERROR", f"连接住宅VPN失败: {exc}", process_name)
                client_writer.write(
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Content-Type: text/plain; charset=utf-8\r\n"
                    b"Connection: close\r\n\r\n"
                    b"Residential VPN is not connected.\r\n"
                )
                await client_writer.drain()
                return

            try:
                connect_req = (
                    f"CONNECT {host}:{port} HTTP/1.1\r\n"
                    f"Host: {host}:{port}\r\n"
                    f"Proxy-Connection: Keep-Alive\r\n\r\n"
                ).encode("latin-1")
                up_writer.write(connect_req)
                await up_writer.drain()

                up_head = await self._read_http_header(up_reader)
                if not up_head:
                    raise ConnectionError("上游代理未返回响应")

                client_writer.write(up_head)
                await client_writer.drain()

                status_line = up_head.split(b"\r\n", 1)[0].decode("latin-1", errors="ignore")
                if " 200 " not in f" {status_line} ":
                    with self._lock:
                        self._error_count += 1
                    self._emit(host, port, "ERROR", f"住宅VPN拒绝: {status_line}", process_name)
                    return

                with self._lock:
                    self._vpn_count += 1
                self._emit(host, port, "VPN", reason, process_name)
                await self._relay(client_reader, client_writer, up_reader, up_writer)
            except Exception as exc:
                with self._lock:
                    self._error_count += 1
                self._emit(host, port, "ERROR", f"住宅VPN隧道异常: {exc}", process_name)
            finally:
                await self._safe_close(up_writer)
        else:
            try:
                remote_reader, remote_writer = await asyncio.wait_for(
                    asyncio.open_connection(host, port), timeout=15.0
                )
            except Exception as exc:
                with self._lock:
                    self._error_count += 1
                self._emit(host, port, "ERROR", f"直连失败: {exc}", process_name)
                client_writer.write(
                    b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n"
                )
                await client_writer.drain()
                return

            try:
                client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await client_writer.drain()
                with self._lock:
                    self._direct_count += 1
                self._emit(host, port, "DIRECT", reason, process_name)
                await self._relay(client_reader, client_writer, remote_reader, remote_writer)
            finally:
                await self._safe_close(remote_writer)

    async def _handle_plain_http(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        method: str,
        target: str,
        version: str,
        headers_raw: bytes,
        process_name: str = "",
    ) -> None:
        header_lines = headers_raw[:-4].decode("latin-1", errors="ignore").split("\r\n")
        host_header = ""
        for line in header_lines:
            if line.lower().startswith("host:"):
                host_header = line.split(":", 1)[1].strip()
                break

        if target.startswith("http://") or target.startswith("https://"):
            parsed = urllib.parse.urlsplit(target)
            host = parsed.hostname or ""
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            rel_path = parsed.path or "/"
            if parsed.query:
                rel_path += "?" + parsed.query
        else:
            if not host_header:
                client_writer.write(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                await client_writer.drain()
                return
            host, port = _parse_host_port(host_header, 80)
            rel_path = target

        action, reason = await self.decide_route(host, process_name)

        if action == "LOCAL_PROXY":
            with self._lock:
                lp = self._local_proxy_tuple
            if lp:
                scheme, lp_host, lp_port, lp_user, lp_pwd = lp
                try:
                    if scheme == "socks5":
                        up_reader, up_writer = await self._open_socks5_tunnel(
                            lp_host, lp_port, host, port, lp_user, lp_pwd
                        )
                        try:
                            filtered = [
                                ln for ln in header_lines
                                if ln and not ln.lower().startswith(("proxy-connection:", "proxy-authorization:", "connection:"))
                            ]
                            if not host_header:
                                filtered.insert(0, f"Host: {host}" if port == 80 else f"Host: {host}:{port}")
                            filtered.append("Connection: close")
                            req_bytes = (
                                f"{method} {rel_path} {version}\r\n" + "\r\n".join(filtered) + "\r\n\r\n"
                            ).encode("latin-1")
                            up_writer.write(req_bytes)
                            await up_writer.drain()
                            with self._lock:
                                self._local_proxy_count += 1
                            self._emit(host, port, "LOCAL_PROXY", reason, process_name)
                            await self._relay(client_reader, client_writer, up_reader, up_writer)
                            return
                        finally:
                            await self._safe_close(up_writer)
                    else:
                        up_reader, up_writer = await asyncio.wait_for(
                            asyncio.open_connection(lp_host, lp_port), timeout=8.0
                        )
                        try:
                            filtered = [
                                ln for ln in header_lines
                                if ln and not ln.lower().startswith(("proxy-connection:", "proxy-authorization:", "connection:"))
                            ]
                            if lp_user or lp_pwd:
                                tok = base64.b64encode(f"{lp_user}:{lp_pwd}".encode("utf-8")).decode("ascii")
                                filtered.append(f"Proxy-Authorization: Basic {tok}")
                            filtered.append("Proxy-Connection: close")
                            filtered.append("Connection: close")
                            full_target = target if target.startswith("http") else f"http://{host}:{port}{rel_path}"
                            req_bytes = (
                                f"{method} {full_target} {version}\r\n" + "\r\n".join(filtered) + "\r\n\r\n"
                            ).encode("latin-1")
                            up_writer.write(req_bytes)
                            await up_writer.drain()
                            with self._lock:
                                self._local_proxy_count += 1
                            self._emit(host, port, "LOCAL_PROXY", reason, process_name)
                            await self._relay(client_reader, client_writer, up_reader, up_writer)
                            return
                        finally:
                            await self._safe_close(up_writer)
                except OSError:
                    self._emit(host, port, "WARN", f"本地代理 {lp_host}:{lp_port} 未运行，已回退直连", process_name)
                    action, reason = "DIRECT", "本地代理离线回退"
                except Exception as exc:
                    with self._lock:
                        self._error_count += 1
                    self._emit(host, port, "ERROR", f"本地代理请求异常: {exc}", process_name)
                    return

        if action == "VPN":
            try:
                up_reader, up_writer = await self._open_upstream()
            except Exception as exc:
                with self._lock:
                    self._error_count += 1
                self._emit(host, port, "ERROR", f"连接住宅VPN失败: {exc}", process_name)
                client_writer.write(
                    b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n"
                    b"Residential VPN is not connected.\r\n"
                )
                await client_writer.drain()
                return
            try:
                filtered = [
                    ln for ln in header_lines
                    if ln and not ln.lower().startswith(("proxy-connection:", "connection:"))
                ]
                filtered.append("Proxy-Connection: close")
                filtered.append("Connection: close")
                full_target = target if target.startswith("http") else f"http://{host}:{port}{rel_path}"
                req_bytes = (
                    f"{method} {full_target} {version}\r\n" + "\r\n".join(filtered) + "\r\n\r\n"
                ).encode("latin-1")
                up_writer.write(req_bytes)
                await up_writer.drain()
                with self._lock:
                    self._vpn_count += 1
                self._emit(host, port, "VPN", reason, process_name)
                await self._relay(client_reader, client_writer, up_reader, up_writer)
            finally:
                await self._safe_close(up_writer)
        else:
            try:
                remote_reader, remote_writer = await asyncio.wait_for(
                    asyncio.open_connection(host, port), timeout=15.0
                )
            except Exception as exc:
                with self._lock:
                    self._error_count += 1
                self._emit(host, port, "ERROR", f"直连失败: {exc}", process_name)
                client_writer.write(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                await client_writer.drain()
                return
            try:
                filtered = [
                    ln for ln in header_lines
                    if ln and not ln.lower().startswith(("proxy-connection:", "proxy-authorization:", "connection:"))
                ]
                if not host_header:
                    filtered.insert(0, f"Host: {host}" if port == 80 else f"Host: {host}:{port}")
                filtered.append("Connection: close")
                req_bytes = (
                    f"{method} {rel_path} {version}\r\n" + "\r\n".join(filtered) + "\r\n\r\n"
                ).encode("latin-1")
                remote_writer.write(req_bytes)
                await remote_writer.drain()
                with self._lock:
                    self._direct_count += 1
                self._emit(host, port, "DIRECT", reason, process_name)
                await self._relay(client_reader, client_writer, remote_reader, remote_writer)
            finally:
                await self._safe_close(remote_writer)

    async def _relay(
        self,
        r1: asyncio.StreamReader,
        w1: asyncio.StreamWriter,
        r2: asyncio.StreamReader,
        w2: asyncio.StreamWriter,
    ) -> None:
        async def _pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter, is_upload: bool) -> None:
            try:
                while True:
                    data = await src.read(RELAY_CHUNK)
                    if not data:
                        break
                    dst.write(data)
                    await dst.drain()
                    n = len(data)
                    with self._lock:
                        if is_upload:
                            self._bytes_up += n
                        else:
                            self._bytes_down += n
            except (OSError, asyncio.CancelledError):
                pass
            finally:
                try:
                    if dst.can_write_eof():
                        dst.write_eof()
                except Exception:
                    pass

        t1 = asyncio.create_task(_pipe(r1, w2, True))
        t2 = asyncio.create_task(_pipe(r2, w1, False))
        done, pending = await asyncio.wait([t1, t2], return_when=asyncio.FIRST_COMPLETED)
        # Allow brief drain for the opposite direction (e.g. HTTP response after request EOF)
        if pending:
            try:
                await asyncio.wait_for(asyncio.gather(*pending, return_exceptions=True), timeout=5.0)
            except asyncio.TimeoutError:
                for p in pending:
                    p.cancel()
                await asyncio.gather(*pending, return_exceptions=True)

    @staticmethod
    async def _safe_close(writer: asyncio.StreamWriter) -> None:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass
