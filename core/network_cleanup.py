"""Deep shutdown cleanup: stop Residential VPN + watchdog, clear all proxies, hand off to Clash if active, verify connectivity."""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
import urllib.request
import winreg
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, List, Optional, Tuple

from core.win_sysproxy import (
    disable_system_proxy,
    find_listening_ports_by_process,
    get_system_proxy,
    get_winhttp_ie_proxy,
    set_system_proxy,
)

CREATE_NO_WINDOW = 0x08000000
RUNONCE_KEY = r"Software\Microsoft\Windows\CurrentVersion\RunOnce"
APPDATA_DIR = Path(os.environ.get("APPDATA") or (Path.home() / "AppData" / "Roaming"))
RVPN_BACKUP_DIR = APPDATA_DIR / "ResidentialVPN"
CLASH_VERGE_YAML = APPDATA_DIR / "io.github.clash-verge-rev.clash-verge-rev" / "verge.yaml"

ProgressCallback = Callable[[int, str, str], None]


@dataclass
class ProbeResult:
    name: str
    url: str
    ok: bool
    latency_ms: int
    detail: str


@dataclass
class CleanupReport:
    ok: bool
    stopped_watchdogs: int = 0
    stopped_vpn_procs: int = 0
    proxy_cleared: bool = False
    clash_handoff: str = ""
    probes: List[ProbeResult] = field(default_factory=list)
    summary: str = ""


def _run_hidden(cmd: List[str], timeout: float = 8.0) -> Tuple[int, str]:
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            creationflags=CREATE_NO_WINDOW,
            timeout=timeout,
            text=True,
            encoding="utf-8",
            errors="ignore",
        )
        return proc.returncode, (proc.stdout or "").strip()
    except Exception as exc:
        return -1, str(exc)


def sanitize_rvpn_proxy_backup(router_port: int) -> bool:
    """Prevent Residential VPN's proxy-backup.json from restoring Jerry's dead local port."""
    backup_file = RVPN_BACKUP_DIR / "proxy-backup.json"
    if not backup_file.exists():
        return False
    try:
        data = json.loads(backup_file.read_text(encoding="utf-8", errors="ignore"))
        values = data.get("values") or {}
        srv = str((values.get("ProxyServer") or {}).get("data") or "")
        if f":{router_port}" in srv:
            values["ProxyEnable"] = {"type": "REG_DWORD", "data": "0"}
            values["ProxyServer"] = {"type": "REG_SZ", "data": ""}
            data["values"] = values
            backup_file.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
            return True
    except Exception:
        pass
    return False


def kill_rvpn_watchdogs() -> int:
    """Terminate any hidden powershell.exe running ResidentialVPN\\restore-proxy.ps1."""
    ps_script = (
        "$killed = 0; "
        "Get-CimInstance Win32_Process -Filter \"Name='powershell.exe' OR Name='pwsh.exe'\" -ErrorAction SilentlyContinue | "
        "Where-Object { $_.ProcessId -ne $PID -and $_.CommandLine -like '*-File*ResidentialVPN*restore-proxy.ps1*' } | "
        "ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue; $killed++ }; "
        "Write-Output $killed"
    )
    rc, out = _run_hidden(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", ps_script],
        timeout=8.0,
    )
    if rc == 0:
        for tok in out.splitlines():
            if tok.strip().isdigit():
                return int(tok.strip())
    return 0


def stop_residential_vpn_processes() -> int:
    """Stop Residential VPN client and agent processes cleanly without console flicker."""
    stopped = 0
    for image in ("residential_vpn.exe", "Residential VPN.exe", "sdk-agent.exe"):
        rc, _ = _run_hidden(["taskkill", "/F", "/T", "/IM", image], timeout=6.0)
        if rc == 0:
            stopped += 1
    return stopped


def remove_rvpn_restore_artifacts() -> None:
    """Delete Residential VPN's backup/restore scripts and RunOnce registry entry."""
    for fname in ("proxy-backup.json", "restore-proxy.ps1"):
        p = RVPN_BACKUP_DIR / fname
        try:
            if p.exists():
                p.unlink()
        except OSError:
            pass
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUNONCE_KEY, 0, winreg.KEY_SET_VALUE) as key:
            try:
                winreg.DeleteValue(key, "ResidentialVPNRestore")
            except FileNotFoundError:
                pass
    except OSError:
        pass


def detect_clash_state() -> Tuple[bool, bool, bool, int]:
    """Return (clash_running, tun_enabled, sysproxy_enabled, mixed_port)."""
    ports = find_listening_ports_by_process("verge-mihomo.exe")
    clash_running = len(ports) > 0
    mixed_port = 7897
    for _, p, _ in ports:
        if p > 1024:
            mixed_port = p
            break

    tun_enabled = False
    sysproxy_enabled = False
    if CLASH_VERGE_YAML.exists():
        text = CLASH_VERGE_YAML.read_text(encoding="utf-8", errors="ignore")
        m_tun = re.search(r"^\s*enable_tun_mode\s*:\s*(true|false)", text, re.M | re.I)
        if m_tun:
            tun_enabled = m_tun.group(1).lower() == "true"
        m_sp = re.search(r"^\s*enable_system_proxy\s*:\s*(true|false)", text, re.M | re.I)
        if m_sp:
            sysproxy_enabled = m_sp.group(1).lower() == "true"
        m_port = re.search(r"^\s*verge_mixed_port\s*:\s*(\d+)", text, re.M | re.I)
        if m_port and not clash_running:
            mixed_port = int(m_port.group(1))

    return clash_running, tun_enabled, sysproxy_enabled, mixed_port


def deep_clear_windows_proxy(flush_dns: bool = True) -> bool:
    """Thoroughly clear WinINet + DefaultConnectionSettings binary blob + WinHTTP proxy."""
    try:
        disable_system_proxy()
    except OSError:
        return False

    _run_hidden(["netsh", "winhttp", "reset", "proxy"], timeout=5.0)
    if flush_dns:
        _run_hidden(["ipconfig", "/flushdns"], timeout=5.0)

    reg_state = get_system_proxy()
    _, ie_proxy, ie_pac = get_winhttp_ie_proxy()
    return (not reg_state.enabled) and (not ie_proxy) and (not ie_pac)


def probe_local_connectivity(timeout: float = 6.0) -> List[ProbeResult]:
    """Test real connectivity using the EXACT proxy WinHTTP/Chrome/Edge sees right now."""
    _, ie_proxy, _ = get_winhttp_ie_proxy()
    if ie_proxy:
        proxy_url = ie_proxy if "://" in ie_proxy else f"http://{ie_proxy}"
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
        )
    else:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    targets = [
        ("国内网络 (百度)", "https://www.baidu.com/"),
        ("国际网络 (GitHub)", "https://github.com/"),
        ("国际代理 (Google)", "https://www.google.com/generate_204"),
    ]
    results: List[ProbeResult] = []

    for name, url in targets:
        req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "Mozilla/5.0"})
        t0 = time.perf_counter()
        try:
            with opener.open(req, timeout=timeout) as resp:
                ms = int((time.perf_counter() - t0) * 1000)
                results.append(ProbeResult(name=name, url=url, ok=True, latency_ms=ms, detail=f"HTTP {resp.status}"))
                continue
        except urllib.error.HTTPError as e:
            ms = int((time.perf_counter() - t0) * 1000)
            if e.code < 500:
                results.append(ProbeResult(name=name, url=url, ok=True, latency_ms=ms, detail=f"HTTP {e.code}"))
                continue
        except Exception:
            pass

        try:
            req_g = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            t1 = time.perf_counter()
            with opener.open(req_g, timeout=timeout) as resp:
                ms = int((time.perf_counter() - t1) * 1000)
                results.append(ProbeResult(name=name, url=url, ok=True, latency_ms=ms, detail=f"HTTP {resp.status}"))
        except Exception as exc:
            results.append(ProbeResult(name=name, url=url, ok=False, latency_ms=-1, detail=str(exc)[:60]))

    return results


def run_full_shutdown_cleanup(
    stop_router_fn: Optional[Callable[[], None]] = None,
    stop_vpn: bool = True,
    on_progress: Optional[ProgressCallback] = None,
    handoff_proxy_url: Optional[str] = None,
) -> CleanupReport:
    """Execute the complete ordered cleanup, Clash handoff & browser-accurate connectivity check."""

    def emit(pct: int, step: str, msg: str) -> None:
        if on_progress:
            on_progress(pct, step, msg)

    report = CleanupReport(ok=False)

    # Step 1: Stop Jerry split-routing engine
    emit(10, "router", "正在停止本地分流代理服务 (127.0.0.1:17890)...")
    if stop_router_fn:
        try:
            stop_router_fn()
        except Exception:
            pass
    emit(25, "router", "本地分流代理已停止")

    # Step 2: Stop Residential VPN + its proxy-restore watchdog
    if stop_vpn:
        emit(35, "vpn", "正在清理 Residential VPN 代理看门狗进程...")
        report.stopped_watchdogs = kill_rvpn_watchdogs()
        emit(48, "vpn", "正在关闭后台 Residential VPN 进程...")
        report.stopped_vpn_procs = stop_residential_vpn_processes()
        remove_rvpn_restore_artifacts()
        time.sleep(0.25)
        emit(58, "vpn", f"已关闭住宅 VPN 并清除代理还原残留（清理看门狗 {report.stopped_watchdogs} 个）")
    else:
        emit(58, "vpn", "已跳过关闭 VPN")

    # Step 3: Deep clear Windows WinINet + DefaultConnectionSettings + WinHTTP proxy
    clash_running, clash_tun, clash_sysproxy, clash_port = detect_clash_state()
    emit(68, "proxy", "正在彻底清空本地代理、DefaultConnectionSettings 缓存与 WinHTTP 代理...")
    # Avoid flushing Windows DNS cache when Clash TUN Fake-IP is active so open tabs keep Fake-IP mappings
    report.proxy_cleared = deep_clear_windows_proxy(flush_dns=not (clash_running and clash_tun))
    time.sleep(0.2)

    # Double-check nothing resurrected a stale proxy
    _, ie_proxy, _ = get_winhttp_ie_proxy()
    if ie_proxy or get_system_proxy().enabled:
        report.proxy_cleared = deep_clear_windows_proxy(flush_dns=False)

    # Smart handoff:
    # 1) If Clash is running in System Proxy mode (not TUN), hand system proxy cleanly back to Clash!
    # 2) Else if Clash TUN is active, stay pure Direct so browser goes straight into Clash TUN.
    # 3) Else if a live no-auth local HTTP synergy proxy (e.g. PPVPN 127.0.0.1:7891) is configured & alive, hand back to it!
    handoff_done = False
    if clash_running and clash_sysproxy and not clash_tun:
        set_system_proxy("127.0.0.1", clash_port)
        report.clash_handoff = f"已自动交接系统代理给 Clash (127.0.0.1:{clash_port})"
        emit(80, "proxy", report.clash_handoff)
        handoff_done = True
    elif clash_running and clash_tun:
        report.clash_handoff = "已彻底清除残留代理，浏览器将无缝直通 Clash TUN 虚拟网卡"
        emit(80, "proxy", report.clash_handoff)
        handoff_done = True
    elif handoff_proxy_url:
        try:
            from core.apps_manager import _probe_port_noauth, parse_local_proxy_url
            parsed = parse_local_proxy_url(handoff_proxy_url)
            if parsed and parsed[0] in ("http", "https") and not parsed[3]:
                _, http_ok, _ = _probe_port_noauth(parsed[2])
                if http_ok:
                    set_system_proxy(parsed[1], parsed[2])
                    report.clash_handoff = f"已自动交接系统代理给协同客户端 ({parsed[1]}:{parsed[2]})"
                    emit(80, "proxy", report.clash_handoff)
                    handoff_done = True
        except Exception:
            pass

    if not handoff_done:
        emit(
            80,
            "proxy",
            "本地代理与浏览器代理缓存已彻底清空（直连模式）" if report.proxy_cleared else "系统代理清理异常，请检查权限",
        )

    # Step 4: Verify browser-accurate connectivity via WinHTTP IE proxy state
    emit(86, "net", "正在按浏览器实际路径检测连通性（百度 / GitHub / Google）...")
    report.probes = probe_local_connectivity(timeout=6.0)

    cn_ok = report.probes[0].ok if len(report.probes) > 0 else False
    intl_ok = any(p.ok for p in report.probes[1:])
    report.ok = report.proxy_cleared and cn_ok

    if report.ok and intl_ok:
        report.summary = "网络完全畅通（国内直连 + Clash 代理均正常）"
    elif report.ok:
        report.summary = "本地网络已恢复畅通（国内直连正常）"
    else:
        report.summary = "代理已清理，但未检测到外网连通，请检查本机网卡或 Clash 节点状态"

    emit(100, "done", report.summary)
    return report
