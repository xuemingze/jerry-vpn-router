"""Windows System Proxy controller and native Residential VPN port detector."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import os
import socket
import struct
import subprocess
import winreg
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Tuple

INET_SETTINGS_KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
LOCAL_PROXY_OVERRIDE = (
    "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;"
    "172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;"
    "172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;*.local;<local>"
)

DEFAULT_RVPN_EXE = Path(
    os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local")
) / "ResidentialVpn" / "Residential VPN.exe"

# Win32 constants
AF_INET = 2
TCP_TABLE_OWNER_PID_LISTENER = 3
TCP_TABLE_OWNER_PID_CONNECTIONS = 4
ERROR_INSUFFICIENT_BUFFER = 122
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
INTERNET_OPTION_REFRESH = 37
INTERNET_OPTION_SETTINGS_CHANGED = 39
INTERNET_OPTION_PER_CONNECTION_OPTION = 75

INTERNET_PER_CONN_FLAGS = 1
INTERNET_PER_CONN_PROXY_SERVER = 2
INTERNET_PER_CONN_PROXY_BYPASS = 3
INTERNET_PER_CONN_AUTOCONFIG_URL = 4

PROXY_TYPE_DIRECT = 0x00000001
PROXY_TYPE_PROXY = 0x00000002


class _INTERNET_PER_CONN_VALUE(ctypes.Union):
    _fields_ = [
        ("dwValue", wt.DWORD),
        ("pszValue", wt.LPWSTR),
        ("ftValue", wt.FILETIME),
    ]


class INTERNET_PER_CONNECTION_OPTIONW(ctypes.Structure):
    _fields_ = [
        ("dwOption", wt.DWORD),
        ("Value", _INTERNET_PER_CONN_VALUE),
    ]


class INTERNET_PER_CONNECTION_OPTION_LISTW(ctypes.Structure):
    _fields_ = [
        ("dwSize", wt.DWORD),
        ("pszConnection", wt.LPWSTR),
        ("dwOptionCount", wt.DWORD),
        ("dwOptionError", wt.DWORD),
        ("pOptions", ctypes.POINTER(INTERNET_PER_CONNECTION_OPTIONW)),
    ]


class WINHTTP_CURRENT_USER_IE_PROXY_CONFIG(ctypes.Structure):
    _fields_ = [
        ("fAutoDetect", wt.BOOL),
        ("lpszAutoConfigUrl", wt.LPWSTR),
        ("lpszProxy", wt.LPWSTR),
        ("lpszProxyBypass", wt.LPWSTR),
    ]


class MIB_TCPROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("dwState", ctypes.c_uint32),
        ("dwLocalAddr", ctypes.c_uint32),
        ("dwLocalPort", ctypes.c_uint32),
        ("dwRemoteAddr", ctypes.c_uint32),
        ("dwRemotePort", ctypes.c_uint32),
        ("dwOwningPid", ctypes.c_uint32),
    ]


@dataclass
class SystemProxyState:
    enabled: bool
    server: str
    override: str


def _notify_wininet() -> None:
    try:
        wininet = ctypes.windll.wininet
        wininet.InternetSetOptionW(None, INTERNET_OPTION_SETTINGS_CHANGED, None, 0)
        wininet.InternetSetOptionW(None, INTERNET_OPTION_REFRESH, None, 0)
    except Exception:
        pass


def get_system_proxy() -> SystemProxyState:
    enabled = False
    server = ""
    override = ""
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, INET_SETTINGS_KEY, 0, winreg.KEY_READ) as key:
            try:
                val, _ = winreg.QueryValueEx(key, "ProxyEnable")
                enabled = bool(int(val))
            except FileNotFoundError:
                pass
            try:
                val, _ = winreg.QueryValueEx(key, "ProxyServer")
                server = str(val or "")
            except FileNotFoundError:
                pass
            try:
                val, _ = winreg.QueryValueEx(key, "ProxyOverride")
                override = str(val or "")
            except FileNotFoundError:
                pass
    except OSError:
        pass
    return SystemProxyState(enabled=enabled, server=server, override=override)


def _apply_wininet_options(
    enable_proxy: bool,
    server: str = "",
    override: str = "",
) -> bool:
    """Atomically update WinINet proxy, DefaultConnectionSettings blob, and WinHTTP IE cache."""
    wininet = ctypes.windll.wininet
    wininet.InternetSetOptionW.argtypes = [
        ctypes.c_void_p,
        wt.DWORD,
        ctypes.c_void_p,
        wt.DWORD,
    ]
    wininet.InternetSetOptionW.restype = wt.BOOL

    opts = (INTERNET_PER_CONNECTION_OPTIONW * 4)()
    opts[0].dwOption = INTERNET_PER_CONN_FLAGS
    opts[0].Value.dwValue = (PROXY_TYPE_PROXY | PROXY_TYPE_DIRECT) if enable_proxy else PROXY_TYPE_DIRECT

    opts[1].dwOption = INTERNET_PER_CONN_PROXY_SERVER
    opts[1].Value.pszValue = server if enable_proxy else None

    opts[2].dwOption = INTERNET_PER_CONN_PROXY_BYPASS
    opts[2].Value.pszValue = override if enable_proxy else None

    opts[3].dwOption = INTERNET_PER_CONN_AUTOCONFIG_URL
    opts[3].Value.pszValue = None

    opt_list = INTERNET_PER_CONNECTION_OPTION_LISTW()
    opt_list.dwSize = ctypes.sizeof(INTERNET_PER_CONNECTION_OPTION_LISTW)
    opt_list.pszConnection = None  # Default LAN connection
    opt_list.dwOptionCount = 4
    opt_list.dwOptionError = 0
    opt_list.pOptions = opts

    ok = bool(
        wininet.InternetSetOptionW(
            None,
            INTERNET_OPTION_PER_CONNECTION_OPTION,
            ctypes.byref(opt_list),
            ctypes.sizeof(opt_list),
        )
    )
    _notify_wininet()
    return ok


def get_winhttp_ie_proxy() -> Tuple[bool, str, str]:
    """Read the exact proxy configuration Chrome/Edge/WinHTTP sees via WinHttpGetIEProxyConfigForCurrentUser."""
    cfg = WINHTTP_CURRENT_USER_IE_PROXY_CONFIG()
    try:
        ok = ctypes.windll.winhttp.WinHttpGetIEProxyConfigForCurrentUser(ctypes.byref(cfg))
        if not ok:
            return False, "", ""
        auto = bool(cfg.fAutoDetect)
        proxy = str(cfg.lpszProxy or "")
        pac = str(cfg.lpszAutoConfigUrl or "")
        # Free strings allocated by WinHTTP via GlobalFree
        kernel32 = ctypes.windll.kernel32
        kernel32.GlobalFree.argtypes = [ctypes.c_void_p]
        for field in ("lpszAutoConfigUrl", "lpszProxy", "lpszProxyBypass"):
            ptr = ctypes.c_void_p.from_buffer(cfg, getattr(WINHTTP_CURRENT_USER_IE_PROXY_CONFIG, field).offset).value
            if ptr:
                kernel32.GlobalFree(ptr)
        return auto, proxy, pac
    except Exception:
        return False, "", ""


def set_system_proxy(host: str, port: int, override: str = LOCAL_PROXY_OVERRIDE) -> None:
    server = f"{host}:{port}"
    # 1) Official WinINet API atomically updates ProxyEnable, ProxyServer, ProxyOverride & DefaultConnectionSettings
    _apply_wininet_options(enable_proxy=True, server=server, override=override)
    state = get_system_proxy()
    if state.enabled and state.server.lower() == server.lower():
        return

    # 2) Fallback to direct registry write only if WinINet call did not apply
    with winreg.OpenKey(
        winreg.HKEY_CURRENT_USER, INET_SETTINGS_KEY, 0, winreg.KEY_SET_VALUE
    ) as key:
        winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 1)
        winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, server)
        winreg.SetValueEx(key, "ProxyOverride", 0, winreg.REG_SZ, override)
    _notify_wininet()


def disable_system_proxy() -> None:
    # 1) Official WinINet API clears DefaultConnectionSettings, SavedLegacySettings & ProxyEnable atomically
    _apply_wininet_options(enable_proxy=False)
    state = get_system_proxy()
    _, ie_proxy, ie_pac = get_winhttp_ie_proxy()
    if (not state.enabled) and (not ie_proxy) and (not ie_pac):
        return

    # 2) Fallback to direct registry clear only if WinINet call did not clear
    with winreg.OpenKey(
        winreg.HKEY_CURRENT_USER, INET_SETTINGS_KEY, 0, winreg.KEY_SET_VALUE
    ) as key:
        winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 0)
        winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, "")
        try:
            winreg.DeleteValue(key, "AutoConfigURL")
        except FileNotFoundError:
            pass
    _notify_wininet()


def _get_process_name(pid: int) -> str:
    kernel32 = ctypes.windll.kernel32
    kernel32.OpenProcess.restype = ctypes.c_void_p
    kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.QueryFullProcessImageNameW.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_wchar_p,
        ctypes.POINTER(ctypes.c_uint32),
    ]

    hproc = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid)
    if not hproc:
        return ""
    try:
        buf_size = ctypes.c_uint32(512)
        buf = ctypes.create_unicode_buffer(512)
        if kernel32.QueryFullProcessImageNameW(hproc, 0, buf, ctypes.byref(buf_size)):
            return os.path.basename(buf.value).lower()
        return ""
    finally:
        kernel32.CloseHandle(hproc)


def find_listening_ports_by_process(process_name: str = "residential_vpn.exe") -> List[Tuple[str, int, int]]:
    """Return list of (local_ip, local_port, pid) for TCP LISTEN sockets owned by process_name."""
    target = process_name.lower()
    iphlpapi = ctypes.windll.iphlpapi

    size = ctypes.c_uint32(0)
    res = iphlpapi.GetExtendedTcpTable(
        None, ctypes.byref(size), False, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0
    )
    if res != ERROR_INSUFFICIENT_BUFFER and size.value == 0:
        return []

    buf = ctypes.create_string_buffer(size.value)
    res = iphlpapi.GetExtendedTcpTable(
        buf, ctypes.byref(size), False, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0
    )
    if res != 0:
        return []

    num_entries = struct.unpack_from("<I", buf.raw, 0)[0]
    row_size = ctypes.sizeof(MIB_TCPROW_OWNER_PID)
    offset = 4
    pid_name_cache: dict[int, str] = {}
    matches: List[Tuple[str, int, int]] = []

    for i in range(num_entries):
        row = MIB_TCPROW_OWNER_PID.from_buffer(buf, offset + i * row_size)
        pid = row.dwOwningPid
        if pid not in pid_name_cache:
            pid_name_cache[pid] = _get_process_name(pid)
        if pid_name_cache[pid] == target:
            ip_str = socket.inet_ntoa(struct.pack("<I", row.dwLocalAddr))
            port = socket.ntohs(row.dwLocalPort & 0xFFFF)
            matches.append((ip_str, port, pid))

    return matches


def detect_residential_vpn_proxy() -> Optional[Tuple[str, int, int]]:
    """Detect active Residential VPN local HTTP proxy (host, port, pid), preferring 127.0.0.1."""
    ports = find_listening_ports_by_process("residential_vpn.exe")
    if not ports:
        return None
    # Prefer loopback listener
    for ip_str, port, pid in ports:
        if ip_str == "127.0.0.1" and port > 0:
            return ("127.0.0.1", port, pid)
    ip_str, port, pid = ports[0]
    host = "127.0.0.1" if ip_str in ("0.0.0.0", "127.0.0.1") else ip_str
    return (host, port, pid)


def launch_residential_vpn() -> bool:
    """Launch Residential VPN GUI if installed."""
    if DEFAULT_RVPN_EXE.exists():
        subprocess.Popen([str(DEFAULT_RVPN_EXE)], close_fds=True)
        return True
    return False


_PID_NAME_CACHE: dict[int, Tuple[str, float]] = {}
_LOOPBACK_IPV4_NETORDER = struct.unpack("<I", socket.inet_aton("127.0.0.1"))[0]
_TCP_TABLE_CACHE_TS: float = 0.0
_TCP_TABLE_CACHE_MAP: dict[Tuple[int, int], int] = {}


def _get_process_name_cached(pid: int) -> str:
    import time

    now = time.monotonic()
    hit = _PID_NAME_CACHE.get(pid)
    if hit and hit[1] > now:
        return hit[0]
    name = _get_process_name(pid)
    if name:
        if len(_PID_NAME_CACHE) > 512:
            _PID_NAME_CACHE.clear()
        _PID_NAME_CACHE[pid] = (name, now + 15.0)
    return name


def _refresh_loopback_tcp_map() -> dict[Tuple[int, int], int]:
    """Snapshot all localhost IPv4 TCP connections into {(src_port, dst_port): pid}."""
    mapping: dict[Tuple[int, int], int] = {}
    iphlpapi = ctypes.windll.iphlpapi
    size = ctypes.c_uint32(0)
    res = iphlpapi.GetExtendedTcpTable(
        None, ctypes.byref(size), False, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS, 0
    )
    if res != ERROR_INSUFFICIENT_BUFFER and size.value == 0:
        return mapping

    buf = ctypes.create_string_buffer(size.value)
    res = iphlpapi.GetExtendedTcpTable(
        buf, ctypes.byref(size), False, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS, 0
    )
    if res != 0:
        return mapping

    num_entries = struct.unpack_from("<I", buf.raw, 0)[0]
    row_size = ctypes.sizeof(MIB_TCPROW_OWNER_PID)
    for i in range(num_entries):
        row = MIB_TCPROW_OWNER_PID.from_buffer(buf, 4 + i * row_size)
        if row.dwLocalAddr == _LOOPBACK_IPV4_NETORDER and row.dwRemoteAddr == _LOOPBACK_IPV4_NETORDER:
            sp = socket.ntohs(row.dwLocalPort & 0xFFFF)
            dp = socket.ntohs(row.dwRemotePort & 0xFFFF)
            mapping[(sp, dp)] = int(row.dwOwningPid)
    return mapping


def lookup_local_client_process(src_port: int, dst_port: int) -> Tuple[int, str]:
    """Resolve owning (pid, exe_name) for 127.0.0.1:src_port -> 127.0.0.1:dst_port with 50ms snapshot cache."""
    global _TCP_TABLE_CACHE_TS, _TCP_TABLE_CACHE_MAP
    if src_port <= 0 or dst_port <= 0:
        return 0, ""

    import time

    now = time.monotonic()
    pid = _TCP_TABLE_CACHE_MAP.get((src_port, dst_port))
    if pid is None or (now - _TCP_TABLE_CACHE_TS) > 0.05:
        _TCP_TABLE_CACHE_MAP = _refresh_loopback_tcp_map()
        _TCP_TABLE_CACHE_TS = now
        pid = _TCP_TABLE_CACHE_MAP.get((src_port, dst_port))

    if pid:
        return pid, _get_process_name_cached(pid)
    return 0, ""


_SYSTEM_NOISE_EXES = {
    "system",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "fontdrvhost.exe",
    "dwm.exe",
    "conhost.exe",
    "dllhost.exe",
    "sihost.exe",
    "taskhostw.exe",
    "ctfmon.exe",
    "runtimebroker.exe",
    "searchindexer.exe",
    "searchapp.exe",
    "searchhost.exe",
    "startmenuexperiencehost.exe",
    "shellexperiencehost.exe",
    "audiodg.exe",
    "spoolsv.exe",
    "wmiprvse.exe",
    "explorer.exe",
    "jerry分流.exe",
    "residential_vpn.exe",
    "sdk-agent.exe",
}


def list_running_user_apps() -> List[str]:
    """Return sorted unique lowercase .exe names of currently running user applications."""
    TH32CS_SNAPPROCESS = 0x00000002

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", ctypes.c_uint32),
            ("cntUsage", ctypes.c_uint32),
            ("th32ProcessID", ctypes.c_uint32),
            ("th32DefaultHeapID", ctypes.c_void_p),
            ("th32ModuleID", ctypes.c_uint32),
            ("cntThreads", ctypes.c_uint32),
            ("th32ParentProcessID", ctypes.c_uint32),
            ("pcPriClassBase", ctypes.c_long),
            ("dwFlags", ctypes.c_uint32),
            ("szExeFile", ctypes.c_wchar * 260),
        ]

    kernel32 = ctypes.windll.kernel32
    kernel32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not snap or snap == ctypes.c_void_p(-1).value:
        return []
    found = set()
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        if kernel32.Process32FirstW(snap, ctypes.byref(entry)):
            while True:
                name = (entry.szExeFile or "").strip()
                low = name.lower()
                if low.endswith(".exe") and low not in _SYSTEM_NOISE_EXES:
                    found.add(name)
                if not kernel32.Process32NextW(snap, ctypes.byref(entry)):
                    break
    finally:
        kernel32.CloseHandle(snap)
    return sorted(found, key=lambda s: s.lower())
