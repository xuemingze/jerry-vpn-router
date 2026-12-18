"""Dependency app detector/launcher/installer & Windows autostart manager."""

from __future__ import annotations

import ctypes
import json
import os
import socket
import subprocess
import sys
import time
import urllib.parse
import urllib.request
import winreg
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Tuple

from core.paths import deps_search_dirs, is_frozen, stage_installer_for_launch
from core.win_sysproxy import (
    _get_process_name,
    detect_residential_vpn_proxy,
    find_listening_ports_by_process,
)

RUN_REG_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
AUTOSTART_VALUE_NAME = "JerryVpnRouter"

UNINSTALL_KEYS = [
    (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
    (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
    (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
]


@dataclass
class AppStatus:
    name: str
    installed: bool
    exe_path: Optional[Path]
    running: bool
    proxy_addr: Optional[str]
    installer_path: Optional[Path]
    installer_size_mb: float


def _is_process_running(exe_name: str) -> bool:
    """Fast check via Win32 CreateToolhelp32Snapshot."""
    target = exe_name.lower()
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
        return False
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        if not kernel32.Process32FirstW(snap, ctypes.byref(entry)):
            return False
        while True:
            if entry.szExeFile.lower() == target:
                return True
            if not kernel32.Process32NextW(snap, ctypes.byref(entry)):
                break
        return False
    finally:
        kernel32.CloseHandle(snap)


def _find_in_uninstall_registry(name_keyword: str, exe_filename: str) -> Optional[Path]:
    kw = name_keyword.lower()
    for hive, subkey in UNINSTALL_KEYS:
        try:
            with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as root:
                count = winreg.QueryInfoKey(root)[0]
                for i in range(count):
                    try:
                        child_name = winreg.EnumKey(root, i)
                        with winreg.OpenKey(root, child_name, 0, winreg.KEY_READ) as item:
                            display_name = ""
                            try:
                                display_name = str(winreg.QueryValueEx(item, "DisplayName")[0] or "")
                            except OSError:
                                pass
                            if kw not in display_name.lower() and kw not in child_name.lower():
                                continue
                            for field in ("InstallLocation", "DisplayIcon"):
                                try:
                                    raw = str(winreg.QueryValueEx(item, field)[0] or "").strip().strip('"')
                                    if "," in raw:
                                        raw = raw.split(",", 1)[0].strip().strip('"')
                                    p = Path(raw)
                                    if p.is_file() and p.name.lower() == exe_filename.lower():
                                        return p
                                    if p.is_dir() and (p / exe_filename).exists():
                                        return p / exe_filename
                                except OSError:
                                    pass
                    except OSError:
                        continue
        except OSError:
            continue
    return None


def _find_installer(deps_dir: Optional[Path], patterns: Tuple[str, ...]) -> Optional[Path]:
    search_dirs = []
    if deps_dir is not None:
        search_dirs.append(deps_dir)
    for d in deps_search_dirs():
        if d not in search_dirs:
            search_dirs.append(d)
    for directory in search_dirs:
        if not directory.exists():
            continue
        for pat in patterns:
            matches = sorted(directory.glob(pat), key=lambda p: p.stat().st_mtime, reverse=True)
            for m in matches:
                if m.is_file() and m.stat().st_size > 500_000:
                    return m
    return None


def detect_residential_vpn(deps_dir: Optional[Path] = None) -> AppStatus:
    local_app = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
    candidates = [
        local_app / "ResidentialVpn" / "Residential VPN.exe",
        local_app / "ResidentialVpn" / "current" / "residential_vpn.exe",
    ]
    exe_path = next((p for p in candidates if p.exists()), None)
    if exe_path is None:
        exe_path = _find_in_uninstall_registry("residential", "Residential VPN.exe")

    detected = detect_residential_vpn_proxy()
    proxy_addr = f"{detected[0]}:{detected[1]}" if detected else None
    running = bool(detected) or _is_process_running("residential_vpn.exe")

    installer = _find_installer(deps_dir, ("*Residential*Setup*.exe", "*residential*.exe"))
    inst_mb = round(installer.stat().st_size / (1024 * 1024), 1) if installer else 0.0

    return AppStatus(
        name="Residential VPN",
        installed=exe_path is not None,
        exe_path=exe_path,
        running=running,
        proxy_addr=proxy_addr,
        installer_path=installer,
        installer_size_mb=inst_mb,
    )


def detect_clash_verge(deps_dir: Optional[Path] = None) -> AppStatus:
    local_app = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
    prog_files = Path(os.environ.get("ProgramFiles") or r"C:\Program Files")
    candidates = [
        Path(r"D:\Clash Verge\clash-verge.exe"),
        prog_files / "Clash Verge" / "clash-verge.exe",
        local_app / "Programs" / "Clash Verge" / "clash-verge.exe",
        Path(r"C:\Clash Verge\clash-verge.exe"),
    ]
    exe_path = next((p for p in candidates if p.exists()), None)
    if exe_path is None:
        exe_path = _find_in_uninstall_registry("clash verge", "clash-verge.exe")

    running = _is_process_running("clash-verge.exe") or _is_process_running("verge-mihomo.exe")
    mihomo_ports = find_listening_ports_by_process("verge-mihomo.exe")
    proxy_addr = None
    for ip_s, port, _ in mihomo_ports:
        if port not in (53,) and port > 1024:
            proxy_addr = f"127.0.0.1:{port}"
            break

    installer = _find_installer(deps_dir, ("*Clash*Verge*setup*.exe", "*clash*.exe", "*clash*.msi"))
    inst_mb = round(installer.stat().st_size / (1024 * 1024), 1) if installer else 0.0

    return AppStatus(
        name="Clash Verge",
        installed=exe_path is not None,
        exe_path=exe_path,
        running=running,
        proxy_addr=proxy_addr,
        installer_path=installer,
        installer_size_mb=inst_mb,
    )


def launch_via_explorer(target_path: Path) -> Tuple[bool, str]:
    """Launch an .exe via Windows Desktop shell (explorer.exe).

    This behaves identically to double-clicking on Desktop:
    - Parent process is explorer.exe (avoids HIPS/Huorong child-process os error 5 blocks)
    - Uses clean Windows user environment (no inherited PyInstaller _MEIPASS/QT vars)
    """
    if not target_path.exists():
        return False, f"未找到文件：{target_path}"
    try:
        subprocess.Popen(["explorer.exe", str(target_path)], close_fds=True)
        return True, f"已通过系统桌面启动：{target_path.name}"
    except OSError as exc:
        try:
            os.startfile(str(target_path))
            return True, f"已启动：{target_path.name}"
        except OSError:
            return False, f"启动失败：{exc}"


def open_or_install_app(status: AppStatus) -> Tuple[bool, str]:
    """Open app if installed (via explorer.exe); otherwise launch its installer from deps/."""
    if status.installed and status.exe_path and status.exe_path.exists():
        ok, msg = launch_via_explorer(status.exe_path)
        return (True, f"已启动 {status.name}") if ok else (False, f"启动 {status.name} 失败：{msg}")

    if status.installer_path and status.installer_path.exists():
        try:
            launch_path = stage_installer_for_launch(status.installer_path)
            ok, msg = launch_via_explorer(launch_path)
            if ok:
                return True, f"未检测到 {status.name}，已启动安装包：{launch_path.name}"
            return False, msg
        except OSError as exc:
            return False, f"无法启动安装包：{exc}"

    return False, f"未检测到 {status.name}，且 deps/ 目录中未找到对应安装包。"


def detect_common_third_party_clients() -> List[Tuple[str, Path]]:
    """Auto-discover installed third-party VPN/proxy clients (PPVPN, Clash, FlClash, v2rayN, etc.)."""
    prog = Path(os.environ.get("ProgramFiles") or r"C:\Program Files")
    prog86 = Path(os.environ.get("ProgramFiles(x86)") or r"C:\Program Files (x86)")
    local_app = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))

    candidates = [
        ("PPVPN", prog / "PPVPN" / "ppvpn.exe"),
        ("PPVPN", prog86 / "PPVPN" / "ppvpn.exe"),
        ("PPVPN", local_app / "Programs" / "PPVPN" / "ppvpn.exe"),
        ("Clash Verge", Path(r"D:\Clash Verge\clash-verge.exe")),
        ("Clash Verge", prog / "Clash Verge" / "clash-verge.exe"),
        ("Clash Verge", local_app / "Programs" / "Clash Verge" / "clash-verge.exe"),
        ("FlClash", prog / "FlClash" / "FlClash.exe"),
        ("FlClash", local_app / "Programs" / "FlClash" / "FlClash.exe"),
        ("v2rayN", Path(r"D:\v2rayN\v2rayN.exe")),
    ]
    found: List[Tuple[str, Path]] = []
    seen = set()
    for label, p in candidates:
        if p.exists():
            key = str(p).lower()
            if key not in seen:
                seen.add(key)
                found.append((label, p))
    return found


def _probe_port_noauth(port: int, timeout: float = 0.35) -> Tuple[bool, bool, bool]:
    """Test a localhost port. Returns (reachable, http_noauth_ok, socks5_noauth_ok)."""
    reachable = False
    http_ok = False
    socks5_ok = False

    # 1) SOCKS5 no-auth greeting check
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
            reachable = True
            sock.settimeout(timeout)
            sock.sendall(b"\x05\x01\x00")
            resp = sock.recv(2)
            if len(resp) >= 2 and resp[0] == 5 and resp[1] == 0:
                socks5_ok = True
    except OSError:
        if not reachable:
            return False, False, False

    # 2) HTTP CONNECT no-auth check (non-407)
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
            sock.settimeout(0.8)
            sock.sendall(b"CONNECT 223.5.5.5:443 HTTP/1.1\r\nHost: 223.5.5.5:443\r\n\r\n")
            head = sock.recv(256).decode("latin-1", errors="ignore").split("\r\n", 1)[0]
            if "200" in head and "407" not in head:
                http_ok = True
    except OSError:
        pass

    return reachable, http_ok, socks5_ok


def detect_noauth_proxy_for_exe(exe_path: Path, exclude_ports: Tuple[int, ...] = (17890,)) -> Optional[str]:
    """Find a working no-auth local HTTP/SOCKS5 proxy port owned by exe_path (or related core process)."""
    exe_name = exe_path.name.lower()
    # Map GUI executables to their companion proxy core processes if applicable
    proc_names = [exe_name]
    if "clash-verge" in exe_name:
        proc_names.extend(["verge-mihomo.exe", "verge-mihomo-alpha.exe"])
    elif "v2rayn" in exe_name:
        proc_names.extend(["xray.exe", "sing-box.exe", "mihomo.exe"])
    elif "flclash" in exe_name:
        proc_names.extend(["FlClashCore.exe", "mihomo.exe"])

    candidate_ports: List[int] = []
    for pname in proc_names:
        for _, port, _ in find_listening_ports_by_process(pname):
            if port > 1024 and port not in exclude_ports and port not in candidate_ports:
                candidate_ports.append(port)

    # Prefer no-auth HTTP first, then no-auth SOCKS5
    for port in candidate_ports:
        _, http_ok, socks5_ok = _probe_port_noauth(port)
        if http_ok:
            return f"http://127.0.0.1:{port}"
        if socks5_ok:
            return f"socks5://127.0.0.1:{port}"
    return None


def get_pythonw_exe() -> Path:
    exe = Path(sys.executable)
    pythonw = exe.with_name("pythonw.exe")
    return pythonw if pythonw.exists() else exe


def is_autostart_enabled() -> bool:
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_REG_KEY, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, AUTOSTART_VALUE_NAME)
            return bool(str(val).strip())
    except OSError:
        return False


def set_autostart(enabled: bool, app_script: Optional[Path] = None) -> Tuple[bool, str]:
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_REG_KEY, 0, winreg.KEY_SET_VALUE) as key:
            if enabled:
                if is_frozen():
                    cmd = f'"{Path(sys.executable).resolve()}" --minimized'
                else:
                    pythonw = get_pythonw_exe()
                    script = app_script or (Path(__file__).resolve().parent.parent / "app.py")
                    cmd = f'"{pythonw}" "{script}" --minimized'
                winreg.SetValueEx(key, AUTOSTART_VALUE_NAME, 0, winreg.REG_SZ, cmd)
                return True, "已启用开机自启（静默后台启动至系统托盘）"
            else:
                try:
                    winreg.DeleteValue(key, AUTOSTART_VALUE_NAME)
                except FileNotFoundError:
                    pass
                return True, "已关闭开机自启"
    except OSError as exc:
        return False, f"修改开机自启失败：{exc}"


def probe_site_via_proxy(url: str, proxy_addr: str, timeout: float = 8.0) -> Tuple[bool, int, int]:
    """Measure HTTP response latency (ms) and status code through the local split proxy."""
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": f"http://{proxy_addr}", "https": f"http://{proxy_addr}"})
    )
    req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "Mozilla/5.0"})
    t0 = time.perf_counter()
    try:
        with opener.open(req, timeout=timeout) as resp:
            ms = int((time.perf_counter() - t0) * 1000)
            return True, ms, resp.status
    except urllib.error.HTTPError as e:
        ms = int((time.perf_counter() - t0) * 1000)
        # 403/405 on HEAD still proves connectivity
        if e.code < 500:
            return True, ms, e.code
        return False, ms, e.code
    except Exception:
        # Retry GET once if HEAD rejected
        try:
            req_get = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            t1 = time.perf_counter()
            with opener.open(req_get, timeout=timeout) as resp:
                ms = int((time.perf_counter() - t1) * 1000)
                return True, ms, resp.status
        except Exception:
            return False, -1, 0


def fetch_ip_info(proxy_addr: Optional[str], timeout: float = 8.0) -> dict:
    """Fetch exit IP geo/ISP info through Residential VPN proxy (or direct if None)."""
    handler = (
        urllib.request.ProxyHandler({"http": f"http://{proxy_addr}", "https": f"http://{proxy_addr}"})
        if proxy_addr
        else urllib.request.ProxyHandler({})
    )
    opener = urllib.request.build_opener(handler)
    endpoints = [
        "http://ip-api.com/json/?lang=zh-CN",
        "https://ipinfo.io/json",
    ]
    for url in endpoints:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            with opener.open(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="ignore"))
            if "query" in data:
                return {
                    "ip": data.get("query", "-"),
                    "country": data.get("country", "-"),
                    "countryCode": data.get("countryCode", ""),
                    "city": data.get("city", "-"),
                    "isp": data.get("isp", "-"),
                    "org": data.get("org", "-"),
                    "asn": data.get("as", "-"),
                }
            if "ip" in data:
                return {
                    "ip": data.get("ip", "-"),
                    "country": data.get("country", "-"),
                    "countryCode": data.get("country", ""),
                    "city": data.get("city", "-"),
                    "isp": data.get("org", "-"),
                    "org": data.get("org", "-"),
                    "asn": data.get("org", "-").split(" ", 1)[0],
                }
        except Exception:
            continue
    return {}


COMMON_LOCAL_PROXY_PORTS = (7890, 7897, 7891, 7898, 10808, 10809, 1080, 20171, 20172, 33210, 4780)


def parse_local_proxy_url(raw: str) -> Optional[Tuple[str, str, int, str, str]]:
    """Parse user-entered local proxy string into (scheme, host, port, username, password).

    Accepts:
      - 'http://127.0.0.1:7890'
      - 'http://user:pass@127.0.0.1:7890'
      - 'socks5://127.0.0.1:7890'
      - 'socks5://user:pass@127.0.0.1:7890'
      - '127.0.0.1:7890'
    Returns None if invalid.
    """
    s = (raw or "").strip()
    if not s:
        return None
    if "://" not in s:
        s = "http://" + s
    parsed = urllib.parse.urlsplit(s)
    scheme = (parsed.scheme or "http").lower()
    if scheme in ("socks", "socks5h"):
        scheme = "socks5"
    if scheme not in ("http", "https", "socks5"):
        return None
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port
    if not port or not (1 <= port <= 65535):
        return None
    user = urllib.parse.unquote(parsed.username or "")
    pwd = urllib.parse.unquote(parsed.password or "")
    return scheme, host, port, user, pwd


def format_local_proxy_url(scheme: str, host: str, port: int, user: str = "", pwd: str = "") -> str:
    if user or pwd:
        u = urllib.parse.quote(user, safe="")
        p = urllib.parse.quote(pwd, safe="")
        return f"{scheme}://{u}:{p}@{host}:{port}"
    return f"{scheme}://{host}:{port}"


def probe_local_proxy_endpoint(raw_url: str, timeout: float = 2.0) -> Tuple[bool, str]:
    """Verify whether a local HTTP or SOCKS5 proxy endpoint is reachable and auth succeeds."""
    parsed = parse_local_proxy_url(raw_url)
    if not parsed:
        return False, "地址格式无效（示例：http://127.0.0.1:7890 或 socks5://127.0.0.1:7890）"
    scheme, host, port, user, pwd = parsed
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            if scheme == "socks5":
                if user or pwd:
                    sock.sendall(b"\x05\x02\x00\x02")
                else:
                    sock.sendall(b"\x05\x01\x00")
                resp = sock.recv(2)
                if len(resp) < 2 or resp[0] != 5:
                    return False, f"端口 {port} 已开放，但不是 SOCKS5 协议"
                if resp[1] == 0xFF:
                    return False, f"SOCKS5 代理 ({host}:{port}) 需要认证，请填写 socks5://用户:密码@{host}:{port}"
                if resp[1] == 0x02:
                    ub, pb = user.encode("utf-8"), pwd.encode("utf-8")
                    sock.sendall(b"\x01" + bytes([len(ub)]) + ub + bytes([len(pb)]) + pb)
                    auth_resp = sock.recv(2)
                    if len(auth_resp) < 2 or auth_resp[1] != 0:
                        return False, f"SOCKS5 代理 ({host}:{port}) 账号或密码错误"
                return True, f"SOCKS5 代理在线且握手通过 ({host}:{port})"
            # HTTP proxy quick probe
            import base64
            auth_hdr = ""
            if user or pwd:
                tok = base64.b64encode(f"{user}:{pwd}".encode("utf-8")).decode("ascii")
                auth_hdr = f"Proxy-Authorization: Basic {tok}\r\n"
            sock.sendall(f"CONNECT 223.5.5.5:443 HTTP/1.1\r\nHost: 223.5.5.5:443\r\n{auth_hdr}\r\n".encode("latin-1"))
            head = sock.recv(256).decode("latin-1", errors="ignore").split("\r\n", 1)[0]
            if "407" in head:
                return False, f"HTTP 代理 ({host}:{port}) 需要认证，请填写 http://用户:密码@{host}:{port}"
            if "200" in head:
                return True, f"HTTP 代理在线且连通正常 ({host}:{port})"
            return True, f"HTTP 代理端口已开放 ({host}:{port} · {head or 'OK'})"
    except OSError as exc:
        return False, f"无法连接 {host}:{port}（{exc.strerror or exc}）"


def scan_local_proxies(exclude_ports: Tuple[int, ...] = (17890,)) -> List[Tuple[str, str]]:
    """Scan common local proxy ports, ranking verified NO-AUTH ports first with owning process info."""
    # Map listening localhost ports -> process name via Win32 TCP table
    port_owner: dict[int, str] = {}
    try:
        from core.win_sysproxy import AF_INET, ERROR_INSUFFICIENT_BUFFER, MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER
        import struct
        iphlpapi = ctypes.windll.iphlpapi
        size = ctypes.c_uint32(0)
        iphlpapi.GetExtendedTcpTable(None, ctypes.byref(size), False, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0)
        if size.value > 0:
            buf = ctypes.create_string_buffer(size.value)
            if iphlpapi.GetExtendedTcpTable(buf, ctypes.byref(size), False, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0) == 0:
                n = struct.unpack_from("<I", buf.raw, 0)[0]
                rsz = ctypes.sizeof(MIB_TCPROW_OWNER_PID)
                pid_cache: dict[int, str] = {}
                for i in range(n):
                    row = MIB_TCPROW_OWNER_PID.from_buffer(buf, 4 + i * rsz)
                    p = socket.ntohs(row.dwLocalPort & 0xFFFF)
                    if p in COMMON_LOCAL_PROXY_PORTS:
                        pid = row.dwOwningPid
                        if pid not in pid_cache:
                            pid_cache[pid] = _get_process_name(pid)
                        if pid_cache[pid]:
                            port_owner[p] = pid_cache[pid]
    except Exception:
        pass

    noauth_items: List[Tuple[str, str]] = []
    auth_items: List[Tuple[str, str]] = []

    for port in COMMON_LOCAL_PROXY_PORTS:
        if port in exclude_ports:
            continue
        reachable, http_ok, socks5_ok = _probe_port_noauth(port)
        if not reachable:
            continue
        owner_tag = f"{port_owner[port]} · " if port in port_owner else ""
        if http_ok and socks5_ok:
            noauth_items.append((f"http://127.0.0.1:{port}", f"{owner_tag}免密可用 HTTP/SOCKS5 · {port}"))
            noauth_items.append((f"socks5://127.0.0.1:{port}", f"{owner_tag}免密可用 SOCKS5 · {port}"))
        elif http_ok:
            noauth_items.append((f"http://127.0.0.1:{port}", f"{owner_tag}免密可用 HTTP · {port}"))
        elif socks5_ok:
            noauth_items.append((f"socks5://127.0.0.1:{port}", f"{owner_tag}免密可用 SOCKS5 · {port}"))
        else:
            auth_items.append((f"http://127.0.0.1:{port}", f"{owner_tag}需认证/受限 · {port}"))

    return noauth_items + auth_items
