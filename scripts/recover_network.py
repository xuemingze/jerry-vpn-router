"""Standalone recovery CLI invoked by 恢复系统代理.bat (UTF-8 safe, zero cmd.exe escaping issues)."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.network_cleanup import run_full_shutdown_cleanup
from core.win_sysproxy import get_system_proxy, get_winhttp_ie_proxy


def main() -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    print("=" * 56)
    print("  Jerry 分流 - 深度网络代理清理与连通性恢复工具")
    print("=" * 56)
    report = run_full_shutdown_cleanup(
        stop_router_fn=None,
        stop_vpn=True,
        on_progress=lambda pct, _step, msg: print(f"[{pct:3d}%] {msg}", flush=True),
    )

    reg = get_system_proxy()
    auto, ie_proxy, ie_pac = get_winhttp_ie_proxy()
    print("\n--- 当前系统代理核验 ---")
    print(f"  注册表 ProxyEnable : {int(reg.enabled)}  |  ProxyServer : {reg.server or '(空)'}")
    print(f"  浏览器 WinHTTP 缓存: proxy={ie_proxy or '(空/直连)'}  pac={ie_pac or '(无)'}  auto={auto}")

    print("\n--- 连通性实测结果 ---")
    for p in report.probes:
        status = "通过" if p.ok else "失败"
        ms_str = f"{p.latency_ms} ms" if p.ok else "-"
        print(f"  [{status}] {p.name:<18s} {ms_str:>8s}  ({p.detail})")

    print(f"\n结论：{report.summary}")
    return 0 if report.ok else 1


if __name__ == "__main__":
    sys.exit(main())
