"""Automated unit and live end-to-end verification tests for Residential VPN Smart Router."""

from __future__ import annotations

import asyncio
import sys
import time
import unittest
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core.apps_manager import parse_local_proxy_url, scan_local_proxies
from core.dns_resolver import RealIPResolver
from core.geoip import GeoIPMatcher, is_fake_ip, is_private_ip
from core.proxy_server import SplitProxyEngine
from core.rules import DomainMatcher, RouterConfig, normalize_rule
from core.win_sysproxy import detect_residential_vpn_proxy


class TestGeoIPAndRules(unittest.TestCase):
    def test_geoip_load_and_match(self) -> None:
        matcher = GeoIPMatcher()
        t0 = time.perf_counter()
        raw, merged = matcher.load_file(ROOT / "data" / "geoip_cn.txt")
        elapsed_ms = (time.perf_counter() - t0) * 1000
        self.assertGreaterEqual(raw, 7000)
        self.assertGreater(merged, 0)
        self.assertLessEqual(merged, raw)
        print(f"GeoIP loaded {raw} CIDRs -> {merged} merged intervals in {elapsed_ms:.1f} ms")

        # Known China IPs
        self.assertTrue(matcher.contains("124.237.177.164"))  # Baidu
        self.assertTrue(matcher.contains("223.5.5.5"))        # AliDNS
        self.assertTrue(matcher.contains("114.114.114.114"))  # 114DNS
        self.assertTrue(matcher.contains("1.0.1.1"))          # First CIDR

        # Known Foreign IPs
        self.assertFalse(matcher.contains("57.144.216.141"))  # muse.ai
        self.assertFalse(matcher.contains("8.8.8.8"))         # Google DNS
        self.assertFalse(matcher.contains("1.1.1.1"))         # Cloudflare

        # Fake-IP & Private IP helpers
        self.assertTrue(is_fake_ip("198.18.3.223"))
        self.assertTrue(is_fake_ip("198.19.255.1"))
        self.assertFalse(is_fake_ip("198.20.0.1"))
        self.assertTrue(is_private_ip("127.0.0.1"))
        self.assertTrue(is_private_ip("192.168.40.1"))
        self.assertFalse(is_private_ip("223.5.5.5"))

    def test_domain_matcher(self) -> None:
        self.assertEqual(normalize_rule("https://*.Muse.AI/watch"), "muse.ai")
        dm = DomainMatcher(["muse.ai", "*.musecdn.net"])
        self.assertTrue(dm.matches("muse.ai"))
        self.assertTrue(dm.matches("app.muse.ai"))
        self.assertTrue(dm.matches("a.b.muse.ai"))
        self.assertTrue(dm.matches("cdn1.musecdn.net"))
        self.assertFalse(dm.matches("notmuse.ai"))
        self.assertFalse(dm.matches("baidu.com"))

    def test_local_proxy_url_parser_and_loop_guard(self) -> None:
        self.assertEqual(parse_local_proxy_url("http://127.0.0.1:7890"), ("http", "127.0.0.1", 7890, "", ""))
        self.assertEqual(parse_local_proxy_url("socks5://127.0.0.1:7890"), ("socks5", "127.0.0.1", 7890, "", ""))
        self.assertEqual(parse_local_proxy_url("http://u1:p2@127.0.0.1:7890"), ("http", "127.0.0.1", 7890, "u1", "p2"))
        self.assertEqual(parse_local_proxy_url("socks5://u1:p2@127.0.0.1:7890"), ("socks5", "127.0.0.1", 7890, "u1", "p2"))
        self.assertEqual(parse_local_proxy_url("127.0.0.1:10808"), ("http", "127.0.0.1", 10808, "", ""))
        self.assertIsNone(parse_local_proxy_url("not-a-proxy"))

        cfg = RouterConfig(listen_port=17899, auto_sysproxy=False, guard_sysproxy=False)
        eng = SplitProxyEngine(cfg, ROOT / "data" / "geoip_cn.txt", manage_sysproxy=False)
        ok_self, _ = eng.set_local_proxy(True, "http://127.0.0.1:17899")
        self.assertFalse(ok_self, "Looping to own listen_port must be rejected")
        ok_valid, info = eng.set_local_proxy(True, "socks5://127.0.0.1:7890")
        self.assertTrue(ok_valid)
        self.assertEqual(info, "socks5://127.0.0.1:7890")
        act, _ = asyncio.run(eng.decide_route("github.com"))
        self.assertEqual(act, "LOCAL_PROXY")
        act_wl, _ = asyncio.run(eng.decide_route("muse.ai"))
        self.assertEqual(act_wl, "VPN")

    def test_per_app_routing_four_policies(self) -> None:
        cfg = RouterConfig(
            mode="whitelist",
            listen_port=17895,
            auto_sysproxy=False,
            guard_sysproxy=False,
            local_proxy_enabled=False,  # Global synergy OFF — per-app LOCAL_PROXY must still work!
            local_proxy_url="http://127.0.0.1:7891",
        )
        eng = SplitProxyEngine(cfg, ROOT / "data" / "geoip_cn.txt", manage_sysproxy=False)
        eng.set_app_rule("msedge.exe", "VPN")
        eng.set_app_rule("chrome.exe", "LOCAL_PROXY")
        eng.set_app_rule("wechat.exe", "DIRECT")
        eng.set_app_rule("cursor.exe", "GEOIP")

        # Edge -> VPN even for baidu.com
        self.assertEqual(asyncio.run(eng.decide_route("baidu.com", "msedge.exe"))[0], "VPN")
        # Chrome -> LOCAL_PROXY even though global local_proxy_enabled=False
        self.assertEqual(asyncio.run(eng.decide_route("github.com", "chrome.exe"))[0], "LOCAL_PROXY")
        # WeChat -> DIRECT even for muse.ai
        self.assertEqual(asyncio.run(eng.decide_route("muse.ai", "wechat.exe"))[0], "DIRECT")
        # Cursor -> GEOIP (CN IP -> DIRECT, overseas IP -> VPN)
        self.assertEqual(asyncio.run(eng.decide_route("223.5.5.5", "cursor.exe"))[0], "DIRECT")
        self.assertEqual(asyncio.run(eng.decide_route("8.8.8.8", "cursor.exe"))[0], "VPN")
        # Unlisted app follows global whitelist mode
        self.assertEqual(asyncio.run(eng.decide_route("github.com", "other.exe"))[0], "DIRECT")
        self.assertEqual(asyncio.run(eng.decide_route("muse.ai", "other.exe"))[0], "VPN")


class TestLiveIntegration(unittest.TestCase):
    def test_detect_live_residential_vpn_port(self) -> None:
        t0 = time.perf_counter()
        detected = detect_residential_vpn_proxy()
        elapsed_ms = (time.perf_counter() - t0) * 1000
        print(f"Native port detection: {detected} in {elapsed_ms:.2f} ms")
        if detected is None:
            self.skipTest("Residential VPN is not currently connected")
        host, port, pid = detected
        self.assertEqual(host, "127.0.0.1")
        self.assertGreater(port, 1024)
        self.assertGreater(pid, 0)

    def test_fake_ip_safe_doh_resolver(self) -> None:
        resolver = RealIPResolver()
        baidu_ips = asyncio.run(resolver.resolve_ipv4("baidu.com"))
        muse_ips = asyncio.run(resolver.resolve_ipv4("muse.ai"))
        print(f"Real IP resolve: baidu.com={baidu_ips}, muse.ai={muse_ips}")
        self.assertTrue(len(baidu_ips) > 0)
        self.assertTrue(len(muse_ips) > 0)
        self.assertFalse(any(is_fake_ip(ip) for ip in baidu_ips))
        self.assertFalse(any(is_fake_ip(ip) for ip in muse_ips))

        geo = GeoIPMatcher()
        geo.load_file(ROOT / "data" / "geoip_cn.txt")
        self.assertTrue(any(geo.contains(ip) for ip in baidu_ips), "baidu.com should resolve to CN IP")
        self.assertFalse(any(geo.contains(ip) for ip in muse_ips), "muse.ai should resolve to non-CN IP")

    def test_end_to_end_split_proxy_both_modes(self) -> None:
        if detect_residential_vpn_proxy() is None:
            self.skipTest("Residential VPN is not currently connected")
        cfg = RouterConfig(
            mode="whitelist",
            listen_host="127.0.0.1",
            listen_port=17899,  # isolated test port
            auto_sysproxy=False,
            guard_sysproxy=False,
        )
        engine = SplitProxyEngine(cfg, ROOT / "data" / "geoip_cn.txt", manage_sysproxy=False)
        engine.start()
        try:
            proxy_opener = urllib.request.build_opener(
                urllib.request.ProxyHandler(
                    {"http": "http://127.0.0.1:17899", "https": "http://127.0.0.1:17899"}
                )
            )

            # 1) Whitelist mode: muse.ai -> VPN, baidu.com -> DIRECT
            req_muse = urllib.request.Request("https://muse.ai/", headers={"User-Agent": "Mozilla/5.0"})
            with proxy_opener.open(req_muse, timeout=12) as resp:
                self.assertEqual(resp.status, 200)

            req_baidu = urllib.request.Request("https://www.baidu.com/", headers={"User-Agent": "Mozilla/5.0"})
            with proxy_opener.open(req_baidu, timeout=12) as resp:
                self.assertEqual(resp.status, 200)

            st1 = engine.get_stats()
            print(f"After whitelist tests: vpn={st1.vpn_requests}, direct={st1.direct_requests}, err={st1.error_requests}")
            self.assertEqual(st1.vpn_requests, 1)
            self.assertEqual(st1.direct_requests, 1)
            self.assertEqual(st1.error_requests, 0)

            # 2) Hot-switch to GeoIP mode without restart!
            engine.set_mode("geoip")

            # baidu.com -> DIRECT via GeoIP CN, example.com -> VPN via GeoIP non-CN
            with proxy_opener.open(req_baidu, timeout=12) as resp:
                self.assertEqual(resp.status, 200)

            req_example = urllib.request.Request("http://example.com/", headers={"User-Agent": "Mozilla/5.0"})
            with proxy_opener.open(req_example, timeout=12) as resp:
                self.assertEqual(resp.status, 200)

            st2 = engine.get_stats()
            print(f"After geoip hot-switch tests: vpn={st2.vpn_requests}, direct={st2.direct_requests}, err={st2.error_requests}")
            self.assertEqual(st2.vpn_requests, 2)
            self.assertEqual(st2.direct_requests, 2)
            self.assertEqual(st2.error_requests, 0)
        finally:
            engine.stop()

    def test_local_proxy_synergy_http_and_socks5(self) -> None:
        """Test HTTP Basic Auth + SOCKS5 RFC 1929 Auth + offline DIRECT fallback end-to-end."""
        import base64, socket, threading

        expected_auth = base64.b64encode(b"jerry:cheese").decode("ascii")
        hits = {"http_auth": 0, "socks5_auth": 0}

        # Tiny mock upstream server handling both HTTP Basic Auth and SOCKS5 RFC 1929 Auth
        srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv_sock.bind(("127.0.0.1", 0))
        mock_port = srv_sock.getsockname()[1]
        srv_sock.listen(16)
        stop_flag = threading.Event()

        def handle_conn(conn: socket.socket) -> None:
            try:
                conn.settimeout(4.0)
                first = conn.recv(1)
                if not first:
                    return
                if first == b"\x05":
                    # SOCKS5 with RFC 1929 user/pass auth
                    nmethods = conn.recv(1)[0]
                    methods = conn.recv(nmethods)
                    if 2 not in methods:
                        conn.sendall(b"\x05\xff")
                        return
                    conn.sendall(b"\x05\x02")
                    ver = conn.recv(1)
                    ulen = conn.recv(1)[0]
                    uname = conn.recv(ulen).decode()
                    plen = conn.recv(1)[0]
                    pwd = conn.recv(plen).decode()
                    if uname != "jerry" or pwd != "cheese":
                        conn.sendall(b"\x01\x01")
                        return
                    conn.sendall(b"\x01\x00")
                    hdr = conn.recv(4)
                    atyp = hdr[3]
                    if atyp == 3:
                        dlen = conn.recv(1)[0]
                        _ = conn.recv(dlen + 2)
                    elif atyp == 1:
                        _ = conn.recv(6)
                    conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50")
                    _ = conn.recv(4096)
                    hits["socks5_auth"] += 1
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nSOCKS5-OK")
                else:
                    rest = first + conn.recv(4096)
                    text = rest.decode("latin-1", errors="ignore")
                    if f"Proxy-Authorization: Basic {expected_auth}" not in text:
                        conn.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\nConnection: close\r\n\r\n")
                        return
                    hits["http_auth"] += 1
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nHTTP-OK")
            except Exception:
                pass
            finally:
                conn.close()

        def accept_loop() -> None:
            srv_sock.settimeout(0.3)
            while not stop_flag.is_set():
                try:
                    c, _ = srv_sock.accept()
                    threading.Thread(target=handle_conn, args=(c,), daemon=True).start()
                except OSError:
                    continue

        t_srv = threading.Thread(target=accept_loop, daemon=True)
        t_srv.start()

        cfg = RouterConfig(
            mode="whitelist",
            listen_host="127.0.0.1",
            listen_port=17898,
            auto_sysproxy=False,
            guard_sysproxy=False,
        )
        engine = SplitProxyEngine(cfg, ROOT / "data" / "geoip_cn.txt", manage_sysproxy=False)
        engine.start()
        try:
            proxy_opener = urllib.request.build_opener(
                urllib.request.ProxyHandler(
                    {"http": "http://127.0.0.1:17898", "https": "http://127.0.0.1:17898"}
                )
            )

            # 1) HTTP Basic Auth synergy
            ok, _ = engine.set_local_proxy(True, f"http://jerry:cheese@127.0.0.1:{mock_port}")
            self.assertTrue(ok)
            with proxy_opener.open("http://example.org/hello", timeout=5) as resp:
                self.assertEqual(resp.read(), b"HTTP-OK")
            self.assertEqual(hits["http_auth"], 1)

            # 2) SOCKS5 RFC 1929 Auth synergy
            ok, _ = engine.set_local_proxy(True, f"socks5://jerry:cheese@127.0.0.1:{mock_port}")
            self.assertTrue(ok)
            with proxy_opener.open("http://example.org/hello", timeout=5) as resp:
                self.assertEqual(resp.read(), b"SOCKS5-OK")
            self.assertEqual(hits["socks5_auth"], 1)

            # 3) Offline local proxy -> graceful DIRECT fallback
            engine.set_local_proxy(True, "http://127.0.0.1:19999")
            req_baidu = urllib.request.Request("https://www.baidu.com/", headers={"User-Agent": "Mozilla/5.0"})
            with proxy_opener.open(req_baidu, timeout=10) as resp:
                self.assertEqual(resp.status, 200)
            self.assertGreaterEqual(engine.get_stats().direct_requests, 1)
            print(f"Synergy E2E OK! hits={hits}, fallback direct={engine.get_stats().direct_requests}")
        finally:
            engine.stop()
            stop_flag.set()
            srv_sock.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
