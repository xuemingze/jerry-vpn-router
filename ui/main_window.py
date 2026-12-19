"""Clash-Verge-styled PySide6 main window with Bento dashboard, live sparkline, and system tray."""

from __future__ import annotations

import asyncio
import os
import platform
import queue
import threading
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from PySide6.QtCore import Qt, QSize, QTimer, Signal, QObject
from PySide6.QtGui import QAction, QColor, QFont, QIcon, QPixmap
from PySide6.QtNetwork import QLocalServer
from PySide6.QtWidgets import (
    QApplication,
    QComboBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QStackedWidget,
    QSystemTrayIcon,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.apps_manager import (
    AppStatus,
    detect_clash_verge,
    detect_common_third_party_clients,
    detect_noauth_proxy_for_exe,
    detect_residential_vpn,
    fetch_ip_info,
    is_autostart_enabled,
    launch_via_explorer,
    open_or_install_app,
    probe_local_proxy_endpoint,
    probe_site_via_proxy,
    scan_local_proxies,
    set_autostart,
)
from core.geoip import download_geoip_cn
from core.paths import (
    assets_dir as get_assets_dir,
    bundled_geoip_path,
    is_frozen,
    persistent_deps_dir,
    stage_installer_for_launch,
    user_data_dir,
)
from core.proxy_server import RouteEvent, SplitProxyEngine
from core.rules import RouterConfig, normalize_app_name, normalize_rule
from core.win_sysproxy import list_running_user_apps
from ui.cleanup_dialog import CleanupProgressDialog
from ui.widgets import (
    Card,
    SiteTestTile,
    ToggleSwitch,
    TrafficSparkline,
    make_icon_badge,
    make_pill_badge,
)

APP_VERSION = "v1.0.8"
IPC_SERVER_NAME = "JerryVpnSmartRouterIPC"
MAX_LOG_ROWS = 400


def _fmt_speed(bps: float) -> Tuple[str, str]:
    if bps >= 1024 * 1024:
        return f"{bps / (1024 * 1024):.2f}", "MB/s"
    return f"{bps / 1024:.2f}", "KB/s"


def _fmt_bytes(total: int) -> Tuple[str, str]:
    if total >= 1024 * 1024 * 1024:
        return f"{total / (1024 ** 3):.2f}", "GB"
    if total >= 1024 * 1024:
        return f"{total / (1024 ** 2):.1f}", "MB"
    return f"{total / 1024:.1f}", "KB"


def _fmt_uptime(seconds: int) -> str:
    h = seconds // 3600
    m = (seconds % 3600) // 60
    s = seconds % 60
    return f"{h:02d}:{m:02d}:{s:02d}"


class _AsyncSignals(QObject):
    site_probed = Signal(str, bool, int, str)
    ip_fetched = Signal(dict)
    geoip_done = Signal(bool, str)
    apps_detected = Signal(object, object)
    local_proxy_probed = Signal(bool, str)
    local_proxies_scanned = Signal(list)
    client_port_synced = Signal(str, str)  # (url_or_empty, exe_name)


GLOBAL_QSS = """
QMainWindow, QWidget#MainRoot {
    background-color: #F5F6F8;
    color: #1F2937;
    font-family: "Microsoft YaHei UI", "Segoe UI", sans-serif;
    font-size: 13px;
}
QFrame#Sidebar {
    background-color: #FFFFFF;
    border-right: 1px solid #ECEEF2;
}
QPushButton.NavBtn {
    text-align: left;
    padding: 10px 14px;
    border: none;
    border-radius: 10px;
    color: #4B5563;
    background-color: transparent;
    font-size: 13.5px;
    font-weight: 500;
}
QPushButton.NavBtn:hover {
    background-color: #F3F4F6;
    color: #111827;
}
QPushButton.NavBtn[active="true"] {
    background-color: #DBEAFE;
    color: #1677FF;
    font-weight: 700;
}
QPushButton.PrimaryBtn {
    background-color: #1677FF;
    color: #FFFFFF;
    border: none;
    border-radius: 8px;
    padding: 7px 14px;
    font-weight: 600;
    font-size: 12.5px;
}
QPushButton.PrimaryBtn:hover { background-color: #4096FF; }
QPushButton.PrimaryBtn:pressed { background-color: #0958D9; }
QPushButton.PrimaryBtn:disabled { background-color: #93C5FD; }

QPushButton.OutlineBtn {
    background-color: #FFFFFF;
    color: #1677FF;
    border: 1px solid #93C5FD;
    border-radius: 8px;
    padding: 5px 12px;
    font-weight: 600;
    font-size: 12px;
}
QPushButton.OutlineBtn:hover { background-color: #EFF6FF; }

QPushButton.SoftBtn {
    background-color: #F3F4F6;
    color: #374151;
    border: 1px solid #E5E7EB;
    border-radius: 8px;
    padding: 6px 12px;
    font-weight: 500;
    font-size: 12px;
}
QPushButton.SoftBtn:hover { background-color: #E5E7EB; }

QPushButton.SegBtn {
    background-color: #F3F4F6;
    color: #374151;
    border: none;
    border-radius: 8px;
    padding: 9px 14px;
    font-weight: 600;
    font-size: 13px;
}
QPushButton.SegBtn:hover { background-color: #E5E7EB; }
QPushButton.SegBtn[selected="true"] {
    background-color: #1677FF;
    color: #FFFFFF;
}

QPushButton.DangerBtn {
    background-color: #FEF2F2;
    color: #DC2626;
    border: 1px solid #FECACA;
    border-radius: 8px;
    padding: 7px 14px;
    font-weight: 600;
    font-size: 12.5px;
}
QPushButton.DangerBtn:hover { background-color: #FEE2E2; }

QFrame.HintBox {
    background-color: #F0F7FF;
    border: 1px solid #93C5FD;
    border-radius: 8px;
}
QFrame.SubRow {
    background-color: #F3F7FC;
    border-radius: 10px;
}
QPlainTextEdit {
    background-color: #F9FAFB;
    border: 1px solid #E5E7EB;
    border-radius: 8px;
    padding: 8px;
    font-family: "Consolas", "Microsoft YaHei UI", monospace;
    font-size: 12.5px;
    color: #1F2937;
}
QPlainTextEdit:focus {
    border: 1px solid #1677FF;
    background-color: #FFFFFF;
}
QLineEdit {
    background-color: #F9FAFB;
    border: 1px solid #E5E7EB;
    border-radius: 8px;
    padding: 6px 10px;
    font-size: 12.5px;
}
QLineEdit:focus {
    border: 1px solid #1677FF;
    background-color: #FFFFFF;
}
QTableWidget {
    background-color: #FFFFFF;
    border: 1px solid #ECEEF2;
    border-radius: 8px;
    gridline-color: #F3F4F6;
    selection-background-color: #EFF6FF;
    selection-color: #1F2937;
    font-size: 12px;
}
QHeaderView::section {
    background-color: #F8FAFC;
    color: #6B7280;
    font-weight: 600;
    border: none;
    border-bottom: 1px solid #ECEEF2;
    padding: 7px 10px;
}
QScrollArea { border: none; background-color: transparent; }
QScrollBar:vertical {
    background: transparent;
    width: 7px;
    margin: 2px;
}
QScrollBar::handle:vertical {
    background: #CBD5E1;
    border-radius: 3px;
    min-height: 28px;
}
QScrollBar::handle:vertical:hover { background: #94A3B8; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0px; }
"""


class MainWindow(QMainWindow):
    def __init__(
        self,
        base_dir: Path,
        manage_sysproxy: bool = True,
        start_minimized: bool = False,
    ) -> None:
        super().__init__()
        self.base_dir = base_dir
        self.data_dir = user_data_dir()
        self.deps_dir = persistent_deps_dir()
        self.assets_dir = get_assets_dir()
        self.config_path = self.data_dir / "config.json"
        self.geoip_path = self.data_dir / "geoip_cn.txt"
        self.app_script = base_dir / "app.py"

        self._ensure_geoip_seed()
        self.config = RouterConfig.load(self.config_path)
        self.engine = SplitProxyEngine(self.config, self.geoip_path, manage_sysproxy=manage_sysproxy)

        self._signals = _AsyncSignals()
        self._signals.site_probed.connect(self._on_site_probed)
        self._signals.ip_fetched.connect(self._on_ip_fetched)
        self._signals.geoip_done.connect(self._on_geoip_done)
        self._signals.apps_detected.connect(self._on_apps_detected)
        self._signals.local_proxy_probed.connect(self._on_local_proxy_probed)
        self._signals.local_proxies_scanned.connect(self._on_local_proxies_scanned)
        self._signals.client_port_synced.connect(self._on_client_port_synced)

        self._rvpn_status: Optional[AppStatus] = None
        self._clash_status: Optional[AppStatus] = None
        self._ip_info: dict = {}
        self._ip_visible = False
        self._updating_geoip = False
        self._quitting = False
        self._tray_notified_once = False
        self._user_paused_local_proxy = False
        self._last_browse_dir = r"C:\Program Files"
        self._last_up_bytes = 0
        self._last_down_bytes = 0
        self._last_sample_ts = time.monotonic()
        self._log_filter_mode = "ALL"  # ALL, VPN, DIRECT

        self._icon_path = self.assets_dir / "jerry_icon.ico"
        self._png_path = self.assets_dir / "jerry_icon.png"
        self._app_icon = QIcon(str(self._icon_path)) if self._icon_path.exists() else QIcon()

        self.setWindowTitle("Jerry 分流 · Residential VPN 智能路由")
        if not self._app_icon.isNull():
            self.setWindowIcon(self._app_icon)
        self.resize(1140, 750)
        self.setMinimumSize(980, 640)
        self.setStyleSheet(GLOBAL_QSS)

        self._build_layout()
        self._setup_tray()
        self._setup_ipc_server()

        # Start engine immediately on launch
        try:
            self.engine.start()
        except OSError as exc:
            QMessageBox.critical(
                self,
                "端口被占用",
                f"无法监听 {self.config.listen_host}:{self.config.listen_port}：\n{exc}",
            )

        # Initial async checks
        self._refresh_apps_async()
        self._refresh_ip_async()

        # Periodic timers
        self._ui_timer = QTimer(self)
        self._ui_timer.timeout.connect(self._tick_ui)
        self._ui_timer.start(500)

        self._apps_timer = QTimer(self)
        self._apps_timer.timeout.connect(self._refresh_apps_async)
        self._apps_timer.start(5000)

        self._sync_mode_buttons()
        self._sync_autostart_ui()
        self._tick_ui()

        if start_minimized:
            QTimer.singleShot(0, self.hide)
        else:
            self.show()

    def _ensure_geoip_seed(self) -> None:
        if self.geoip_path.exists():
            return
        self.data_dir.mkdir(parents=True, exist_ok=True)
        for candidate in (bundled_geoip_path(), Path.home() / "Desktop" / "geoip.md"):
            if candidate.exists():
                self.geoip_path.write_text(candidate.read_text(encoding="utf-8", errors="ignore"), encoding="utf-8")
                return

    # ------------------------------------------------------------------
    # Layout Construction
    # ------------------------------------------------------------------
    def _build_layout(self) -> None:
        root = QWidget()
        root.setObjectName("MainRoot")
        self.setCentralWidget(root)

        main_h = QHBoxLayout(root)
        main_h.setContentsMargins(0, 0, 0, 0)
        main_h.setSpacing(0)

        # Left Sidebar
        self.sidebar = self._build_sidebar()
        main_h.addWidget(self.sidebar)

        # Right Main Content Area
        right_col = QVBoxLayout()
        right_col.setContentsMargins(0, 0, 0, 0)
        right_col.setSpacing(0)

        self.topbar = self._build_topbar()
        right_col.addWidget(self.topbar)

        self.stack = QStackedWidget()
        self.stack.addWidget(self._build_home_page())
        self.stack.addWidget(self._build_app_rules_page())
        self.stack.addWidget(self._build_rules_page())
        self.stack.addWidget(self._build_logs_page())
        self.stack.addWidget(self._build_deps_page())
        self.stack.addWidget(self._build_settings_page())
        right_col.addWidget(self.stack, 1)

        right_wrap = QWidget()
        right_wrap.setLayout(right_col)
        main_h.addWidget(right_wrap, 1)

        self._switch_page(0)

    def _build_sidebar(self) -> QFrame:
        sb = QFrame()
        sb.setObjectName("Sidebar")
        sb.setFixedWidth(212)

        lay = QVBoxLayout(sb)
        lay.setContentsMargins(14, 18, 14, 14)
        lay.setSpacing(6)

        # Brand Header with Jerry Mouse Logo
        brand_row = QHBoxLayout()
        brand_row.setSpacing(10)
        logo_lbl = QLabel()
        logo_lbl.setFixedSize(36, 36)
        if self._png_path.exists():
            pix = QPixmap(str(self._png_path)).scaled(
                36, 36, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation
            )
            logo_lbl.setPixmap(pix)
        brand_row.addWidget(logo_lbl)

        brand_title = QLabel("Jerry 分流")
        brand_title.setStyleSheet("font-size: 17px; font-weight: 800; color: #111827;")
        brand_row.addWidget(brand_title)
        brand_row.addStretch()
        lay.addLayout(brand_row)
        lay.addSpacing(12)

        # Nav Buttons
        self._nav_buttons: List[QPushButton] = []
        nav_items = [
            ("⌂   首页", 0),
            ("❖   应用分流", 1),
            ("⇄   规则管理", 2),
            ("≡   实时日志", 3),
            ("⊞   软件依赖", 4),
            ("⚙   系统设置", 5),
        ]
        for text, idx in nav_items:
            btn = QPushButton(text)
            btn.setProperty("class", "NavBtn")
            btn.setObjectName(f"nav_{idx}")
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.setStyleSheet(
                """
                QPushButton {
                    text-align: left;
                    padding: 10px 14px;
                    border: none;
                    border-radius: 10px;
                    color: #4B5563;
                    background-color: transparent;
                    font-size: 13.5px;
                    font-weight: 500;
                }
                QPushButton:hover { background-color: #F3F4F6; color: #111827; }
                QPushButton[active="true"] {
                    background-color: #DBEAFE;
                    color: #1677FF;
                    font-weight: 700;
                }
                """
            )
            btn.clicked.connect(lambda _=False, i=idx: self._switch_page(i))
            lay.addWidget(btn)
            self._nav_buttons.append(btn)

        lay.addStretch()

        # Bottom Real-Time Traffic Sparkline Widget (Clash Verge signature!)
        self.sparkline = TrafficSparkline()
        lay.addWidget(self.sparkline)
        lay.addSpacing(4)

        def _stat_row(arrow: str, color: str) -> tuple[QHBoxLayout, QLabel, QLabel]:
            r = QHBoxLayout()
            r.setContentsMargins(4, 0, 4, 0)
            a = QLabel(arrow)
            a.setStyleSheet(f"color: {color}; font-weight: 700; font-size: 13px;")
            r.addWidget(a)
            r.addStretch()
            val = QLabel("0.00")
            val.setStyleSheet(f"color: {color}; font-weight: 700; font-size: 12.5px; font-family: Consolas;")
            r.addWidget(val)
            unit = QLabel("KB/s")
            unit.setFixedWidth(36)
            unit.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            unit.setStyleSheet("color: #6B7280; font-size: 11.5px;")
            r.addWidget(unit)
            return r, val, unit

        r_up, self.lbl_up_val, self.lbl_up_unit = _stat_row("↑", "#F97316")
        r_dn, self.lbl_dn_val, self.lbl_dn_unit = _stat_row("↓", "#2563EB")
        r_tot, self.lbl_tot_val, self.lbl_tot_unit = _stat_row("◎", "#4B5563")
        self.lbl_tot_unit.setText("KB")
        lay.addLayout(r_up)
        lay.addLayout(r_dn)
        lay.addLayout(r_tot)

        return sb

    def _build_topbar(self) -> QFrame:
        bar = QFrame()
        bar.setFixedHeight(54)
        bar.setStyleSheet("background-color: #F5F6F8; border-bottom: 1px solid #ECEEF2;")
        lay = QHBoxLayout(bar)
        lay.setContentsMargins(22, 0, 22, 0)

        self.page_title_lbl = QLabel("首页")
        self.page_title_lbl.setStyleSheet("font-size: 18px; font-weight: 700; color: #111827;")
        lay.addWidget(self.page_title_lbl)
        lay.addStretch()

        self.top_mode_badge = make_pill_badge("白名单模式", "#DBEAFE", "#1677FF")
        self.top_mode_badge.setFixedHeight(26)
        lay.addWidget(self.top_mode_badge)
        lay.addSpacing(8)

        btn_tray = QPushButton("隐藏到托盘")
        btn_tray.setProperty("class", "SoftBtn")
        btn_tray.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_tray.clicked.connect(self._minimize_to_tray)
        lay.addWidget(btn_tray)

        return bar

    # ------------------------------------------------------------------
    # Page 0: Home Bento Dashboard (Matches Images 2 & 3)
    # ------------------------------------------------------------------
    def _build_home_page(self) -> QScrollArea:
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        container = QWidget()
        container.setStyleSheet("background-color: #F5F6F8;")
        grid = QGridLayout(container)
        grid.setContentsMargins(18, 16, 18, 18)
        grid.setHorizontalSpacing(14)
        grid.setVerticalSpacing(14)
        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(1, 1)

        # ---- Row 0 Col 0: Residential VPN Card (Annotation 1) ----
        rvpn_card = Card(padding=14)
        h1 = QHBoxLayout()
        h1.addWidget(make_icon_badge("☁", "#DBEAFE", "#1677FF"))
        t1 = QLabel("Residential VPN")
        t1.setStyleSheet("font-size: 14.5px; font-weight: 700; color: #111827;")
        h1.addWidget(t1)
        h1.addStretch()
        self.btn_rvpn_action = QPushButton("打开 VPN")
        self.btn_rvpn_action.setProperty("class", "OutlineBtn")
        self.btn_rvpn_action.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_rvpn_action.clicked.connect(self._on_rvpn_action)
        h1.addWidget(self.btn_rvpn_action)
        rvpn_card.body.addLayout(h1)

        self.lbl_rvpn_status = QLabel("● 正在检测 Residential VPN 状态...")
        self.lbl_rvpn_status.setWordWrap(True)
        self.lbl_rvpn_status.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.lbl_rvpn_status.setStyleSheet("font-size: 13px; font-weight: 600; color: #4B5563;")
        rvpn_card.body.addWidget(self.lbl_rvpn_status)

        self.lbl_rvpn_detail = QLabel("上游端口：检测中...")
        self.lbl_rvpn_detail.setWordWrap(True)
        self.lbl_rvpn_detail.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.lbl_rvpn_detail.setStyleSheet("color: #6B7280; font-size: 11.5px;")
        rvpn_card.body.addWidget(self.lbl_rvpn_detail)

        rvpn_foot = QHBoxLayout()
        self.lbl_rvpn_req = QLabel("住宅 VPN 请求：0 次")
        self.lbl_rvpn_req.setStyleSheet("color: #6B7280; font-size: 12px;")
        rvpn_foot.addWidget(self.lbl_rvpn_req)
        rvpn_foot.addStretch()
        btn_redetect = QPushButton("重新检测端口")
        btn_redetect.setProperty("class", "SoftBtn")
        btn_redetect.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_redetect.clicked.connect(self._on_redetect_port)
        rvpn_foot.addWidget(btn_redetect)
        rvpn_card.body.addLayout(rvpn_foot)
        grid.addWidget(rvpn_card, 0, 0)

        # ---- Row 0 Col 1: Universal Subscription / Direct .EXE / Local Proxy Synergy Card ----
        clash_card = Card(padding=14)
        h2 = QHBoxLayout()
        h2.setSpacing(6)
        h2.addWidget(make_icon_badge("⚡", "#DCFCE7", "#16A34A"))
        t2 = QLabel("订阅协同")
        t2.setStyleSheet("font-size: 14.5px; font-weight: 700; color: #111827;")
        h2.addWidget(t2)
        h2.addStretch()

        self.btn_pick_client = QPushButton("选择客户端 .exe")
        self.btn_pick_client.setProperty("class", "SoftBtn")
        self.btn_pick_client.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_pick_client.clicked.connect(self._on_pick_custom_client)
        h2.addWidget(self.btn_pick_client)

        self.btn_scan_local_proxy = QPushButton("探测免密端口")
        self.btn_scan_local_proxy.setProperty("class", "SoftBtn")
        self.btn_scan_local_proxy.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_scan_local_proxy.clicked.connect(self._on_scan_local_proxies)
        h2.addWidget(self.btn_scan_local_proxy)

        self.btn_clash_action = QPushButton("打开客户端")
        self.btn_clash_action.setProperty("class", "OutlineBtn")
        self.btn_clash_action.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_clash_action.clicked.connect(self._on_synergy_client_launch)
        h2.addWidget(self.btn_clash_action)
        clash_card.body.addLayout(h2)

        # Toggle row for custom local HTTP / SOCKS5 proxy forwarding
        lp_toggle_row = QFrame()
        lp_toggle_row.setProperty("class", "SubRow")
        lpt_lay = QHBoxLayout(lp_toggle_row)
        lpt_lay.setContentsMargins(10, 6, 10, 6)
        lpt_lbl = QLabel("启用本地代理协同（支持 PPVPN / Clash / 任意二开客户端）")
        lpt_lbl.setWordWrap(True)
        lpt_lbl.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        lpt_lbl.setStyleSheet("color: #1F2937; font-size: 12px; font-weight: 600;")
        lpt_lay.addWidget(lpt_lbl, 1)
        self.sw_local_proxy = ToggleSwitch(self.config.local_proxy_enabled)
        self.sw_local_proxy.toggled.connect(self._on_local_proxy_toggled)
        lpt_lay.addWidget(self.sw_local_proxy)
        clash_card.body.addWidget(lp_toggle_row)

        # Input row for http://127.0.0.1:7891 or socks5://127.0.0.1:7891
        lp_input_row = QHBoxLayout()
        lp_input_row.setSpacing(6)
        self.edit_local_proxy = QLineEdit(self.config.local_proxy_url)
        self.edit_local_proxy.setPlaceholderText("http://127.0.0.1:7891 或 socks5://127.0.0.1:7891")
        self.edit_local_proxy.setStyleSheet("font-family: Consolas, 'Microsoft YaHei UI'; font-size: 12px;")
        self.edit_local_proxy.returnPressed.connect(self._on_apply_local_proxy)
        lp_input_row.addWidget(self.edit_local_proxy, 1)

        btn_lp_apply = QPushButton("应用")
        btn_lp_apply.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_lp_apply.setStyleSheet(
            """
            QPushButton {
                background-color: #1677FF;
                color: #FFFFFF;
                border: none;
                border-radius: 7px;
                padding: 6px 12px;
                font-weight: 600;
                font-size: 12px;
            }
            QPushButton:hover { background-color: #4096FF; }
            QPushButton:pressed { background-color: #0958D9; }
            """
        )
        btn_lp_apply.clicked.connect(self._on_apply_local_proxy)
        lp_input_row.addWidget(btn_lp_apply)

        btn_lp_test = QPushButton("测通")
        btn_lp_test.setProperty("class", "OutlineBtn")
        btn_lp_test.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_lp_test.clicked.connect(self._on_test_local_proxy)
        lp_input_row.addWidget(btn_lp_test)
        clash_card.body.addLayout(lp_input_row)

        self.lbl_local_proxy_state = QLabel(
            f"● 已开启协同转发：{self.config.local_proxy_url}"
            if self.config.local_proxy_enabled
            else "点击上方「选择客户端 .exe」可直接调用 PPVPN/Clash 并自动匹配免密端口"
        )
        self.lbl_local_proxy_state.setWordWrap(True)
        self.lbl_local_proxy_state.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.lbl_local_proxy_state.setStyleSheet("color: #2563EB; font-size: 11.5px;")
        clash_card.body.addWidget(self.lbl_local_proxy_state)

        self.lbl_clash_status = QLabel("协同客户端：检测中...")
        self.lbl_clash_status.setWordWrap(True)
        self.lbl_clash_status.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.lbl_clash_status.setStyleSheet("font-size: 11.5px; color: #6B7280;")
        clash_card.body.addWidget(self.lbl_clash_status)
        grid.addWidget(clash_card, 0, 1)

        # ---- Row 1 Col 0: Network Settings Card (Image 2 bottom-left) ----
        net_card = Card(padding=14)
        h3 = QHBoxLayout()
        h3.addWidget(make_icon_badge("▤", "#DBEAFE", "#1677FF"))
        t3 = QLabel("网络设置")
        t3.setStyleSheet("font-size: 15px; font-weight: 700; color: #111827;")
        h3.addWidget(t3)
        h3.addStretch()
        net_card.body.addLayout(h3)

        net_btns = QHBoxLayout()
        net_btns.setSpacing(10)
        self.btn_proxy_toggle = QPushButton("● 系统代理分流")
        self.btn_proxy_toggle.setProperty("class", "SegBtn")
        self.btn_proxy_toggle.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_proxy_toggle.clicked.connect(self._on_toggle_router)
        net_btns.addWidget(self.btn_proxy_toggle, 1)

        self.btn_tray_mode = QPushButton("后台托盘常驻")
        self.btn_tray_mode.setProperty("class", "SegBtn")
        self.btn_tray_mode.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_tray_mode.clicked.connect(self._on_toggle_tray_mode)
        net_btns.addWidget(self.btn_tray_mode, 1)
        net_card.body.addLayout(net_btns)

        net_hint = QFrame()
        net_hint.setProperty("class", "HintBox")
        nh_lay = QHBoxLayout(net_hint)
        nh_lay.setContentsMargins(12, 8, 12, 8)
        self.lbl_net_hint = QLabel("分流代理已接管 127.0.0.1:17890，关闭窗口自动隐藏至系统托盘")
        self.lbl_net_hint.setWordWrap(True)
        self.lbl_net_hint.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.lbl_net_hint.setStyleSheet("color: #2563EB; font-size: 12px;")
        nh_lay.addWidget(self.lbl_net_hint)
        net_card.body.addWidget(net_hint)

        guard_row = QFrame()
        guard_row.setProperty("class", "SubRow")
        gr_lay = QHBoxLayout(guard_row)
        gr_lay.setContentsMargins(12, 8, 12, 8)
        gr_lbl = QLabel("🛡 自动守护系统代理（防 VPN 切节点抢回全局）")
        gr_lbl.setStyleSheet("color: #374151; font-size: 12.5px; font-weight: 500;")
        gr_lay.addWidget(gr_lbl)
        gr_lay.addStretch()
        self.sw_guard = ToggleSwitch(self.config.guard_sysproxy)
        self.sw_guard.toggled.connect(self._on_guard_toggled)
        gr_lay.addWidget(self.sw_guard)
        net_card.body.addWidget(guard_row)
        grid.addWidget(net_card, 1, 0)

        # ---- Row 1 Col 1: Split Mode Card (Image 2 bottom-right) ----
        mode_card = Card(padding=14)
        h4 = QHBoxLayout()
        h4.addWidget(make_icon_badge("⇄", "#DBEAFE", "#1677FF"))
        t4 = QLabel("分流模式")
        t4.setStyleSheet("font-size: 15px; font-weight: 700; color: #111827;")
        h4.addWidget(t4)
        h4.addStretch()
        self.btn_update_geoip = QPushButton("更新 GeoIP2-CN")
        self.btn_update_geoip.setProperty("class", "OutlineBtn")
        self.btn_update_geoip.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_update_geoip.clicked.connect(self._on_update_geoip)
        h4.addWidget(self.btn_update_geoip)
        mode_card.body.addLayout(h4)

        seg_row = QHBoxLayout()
        seg_row.setSpacing(10)
        self.btn_mode_whitelist = QPushButton("★ 白名单模式")
        self.btn_mode_whitelist.setProperty("class", "SegBtn")
        self.btn_mode_whitelist.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_mode_whitelist.clicked.connect(lambda: self._set_mode("whitelist"))
        seg_row.addWidget(self.btn_mode_whitelist, 1)

        self.btn_mode_geoip = QPushButton("🌏 大陆 IP 直连")
        self.btn_mode_geoip.setProperty("class", "SegBtn")
        self.btn_mode_geoip.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_mode_geoip.clicked.connect(lambda: self._set_mode("geoip"))
        seg_row.addWidget(self.btn_mode_geoip, 1)
        mode_card.body.addLayout(seg_row)

        mode_hint = QFrame()
        mode_hint.setProperty("class", "HintBox")
        mh_lay = QHBoxLayout(mode_hint)
        mh_lay.setContentsMargins(12, 8, 12, 8)
        self.lbl_mode_hint = QLabel("")
        self.lbl_mode_hint.setWordWrap(True)
        self.lbl_mode_hint.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.lbl_mode_hint.setStyleSheet("color: #2563EB; font-size: 12px;")
        mh_lay.addWidget(self.lbl_mode_hint)
        mode_card.body.addWidget(mode_hint)

        self.lbl_geoip_summary = QLabel("")
        self.lbl_geoip_summary.setWordWrap(True)
        self.lbl_geoip_summary.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.lbl_geoip_summary.setStyleSheet("color: #6B7280; font-size: 11.5px;")
        mode_card.body.addWidget(self.lbl_geoip_summary)
        grid.addWidget(mode_card, 1, 1)

        # ---- Row 2 Col 0: Website Connectivity Test Card (Image 3 middle-left) ----
        test_card = Card(padding=14)
        h5 = QHBoxLayout()
        h5.addWidget(make_icon_badge("◎", "#DBEAFE", "#1677FF"))
        t5 = QLabel("网站测试")
        t5.setStyleSheet("font-size: 15px; font-weight: 700; color: #111827;")
        h5.addWidget(t5)
        h5.addStretch()
        btn_test_all = QPushButton("全部测速")
        btn_test_all.setProperty("class", "OutlineBtn")
        btn_test_all.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_test_all.clicked.connect(self._on_probe_all_sites)
        h5.addWidget(btn_test_all)
        test_card.body.addLayout(h5)

        tiles_grid = QGridLayout()
        tiles_grid.setSpacing(10)
        self._site_tiles: Dict[str, SiteTestTile] = {}
        sites = [
            ("muse.ai", "https://muse.ai/", "M", "#7E22CE", "#FFFFFF"),
            ("Baidu", "https://www.baidu.com/", "度", "#2563EB", "#FFFFFF"),
            ("GitHub", "https://github.com/", "G", "#111827", "#FFFFFF"),
            ("Google", "https://www.google.com/", "Go", "#EA4335", "#FFFFFF"),
        ]
        for idx, (name, url, sym, bg, fg) in enumerate(sites):
            tile = SiteTestTile(name, url, sym, bg, fg)
            tile.clicked.connect(self._on_probe_single_site)
            self._site_tiles[name] = tile
            tiles_grid.addWidget(tile, 0, idx)
        test_card.body.addLayout(tiles_grid)
        grid.addWidget(test_card, 2, 0)

        # ---- Row 2 Col 1: Residential IP Info Card (Image 3 middle-right) ----
        ip_card = Card(padding=14)
        h6 = QHBoxLayout()
        h6.addWidget(make_icon_badge("📍", "#DBEAFE", "#1677FF"))
        t6 = QLabel("住宅出口 IP 信息")
        t6.setStyleSheet("font-size: 14.5px; font-weight: 700; color: #111827;")
        h6.addWidget(t6)
        h6.addStretch()
        btn_ip_refresh = QPushButton("↻ 刷新")
        btn_ip_refresh.setProperty("class", "SoftBtn")
        btn_ip_refresh.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_ip_refresh.clicked.connect(self._refresh_ip_async)
        h6.addWidget(btn_ip_refresh)
        ip_card.body.addLayout(h6)

        ip_body = QGridLayout()
        ip_body.setVerticalSpacing(6)
        ip_body.setHorizontalSpacing(10)
        ip_body.setColumnStretch(0, 1)
        ip_body.setColumnStretch(1, 1)

        self.lbl_ip_country = QLabel("未查询")
        self.lbl_ip_country.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.lbl_ip_country.setStyleSheet("font-size: 14.5px; font-weight: 700; color: #111827;")
        ip_body.addWidget(self.lbl_ip_country, 0, 0)

        self.lbl_ip_isp = QLabel("服务商：-")
        self.lbl_ip_isp.setWordWrap(True)
        self.lbl_ip_isp.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.lbl_ip_isp.setStyleSheet("color: #374151; font-size: 11.5px;")
        ip_body.addWidget(self.lbl_ip_isp, 0, 1)

        ip_row = QHBoxLayout()
        self.lbl_ip_addr = QLabel("IP: •••.•••.•••.•••")
        self.lbl_ip_addr.setStyleSheet("font-family: Consolas; font-size: 12px; color: #374151;")
        ip_row.addWidget(self.lbl_ip_addr)
        self.btn_eye = QPushButton("👁")
        self.btn_eye.setFixedSize(24, 20)
        self.btn_eye.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_eye.setStyleSheet("QPushButton { border: none; background: transparent; color: #6B7280; }")
        self.btn_eye.clicked.connect(self._toggle_ip_mask)
        ip_row.addWidget(self.btn_eye)
        ip_row.addStretch()
        ip_body.addLayout(ip_row, 1, 0)

        self.lbl_ip_org = QLabel("组织：-")
        self.lbl_ip_org.setWordWrap(True)
        self.lbl_ip_org.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.lbl_ip_org.setStyleSheet("color: #374151; font-size: 11.5px;")
        ip_body.addWidget(self.lbl_ip_org, 1, 1)

        self.lbl_ip_asn = QLabel("自治域：-")
        self.lbl_ip_asn.setWordWrap(True)
        self.lbl_ip_asn.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.lbl_ip_asn.setStyleSheet("color: #6B7280; font-size: 11.5px;")
        ip_body.addWidget(self.lbl_ip_asn, 2, 0)

        self.lbl_ip_loc = QLabel("位置：-")
        self.lbl_ip_loc.setWordWrap(True)
        self.lbl_ip_loc.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.lbl_ip_loc.setStyleSheet("color: #6B7280; font-size: 11.5px;")
        ip_body.addWidget(self.lbl_ip_loc, 2, 1)

        ip_card.body.addLayout(ip_body)
        grid.addWidget(ip_card, 2, 1)

        # ---- Row 3 Col 0: Router Info Card (Image 3 bottom-left) ----
        info_card = Card(padding=14)
        h7 = QHBoxLayout()
        h7.addWidget(make_icon_badge("⊞", "#FEF3C7", "#D97706"))
        t7 = QLabel("分流信息")
        t7.setStyleSheet("font-size: 14.5px; font-weight: 700; color: #111827;")
        h7.addWidget(t7)
        h7.addStretch()
        btn_copy_proxy = QPushButton("复制本地代理")
        btn_copy_proxy.setProperty("class", "OutlineBtn")
        btn_copy_proxy.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_copy_proxy.clicked.connect(self._on_copy_self_proxy)
        h7.addWidget(btn_copy_proxy)
        info_card.body.addLayout(h7)

        self.lbl_info_listen = self._add_kv_row(info_card.body, "本机分流地址 (HTTP)", f"http://{self.config.listen_host}:{self.config.listen_port}")
        self.lbl_info_upstream = self._add_kv_row(info_card.body, "住宅 VPN 上游", "检测中...")
        self.lbl_info_uptime = self._add_kv_row(info_card.body, "运行时间", "00:00:00")
        self.lbl_info_counts = self._add_kv_row(info_card.body, "路由统计", "VPN 0 · 本地 0 · 直连 0")
        grid.addWidget(info_card, 3, 0)

        # ---- Row 3 Col 1: System Info Card (Image 3 bottom-right) ----
        sys_card = Card(padding=14)
        h8 = QHBoxLayout()
        h8.addWidget(make_icon_badge("ⓘ", "#FEE2E2", "#EF4444"))
        t8 = QLabel("系统信息")
        t8.setStyleSheet("font-size: 15px; font-weight: 700; color: #111827;")
        h8.addWidget(t8)
        h8.addStretch()
        sys_card.body.addLayout(h8)

        os_str = f"Windows {platform.release()}"
        self._add_kv_row(sys_card.body, "操作系统信息", os_str)

        auto_row = QHBoxLayout()
        al = QLabel("开机自启")
        al.setStyleSheet("color: #6B7280; font-size: 12.5px;")
        auto_row.addWidget(al)
        auto_row.addStretch()
        self.btn_autostart_badge = QPushButton("未启用")
        self.btn_autostart_badge.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_autostart_badge.clicked.connect(self._on_toggle_autostart)
        auto_row.addWidget(self.btn_autostart_badge)
        sys_card.body.addLayout(auto_row)

        self._add_kv_row(sys_card.body, "运行模式", "后台托盘 + 代理守护")
        self._add_kv_row(sys_card.body, "助手版本", f"Jerry Router {APP_VERSION}")
        grid.addWidget(sys_card, 3, 1)

        scroll.setWidget(container)
        return scroll

    @staticmethod
    def _add_kv_row(parent_layout: QVBoxLayout, key: str, value: str) -> QLabel:
        row = QHBoxLayout()
        k = QLabel(key)
        k.setStyleSheet("color: #6B7280; font-size: 12.5px;")
        v = QLabel(value)
        v.setStyleSheet("color: #1F2937; font-size: 12.5px; font-weight: 600; font-family: Consolas, 'Microsoft YaHei UI';")
        row.addWidget(k)
        row.addStretch()
        row.addWidget(v)
        parent_layout.addLayout(row)
        return v

    # ------------------------------------------------------------------
    # Page 1: Per-Application Split Routing (应用分流)
    # ------------------------------------------------------------------
    APP_POLICY_OPTIONS = [
        ("VPN", "住宅 VPN"),
        ("LOCAL_PROXY", "Clash / PPVPN 协同代理"),
        ("GEOIP", "大陆 IP 直连 (GeoIP)"),
    ]

    def _policy_desc(self, policy: str) -> str:
        lp = self.config.local_proxy_url or "未配置"
        return {
            "VPN": "全部流量走 Residential VPN（住宅 IP）",
            "LOCAL_PROXY": f"转发至协同代理（{lp}，离线回退直连）",
            "GEOIP": "GeoIP2-CN 大陆 IP 直连 · 海外走住宅 VPN",
        }.get(policy, "")

    def _build_app_rules_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(20, 18, 20, 20)
        lay.setSpacing(14)

        # Top Add-Rule Card
        add_card = Card(padding=14)
        head = QHBoxLayout()
        head.addWidget(make_icon_badge("❖", "#DBEAFE", "#1677FF"))
        ht = QLabel("按应用进程分流")
        ht.setStyleSheet("font-size: 15px; font-weight: 700; color: #111827;")
        head.addWidget(ht)
        head.addSpacing(8)
        tip_badge = make_pill_badge("优先级高于全局网址模式", "#F3E8FF", "#7E22CE")
        tip_badge.setFixedHeight(22)
        head.addWidget(tip_badge)
        head.addStretch()
        add_card.body.addLayout(head)

        desc = QLabel(
            "可分别指定不同 .exe 走「住宅 VPN」、「Clash / PPVPN 协同代理」或「大陆 IP 直连 (GeoIP)」。"
            "未添加的应用自动跟随首页全局模式。（仅对遵循系统代理的应用生效）"
        )
        desc.setWordWrap(True)
        desc.setStyleSheet("color: #6B7280; font-size: 12px;")
        add_card.body.addWidget(desc)

        # Ordered action bar: [浏览 .exe] (first) -> [从运行中的应用选择] (middle) -> [进程名输入] -> [策略] -> [+ 添加规则]
        input_row = QHBoxLayout()
        input_row.setSpacing(8)

        btn_browse = QPushButton("浏览 .exe")
        btn_browse.setProperty("class", "OutlineBtn")
        btn_browse.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_browse.clicked.connect(self._on_browse_app_for_rule)
        input_row.addWidget(btn_browse)

        btn_running = QPushButton("从运行中的应用选择")
        btn_running.setProperty("class", "SoftBtn")
        btn_running.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_running.clicked.connect(self._on_pick_running_app_for_rule)
        input_row.addWidget(btn_running)

        self.edit_app_name = QLineEdit()
        self.edit_app_name.setPlaceholderText("或直接输入进程名，如 msedge.exe / steam.exe")
        self.edit_app_name.setStyleSheet("font-family: Consolas, 'Microsoft YaHei UI'; font-size: 12.5px;")
        self.edit_app_name.returnPressed.connect(self._on_add_app_rule_clicked)
        input_row.addWidget(self.edit_app_name, 1)

        self.combo_app_policy = QComboBox()
        self.combo_app_policy.setMinimumWidth(185)
        self.combo_app_policy.setStyleSheet(
            """
            QComboBox {
                background-color: #F9FAFB;
                border: 1px solid #D1D5DB;
                border-radius: 8px;
                padding: 6px 10px;
                font-size: 12.5px;
                color: #1F2937;
            }
            QComboBox:hover { border: 1px solid #1677FF; }
            """
        )
        for code, label in self.APP_POLICY_OPTIONS:
            self.combo_app_policy.addItem(label, code)
        input_row.addWidget(self.combo_app_policy)

        btn_add_app = QPushButton("+ 添加规则")
        btn_add_app.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_add_app.setStyleSheet(
            """
            QPushButton {
                background-color: #1677FF;
                color: #FFFFFF;
                border: none;
                border-radius: 8px;
                padding: 7px 14px;
                font-weight: 600;
                font-size: 12.5px;
            }
            QPushButton:hover { background-color: #4096FF; }
            """
        )
        btn_add_app.clicked.connect(self._on_add_app_rule_clicked)
        input_row.addWidget(btn_add_app)
        add_card.body.addLayout(input_row)

        # Recent active apps strip (detected from live traffic)
        recent_row = QHBoxLayout()
        recent_row.setSpacing(6)
        lbl_rec = QLabel("最近活跃应用：")
        lbl_rec.setStyleSheet("color: #6B7280; font-size: 12px;")
        recent_row.addWidget(lbl_rec)
        self.recent_apps_wrap = QHBoxLayout()
        self.recent_apps_wrap.setSpacing(6)
        recent_row.addLayout(self.recent_apps_wrap, 1)
        btn_rec_refresh = QPushButton("刷新")
        btn_rec_refresh.setProperty("class", "SoftBtn")
        btn_rec_refresh.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_rec_refresh.clicked.connect(self._refresh_recent_apps_bar)
        recent_row.addWidget(btn_rec_refresh)
        add_card.body.addLayout(recent_row)

        lay.addWidget(add_card)

        # Main App Rules Table Card
        tbl_card = Card(padding=14)
        th = QHBoxLayout()
        t_lbl = QLabel("已配置的应用分流规则（修改下拉菜单立即热生效）")
        t_lbl.setStyleSheet("font-size: 14px; font-weight: 700; color: #111827;")
        th.addWidget(t_lbl)
        th.addStretch()
        self.lbl_app_rule_count = QLabel("共 0 条规则")
        self.lbl_app_rule_count.setStyleSheet("color: #6B7280; font-size: 12px;")
        th.addWidget(self.lbl_app_rule_count)
        tbl_card.body.addLayout(th)

        self.app_rules_table = QTableWidget(0, 4)
        self.app_rules_table.setHorizontalHeaderLabels(["应用进程 (.exe)", "分流策略", "实际路由说明", "操作"])
        self.app_rules_table.verticalHeader().setVisible(False)
        self.app_rules_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.app_rules_table.setSelectionMode(QTableWidget.SelectionMode.NoSelection)
        self.app_rules_table.verticalHeader().setDefaultSectionSize(40)
        ahh = self.app_rules_table.horizontalHeader()
        ahh.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        ahh.setSectionResizeMode(1, QHeaderView.ResizeMode.Fixed)
        ahh.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        ahh.setSectionResizeMode(3, QHeaderView.ResizeMode.Fixed)
        self.app_rules_table.setColumnWidth(0, 175)
        self.app_rules_table.setColumnWidth(1, 205)
        self.app_rules_table.setColumnWidth(3, 82)
        tbl_card.body.addWidget(self.app_rules_table, 1)

        lay.addWidget(tbl_card, 1)

        self._rebuild_app_rules_table()
        self._refresh_recent_apps_bar()
        return page

    def _rebuild_app_rules_table(self) -> None:
        rules = self.engine.get_app_rules()
        self.app_rules_table.setRowCount(0)
        self.lbl_app_rule_count.setText(f"共 {len(rules)} 条规则")

        for app_name in sorted(rules.keys()):
            policy = rules[app_name]
            r = self.app_rules_table.rowCount()
            self.app_rules_table.insertRow(r)

            it_name = QTableWidgetItem(app_name)
            f_name = QFont("Consolas", 10)
            f_name.setBold(True)
            it_name.setFont(f_name)
            self.app_rules_table.setItem(r, 0, it_name)

            combo = QComboBox()
            combo.setStyleSheet(
                """
                QComboBox {
                    background-color: #F8FAFC;
                    border: 1px solid #D1D5DB;
                    border-radius: 6px;
                    padding: 4px 8px;
                    font-size: 12px;
                    font-weight: 600;
                    color: #1F2937;
                }
                """
            )
            sel_idx = 0
            for idx, (code, label) in enumerate(self.APP_POLICY_OPTIONS):
                combo.addItem(label, code)
                if code == policy:
                    sel_idx = idx
            combo.setCurrentIndex(sel_idx)
            combo.currentIndexChanged.connect(
                lambda _i, row_idx=r, a=app_name, cb=combo: self._on_app_policy_changed(row_idx, a, cb.currentData())
            )
            combo_wrap = QWidget()
            cl = QHBoxLayout(combo_wrap)
            cl.setContentsMargins(6, 4, 6, 4)
            cl.addWidget(combo)
            self.app_rules_table.setCellWidget(r, 1, combo_wrap)

            it_desc = QTableWidgetItem(self._policy_desc(policy))
            it_desc.setForeground(QColor("#4B5563"))
            self.app_rules_table.setItem(r, 2, it_desc)

            btn_del = QPushButton("删除")
            btn_del.setCursor(Qt.CursorShape.PointingHandCursor)
            btn_del.setStyleSheet(
                """
                QPushButton {
                    background-color: #FEF2F2;
                    color: #DC2626;
                    border: 1px solid #FECACA;
                    border-radius: 6px;
                    padding: 4px 10px;
                    font-size: 12px;
                    font-weight: 600;
                }
                QPushButton:hover { background-color: #FEE2E2; }
                """
            )
            btn_del.clicked.connect(lambda _=False, a=app_name: self._on_delete_app_rule(a))
            wrap = QWidget()
            wl = QHBoxLayout(wrap)
            wl.setContentsMargins(6, 4, 6, 4)
            wl.addWidget(btn_del)
            self.app_rules_table.setCellWidget(r, 3, wrap)

    def _refresh_recent_apps_bar(self) -> None:
        while self.recent_apps_wrap.count():
            item = self.recent_apps_wrap.takeAt(0)
            w = item.widget()
            if w is not None:
                w.setParent(None)
                w.deleteLater()
        recent = self.engine.get_recent_apps()[:6]
        if not recent:
            lbl = QLabel("暂无捕获记录（浏览器或软件访问网络后自动显示）")
            lbl.setStyleSheet("color: #9CA3AF; font-size: 11.5px;")
            self.recent_apps_wrap.addWidget(lbl)
            self.recent_apps_wrap.addStretch()
            return
        for app_name in recent:
            chip = QPushButton(f"+ {app_name}")
            chip.setCursor(Qt.CursorShape.PointingHandCursor)
            chip.setStyleSheet(
                """
                QPushButton {
                    background-color: #EFF6FF;
                    color: #1677FF;
                    border: 1px solid #BFDBFE;
                    border-radius: 10px;
                    padding: 2px 10px;
                    font-size: 11.5px;
                    font-family: Consolas, 'Microsoft YaHei UI';
                }
                QPushButton:hover { background-color: #DBEAFE; }
                """
            )
            chip.clicked.connect(lambda _=False, a=app_name: self._quick_fill_app(a))
            self.recent_apps_wrap.addWidget(chip)
        self.recent_apps_wrap.addStretch()

    def _quick_fill_app(self, app_name: str) -> None:
        self.edit_app_name.setText(app_name)
        self.edit_app_name.setFocus()

    def _on_add_app_rule_clicked(self) -> None:
        raw = self.edit_app_name.text().strip()
        policy = str(self.combo_app_policy.currentData() or "VPN")
        ok, info = self.engine.set_app_rule(raw, policy)
        if not ok:
            QMessageBox.warning(self, "添加失败", info)
            return
        self.edit_app_name.clear()
        self._rebuild_app_rules_table()
        self.config.save(self.config_path)

    def _on_app_policy_changed(self, row_idx: int, app_name: str, policy: str) -> None:
        """Update app policy in-place without destroying the emitting QComboBox."""
        ok, _ = self.engine.set_app_rule(app_name, policy)
        if ok:
            desc_item = self.app_rules_table.item(row_idx, 2)
            if desc_item is not None:
                desc_item.setText(self._policy_desc(policy))
            self.config.save(self.config_path)

    def _on_delete_app_rule(self, app_name: str) -> None:
        self.engine.remove_app_rule(app_name)
        self._rebuild_app_rules_table()
        self.config.save(self.config_path)

    def _on_pick_running_app_for_rule(self) -> None:
        apps = list_running_user_apps()
        if not apps:
            QMessageBox.information(self, "提示", "未检测到运行中的用户应用。")
            return
        menu = QMenu(self)
        for name in apps[:35]:
            act = QAction(name, self)
            act.triggered.connect(lambda _=False, n=name: self._add_app_with_current_policy(n))
            menu.addAction(act)
        sender = self.sender()
        if isinstance(sender, QPushButton):
            menu.exec(sender.mapToGlobal(sender.rect().bottomLeft()))

    def _on_browse_app_for_rule(self) -> None:
        path_str, _ = QFileDialog.getOpenFileName(
            self,
            "选择要配置分流规则的应用 (.exe)",
            self._last_browse_dir,
            "应用程序 (*.exe)",
            options=QFileDialog.Option.DontResolveSymlinks,
        )
        if path_str:
            p = Path(path_str)
            self._last_browse_dir = str(p.parent)
            self._add_app_with_current_policy(p.name)

    def _add_app_with_current_policy(self, app_name: str) -> None:
        policy = str(self.combo_app_policy.currentData() or "VPN")
        ok, _ = self.engine.set_app_rule(app_name, policy)
        if ok:
            self._rebuild_app_rules_table()
            self.config.save(self.config_path)

    # ------------------------------------------------------------------
    # Page 2: Rules Manager
    # ------------------------------------------------------------------
    def _build_rules_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(20, 18, 20, 20)
        lay.setSpacing(14)

        top_row = QHBoxLayout()
        top_row.setSpacing(14)

        # Whitelist Card
        wl_card = Card()
        wl_head = QHBoxLayout()
        wl_head.addWidget(make_icon_badge("★", "#F3E8FF", "#7E22CE"))
        wl_t = QLabel("白名单（强制走住宅 IP）")
        wl_t.setStyleSheet("font-size: 14.5px; font-weight: 700;")
        wl_head.addWidget(wl_t)
        wl_head.addStretch()
        wl_card.body.addLayout(wl_head)

        wl_tip = QLabel("每行一个域名（例如 muse.ai 会自动匹配 muse.ai 及所有 *.muse.ai 子域名）")
        wl_tip.setWordWrap(True)
        wl_tip.setStyleSheet("color: #6B7280; font-size: 12px;")
        wl_card.body.addWidget(wl_tip)

        self.wl_edit = QPlainTextEdit()
        self.wl_edit.setPlainText("\n".join(self.config.whitelist))
        wl_card.body.addWidget(self.wl_edit, 1)
        top_row.addWidget(wl_card, 1)

        # Direct Card
        dl_card = Card()
        dl_head = QHBoxLayout()
        dl_head.addWidget(make_icon_badge("↗", "#DCFCE7", "#15803D"))
        dl_t = QLabel("强制直连名单（最高优先级）")
        dl_t.setStyleSheet("font-size: 14.5px; font-weight: 700;")
        dl_head.addWidget(dl_t)
        dl_head.addStretch()
        dl_card.body.addLayout(dl_head)

        dl_tip = QLabel("无论处于白名单模式还是大陆 IP 直连模式，列表内域名始终直连")
        dl_tip.setWordWrap(True)
        dl_tip.setStyleSheet("color: #6B7280; font-size: 12px;")
        dl_card.body.addWidget(dl_tip)

        self.dl_edit = QPlainTextEdit()
        self.dl_edit.setPlainText("\n".join(self.config.direct))
        dl_card.body.addWidget(self.dl_edit, 1)
        top_row.addWidget(dl_card, 1)

        lay.addLayout(top_row, 1)

        # Bottom Save & GeoIP Bar
        bar_card = Card(padding=12)
        b_row = QHBoxLayout()
        self.lbl_rules_geoip = QLabel("GeoIP2-CN 数据库：已加载 7,062 条大陆 IP 段")
        self.lbl_rules_geoip.setStyleSheet("color: #4B5563; font-size: 12.5px;")
        b_row.addWidget(self.lbl_rules_geoip)
        b_row.addStretch()

        btn_upd = QPushButton("更新 GeoIP2-CN")
        btn_upd.setProperty("class", "OutlineBtn")
        btn_upd.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_upd.clicked.connect(self._on_update_geoip)
        b_row.addWidget(btn_upd)

        btn_save = QPushButton("保存规则并立即生效")
        btn_save.setProperty("class", "PrimaryBtn")
        btn_save.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_save.clicked.connect(self._on_save_rules)
        b_row.addWidget(btn_save)
        bar_card.body.addLayout(b_row)
        lay.addWidget(bar_card)

        return page

    # ------------------------------------------------------------------
    # Page 2: Live Logs
    # ------------------------------------------------------------------
    def _build_logs_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(20, 18, 20, 20)

        card = Card()
        toolbar = QHBoxLayout()
        self.log_search = QLineEdit()
        self.log_search.setPlaceholderText("搜索域名或命中原因...")
        self.log_search.textChanged.connect(self._apply_log_filter)
        toolbar.addWidget(self.log_search, 1)

        btn_add_wl = QPushButton("+ 域名加白名单")
        btn_add_wl.setProperty("class", "PrimaryBtn")
        btn_add_wl.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_add_wl.clicked.connect(lambda: self._add_selected_log_host("whitelist"))
        toolbar.addWidget(btn_add_wl)

        btn_add_dl = QPushButton("+ 域名加直连")
        btn_add_dl.setProperty("class", "OutlineBtn")
        btn_add_dl.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_add_dl.clicked.connect(lambda: self._add_selected_log_host("direct"))
        toolbar.addWidget(btn_add_dl)

        self.btn_log_app_rule = QPushButton("+ 按应用分流 ▾")
        self.btn_log_app_rule.setProperty("class", "OutlineBtn")
        self.btn_log_app_rule.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_log_app_rule.clicked.connect(self._on_add_selected_log_app_menu)
        toolbar.addWidget(self.btn_log_app_rule)

        btn_clr = QPushButton("清空")
        btn_clr.setProperty("class", "SoftBtn")
        btn_clr.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_clr.clicked.connect(lambda: self.log_table.setRowCount(0))
        toolbar.addWidget(btn_clr)
        card.body.addLayout(toolbar)

        tip = QLabel("提示：选中任意日志行可按「域名」或按「来源应用(.exe)」一键添加分流规则；双击行快速把域名加入白名单")
        tip.setStyleSheet("color: #6B7280; font-size: 12px;")
        card.body.addWidget(tip)

        self.log_table = QTableWidget(0, 5)
        self.log_table.setHorizontalHeaderLabels(["时间", "来源应用", "路由", "目标域名 / 地址", "命中原因"])
        self.log_table.verticalHeader().setVisible(False)
        self.log_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.log_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.log_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.log_table.setAlternatingRowColors(True)
        hh = self.log_table.horizontalHeader()
        hh.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        hh.setSectionResizeMode(1, QHeaderView.ResizeMode.Interactive)
        hh.setSectionResizeMode(2, QHeaderView.ResizeMode.Fixed)
        hh.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        hh.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.log_table.setColumnWidth(0, 78)
        self.log_table.setColumnWidth(1, 128)
        self.log_table.setColumnWidth(2, 86)
        self.log_table.cellDoubleClicked.connect(lambda _r, _c: self._add_selected_log_host("whitelist"))
        card.body.addWidget(self.log_table, 1)

        lay.addWidget(card, 1)
        return page

    # ------------------------------------------------------------------
    # Page 3: Bundled Dependencies (deps/)
    # ------------------------------------------------------------------
    def _build_deps_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(20, 18, 20, 20)
        lay.setSpacing(14)

        # Residential VPN Dep Card
        c1 = Card()
        r1 = QHBoxLayout()
        r1.addWidget(make_icon_badge("☁", "#DBEAFE", "#1677FF", 36))
        v1 = QVBoxLayout()
        l1 = QLabel("Residential VPN 客户端")
        l1.setStyleSheet("font-size: 15px; font-weight: 700;")
        self.lbl_dep_rvpn = QLabel("检测中...")
        self.lbl_dep_rvpn.setWordWrap(True)
        self.lbl_dep_rvpn.setStyleSheet("color: #6B7280; font-size: 12px;")
        v1.addWidget(l1)
        v1.addWidget(self.lbl_dep_rvpn)
        r1.addLayout(v1, 1)

        self.btn_dep_rvpn_open = QPushButton("打开 / 安装")
        self.btn_dep_rvpn_open.setProperty("class", "PrimaryBtn")
        self.btn_dep_rvpn_open.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_dep_rvpn_open.clicked.connect(self._on_rvpn_action)
        r1.addWidget(self.btn_dep_rvpn_open)

        btn_dep_rvpn_inst = QPushButton("运行安装包")
        btn_dep_rvpn_inst.setProperty("class", "SoftBtn")
        btn_dep_rvpn_inst.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_dep_rvpn_inst.clicked.connect(lambda: self._run_installer_force("rvpn"))
        r1.addWidget(btn_dep_rvpn_inst)
        c1.body.addLayout(r1)
        lay.addWidget(c1)

        # Clash Verge Dep Card
        c2 = Card()
        r2 = QHBoxLayout()
        r2.addWidget(make_icon_badge("⚡", "#DCFCE7", "#16A34A", 36))
        v2 = QVBoxLayout()
        l2 = QLabel("Clash Verge Rev 客户端（可选订阅协同）")
        l2.setStyleSheet("font-size: 15px; font-weight: 700;")
        self.lbl_dep_clash = QLabel("检测中...")
        self.lbl_dep_clash.setWordWrap(True)
        self.lbl_dep_clash.setStyleSheet("color: #6B7280; font-size: 12px;")
        v2.addWidget(l2)
        v2.addWidget(self.lbl_dep_clash)
        r2.addLayout(v2, 1)

        self.btn_dep_clash_open = QPushButton("打开 / 安装")
        self.btn_dep_clash_open.setProperty("class", "PrimaryBtn")
        self.btn_dep_clash_open.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_dep_clash_open.clicked.connect(self._on_clash_action)
        r2.addWidget(self.btn_dep_clash_open)

        btn_dep_clash_inst = QPushButton("运行安装包")
        btn_dep_clash_inst.setProperty("class", "SoftBtn")
        btn_dep_clash_inst.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_dep_clash_inst.clicked.connect(lambda: self._run_installer_force("clash"))
        r2.addWidget(btn_dep_clash_inst)
        c2.body.addLayout(r2)
        lay.addWidget(c2)

        # Open deps folder card
        c3 = Card()
        r3 = QHBoxLayout()
        lbl_dir = QLabel(f"本地依赖目录：{self.deps_dir}")
        lbl_dir.setStyleSheet("color: #4B5563; font-size: 12.5px; font-family: Consolas, 'Microsoft YaHei UI';")
        r3.addWidget(lbl_dir)
        r3.addStretch()
        btn_open_dir = QPushButton("打开依赖目录")
        btn_open_dir.setProperty("class", "OutlineBtn")
        btn_open_dir.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_open_dir.clicked.connect(self._open_deps_dir)
        r3.addWidget(btn_open_dir)
        c3.body.addLayout(r3)
        lay.addWidget(c3)

        lay.addStretch()
        return page

    # ------------------------------------------------------------------
    # Page 4: Settings
    # ------------------------------------------------------------------
    def _build_settings_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(20, 18, 20, 20)
        lay.setSpacing(14)

        card = Card()
        head = QHBoxLayout()
        head.addWidget(make_icon_badge("⚙", "#DBEAFE", "#1677FF"))
        ht = QLabel("启动与后台运行设置")
        ht.setStyleSheet("font-size: 15px; font-weight: 700;")
        head.addWidget(ht)
        head.addStretch()
        card.body.addLayout(head)

        def _setting_row(title: str, desc: str, checked: bool, slot) -> ToggleSwitch:
            row = QFrame()
            row.setProperty("class", "SubRow")
            rl = QHBoxLayout(row)
            rl.setContentsMargins(14, 10, 14, 10)
            vl = QVBoxLayout()
            vl.setSpacing(2)
            t = QLabel(title)
            t.setStyleSheet("font-weight: 600; font-size: 13px; color: #111827;")
            d = QLabel(desc)
            d.setStyleSheet("color: #6B7280; font-size: 12px;")
            vl.addWidget(t)
            vl.addWidget(d)
            rl.addLayout(vl, 1)
            sw = ToggleSwitch(checked)
            sw.toggled.connect(slot)
            rl.addWidget(sw)
            card.body.addWidget(row)
            return sw

        self.sw_autostart = _setting_row(
            "开机自动启动（静默后台运行）",
            "登录 Windows 后自动在右下角系统托盘静默启动分流代理，无需手动打开",
            is_autostart_enabled(),
            self._on_autostart_switch,
        )
        self.sw_tray = _setting_row(
            "关闭窗口时隐藏到系统托盘后台运行",
            "点击右上角 X 时不中断分流服务，在托盘右键菜单中选择「彻底退出」才会停止",
            self.config.minimize_to_tray,
            self._on_tray_switch,
        )
        self.sw_guard_settings = _setting_row(
            "自动守护 Windows 系统代理",
            "当 Residential VPN 切换节点或重连导致系统代理被改回全局时，2 秒内自动拉回分流端口",
            self.config.guard_sysproxy,
            self._on_guard_toggled,
        )
        lay.addWidget(card)

        # Maintenance card
        m_card = Card()
        m_row = QHBoxLayout()
        ml = QLabel("若需要彻底关闭系统代理，或退出本工具：")
        ml.setStyleSheet("color: #4B5563; font-size: 12.5px;")
        m_row.addWidget(ml)
        m_row.addStretch()

        btn_reset = QPushButton("立即恢复系统代理")
        btn_reset.setProperty("class", "SoftBtn")
        btn_reset.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_reset.clicked.connect(self._on_emergency_restore_proxy)
        m_row.addWidget(btn_reset)

        btn_quit = QPushButton("停止分流并彻底退出")
        btn_quit.setProperty("class", "DangerBtn")
        btn_quit.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_quit.clicked.connect(self.quit_completely)
        m_row.addWidget(btn_quit)
        m_card.body.addLayout(m_row)
        lay.addWidget(m_card)

        lay.addStretch()
        return page

    # ------------------------------------------------------------------
    # System Tray & Single-Instance IPC
    # ------------------------------------------------------------------
    def _setup_tray(self) -> None:
        self.tray = QSystemTrayIcon(self)
        if not self._app_icon.isNull():
            self.tray.setIcon(self._app_icon)
        self.tray.setToolTip("Jerry 分流 · Residential VPN 智能路由")

        menu = QMenu()
        act_show = QAction("显示主界面", self)
        act_show.triggered.connect(self.restore_and_raise)
        menu.addAction(act_show)
        menu.addSeparator()

        self.act_tray_wl = QAction("白名单模式 (muse.ai)", self, checkable=True)
        self.act_tray_wl.triggered.connect(lambda: self._set_mode("whitelist"))
        menu.addAction(self.act_tray_wl)

        self.act_tray_geo = QAction("大陆 IP 直连模式 (GeoIP2-CN)", self, checkable=True)
        self.act_tray_geo.triggered.connect(lambda: self._set_mode("geoip"))
        menu.addAction(self.act_tray_geo)
        menu.addSeparator()

        act_rvpn = QAction("打开 / 安装 Residential VPN", self)
        act_rvpn.triggered.connect(self._on_rvpn_action)
        menu.addAction(act_rvpn)

        act_clash = QAction("打开 / 安装 Clash Verge", self)
        act_clash.triggered.connect(self._on_clash_action)
        menu.addAction(act_clash)
        menu.addSeparator()

        self.act_tray_auto = QAction("开机自启", self, checkable=True)
        self.act_tray_auto.triggered.connect(self._on_toggle_autostart)
        menu.addAction(self.act_tray_auto)
        menu.addSeparator()

        act_quit = QAction("停止分流并彻底退出", self)
        act_quit.triggered.connect(self.quit_completely)
        menu.addAction(act_quit)

        self.tray.setContextMenu(menu)
        self.tray.activated.connect(self._on_tray_activated)
        self.tray.show()

    def _setup_ipc_server(self) -> None:
        QLocalServer.removeServer(IPC_SERVER_NAME)
        self._ipc_server = QLocalServer(self)
        self._ipc_server.newConnection.connect(self._on_ipc_wake)
        self._ipc_server.listen(IPC_SERVER_NAME)

    def _on_ipc_wake(self) -> None:
        conn = self._ipc_server.nextPendingConnection()
        if conn:
            conn.readAll()
            conn.close()
        self.restore_and_raise()

    def _on_tray_activated(self, reason: QSystemTrayIcon.ActivationReason) -> None:
        if reason in (
            QSystemTrayIcon.ActivationReason.Trigger,
            QSystemTrayIcon.ActivationReason.DoubleClick,
        ):
            self.restore_and_raise()

    def restore_and_raise(self) -> None:
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def _minimize_to_tray(self) -> None:
        self.hide()
        if not self._tray_notified_once and self.tray.isVisible():
            self._tray_notified_once = True
            self.tray.showMessage(
                "Jerry 分流正在后台运行",
                "已最小化到右下角系统托盘，双击小老鼠图标可随时唤出界面。",
                self._app_icon,
                2500,
            )

    def closeEvent(self, event) -> None:
        if not self._quitting and self.config.minimize_to_tray:
            event.ignore()
            self._minimize_to_tray()
            return
        if not self._quitting:
            event.ignore()
            self.quit_completely()
            return
        self._cleanup_before_exit()
        event.accept()

    def quit_completely(self) -> None:
        self._quitting = True
        try:
            self._ui_timer.stop()
            self._apps_timer.stop()
        except Exception:
            pass
        try:
            self.config.save(self.config_path)
        except Exception:
            pass

        dlg = CleanupProgressDialog(
            stop_router_fn=self.engine.stop,
            exit_after=True,
            app_icon=self._app_icon,
            handoff_proxy_url=self.config.local_proxy_url if self.config.local_proxy_enabled else None,
            parent=self if self.isVisible() else None,
        )
        dlg.exec()
        self.tray.hide()
        QApplication.quit()

    def _cleanup_before_exit(self) -> None:
        try:
            self._ui_timer.stop()
            self._apps_timer.stop()
        except Exception:
            pass
        try:
            self.config.save(self.config_path)
        except Exception:
            pass
        try:
            self.engine.stop()
        except Exception:
            pass

    # ------------------------------------------------------------------
    # Actions & Handlers
    # ------------------------------------------------------------------
    def _switch_page(self, index: int) -> None:
        self.stack.setCurrentIndex(index)
        titles = ["首页", "应用分流", "规则管理", "实时日志", "软件依赖", "系统设置"]
        self.page_title_lbl.setText(titles[index])
        if index == 1:
            self._rebuild_app_rules_table()
            self._refresh_recent_apps_bar()
        elif index == 2:
            self._sync_rules_editors()
        for i, btn in enumerate(self._nav_buttons):
            btn.setProperty("active", "true" if i == index else "false")
            btn.style().unpolish(btn)
            btn.style().polish(btn)

    def _sync_rules_editors(self) -> None:
        """Keep the Rules Manager text editors strictly in sync with live engine rules."""
        self.wl_edit.setPlainText("\n".join(self.engine.whitelist.rules))
        self.dl_edit.setPlainText("\n".join(self.engine.direct.rules))
        self._sync_mode_buttons()

    def _set_mode(self, mode: str) -> None:
        self.engine.set_mode(mode)
        self.config.save(self.config_path)
        self._sync_mode_buttons()

    @staticmethod
    def _style_seg_btn(btn: QPushButton, selected: bool) -> None:
        if selected:
            btn.setStyleSheet(
                """
                QPushButton {
                    background-color: #1677FF;
                    color: #FFFFFF;
                    border: none;
                    border-radius: 8px;
                    padding: 9px 12px;
                    font-weight: 700;
                    font-size: 12.5px;
                }
                QPushButton:hover { background-color: #4096FF; }
                """
            )
        else:
            btn.setStyleSheet(
                """
                QPushButton {
                    background-color: #F3F4F6;
                    color: #374151;
                    border: 1px solid #E5E7EB;
                    border-radius: 8px;
                    padding: 9px 12px;
                    font-weight: 600;
                    font-size: 12.5px;
                }
                QPushButton:hover { background-color: #E5E7EB; }
                """
            )

    def _sync_mode_buttons(self) -> None:
        is_wl = self.config.mode == "whitelist"
        self._style_seg_btn(self.btn_mode_whitelist, is_wl)
        self._style_seg_btn(self.btn_mode_geoip, not is_wl)

        if is_wl:
            self.lbl_mode_hint.setText(
                "白名单模式已启用：仅白名单站点（如 muse.ai）走住宅 VPN，其余流量自动直连或走 Clash 订阅，最省流高效。"
            )
            self.top_mode_badge.setText("白名单模式")
            self.top_mode_badge.setStyleSheet(
                "background-color: #DBEAFE; color: #1677FF; border-radius: 10px; padding: 3px 12px; font-size: 11.5px; font-weight: 700;"
            )
        else:
            self.lbl_mode_hint.setText(
                "大陆 IP 直连模式已启用：自动绕过 Clash Fake-IP 识别真实 IP，7,062 条大陆 IP 直连，其余海外站点走住宅 VPN。"
            )
            self.top_mode_badge.setText("大陆 IP 直连")
            self.top_mode_badge.setStyleSheet(
                "background-color: #DCFCE7; color: #15803D; border-radius: 10px; padding: 3px 12px; font-size: 11.5px; font-weight: 700;"
            )

        self.act_tray_wl.setChecked(is_wl)
        self.act_tray_geo.setChecked(not is_wl)

        st = self.engine.get_stats()
        upd = f" · 更新于 {self.config.geoip_updated_at}" if self.config.geoip_updated_at else ""
        txt = f"GeoIP2-CN：{st.geoip_raw_count} 条 CIDR（已合并优化为 {st.geoip_merged_count} 个区间）{upd}"
        self.lbl_geoip_summary.setText(txt)
        self.lbl_rules_geoip.setText(txt)

    def _on_toggle_router(self) -> None:
        if self.engine.get_stats().running:
            dlg = CleanupProgressDialog(
                stop_router_fn=self.engine.stop,
                exit_after=False,
                app_icon=self._app_icon,
                handoff_proxy_url=self.config.local_proxy_url if self.config.local_proxy_enabled else None,
                parent=self,
            )
            dlg.exec()
            self._refresh_apps_async()
            self._tick_ui()
        else:
            try:
                self.engine.start()
                self._tick_ui()
            except OSError as exc:
                QMessageBox.critical(self, "启动失败", str(exc))

    def _on_toggle_tray_mode(self) -> None:
        self._on_tray_switch(not self.config.minimize_to_tray)

    def _on_tray_switch(self, enabled: bool) -> None:
        self.config.minimize_to_tray = enabled
        self.config.save(self.config_path)
        self.sw_tray.setChecked(enabled, animate=True)

    def _on_guard_toggled(self, enabled: bool) -> None:
        self.engine.set_guard_sysproxy(enabled)
        self.config.save(self.config_path)
        self.sw_guard.setChecked(enabled, animate=False)
        self.sw_guard_settings.setChecked(enabled, animate=False)

    def _on_toggle_autostart(self) -> None:
        self._on_autostart_switch(not is_autostart_enabled())

    def _on_autostart_switch(self, enabled: bool) -> None:
        ok, msg = set_autostart(enabled, self.app_script)
        self._sync_autostart_ui()
        if not ok:
            QMessageBox.warning(self, "开机自启", msg)

    def _sync_autostart_ui(self) -> None:
        enabled = is_autostart_enabled()
        self.sw_autostart.setChecked(enabled, animate=False)
        self.act_tray_auto.setChecked(enabled)
        if enabled:
            self.btn_autostart_badge.setText("已启用")
            self.btn_autostart_badge.setStyleSheet(
                "QPushButton { background-color: #16A34A; color: #FFFFFF; border: none; border-radius: 10px; padding: 2px 12px; font-size: 11.5px; font-weight: 700; }"
            )
        else:
            self.btn_autostart_badge.setText("未启用（点击开启）")
            self.btn_autostart_badge.setStyleSheet(
                "QPushButton { background-color: #E5E7EB; color: #4B5563; border: none; border-radius: 10px; padding: 2px 12px; font-size: 11.5px; font-weight: 600; }"
            )

    def _on_redetect_port(self) -> None:
        threading.Thread(target=self.engine.refresh_upstream_now, daemon=True).start()
        self._refresh_apps_async()

    def _refresh_apps_async(self) -> None:
        custom_str = self.config.custom_client_exe
        listen_port = self.config.listen_port

        def _job() -> None:
            rv = detect_residential_vpn(self.deps_dir)
            cl = detect_clash_verge(self.deps_dir)
            self._signals.apps_detected.emit(rv, cl)

            # Continuously auto-sync the bound synergy client's live no-auth port
            if custom_str:
                p = Path(custom_str)
                if p.exists():
                    live_url = detect_noauth_proxy_for_exe(p, exclude_ports=(listen_port,))
                    self._signals.client_port_synced.emit(live_url or "", p.name)

        threading.Thread(target=_job, daemon=True).start()

    def _on_client_port_synced(self, live_url: str, exe_name: str) -> None:
        """Automatically keep local proxy URL matched with the bound .exe and auto-enable synergy."""
        if not live_url:
            if not self.config.local_proxy_enabled:
                self.lbl_local_proxy_state.setText(f"已绑定 {exe_name}，等待其启动连接后自动写入端口并开启协同")
                self.lbl_local_proxy_state.setStyleSheet("color: #6B7280; font-size: 11.5px;")
            return

        if self._user_paused_local_proxy:
            # Still keep address updated so one toggle turns on the exact live port
            if self.edit_local_proxy.text().strip() != live_url:
                self.edit_local_proxy.setText(live_url)
            return

        need_apply = (not self.config.local_proxy_enabled) or (self.config.local_proxy_url != live_url)
        if need_apply:
            ok, info = self.engine.set_local_proxy(True, live_url)
            if ok:
                self.sw_local_proxy.setChecked(True, animate=True)
                self.edit_local_proxy.setText(info)
                self.config.save(self.config_path)
                self.lbl_local_proxy_state.setText(f"✓ 已自动联动 {exe_name}：{info}（已自动开启）")
                self.lbl_local_proxy_state.setStyleSheet("color: #16A34A; font-size: 11.5px; font-weight: 600;")
                if self.stack.currentIndex() == 1:
                    self._rebuild_app_rules_table()

    def _on_apps_detected(self, rv: AppStatus, cl: AppStatus) -> None:
        self._rvpn_status = rv
        self._clash_status = cl

        # Residential VPN UI
        if rv.installed:
            self.btn_rvpn_action.setText("打开 VPN")
            self.btn_dep_rvpn_open.setText("打开 Residential VPN")
            if rv.proxy_addr:
                self.lbl_rvpn_status.setText(f"● 已连接（{rv.proxy_addr}）")
                self.lbl_rvpn_status.setStyleSheet("font-size: 13px; font-weight: 700; color: #16A34A;")
            elif rv.running:
                self.lbl_rvpn_status.setText("● 客户端已启动，等待点击 Connect")
                self.lbl_rvpn_status.setStyleSheet("font-size: 13px; font-weight: 600; color: #D97706;")
            else:
                self.lbl_rvpn_status.setText("● 已安装，未运行")
                self.lbl_rvpn_status.setStyleSheet("font-size: 13px; font-weight: 600; color: #6B7280;")
            self.lbl_rvpn_detail.setText(f"安装路径：{rv.exe_path}")
        else:
            self.btn_rvpn_action.setText("安装 VPN")
            self.btn_dep_rvpn_open.setText("一键安装 Residential VPN")
            self.lbl_rvpn_status.setText("● 未检测到 Residential VPN（点击右侧一键安装）")
            self.lbl_rvpn_status.setStyleSheet("font-size: 13px; font-weight: 600; color: #DC2626;")
            inst_txt = f"{rv.installer_path.name} ({rv.installer_size_mb} MB)" if rv.installer_path else "未找到安装包"
            self.lbl_rvpn_detail.setText(f"依赖包：{inst_txt}")

        rv_inst = f"内置安装包：{rv.installer_path.name} ({rv.installer_size_mb} MB)" if rv.installer_path else "deps/ 缺少安装包"
        self.lbl_dep_rvpn.setText(
            f"{'已安装：' + str(rv.exe_path) if rv.installed else '未安装'}  |  {rv_inst}"
        )

        # Clash Verge & Custom Client UI
        custom_exe = Path(self.config.custom_client_exe) if self.config.custom_client_exe else None
        if custom_exe and custom_exe.exists():
            self.btn_clash_action.setText(f"打开 {custom_exe.stem}")
            self.lbl_clash_status.setText(f"已绑定客户端：{custom_exe}")
            self.lbl_clash_status.setStyleSheet("font-size: 11.5px; font-weight: 600; color: #16A34A;")
        elif cl.installed:
            self.btn_clash_action.setText("打开 Clash")
            if cl.running:
                port_s = f" · {cl.proxy_addr}" if cl.proxy_addr else ""
                self.lbl_clash_status.setText(f"Clash Verge：● 运行中{port_s}")
                self.lbl_clash_status.setStyleSheet("font-size: 11.5px; font-weight: 600; color: #16A34A;")
            else:
                self.lbl_clash_status.setText("Clash Verge：已安装（也可点「选择客户端 .exe」绑定 PPVPN 等软件）")
                self.lbl_clash_status.setStyleSheet("font-size: 11.5px; color: #6B7280;")
        else:
            self.btn_clash_action.setText("安装 Clash")
            self.lbl_clash_status.setText("未检测到 Clash（可点「选择客户端 .exe」绑定其他代理软件或安装 Clash）")
            self.lbl_clash_status.setStyleSheet("font-size: 11.5px; color: #D97706;")

        self.btn_dep_clash_open.setText("打开 Clash Verge" if cl.installed else "一键安装 Clash Verge")
        cl_inst = f"{cl.installer_path.name} ({cl.installer_size_mb} MB)" if cl.installer_path else "未找到安装包"
        self.lbl_dep_clash.setText(
            f"{'已安装：' + str(cl.exe_path) if cl.installed else '未安装'}  |  内置安装包：{cl_inst}"
        )

    def _on_rvpn_action(self) -> None:
        st = self._rvpn_status or detect_residential_vpn(self.deps_dir)
        ok, msg = open_or_install_app(st)
        if not ok:
            QMessageBox.warning(self, "Residential VPN", msg)
        elif not st.installed:
            QMessageBox.information(self, "启动安装", msg)

    def _on_synergy_client_launch(self) -> None:
        custom_exe = Path(self.config.custom_client_exe) if self.config.custom_client_exe else None
        if custom_exe and custom_exe.exists():
            ok, msg = launch_via_explorer(custom_exe)
            if not ok:
                QMessageBox.warning(self, "启动客户端失败", msg)
            else:
                # Re-detect its no-auth port shortly after launch
                QTimer.singleShot(1500, lambda p=custom_exe: self._auto_link_exe_port_async(p))
            return
        self._on_clash_action()

    def _on_pick_custom_client(self) -> None:
        menu = QMenu(self)
        detected = detect_common_third_party_clients()
        for label, exe_p in detected:
            act = QAction(f"{label}  ({exe_p.name})", self)
            act.triggered.connect(lambda _=False, p=exe_p: self._bind_custom_client_exe(p))
            menu.addAction(act)
        if detected:
            menu.addSeparator()
        act_browse = QAction("浏览选择电脑上的任意客户端 .exe ...", self)
        act_browse.triggered.connect(self._browse_custom_client_exe)
        menu.addAction(act_browse)
        if self.config.custom_client_exe:
            act_clear = QAction("恢复默认（Clash Verge）", self)
            act_clear.triggered.connect(self._clear_custom_client_exe)
            menu.addAction(act_clear)
        menu.exec(self.btn_pick_client.mapToGlobal(self.btn_pick_client.rect().bottomLeft()))

    def _browse_custom_client_exe(self) -> None:
        path_str, _ = QFileDialog.getOpenFileName(
            self,
            "选择要协同调用的 VPN / 代理客户端 (.exe)",
            r"C:\Program Files",
            "可执行程序 (*.exe)",
        )
        if path_str:
            self._bind_custom_client_exe(Path(path_str))

    def _clear_custom_client_exe(self) -> None:
        self.config.custom_client_exe = ""
        self.config.save(self.config_path)
        self._refresh_apps_async()

    def _bind_custom_client_exe(self, exe_path: Path) -> None:
        self._user_paused_local_proxy = False
        self.config.custom_client_exe = str(exe_path)
        self.config.save(self.config_path)
        self.btn_clash_action.setText(f"打开 {exe_path.stem}")
        self.lbl_clash_status.setText(f"已绑定客户端：{exe_path}")
        self.lbl_clash_status.setStyleSheet("font-size: 11.5px; font-weight: 600; color: #16A34A;")
        self.lbl_local_proxy_state.setText(f"正在自动连接 {exe_path.name} 并获取免密端口...")
        self.lbl_local_proxy_state.setStyleSheet("color: #2563EB; font-size: 11.5px;")
        self._auto_link_exe_port_async(exe_path, auto_launch=True)

    def _auto_link_exe_port_async(self, exe_path: Path, auto_launch: bool = False) -> None:
        listen_port = self.config.listen_port

        def _job() -> None:
            url = detect_noauth_proxy_for_exe(exe_path, exclude_ports=(listen_port,))
            if url:
                self._signals.local_proxy_probed.emit(True, f"AUTO_LINK|{url}|{exe_path.name}")
                return

            if auto_launch and exe_path.exists():
                launch_via_explorer(exe_path)
                # Poll up to 12 seconds for the launched client to bring up its no-auth port
                for _ in range(12):
                    time.sleep(1.0)
                    url = detect_noauth_proxy_for_exe(exe_path, exclude_ports=(listen_port,))
                    if url:
                        self._signals.local_proxy_probed.emit(True, f"AUTO_LINK|{url}|{exe_path.name}")
                        return

            self._signals.local_proxy_probed.emit(
                False, f"已绑定 {exe_path.name}（启动并连接节点后会自动写入端口并开启协同）"
            )

        threading.Thread(target=_job, daemon=True).start()

    def _on_clash_action(self) -> None:
        st = self._clash_status or detect_clash_verge(self.deps_dir)
        ok, msg = open_or_install_app(st)
        if not ok:
            QMessageBox.warning(self, "Clash Verge", msg)
        elif not st.installed:
            QMessageBox.information(self, "启动安装", msg)

    def _on_local_proxy_toggled(self, enabled: bool) -> None:
        self._user_paused_local_proxy = not enabled
        url = self.edit_local_proxy.text().strip()
        ok, info = self.engine.set_local_proxy(enabled, url)
        if not ok:
            self.sw_local_proxy.setChecked(False, animate=True)
            QMessageBox.warning(self, "本地代理地址错误", info)
            return
        self.config.save(self.config_path)
        if enabled:
            self.edit_local_proxy.setText(info)
            self.lbl_local_proxy_state.setText(f"● 已开启协同转发：{info}（离线时自动回退直连）")
            self.lbl_local_proxy_state.setStyleSheet("color: #16A34A; font-size: 11.5px; font-weight: 600;")
        else:
            self.lbl_local_proxy_state.setText("已手动暂停协同转发（可随时重新开启或切换客户端 .exe）")
            self.lbl_local_proxy_state.setStyleSheet("color: #6B7280; font-size: 11.5px;")

    def _on_apply_local_proxy(self) -> None:
        self._user_paused_local_proxy = False
        url = self.edit_local_proxy.text().strip()
        ok, info = self.engine.set_local_proxy(True, url)
        if not ok:
            QMessageBox.warning(self, "本地代理地址错误", info)
            return
        self.sw_local_proxy.setChecked(True, animate=True)
        self.edit_local_proxy.setText(info)
        self.config.save(self.config_path)
        self.lbl_local_proxy_state.setText(f"● 已应用并开启协同转发：{info}（离线时自动回退直连）")
        self.lbl_local_proxy_state.setStyleSheet("color: #16A34A; font-size: 11.5px; font-weight: 600;")

    def _on_test_local_proxy(self) -> None:
        url = self.edit_local_proxy.text().strip()
        self.lbl_local_proxy_state.setText(f"正在检测 {url} ...")
        self.lbl_local_proxy_state.setStyleSheet("color: #2563EB; font-size: 11.5px;")

        def _worker() -> None:
            ok, msg = probe_local_proxy_endpoint(url)
            self._signals.local_proxy_probed.emit(ok, msg)

        threading.Thread(target=_worker, daemon=True).start()

    def _on_local_proxy_probed(self, ok: bool, msg: str) -> None:
        if ok and msg.startswith("AUTO_LINK|"):
            _, url, exe_name = msg.split("|", 2)
            self.edit_local_proxy.setText(url)
            self._on_apply_local_proxy()
            self.lbl_local_proxy_state.setText(f"✓ 已自动绑定 {exe_name} 免密端口：{url}（无需账号密码）")
            self.lbl_local_proxy_state.setStyleSheet("color: #16A34A; font-size: 11.5px; font-weight: 600;")
            return
        if ok:
            self.lbl_local_proxy_state.setText(f"✓ {msg}")
            self.lbl_local_proxy_state.setStyleSheet("color: #16A34A; font-size: 11.5px; font-weight: 600;")
        else:
            self.lbl_local_proxy_state.setText(f"✗ {msg}")
            self.lbl_local_proxy_state.setStyleSheet("color: #DC2626; font-size: 11.5px; font-weight: 600;")

    def _on_scan_local_proxies(self) -> None:
        self.btn_scan_local_proxy.setEnabled(False)
        self.btn_scan_local_proxy.setText("探测中...")

        def _worker() -> None:
            exclude = (self.config.listen_port,)
            st = self.engine.get_stats()
            if st.upstream_addr and ":" in st.upstream_addr:
                try:
                    exclude = exclude + (int(st.upstream_addr.rsplit(":", 1)[1]),)
                except ValueError:
                    pass
            found = scan_local_proxies(exclude_ports=exclude)
            self._signals.local_proxies_scanned.emit(found)

        threading.Thread(target=_worker, daemon=True).start()

    def _on_local_proxies_scanned(self, found: list) -> None:
        self.btn_scan_local_proxy.setEnabled(True)
        self.btn_scan_local_proxy.setText("探测免密端口")
        if not found:
            self.lbl_local_proxy_state.setText("未扫描到活跃本地代理端口（7891/7897/7890/10808 等），请先打开代理客户端。")
            self.lbl_local_proxy_state.setStyleSheet("color: #D97706; font-size: 11.5px;")
            return

        menu = QMenu(self)
        for url, desc in found:
            act = QAction(f"{url}   ({desc})", self)
            act.triggered.connect(lambda _=False, u=url: self._select_scanned_local_proxy(u))
            menu.addAction(act)
        menu.exec(self.btn_scan_local_proxy.mapToGlobal(self.btn_scan_local_proxy.rect().bottomLeft()))

    def _select_scanned_local_proxy(self, url: str) -> None:
        self.edit_local_proxy.setText(url)
        self._on_apply_local_proxy()

    def _on_copy_self_proxy(self) -> None:
        addr = f"http://{self.config.listen_host}:{self.config.listen_port}"
        QApplication.clipboard().setText(addr)
        QMessageBox.information(self, "已复制", f"已复制本机分流代理地址：\n{addr}\n可在其他应用中直接填写使用。")

    def _run_installer_force(self, which: str) -> None:
        st = detect_residential_vpn(self.deps_dir) if which == "rvpn" else detect_clash_verge(self.deps_dir)
        if st.installer_path and st.installer_path.exists():
            launch_path = stage_installer_for_launch(st.installer_path)
            os.startfile(str(launch_path))
        else:
            QMessageBox.warning(self, "缺少安装包", f"未找到 {st.name} 的内置安装包。")

    def _open_deps_dir(self) -> None:
        self.deps_dir.mkdir(parents=True, exist_ok=True)
        # In frozen exe mode, stage bundled installers into persistent deps dir so user can see/copy them
        if is_frozen():
            for st in (detect_residential_vpn(self.deps_dir), detect_clash_verge(self.deps_dir)):
                if st.installer_path and st.installer_path.exists():
                    try:
                        stage_installer_for_launch(st.installer_path)
                    except Exception:
                        pass
        os.startfile(str(self.deps_dir))

    def _on_update_geoip(self) -> None:
        if self._updating_geoip:
            return
        self._updating_geoip = True
        self.btn_update_geoip.setEnabled(False)
        self.btn_update_geoip.setText("更新中...")

        def _worker() -> None:
            st = self.engine.get_stats()
            upstream = f"http://{st.upstream_addr}" if st.upstream_addr else None
            try:
                _, url = download_geoip_cn(self.geoip_path, upstream_proxy=upstream)
                raw, merged = self.engine.reload_geoip()
                self.config.geoip_updated_at = time.strftime("%Y-%m-%d %H:%M")
                self.config.save(self.config_path)
                self._signals.geoip_done.emit(
                    True, f"GeoIP2-CN 更新成功！\n共 {raw} 条 CIDR（合并为 {merged} 个区间）\n来源：{url}"
                )
            except Exception as exc:
                self._signals.geoip_done.emit(False, str(exc))

        threading.Thread(target=_worker, daemon=True).start()

    def _on_geoip_done(self, ok: bool, msg: str) -> None:
        self._updating_geoip = False
        self.btn_update_geoip.setEnabled(True)
        self.btn_update_geoip.setText("更新 GeoIP2-CN")
        self._sync_mode_buttons()
        if ok:
            QMessageBox.information(self, "更新成功", msg)
        else:
            QMessageBox.warning(self, "更新失败", msg)

    def _on_save_rules(self) -> None:
        wl = self.wl_edit.toPlainText().splitlines()
        dl = self.dl_edit.toPlainText().splitlines()
        self.engine.update_rules(wl, dl)
        self._sync_rules_editors()
        self.config.save(self.config_path)
        QMessageBox.information(
            self,
            "已保存",
            f"规则已热生效：白名单 {len(self.config.whitelist)} 条，强制直连 {len(self.config.direct)} 条。",
        )

    def _add_selected_log_host(self, target_list: str) -> None:
        row = self.log_table.currentRow()
        if row < 0:
            return
        item = self.log_table.item(row, 3)
        if not item:
            return
        host = normalize_rule(item.text())
        if not host or host in ("系统", "系统代理", "residentialvpn", "应用分流"):
            return

        wl = list(self.engine.whitelist.rules)
        dl = list(self.engine.direct.rules)
        if target_list == "whitelist":
            if host not in wl:
                wl.append(host)
            if host in dl:
                dl.remove(host)
        else:
            if host not in dl:
                dl.append(host)
            if host in wl:
                wl.remove(host)

        self.engine.update_rules(wl, dl)
        self._sync_rules_editors()
        self.config.save(self.config_path)

    def _on_add_selected_log_app_menu(self) -> None:
        row = self.log_table.currentRow()
        if row < 0:
            QMessageBox.information(self, "提示", "请先在日志列表中选中一行带来源应用的记录。")
            return
        proc_item = self.log_table.item(row, 1)
        proc = normalize_app_name(proc_item.text() if proc_item else "")
        if not proc or proc == "-.exe":
            QMessageBox.information(self, "提示", "该日志行未识别到具体应用进程。")
            return
        menu = QMenu(self)
        for code, label in self.APP_POLICY_OPTIONS:
            act = QAction(f"{proc}  →  {label}", self)
            act.triggered.connect(lambda _=False, p=proc, c=code: self._apply_app_rule_from_log(p, c))
            menu.addAction(act)
        menu.exec(self.btn_log_app_rule.mapToGlobal(self.btn_log_app_rule.rect().bottomLeft()))

    def _apply_app_rule_from_log(self, proc: str, policy: str) -> None:
        ok, _ = self.engine.set_app_rule(proc, policy)
        if ok:
            self._rebuild_app_rules_table()
            self.config.save(self.config_path)

    def _apply_log_filter(self, keyword: str) -> None:
        kw = keyword.strip().lower()
        for r in range(self.log_table.rowCount()):
            proc_item = self.log_table.item(r, 1)
            host_item = self.log_table.item(r, 3)
            reason_item = self.log_table.item(r, 4)
            txt = f"{proc_item.text() if proc_item else ''} {host_item.text() if host_item else ''} {reason_item.text() if reason_item else ''}".lower()
            self.log_table.setRowHidden(r, bool(kw) and kw not in txt)

    def _on_probe_all_sites(self) -> None:
        for name, tile in self._site_tiles.items():
            self._on_probe_single_site(name, tile.url)

    def _on_probe_single_site(self, name: str, url: str) -> None:
        tile = self._site_tiles.get(name)
        if tile:
            tile.set_testing()
        proxy_addr = f"{self.config.listen_host}:{self.config.listen_port}"

        def _worker() -> None:
            host = normalize_rule(url)
            action, _ = asyncio.run(self.engine.decide_route(host))
            route_lbl = "住宅" if action == "VPN" else ("本地" if action == "LOCAL_PROXY" else "直连")
            ok, ms, _ = probe_site_via_proxy(url, proxy_addr)
            self._signals.site_probed.emit(name, ok, ms, route_lbl)

        threading.Thread(target=_worker, daemon=True).start()

    def _on_site_probed(self, name: str, ok: bool, ms: int, route_lbl: str) -> None:
        tile = self._site_tiles.get(name)
        if tile:
            tile.set_result(ok, ms, route_lbl)

    def _refresh_ip_async(self) -> None:
        self.lbl_ip_country.setText("查询中...")

        def _worker() -> None:
            st = self.engine.get_stats()
            info = fetch_ip_info(st.upstream_addr)
            self._signals.ip_fetched.emit(info)

        threading.Thread(target=_worker, daemon=True).start()

    def _on_ip_fetched(self, info: dict) -> None:
        self._ip_info = info
        if not info:
            self.lbl_ip_country.setText("未获取到出口 IP")
            self.lbl_ip_addr.setText("IP: -")
            self.lbl_ip_isp.setText("服务商：请确认 Residential VPN 已连接")
            self.lbl_ip_org.setText("组织：-")
            self.lbl_ip_asn.setText("自治域：-")
            self.lbl_ip_loc.setText("位置：-")
            return
        self.lbl_ip_country.setText(f"{info.get('countryCode', '')}  {info.get('country', '-')}")
        self.lbl_ip_isp.setText(f"服务商：{info.get('isp', '-')}")
        self.lbl_ip_org.setText(f"组织：{info.get('org', '-')}")
        self.lbl_ip_asn.setText(f"自治域：{info.get('asn', '-')}")
        self.lbl_ip_loc.setText(f"位置：{info.get('city', '-')}, {info.get('country', '-')}")
        self._render_ip_mask()

    def _toggle_ip_mask(self) -> None:
        self._ip_visible = not self._ip_visible
        self._render_ip_mask()

    def _render_ip_mask(self) -> None:
        ip = self._ip_info.get("ip", "")
        if not ip:
            self.lbl_ip_addr.setText("IP: •••.•••.•••.•••")
        elif self._ip_visible:
            self.lbl_ip_addr.setText(f"IP: {ip}")
        else:
            self.lbl_ip_addr.setText("IP: •••.•••.•••.•••")

    def _on_emergency_restore_proxy(self) -> None:
        dlg = CleanupProgressDialog(
            stop_router_fn=self.engine.stop if self.engine.get_stats().running else None,
            exit_after=False,
            app_icon=self._app_icon,
            handoff_proxy_url=self.config.local_proxy_url if self.config.local_proxy_enabled else None,
            parent=self,
        )
        dlg.exec()
        self._refresh_apps_async()
        self._tick_ui()

    # ------------------------------------------------------------------
    # Periodic UI Telemetry Refresh (500ms)
    # ------------------------------------------------------------------
    def _tick_ui(self) -> None:
        st = self.engine.get_stats()

        # Drain log events
        kw = self.log_search.text().strip().lower()
        inserted = 0
        while inserted < 60:
            try:
                ev: RouteEvent = self.engine.events.get_nowait()
            except queue.Empty:
                break
            self._insert_log_row(ev, kw)
            inserted += 1

        if self.log_table.rowCount() > MAX_LOG_ROWS:
            self.log_table.setRowCount(MAX_LOG_ROWS)

        # Speed & sparkline calculation
        now = time.monotonic()
        dt = max(0.1, now - self._last_sample_ts)
        up_bps = max(0.0, (st.bytes_up - self._last_up_bytes) / dt)
        dn_bps = max(0.0, (st.bytes_down - self._last_down_bytes) / dt)
        self._last_up_bytes = st.bytes_up
        self._last_down_bytes = st.bytes_down
        self._last_sample_ts = now

        self.sparkline.push_sample(up_bps, dn_bps)
        u_val, u_unit = _fmt_speed(up_bps)
        d_val, d_unit = _fmt_speed(dn_bps)
        t_val, t_unit = _fmt_bytes(st.bytes_up + st.bytes_down)
        self.lbl_up_val.setText(u_val)
        self.lbl_up_unit.setText(u_unit)
        self.lbl_dn_val.setText(d_val)
        self.lbl_dn_unit.setText(d_unit)
        self.lbl_tot_val.setText(t_val)
        self.lbl_tot_unit.setText(t_unit)

        # Update status buttons & info card
        self._style_seg_btn(self.btn_proxy_toggle, st.running)
        self.btn_proxy_toggle.setText("● 系统代理分流" if st.running else "○ 分流已停止")
        self._style_seg_btn(self.btn_tray_mode, self.config.minimize_to_tray)

        if st.running:
            if st.sysproxy_active:
                self.lbl_net_hint.setText(
                    f"分流代理已接管 {st.listen_addr}，活跃连接 {st.active_connections} 个；关闭窗口自动隐藏至托盘后台运行。"
                )
                self.lbl_net_hint.setStyleSheet("color: #2563EB; font-size: 12px;")
            else:
                self.lbl_net_hint.setText(
                    "⚠ 系统代理未生效（被安全软件/权限拦截 WinError 5），当前不会捕获其他应用流量；"
                    "请将本目录加入火绒信任区或以管理员身份运行，放行后将自动接管。"
                )
                self.lbl_net_hint.setStyleSheet("color: #D97706; font-size: 12px; font-weight: 600;")
            uptime = int(max(0.0, time.time() - st.started_at)) if st.started_at else 0
            self.lbl_info_uptime.setText(_fmt_uptime(uptime))
        else:
            self.lbl_net_hint.setText("分流代理已停止，Windows 系统代理已关闭。点击上方「分流已停止」按钮重新开启。")
            self.lbl_net_hint.setStyleSheet("color: #6B7280; font-size: 12px;")
            self.lbl_info_uptime.setText("已停止")

        self.lbl_rvpn_req.setText(
            f"住宅VPN：{st.vpn_requests}  |  本地代理：{st.local_proxy_requests}  |  直连：{st.direct_requests}"
        )
        self.lbl_info_upstream.setText(st.upstream_addr or "未连接")
        self.lbl_info_counts.setText(f"VPN {st.vpn_requests} · 本地 {st.local_proxy_requests} · 直连 {st.direct_requests}")

        mode_name = "白名单模式" if st.mode == "whitelist" else "大陆 IP 直连"
        self.tray.setToolTip(
            f"Jerry 分流 ({mode_name})\n"
            f"分流代理：{st.listen_addr if st.running else '已停止'}\n"
            f"住宅VPN：{st.upstream_addr or '未连接'}"
        )

    def _insert_log_row(self, ev: RouteEvent, kw: str) -> None:
        self.log_table.insertRow(0)
        label_map = {
            "VPN": ("住宅VPN", "#7E22CE"),
            "LOCAL_PROXY": ("本地代理", "#0284C7"),
            "DIRECT": ("直连", "#15803D"),
            "INFO": ("系统", "#1677FF"),
            "WARN": ("提醒", "#D97706"),
            "ERROR": ("错误", "#DC2626"),
        }
        lbl_text, color_hex = label_map.get(ev.action, (ev.action, "#374151"))
        host_disp = f"{ev.host}:{ev.port}" if ev.port and ev.action in ("VPN", "LOCAL_PROXY", "DIRECT", "ERROR") else ev.host

        it_time = QTableWidgetItem(ev.timestamp)
        it_proc = QTableWidgetItem(ev.process_name or "-")
        it_act = QTableWidgetItem(lbl_text)
        it_host = QTableWidgetItem(host_disp)
        it_reason = QTableWidgetItem(ev.reason)

        it_proc.setFont(QFont("Consolas", 9))
        it_proc.setForeground(QColor("#374151" if ev.process_name else "#9CA3AF"))
        it_act.setForeground(QColor(color_hex))
        font_bold = QFont("Microsoft YaHei UI", 9)
        font_bold.setBold(True)
        it_act.setFont(font_bold)
        it_host.setFont(QFont("Consolas", 9))

        self.log_table.setItem(0, 0, it_time)
        self.log_table.setItem(0, 1, it_proc)
        self.log_table.setItem(0, 2, it_act)
        self.log_table.setItem(0, 3, it_host)
        self.log_table.setItem(0, 4, it_reason)

        if kw and kw not in f"{ev.process_name} {host_disp} {ev.reason}".lower():
            self.log_table.setRowHidden(0, True)
