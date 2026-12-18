"""Modern Clash-Verge-styled progress dialog for shutdown cleanup & connectivity verification."""

from __future__ import annotations

import threading
from typing import Callable, Dict, Optional

from PySide6.QtCore import QObject, Qt, QTimer, Signal
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import (
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QProgressBar,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from core.network_cleanup import CleanupReport, run_full_shutdown_cleanup


class _CleanupSignals(QObject):
    progress = Signal(int, str, str)
    finished = Signal(object)


class CleanupProgressDialog(QDialog):
    """Guided cleanup modal with progress bar, 4-step checklist, and live connectivity results."""

    STEP_ORDER = ["router", "vpn", "proxy", "net"]
    STEP_TITLES = {
        "router": "停止本机分流代理服务",
        "vpn": "关闭后台 Residential VPN 及代理看门狗",
        "proxy": "清理本地代理、Windows 系统代理与 DNS",
        "net": "检测本地网络连通性",
    }

    def __init__(
        self,
        stop_router_fn: Optional[Callable[[], None]],
        exit_after: bool = False,
        app_icon: Optional[QIcon] = None,
        handoff_proxy_url: Optional[str] = None,
        parent: Optional[QWidget] = None,
    ) -> None:
        super().__init__(parent)
        self._stop_router_fn = stop_router_fn
        self._exit_after = exit_after
        self._handoff_proxy_url = handoff_proxy_url
        self._running = False
        self.report: Optional[CleanupReport] = None

        self._signals = _CleanupSignals()
        self._signals.progress.connect(self._on_progress)
        self._signals.finished.connect(self._on_finished)

        self._auto_close_timer = QTimer(self)
        self._auto_close_timer.setSingleShot(True)
        self._auto_close_timer.timeout.connect(self.accept)

        self.setWindowTitle("退出并恢复网络" if exit_after else "关闭分流并恢复网络")
        if app_icon and not app_icon.isNull():
            self.setWindowIcon(app_icon)
        self.setFixedWidth(500)
        self.setModal(True)
        self.setWindowFlags(
            Qt.WindowType.Dialog
            | Qt.WindowType.WindowTitleHint
            | Qt.WindowType.CustomizeWindowHint
            | Qt.WindowType.WindowStaysOnTopHint
        )

        self.setStyleSheet(
            """
            QDialog {
                background-color: #FFFFFF;
                font-family: "Microsoft YaHei UI", "Segoe UI", sans-serif;
                color: #1F2937;
            }
            QProgressBar {
                background-color: #EEF2F7;
                border: none;
                border-radius: 6px;
                height: 12px;
                text-align: center;
            }
            QProgressBar::chunk {
                background-color: #1677FF;
                border-radius: 6px;
            }
            QFrame#StepBox {
                background-color: #F8FAFC;
                border: 1px solid #ECEEF2;
                border-radius: 10px;
            }
            QFrame#ProbeBox {
                background-color: #F8FAFC;
                border: 1px solid #ECEEF2;
                border-radius: 10px;
            }
            QPushButton#PrimaryBtn {
                background-color: #1677FF;
                color: #FFFFFF;
                border: none;
                border-radius: 8px;
                padding: 8px 18px;
                font-weight: 600;
                font-size: 12.5px;
            }
            QPushButton#PrimaryBtn:hover { background-color: #4096FF; }
            QPushButton#PrimaryBtn:disabled { background-color: #93C5FD; }
            QPushButton#SoftBtn {
                background-color: #F3F4F6;
                color: #374151;
                border: 1px solid #E5E7EB;
                border-radius: 8px;
                padding: 8px 14px;
                font-weight: 500;
                font-size: 12.5px;
            }
            QPushButton#SoftBtn:hover { background-color: #E5E7EB; }
            """
        )

        self._build_ui()
        QTimer.singleShot(80, self.start_cleanup)

    def _build_ui(self) -> None:
        lay = QVBoxLayout(self)
        lay.setContentsMargins(22, 20, 22, 18)
        lay.setSpacing(12)

        # Header
        title = QLabel("正在关闭分流并清理网络环境" if not self._exit_after else "正在退出 Jerry 分流并恢复网络")
        title.setStyleSheet("font-size: 16px; font-weight: 700; color: #111827;")
        lay.addWidget(title)

        self.lbl_status = QLabel("准备开始清理...")
        self.lbl_status.setWordWrap(True)
        self.lbl_status.setStyleSheet("font-size: 12.5px; color: #4B5563;")
        lay.addWidget(self.lbl_status)

        # Progress bar + percentage
        p_row = QHBoxLayout()
        p_row.setSpacing(10)
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.setTextVisible(False)
        p_row.addWidget(self.progress_bar, 1)

        self.lbl_pct = QLabel("0%")
        self.lbl_pct.setFixedWidth(42)
        self.lbl_pct.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        self.lbl_pct.setStyleSheet("font-family: Consolas; font-size: 13px; font-weight: 700; color: #1677FF;")
        p_row.addWidget(self.lbl_pct)
        lay.addLayout(p_row)

        # 4-Step Checklist Box
        step_box = QFrame()
        step_box.setObjectName("StepBox")
        sb_lay = QVBoxLayout(step_box)
        sb_lay.setContentsMargins(14, 12, 14, 12)
        sb_lay.setSpacing(8)

        self._step_icons: Dict[str, QLabel] = {}
        self._step_labels: Dict[str, QLabel] = {}
        for key in self.STEP_ORDER:
            row = QHBoxLayout()
            row.setSpacing(8)
            ic = QLabel("○")
            ic.setFixedWidth(18)
            ic.setAlignment(Qt.AlignmentFlag.AlignCenter)
            ic.setStyleSheet("color: #9CA3AF; font-size: 13px; font-weight: 700;")
            lbl = QLabel(self.STEP_TITLES[key])
            lbl.setStyleSheet("color: #6B7280; font-size: 12.5px;")
            row.addWidget(ic)
            row.addWidget(lbl, 1)
            sb_lay.addLayout(row)
            self._step_icons[key] = ic
            self._step_labels[key] = lbl
        lay.addWidget(step_box)

        # Connectivity Probe Result Box
        self.probe_box = QFrame()
        self.probe_box.setObjectName("ProbeBox")
        self.probe_lay = QVBoxLayout(self.probe_box)
        self.probe_lay.setContentsMargins(14, 10, 14, 10)
        self.probe_lay.setSpacing(5)
        self.lbl_probe_placeholder = QLabel("等待清理完成后自动检测本地网络连通性...")
        self.lbl_probe_placeholder.setStyleSheet("color: #9CA3AF; font-size: 12px;")
        self.probe_lay.addWidget(self.lbl_probe_placeholder)
        lay.addWidget(self.probe_box)

        # Summary Banner
        self.lbl_summary = QLabel("")
        self.lbl_summary.setWordWrap(True)
        self.lbl_summary.setVisible(False)
        lay.addWidget(self.lbl_summary)

        # Footer Buttons
        btn_row = QHBoxLayout()
        btn_row.addStretch()
        self.btn_retry = QPushButton("重新清理并检测")
        self.btn_retry.setObjectName("SoftBtn")
        self.btn_retry.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_retry.setEnabled(False)
        self.btn_retry.clicked.connect(self.start_cleanup)
        btn_row.addWidget(self.btn_retry)

        self.btn_done = QPushButton("立即退出" if self._exit_after else "完成")
        self.btn_done.setObjectName("PrimaryBtn")
        self.btn_done.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_done.setEnabled(False)
        self.btn_done.clicked.connect(self.accept)
        btn_row.addWidget(self.btn_done)
        lay.addLayout(btn_row)

    def start_cleanup(self) -> None:
        if self._running:
            return
        self._running = True
        self._auto_close_timer.stop()
        self.btn_retry.setEnabled(False)
        self.btn_done.setEnabled(False)
        self.lbl_summary.setVisible(False)
        self.progress_bar.setValue(0)
        self.lbl_pct.setText("0%")

        for key in self.STEP_ORDER:
            self._step_icons[key].setText("○")
            self._step_icons[key].setStyleSheet("color: #9CA3AF; font-size: 13px; font-weight: 700;")
            self._step_labels[key].setStyleSheet("color: #6B7280; font-size: 12.5px;")

        self._clear_probe_rows("正在准备检测...")

        def _worker() -> None:
            rep = run_full_shutdown_cleanup(
                stop_router_fn=self._stop_router_fn,
                stop_vpn=True,
                on_progress=lambda pct, step, msg: self._signals.progress.emit(pct, step, msg),
                handoff_proxy_url=self._handoff_proxy_url,
            )
            self._signals.finished.emit(rep)

        threading.Thread(target=_worker, daemon=True).start()

    def _clear_probe_rows(self, placeholder: str = "") -> None:
        while self.probe_lay.count():
            item = self.probe_lay.takeAt(0)
            w = item.widget()
            if w is not None:
                w.deleteLater()
        if placeholder:
            lbl = QLabel(placeholder)
            lbl.setStyleSheet("color: #9CA3AF; font-size: 12px;")
            self.probe_lay.addWidget(lbl)

    def _on_progress(self, pct: int, step_key: str, msg: str) -> None:
        self.progress_bar.setValue(pct)
        self.lbl_pct.setText(f"{pct}%")
        self.lbl_status.setText(msg)

        if step_key == "done":
            for k in self.STEP_ORDER:
                self._step_icons[k].setText("✓")
                self._step_icons[k].setStyleSheet("color: #16A34A; font-size: 13px; font-weight: 800;")
                self._step_labels[k].setStyleSheet("color: #15803D; font-size: 12.5px; font-weight: 600;")
            return

        if step_key in self.STEP_ORDER:
            curr_idx = self.STEP_ORDER.index(step_key)
            for idx, k in enumerate(self.STEP_ORDER):
                if idx < curr_idx:
                    self._step_icons[k].setText("✓")
                    self._step_icons[k].setStyleSheet("color: #16A34A; font-size: 13px; font-weight: 800;")
                    self._step_labels[k].setStyleSheet("color: #15803D; font-size: 12.5px; font-weight: 600;")
                elif idx == curr_idx:
                    self._step_icons[k].setText("◐")
                    self._step_icons[k].setStyleSheet("color: #1677FF; font-size: 13px; font-weight: 800;")
                    self._step_labels[k].setStyleSheet("color: #1677FF; font-size: 12.5px; font-weight: 700;")

    def _on_finished(self, report: CleanupReport) -> None:
        self._running = False
        self.report = report
        self._clear_probe_rows()

        for p in report.probes:
            row_w = QWidget()
            rl = QHBoxLayout(row_w)
            rl.setContentsMargins(0, 0, 0, 0)
            name_lbl = QLabel(f"{'✓' if p.ok else '✗'}  {p.name}")
            name_lbl.setStyleSheet(
                f"color: {'#15803D' if p.ok else '#DC2626'}; font-size: 12px; font-weight: 600;"
            )
            val_lbl = QLabel(f"{p.latency_ms} ms ({p.detail})" if p.ok else f"不可达 ({p.detail})")
            val_lbl.setStyleSheet(
                f"color: {'#16A34A' if p.ok else '#DC2626'}; font-size: 12px; font-family: Consolas, 'Microsoft YaHei UI';"
            )
            rl.addWidget(name_lbl)
            rl.addStretch()
            rl.addWidget(val_lbl)
            self.probe_lay.addWidget(row_w)

        self.lbl_summary.setVisible(True)
        if report.ok:
            self.lbl_summary.setText(f"✓ {report.summary}")
            self.lbl_summary.setStyleSheet(
                "background-color: #DCFCE7; color: #15803D; border-radius: 8px; padding: 8px 12px; font-size: 12.5px; font-weight: 600;"
            )
            if self._exit_after:
                self.btn_done.setText("完成并退出 (2s)")
                self._auto_close_timer.start(2000)
        else:
            self.lbl_summary.setText(f"⚠ {report.summary}")
            self.lbl_summary.setStyleSheet(
                "background-color: #FEF3C7; color: #B45309; border-radius: 8px; padding: 8px 12px; font-size: 12.5px; font-weight: 600;"
            )

        self.btn_retry.setEnabled(True)
        self.btn_done.setEnabled(True)
        self.adjustSize()
