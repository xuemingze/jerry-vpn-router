"""Custom modern Qt widgets styled after Clash Verge (cards, toggle switches, sparkline, tiles)."""

from __future__ import annotations

from collections import deque
from typing import Deque, Optional

from PySide6.QtCore import (
    Property,
    QEasingCurve,
    QPointF,
    QPropertyAnimation,
    QRectF,
    QSize,
    Qt,
    Signal,
)
from PySide6.QtGui import QBrush, QColor, QLinearGradient, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import (
    QFrame,
    QGraphicsDropShadowEffect,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)


class Card(QFrame):
    """Pure white rounded card with subtle elevation shadow."""

    def __init__(self, parent: Optional[QWidget] = None, padding: int = 16) -> None:
        super().__init__(parent)
        self.setObjectName("Card")
        self.setStyleSheet(
            """
            QFrame#Card {
                background-color: #FFFFFF;
                border: 1px solid #ECEEF2;
                border-radius: 12px;
            }
            QFrame#Card QLabel {
                background-color: transparent;
            }
            """
        )
        shadow = QGraphicsDropShadowEffect(self)
        shadow.setBlurRadius(14)
        shadow.setOffset(0, 2)
        shadow.setColor(QColor(15, 23, 42, 16))
        self.setGraphicsEffect(shadow)

        self.body = QVBoxLayout(self)
        self.body.setContentsMargins(padding, padding, padding, padding)
        self.body.setSpacing(10)


class ToggleSwitch(QWidget):
    """Smooth animated pill toggle switch (Clash Verge / Fluent style)."""

    toggled = Signal(bool)

    def __init__(self, checked: bool = False, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._checked = checked
        self._offset = 1.0 if checked else 0.0
        self.setFixedSize(44, 24)
        self.setCursor(Qt.CursorShape.PointingHandCursor)

        self._anim = QPropertyAnimation(self, b"thumb_offset", self)
        self._anim.setDuration(160)
        self._anim.setEasingCurve(QEasingCurve.Type.OutCubic)

    def _get_offset(self) -> float:
        return self._offset

    def _set_offset(self, val: float) -> None:
        self._offset = val
        self.update()

    thumb_offset = Property(float, _get_offset, _set_offset)

    def isChecked(self) -> bool:
        return self._checked

    def setChecked(self, checked: bool, animate: bool = False) -> None:
        if self._checked == checked:
            return
        self._checked = checked
        target = 1.0 if checked else 0.0
        if animate:
            self._anim.stop()
            self._anim.setStartValue(self._offset)
            self._anim.setEndValue(target)
            self._anim.start()
        else:
            self._offset = target
            self.update()

    def mouseReleaseEvent(self, event) -> None:
        if event.button() == Qt.MouseButton.LeftButton:
            self.setChecked(not self._checked, animate=True)
            self.toggled.emit(self._checked)
        super().mouseReleaseEvent(event)

    def paintEvent(self, event) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)

        w, h = self.width(), self.height()
        radius = h / 2.0

        # Interpolate track color from #CBD5E1 to #1677FF
        t = self._offset
        r = int(203 + (22 - 203) * t)
        g = int(213 + (119 - 213) * t)
        b = int(225 + (255 - 225) * t)

        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(r, g, b))
        p.drawRoundedRect(QRectF(0, 0, w, h), radius, radius)

        margin = 3.0
        knob_d = h - margin * 2
        knob_x = margin + (w - knob_d - margin * 2) * t
        p.setBrush(QColor("#FFFFFF"))
        p.drawEllipse(QRectF(knob_x, margin, knob_d, knob_d))
        p.end()


class TrafficSparkline(QWidget):
    """Dual-curve real-time upload/download sparkline chart (sidebar bottom)."""

    def __init__(self, max_points: int = 36, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._max_points = max_points
        self._down: Deque[float] = deque([0.0] * max_points, maxlen=max_points)
        self._up: Deque[float] = deque([0.0] * max_points, maxlen=max_points)
        self.setFixedHeight(52)

    def push_sample(self, up_bps: float, down_bps: float) -> None:
        self._up.append(max(0.0, up_bps))
        self._down.append(max(0.0, down_bps))
        self.update()

    def paintEvent(self, event) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)

        w = float(self.width())
        h = float(self.height())
        pad_top = 6.0
        pad_bot = 4.0
        plot_h = max(10.0, h - pad_top - pad_bot)

        # Subtle horizontal guide lines
        p.setPen(QPen(QColor("#EEF1F5"), 1.0))
        p.drawLine(QPointF(0, pad_top), QPointF(w, pad_top))
        p.drawLine(QPointF(0, pad_top + plot_h * 0.5), QPointF(w, pad_top + plot_h * 0.5))
        p.drawLine(QPointF(0, h - pad_bot), QPointF(w, h - pad_bot))

        peak = max(max(self._down), max(self._up), 1024.0)  # min scale 1 KB/s

        def draw_series(values: Deque[float], stroke_hex: str, fill_alpha: int) -> None:
            pts = []
            n = len(values)
            step = w / max(1, n - 1)
            for i, val in enumerate(values):
                x = i * step
                y = h - pad_bot - (val / peak) * plot_h
                pts.append(QPointF(x, y))

            path = QPainterPath()
            path.moveTo(pts[0])
            for i in range(1, len(pts)):
                prev = pts[i - 1]
                curr = pts[i]
                mid_x = (prev.x() + curr.x()) / 2.0
                path.cubicTo(QPointF(mid_x, prev.y()), QPointF(mid_x, curr.y()), curr)

            if fill_alpha > 0:
                fill_path = QPainterPath(path)
                fill_path.lineTo(QPointF(w, h - pad_bot))
                fill_path.lineTo(QPointF(0, h - pad_bot))
                fill_path.closeSubpath()
                grad = QLinearGradient(0, pad_top, 0, h - pad_bot)
                c1 = QColor(stroke_hex)
                c1.setAlpha(fill_alpha)
                c2 = QColor(stroke_hex)
                c2.setAlpha(0)
                grad.setColorAt(0.0, c1)
                grad.setColorAt(1.0, c2)
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(QBrush(grad))
                p.drawPath(fill_path)

            pen = QPen(QColor(stroke_hex), 1.7)
            pen.setCapStyle(Qt.PenCapStyle.RoundCap)
            p.setPen(pen)
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawPath(path)

        draw_series(self._up, "#FB923C", 28)
        draw_series(self._down, "#2563EB", 42)
        p.end()


def make_icon_badge(symbol: str, bg_hex: str, fg_hex: str, size: int = 30) -> QLabel:
    lbl = QLabel(symbol)
    lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
    lbl.setFixedSize(size, size)
    lbl.setStyleSheet(
        f"""
        background-color: {bg_hex};
        color: {fg_hex};
        border-radius: 8px;
        font-size: 15px;
        font-weight: bold;
        """
    )
    return lbl


def make_pill_badge(text: str, bg_hex: str, fg_hex: str) -> QLabel:
    lbl = QLabel(text)
    lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
    lbl.setStyleSheet(
        f"""
        background-color: {bg_hex};
        color: {fg_hex};
        border-radius: 10px;
        padding: 2px 10px;
        font-size: 11px;
        font-weight: 600;
        """
    )
    return lbl


class SiteTestTile(QFrame):
    """Square connectivity test tile matching Clash Verge's Website Test card."""

    clicked = Signal(str, str)  # (site_name, url)

    def __init__(
        self,
        name: str,
        url: str,
        badge_text: str,
        badge_bg: str,
        badge_fg: str,
        parent: Optional[QWidget] = None,
    ) -> None:
        super().__init__(parent)
        self.site_name = name
        self.url = url
        self.setObjectName("SiteTile")
        self.setStyleSheet(
            """
            QFrame#SiteTile {
                background-color: #F7F9FC;
                border: 1px solid #EEF1F6;
                border-radius: 10px;
            }
            QFrame#SiteTile:hover {
                border: 1px solid #BFDBFE;
                background-color: #F0F7FF;
            }
            """
        )
        self.setMinimumHeight(98)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(8, 10, 8, 8)
        lay.setSpacing(5)
        lay.setAlignment(Qt.AlignmentFlag.AlignCenter)

        icon = QLabel(badge_text)
        icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
        icon.setFixedSize(30, 30)
        icon.setStyleSheet(
            f"background-color: {badge_bg}; color: {badge_fg}; border-radius: 15px; font-weight: bold; font-size: 13px;"
        )
        lay.addWidget(icon, alignment=Qt.AlignmentFlag.AlignCenter)

        title = QLabel(name)
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        title.setStyleSheet("color: #374151; font-size: 12px; font-weight: 600; background: transparent;")
        lay.addWidget(title)

        sep = QFrame()
        sep.setFrameShape(QFrame.Shape.HLine)
        sep.setStyleSheet("background-color: #E5E7EB; max-height: 1px; border: none;")
        lay.addWidget(sep)

        self.result_btn = QPushButton("测试")
        self.result_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.result_btn.setStyleSheet(
            """
            QPushButton {
                background: transparent;
                border: none;
                color: #1677FF;
                font-size: 11.5px;
                font-weight: 600;
                padding: 1px 4px;
            }
            QPushButton:hover { color: #0958D9; }
            """
        )
        self.result_btn.clicked.connect(lambda: self.clicked.emit(self.site_name, self.url))
        lay.addWidget(self.result_btn, alignment=Qt.AlignmentFlag.AlignCenter)

    def set_testing(self) -> None:
        self.result_btn.setText("测速中...")
        self.result_btn.setStyleSheet(
            "QPushButton { background: transparent; border: none; color: #6B7280; font-size: 11px; }"
        )

    def set_result(self, ok: bool, ms: int, route_label: str = "") -> None:
        if ok:
            color = "#16A34A" if ms < 350 else ("#D97706" if ms < 900 else "#DC2626")
            txt = f"{ms}ms" if not route_label else f"{ms}ms·{route_label}"
            self.result_btn.setText(txt)
            self.result_btn.setStyleSheet(
                f"QPushButton {{ background: transparent; border: none; color: {color}; font-size: 11px; font-weight: 700; }}"
            )
        else:
            self.result_btn.setText("超时")
            self.result_btn.setStyleSheet(
                "QPushButton { background: transparent; border: none; color: #DC2626; font-size: 11px; font-weight: 700; }"
            )
