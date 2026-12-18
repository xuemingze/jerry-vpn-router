"""Jerry 分流 · Residential VPN 智能路由 — Entry Point (PySide6 + System Tray + Autostart)."""

from __future__ import annotations

import argparse
import ctypes
import sys
import traceback
from pathlib import Path

from PySide6.QtGui import QIcon
from PySide6.QtNetwork import QLocalSocket
from PySide6.QtWidgets import QApplication

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from core.paths import app_dir, assets_dir, user_data_dir
from ui.main_window import IPC_SERVER_NAME, MainWindow


def _install_crash_logger() -> None:
    def _hook(exc_type, exc_value, exc_tb) -> None:
        try:
            log_path = user_data_dir() / "crash.log"
            text = "".join(traceback.format_exception(exc_type, exc_value, exc_tb))
            log_path.write_text(text, encoding="utf-8")
            ctypes.windll.user32.MessageBoxW(
                None,
                f"程序发生异常，错误详情已写入：\n{log_path}\n\n{exc_type.__name__}: {exc_value}",
                "Jerry 分流 - 启动异常",
                0x10,
            )
        except Exception:
            pass

    sys.excepthook = _hook


def _set_windows_app_id() -> None:
    """Ensure Windows taskbar uses our Jerry mouse icon instead of pythonw.exe's icon."""
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("JerryRouter.ResidentialVpn.App.2")
    except Exception:
        pass


def _try_wake_existing_instance() -> bool:
    """If another instance is already running (even hidden in tray), wake it up and exit."""
    sock = QLocalSocket()
    sock.connectToServer(IPC_SERVER_NAME)
    if sock.waitForConnected(250):
        sock.write(b"WAKE")
        sock.flush()
        sock.waitForBytesWritten(250)
        sock.disconnectFromServer()
        return True
    return False


def main() -> int:
    parser = argparse.ArgumentParser(description="Jerry 分流 · Residential VPN 智能路由")
    parser.add_argument("--minimized", action="store_true", help="静默启动到系统托盘")
    args, qt_args = parser.parse_known_args()

    _install_crash_logger()
    _set_windows_app_id()

    app = QApplication([sys.argv[0]] + qt_args)
    app.setApplicationName("Jerry 分流")
    app.setQuitOnLastWindowClosed(False)

    icon_path = assets_dir() / "jerry_icon.ico"
    if icon_path.exists():
        app.setWindowIcon(QIcon(str(icon_path)))

    # If already running in background tray, wake existing window instead of spawning duplicate
    if _try_wake_existing_instance():
        return 0

    win = MainWindow(app_dir(), manage_sysproxy=True, start_minimized=args.minimized)
    _ = win  # keep strong reference
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
