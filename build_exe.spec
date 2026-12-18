# -*- mode: python ; coding: utf-8 -*-
"""Fast, HIPS-safe standalone portable (--onedir) PyInstaller spec for Jerry分流.exe."""

from pathlib import Path

ROOT = Path(SPECPATH).resolve()

EXCLUDES = [
    "tkinter",
    "_tkinter",
    "unittest",
    "pytest",
    "pydoc",
    "doctest",
    "PIL",
    "Pillow",
    "numpy",
    "scipy",
    "pandas",
    "matplotlib",
    "torch",
    "torchvision",
    "cv2",
    "fastapi",
    "uvicorn",
    "gradio",
    "aiohttp",
    "requests",
    "httpx",
    "cryptography",
    "PySide6.QtWebEngineCore",
    "PySide6.QtWebEngineWidgets",
    "PySide6.QtWebEngineQuick",
    "PySide6.QtQuick",
    "PySide6.QtQuickWidgets",
    "PySide6.QtQml",
    "PySide6.Qt3DCore",
    "PySide6.Qt3DRender",
    "PySide6.QtMultimedia",
    "PySide6.QtMultimediaWidgets",
    "PySide6.QtPdf",
    "PySide6.QtPdfWidgets",
    "PySide6.QtSql",
    "PySide6.QtDesigner",
    "PySide6.QtCharts",
    "PySide6.QtDataVisualization",
    "PySide6.QtGraphs",
    "PySide6.QtBluetooth",
    "PySide6.QtPositioning",
    "PySide6.QtLocation",
    "PySide6.QtSensors",
    "PySide6.QtSerialPort",
    "PySide6.QtTest",
    "PySide6.QtWebSockets",
    "PySide6.QtWebChannel",
    "PySide6.QtPrintSupport",
    "PySide6.QtXml",
    "PySide6.QtDBus",
    "PySide6.QtHelp",
]

DATAS = [
    (str(ROOT / "assets" / "jerry_icon.ico"), "assets"),
    (str(ROOT / "assets" / "jerry_icon.png"), "assets"),
    (str(ROOT / "data" / "geoip_cn.txt"), "data"),
]

a = Analysis(
    [str(ROOT / "app.py")],
    pathex=[str(ROOT)],
    binaries=[],
    datas=DATAS,
    hiddenimports=[
        "PySide6.QtCore",
        "PySide6.QtGui",
        "PySide6.QtWidgets",
        "PySide6.QtNetwork",
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=EXCLUDES,
    noarchive=False,
    optimize=1,
)

DROP_BIN_SUBSTRINGS = (
    "qt6quick",
    "qt6qml",
    "qt6pdf",
    "qt6virtualkeyboard",
    "qt6webengine",
    "qt6multimedia",
    "qt6sql",
    "qt63d",
)

a.binaries = [
    b for b in a.binaries
    if not any(sub in b[0].lower() for sub in DROP_BIN_SUBSTRINGS)
]
a.datas = [
    d for d in a.datas
    if not ("pyside6\\translations" in d[0].lower() or "pyside6/translations" in d[0].lower())
]

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="Jerry分流",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=str(ROOT / "assets" / "jerry_icon.ico"),
    version=str(ROOT / "version_info.txt"),
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="Jerry分流",
)
