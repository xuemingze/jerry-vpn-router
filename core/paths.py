"""Runtime path resolution supporting both source execution and PyInstaller frozen .exe."""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path
from typing import List


def is_frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


def bundle_dir() -> Path:
    """Read-only bundled resources root (sys._MEIPASS when frozen, repo root in dev)."""
    if is_frozen() and hasattr(sys, "_MEIPASS"):
        return Path(getattr(sys, "_MEIPASS")).resolve()
    return Path(__file__).resolve().parent.parent


def app_dir() -> Path:
    """Directory containing the executable (or repo root in dev)."""
    if is_frozen():
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def assets_dir() -> Path:
    return bundle_dir() / "assets"


def user_data_dir() -> Path:
    """Persistent writable directory for config.json and updated geoip_cn.txt."""
    if is_frozen():
        appdata = Path(os.environ.get("APPDATA") or (Path.home() / "AppData" / "Roaming"))
        d = appdata / "JerryVpnRouter"
        d.mkdir(parents=True, exist_ok=True)
        return d
    d = app_dir() / "data"
    d.mkdir(parents=True, exist_ok=True)
    return d


def bundled_geoip_path() -> Path:
    return bundle_dir() / "data" / "geoip_cn.txt"


def deps_search_dirs() -> List[Path]:
    """Ordered search paths for bundled/external dependency installers."""
    dirs: List[Path] = []
    ext = app_dir() / "deps"
    dirs.append(ext)
    bundled = bundle_dir() / "deps"
    if bundled != ext:
        dirs.append(bundled)
    return dirs


def persistent_deps_dir() -> Path:
    """Writable persistent folder where bundled installers are staged before execution."""
    if is_frozen():
        d = user_data_dir() / "deps"
    else:
        d = app_dir() / "deps"
    d.mkdir(parents=True, exist_ok=True)
    return d


def stage_installer_for_launch(src: Path) -> Path:
    """Copy a bundled installer out of transient _MEIPASS into persistent storage before running."""
    if not is_frozen():
        return src
    try:
        meipass = bundle_dir()
        src.resolve().relative_to(meipass)
        inside_meipass = True
    except Exception:
        inside_meipass = False

    if not inside_meipass:
        return src

    dest_dir = persistent_deps_dir()
    dest = dest_dir / src.name
    if not dest.exists() or dest.stat().st_size != src.stat().st_size:
        tmp = dest.with_suffix(dest.suffix + ".tmp")
        shutil.copy2(src, tmp)
        tmp.replace(dest)
    return dest
