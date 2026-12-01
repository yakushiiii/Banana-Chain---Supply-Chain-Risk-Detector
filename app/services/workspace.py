"""Isolated workspaces and cleanup of stale worker directories."""
import os
import re
import shutil
import stat
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from uuid import UUID

_WORKSPACE_NAME = re.compile(r"scan-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}-[a-z0-9_]+$")


def workspace_root() -> Path:
    return Path(os.getenv("SCAN_WORKSPACE_ROOT", str(Path(tempfile.gettempdir()) / "banana-chain-workspaces")))


def _retry_readonly(function, path, exc_info):
    # Git object files can be read-only, especially on Windows.
    os.chmod(path, stat.S_IRWXU)
    function(path)


def remove_workspace(path: Path) -> None:
    try:
        shutil.rmtree(path, onerror=_retry_readonly)
    except FileNotFoundError:
        if path.exists():
            raise


@contextmanager
def workspace(scan_id):
    scan_id = UUID(str(scan_id))
    root = workspace_root()
    root.mkdir(parents=True, exist_ok=True)
    path = Path(tempfile.mkdtemp(prefix=f"scan-{scan_id}-", dir=root))
    try:
        yield path
    finally:
        remove_workspace(path)


def clean_stale_workspaces(max_age_seconds: int, *, now=None) -> int:
    if max_age_seconds <= 0:
        raise ValueError("Workspace maximum age must be positive.")
    root = workspace_root()
    if not root.exists():
        return 0
    cutoff = (time.time() if now is None else now) - max_age_seconds
    removed = 0
    for path in root.iterdir():
        if not _WORKSPACE_NAME.fullmatch(path.name) or path.is_symlink() or not path.is_dir():
            continue
        try:
            if path.stat().st_mtime < cutoff:
                remove_workspace(path)
                removed += 1
        except FileNotFoundError:
            continue
    return removed
