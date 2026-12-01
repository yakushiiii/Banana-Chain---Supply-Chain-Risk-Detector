import os
import stat
import time
from uuid import uuid4

import pytest

from app.services.workspace import clean_stale_workspaces, workspace, workspace_root


@pytest.fixture(autouse=True)
def isolated_workspace(monkeypatch, tmp_path):
    monkeypatch.setenv("SCAN_WORKSPACE_ROOT", str(tmp_path / "workspaces"))


def test_success_and_readonly_cleanup():
    with workspace(uuid4()) as path:
        item = path / "readonly"
        item.write_text("git object")
        item.chmod(stat.S_IREAD)
    assert not path.exists()


def test_exception_cleanup():
    with pytest.raises(RuntimeError):
        with workspace(uuid4()) as path:
            (path / "file").touch()
            raise RuntimeError("forced failure")
    assert not path.exists()


def test_ten_consecutive_workspaces():
    for _ in range(10):
        with workspace(uuid4()) as path:
            (path / "file").touch()
    assert not list(workspace_root().iterdir())


def test_janitor_only_removes_stale_managed_directories():
    now = time.time()
    root = workspace_root()
    root.mkdir()
    stale = root / f"scan-{uuid4()}-old"
    fresh = root / f"scan-{uuid4()}-new"
    unrelated = root / "unrelated"
    for path in (stale, fresh, unrelated):
        path.mkdir()
    for path in (stale, unrelated):
        os.utime(path, (now - 7200, now - 7200))
    assert clean_stale_workspaces(3600, now=now) == 1
    assert not stale.exists()
    assert fresh.exists() and unrelated.exists()
