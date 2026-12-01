from pathlib import Path
from uuid import uuid4

from app.schemas import BuildDetection, BuildSystem, ScanContext
from app.services.analyzers import ANALYZERS, MakefileAnalyzer


def test_makefile_analyzer_without_detection_returns_nothing(tmp_path):
    ctx = ScanContext(scan_id=uuid4(), workspace_path=tmp_path)
    assert MakefileAnalyzer().analyze(ctx) == []


def test_makefile_analyzer_finds_libraries(tmp_path):
    (Path(tmp_path) / "Makefile").write_text("LIBS = -lssl\n")
    detection = BuildDetection(detected=[BuildSystem(build_system="make", markerfile_path="Makefile")])
    ctx = ScanContext(scan_id=uuid4(), workspace_path=tmp_path, build_system=detection)
    assert [c.name for c in MakefileAnalyzer().analyze(ctx)] == ["ssl"]


def test_makefile_analyzer_is_registered():
    assert any(a.name == "makefile" for a in ANALYZERS)