import os
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

from pydantic import BaseModel, Field

from app.schemas import BuildResult
from app.services.build_deps import IN_CONTAINER_CAPTURE_CMD, collect_build_deps

MAX_CPUS = 4.0
MAX_MEMORY_MB = 4096
MAX_TIMEOUT_SECONDS = 600

class BuildLimits(BaseModel):
    cpu_limit: float = Field(default=2.0, ge=0.25, le=MAX_CPUS)
    memory_limit_mb: int = Field(default=2048, ge=128, le=MAX_MEMORY_MB)
    timeout_seconds: int = Field(default=600, ge=5, le=MAX_TIMEOUT_SECONDS)
    pids_limit: int = Field(default=512, ge=32, le=1024)

BUILD_COMMANDS = {
    "cmake": ["cmake -S . -B _build", "cmake --build _build"],
    "make": ["make"]
}

CAPTURE_COMMANDS = {
    "cmake": [
        "cmake -S . -B _build -DCMAKE_EXPORT_COMPILE_COMMANDS=ON",
        "cmake --build _build -j2",
        "cp _build/compile_commands.json .banana-compile-commands.json",
    ],
    "make": ["bear --output .banana-compile-commands.json -- make -j2"],
}

IMAGE_NAME = "banana-builder"

def choose_commands(detection):
    if not detection.has_c_cpp_sources:
        return (None, "skipped")

    if detection.primary in BUILD_COMMANDS:
        return (BUILD_COMMANDS[detection.primary], None)

    for item in getattr(detection, "detected", []):
        if item.build_system in BUILD_COMMANDS:
            return (BUILD_COMMANDS[item.build_system], None)

    return (None, "unsupported")

def _choose_capture_commands(detection) -> list[str] | None:
    if detection.primary in CAPTURE_COMMANDS:
        return CAPTURE_COMMANDS[detection.primary]
    for item in getattr(detection, "detected", []):
        if item.build_system in CAPTURE_COMMANDS:
            return CAPTURE_COMMANDS[item.build_system]
    return None

def sandbox_user():
    """Use the host's non-root identity on Linux for bind mounts."""
    if sys.platform.startswith("linux"):
        uid = os.getuid()
        gid = os.getgid()
        if uid == 0:
            raise RuntimeError(
                "Sandbox builds must run from a non-root host user"
            )
        return f"{uid}:{gid}"
    return "builder"

def docker_args(name, folder, commands, limits: BuildLimits | None = None, capture_deps: bool = False,):
    cfg = limits or BuildLimits()
    script = " && ".join(commands)
    if capture_deps:
        script += f" && {{\n{IN_CONTAINER_CAPTURE_CMD}\n}}"
    return ["docker", "run", "--rm",
            "--network", "none",
            "--memory", f"{cfg.memory_limit_mb}m",
            "--memory-swap", f"{cfg.memory_limit_mb}m",
            "--cpus", f"{cfg.cpu_limit:g}",
            "--pids-limit", str(cfg.pids_limit),
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--user", sandbox_user(),
            "--name", name,
            "-v", f"{folder}:/src",
            "-w", "/src",
            IMAGE_NAME,
            "sh", "-c", script,
            ]

def run_build(workspace_path, detection, timeout=600, limits: BuildLimits | None = None, capture_deps: bool = False,
) -> BuildResult:
    commands, status = choose_commands(detection)
    if status:
        return BuildResult(status=status)
    
    effective_commands = (
        _choose_capture_commands(detection) or commands
        if capture_deps
        else commands
    )

    effective_timeout = limits.timeout_seconds if limits else timeout
    workspace_root = os.getenv("SCAN_WORKSPACE_ROOT") or None
    tmp_parent = Path(tempfile.mkdtemp(prefix="banana-build-", dir=workspace_root))
    copy_dir = tmp_parent / "src"
    shutil.copytree(workspace_path, copy_dir, symlinks=True)
    log_path = copy_dir.parent / "build.log"

    name = f"banana-build-{uuid.uuid4().hex[:12]}"
    args = docker_args(name, copy_dir, effective_commands, limits, capture_deps)

    start = time.monotonic()

    try:
        result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=effective_timeout, check=False)
    except subprocess.TimeoutExpired as e:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, check=False)
        output = e.output or ""
        if isinstance(output, bytes):
            output = output.decode("utf-8", errors="replace")
        log_path.write_text(output)
        shutil.rmtree(copy_dir, ignore_errors=True)
        return BuildResult(status="timeout", duration_seconds=(time.monotonic() - start), commands=effective_commands, log_path=str(log_path), log_tail=output[-2000:])
    except FileNotFoundError:
        shutil.rmtree(copy_dir, ignore_errors=True)
        return BuildResult(status="failed", commands=effective_commands, log_tail="Docker is not installed or not on PATH")

    duration_seconds = time.monotonic() - start

    output = result.stdout
    log_path.write_text(output)
    status = "success" if result.returncode == 0 else "failed"
    captured = collect_build_deps(copy_dir) if (status == "success" and capture_deps) else None
    shutil.rmtree(copy_dir, ignore_errors=True)

    return BuildResult(
            status=status,
            exit_code=result.returncode,
            duration_seconds=duration_seconds,
            commands=effective_commands,
            log_path=str(log_path),
            log_tail=output[-2000:],
            captured_deps=captured,
        )
