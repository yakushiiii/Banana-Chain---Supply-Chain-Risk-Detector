from __future__ import annotations

import os
import subprocess
import time
import uuid
from pathlib import Path
from sys import platform

from pydantic import BaseModel, Field

from app.services.build_deps import (
    IN_CONTAINER_CAPTURE_CMD,
    CapturedBuildDeps,
    collect_build_deps,
)

BUILDER_IMAGE = "banana-builder-c"

# Server-side hard caps for per-user configurable limits
MAX_CPUS = 4.0
MAX_MEMORY_MB = 4096
MAX_TIMEOUT_SECONDS = 600


class BuildLimits(BaseModel):
    """Per-user configurable resource and time caps for sandboxed builds."""

    cpu_limit: float = Field(default=1.0, ge=0.25, le=MAX_CPUS)
    memory_limit_mb: int = Field(default=1024, ge=128, le=MAX_MEMORY_MB)
    timeout_seconds: int = Field(default=120, ge=5, le=MAX_TIMEOUT_SECONDS)
    pids_limit: int = Field(default=256, ge=32, le=1024)


class BuildResult(BaseModel):
    succeeded: bool
    timed_out: bool = False
    exit_code: int
    build_system: str
    stdout: str = ""
    stderr: str = ""
    duration_seconds: float
    error_message: str | None = None
    captured_deps: CapturedBuildDeps | None = None


def _detect_build_command(workspace: Path) -> tuple[str, list[str]] | None:
    if any((workspace / name).is_file() for name in ("Makefile", "GNUmakefile", "makefile")):
        script = (
            "bear --output .banana-compile-commands.json -- make -j2 && {\n"
            f"{IN_CONTAINER_CAPTURE_CMD}\n"
            "}"
        )
        return "make", ["sh", "-c", script]
    if (workspace / "CMakeLists.txt").is_file():
        script = (
            "cmake -B .banana-build -DCMAKE_EXPORT_COMPILE_COMMANDS=ON "
            "&& cmake --build .banana-build -j2 "
            "&& cp .banana-build/compile_commands.json .banana-compile-commands.json && {\n"
            f"{IN_CONTAINER_CAPTURE_CMD}\n"
            "}"
        )
        return "cmake", ["sh", "-c", script]
    return None


def _sandbox_user_args() -> list[str]:
    # Linux bind mounts retain host ownership and permissions.
    if platform != "linux":
        return []

    uid = os.geteuid()
    gid = os.getegid()

    # Never override the image's non-root user with root.
    if uid == 0 or gid == 0:
        return []

    return [
        f"--user={uid}:{gid}",
        "--env=HOME=/tmp",
    ]


def _force_remove_container(container_name: str) -> None:
    subprocess.run(
        ["docker", "rm", "-f", container_name],
        capture_output=True,
        text=True,
        check=False,
    )


def run_sandboxed_build(
    workspace_path: str | Path,
    limits: BuildLimits | None = None,
    image: str = BUILDER_IMAGE,
) -> BuildResult:
    """Build a repository inside an isolated, resource-capped Docker container."""
    workspace = Path(workspace_path).resolve()
    if not workspace.is_dir():
        return BuildResult(
            succeeded=False,
            exit_code=-1,
            build_system="none",
            duration_seconds=0.0,
            error_message=f"Workspace directory does not exist: {workspace}",
        )

    detected = _detect_build_command(workspace)
    if detected is None:
        return BuildResult(
            succeeded=False,
            exit_code=-1,
            build_system="none",
            duration_seconds=0.0,
            error_message="No Makefile or CMakeLists.txt found in workspace.",
        )

    build_system, inner_cmd = detected
    cfg = limits or BuildLimits()
    container_name = f"banana-build-{uuid.uuid4().hex[:12]}"

    docker_cmd = [
        "docker",
        "run",
        "--rm",
        "--name",
        container_name,
        "--network=none",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        f"--cpus={cfg.cpu_limit}",
        f"--memory={cfg.memory_limit_mb}m",
        f"--memory-swap={cfg.memory_limit_mb}m",
        f"--pids-limit={cfg.pids_limit}",
        *_sandbox_user_args(),
        "-v",
        f"{workspace}:/workspace",
        "-w",
        "/workspace",
        image,
        *inner_cmd,
    ]

    started = time.monotonic()
    try:
        proc = subprocess.run(
            docker_cmd,
            capture_output=True,
            text=True,
            timeout=cfg.timeout_seconds,
            check=False,
        )
        duration = round(time.monotonic() - started, 2)
        return BuildResult(
            succeeded=proc.returncode == 0,
            timed_out=False,
            exit_code=proc.returncode,
            build_system=build_system,
            stdout=proc.stdout,
            stderr=proc.stderr,
            duration_seconds=duration,
            error_message=None if proc.returncode == 0 else f"Build exited with code {proc.returncode}",
            captured_deps=collect_build_deps(workspace) if proc.returncode == 0 else None,
        )
    except subprocess.TimeoutExpired as exc:
        _force_remove_container(container_name)
        duration = round(time.monotonic() - started, 2)
        stdout = exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stderr = exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return BuildResult(
            succeeded=False,
            timed_out=True,
            exit_code=-1,
            build_system=build_system,
            stdout=stdout,
            stderr=stderr,
            duration_seconds=duration,
            error_message=f"Build timed out after {cfg.timeout_seconds}s",
        )