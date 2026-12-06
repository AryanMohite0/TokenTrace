"""Safe subprocess wrapper for Docker Desktop CLI invocations (no shell=True, fixed args)."""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class DockerCommandResult:
    returncode: int
    stdout: str
    stderr: str


class DockerClient:
    """Executes bounded, argument-array Docker commands without shell interpolation."""

    def __init__(self, docker_executable: str | None = None) -> None:
        self._executable = docker_executable or shutil.which("docker") or shutil.which("docker.exe")

    @property
    def executable(self) -> str | None:
        return self._executable

    def run(self, args: list[str], *, timeout: float = 15.0) -> DockerCommandResult:
        if not self._executable:
            raise FileNotFoundError("Docker CLI executable was not found on PATH.")
        if any(not isinstance(a, str) for a in args):
            raise ValueError("All Docker arguments must be strings.")

        proc = subprocess.run(
            [self._executable, *args],
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        return DockerCommandResult(
            returncode=proc.returncode,
            stdout=proc.stdout or "",
            stderr=proc.stderr or "",
        )

