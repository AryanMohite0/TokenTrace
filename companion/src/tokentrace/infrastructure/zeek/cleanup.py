"""Controlled cleanup for TokenTrace-owned Zeek containers and processed raw log files."""

from __future__ import annotations

import shutil
from pathlib import Path

from tokentrace.infrastructure.zeek.docker_client import DockerClient
from tokentrace.infrastructure.zeek.schemas import (
    SUPPORTED_ZEEK_LOGS,
    TOKENTRACE_CONTAINER_LABEL,
    TOKENTRACE_CONTAINER_PREFIX,
)


def remove_tokentrace_container(docker_client: DockerClient, container_name: str) -> bool:
    """Stop and remove ONLY a TokenTrace-namespaced container (never touches PrivacyLENS)."""
    if not container_name.startswith(TOKENTRACE_CONTAINER_PREFIX):
        raise ValueError("Refusing to remove non-TokenTrace container.")
    res = docker_client.run(["rm", "-f", container_name], timeout=15.0)
    return res.returncode == 0


def list_tokentrace_containers(docker_client: DockerClient) -> list[str]:
    res = docker_client.run(
        ["ps", "-a", "--filter", f"label={TOKENTRACE_CONTAINER_LABEL}", "--format", "{{.Names}}"],
        timeout=10.0,
    )
    if res.returncode != 0:
        return []
    return [
        line.strip()
        for line in res.stdout.splitlines()
        if line.strip().startswith(TOKENTRACE_CONTAINER_PREFIX)
    ]


def prune_processed_raw_logs(
    log_dir: Path,
    *,
    committed_log_names: set[str],
    remove_dir_if_empty: bool = False,
) -> int:
    """
    Delete temporary raw Zeek log files (active or rotated) ONLY for logs whose observations
    and checkpoints have been durably committed to SQLite.
    """
    if not log_dir.exists() or not log_dir.is_dir():
        return 0
    allowed_stems = {name[:-4] for name in SUPPORTED_ZEEK_LOGS}
    removed = 0
    for filename in committed_log_names:
        stem = filename.split(".", 1)[0]
        if stem not in allowed_stems or not filename.endswith(".log") or "/" in filename or "\\" in filename:
            continue
        target = log_dir / filename
        if target.exists() and target.is_file():
            target.unlink(missing_ok=True)
            removed += 1
    if remove_dir_if_empty:
        try:
            if not any(log_dir.iterdir()):
                shutil.rmtree(log_dir, ignore_errors=True)
        except OSError:
            pass
    return removed

