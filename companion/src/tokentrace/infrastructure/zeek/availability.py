"""Docker Desktop and pinned Zeek 9.0.2 availability checks (never pulls images automatically)."""

from __future__ import annotations

import re

from tokentrace.infrastructure.zeek.docker_client import DockerClient
from tokentrace.infrastructure.zeek.schemas import (
    EXPECTED_ZEEK_VERSION,
    PINNED_ZEEK_IMAGE,
    ZeekAvailabilityResult,
)

ZEEK_VERSION_RE = re.compile(r"zeek version\s+([0-9]+\.[0-9]+\.[0-9]+[^\s]*)", re.IGNORECASE)


def check_zeek_availability(
    docker_client: DockerClient,
    *,
    image_ref: str = PINNED_ZEEK_IMAGE,
    expected_version_prefix: str = EXPECTED_ZEEK_VERSION,
) -> ZeekAvailabilityResult:
    try:
        info = docker_client.run(["info", "--format", "{{.ServerVersion}}"], timeout=10.0)
    except FileNotFoundError:
        return ZeekAvailabilityResult(
            docker_ready=False,
            zeek_ready=False,
            image_ref=image_ref,
            error_code="docker_cli_missing",
            error_detail="Docker CLI was not found on PATH.",
        )
    except Exception:
        return ZeekAvailabilityResult(
            docker_ready=False,
            zeek_ready=False,
            image_ref=image_ref,
            error_code="docker_unavailable",
            error_detail="Could not query Docker Desktop daemon.",
        )

    if info.returncode != 0 or not info.stdout.strip():
        return ZeekAvailabilityResult(
            docker_ready=False,
            zeek_ready=False,
            image_ref=image_ref,
            error_code="docker_daemon_unavailable",
            error_detail="Docker Desktop daemon is not running or unreachable.",
        )
    docker_version = info.stdout.strip().splitlines()[0].strip()

    try:
        inspect = docker_client.run(["image", "inspect", image_ref, "--format", "{{.Id}}"], timeout=10.0)
    except Exception:
        return ZeekAvailabilityResult(
            docker_ready=True,
            zeek_ready=False,
            docker_version=docker_version,
            image_ref=image_ref,
            error_code="zeek_image_inspect_failed",
            error_detail="Failed to inspect local Zeek Docker image.",
        )

    if inspect.returncode != 0 or not inspect.stdout.strip():
        return ZeekAvailabilityResult(
            docker_ready=True,
            zeek_ready=False,
            docker_version=docker_version,
            image_ref=image_ref,
            error_code="zeek_image_missing",
            error_detail="Configured pinned Zeek image is not cached locally (auto-pull disabled).",
        )
    image_id = inspect.stdout.strip().splitlines()[0].strip()

    try:
        ver_res = docker_client.run(["run", "--rm", image_ref, "zeek", "--version"], timeout=15.0)
    except Exception:
        return ZeekAvailabilityResult(
            docker_ready=True,
            zeek_ready=False,
            docker_version=docker_version,
            image_id=image_id,
            image_ref=image_ref,
            error_code="zeek_version_check_failed",
            error_detail="Failed to execute Zeek version verification.",
        )

    if ver_res.returncode != 0:
        return ZeekAvailabilityResult(
            docker_ready=True,
            zeek_ready=False,
            docker_version=docker_version,
            image_id=image_id,
            image_ref=image_ref,
            error_code="zeek_version_check_failed",
            error_detail="Zeek container returned non-zero status during version check.",
        )

    match = ZEEK_VERSION_RE.search(ver_res.stdout)
    zeek_version = match.group(1) if match else ver_res.stdout.strip()
    if expected_version_prefix and not zeek_version.startswith(expected_version_prefix):
        return ZeekAvailabilityResult(
            docker_ready=True,
            zeek_ready=False,
            docker_version=docker_version,
            zeek_version=zeek_version,
            image_id=image_id,
            image_ref=image_ref,
            error_code="zeek_version_mismatch",
            error_detail=f"Expected Zeek {expected_version_prefix}, observed {zeek_version}.",
        )

    return ZeekAvailabilityResult(
        docker_ready=True,
        zeek_ready=True,
        docker_version=docker_version,
        zeek_version=zeek_version,
        image_id=image_id,
        image_ref=image_ref,
    )

