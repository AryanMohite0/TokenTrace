"""Streaming, rotation-aware, bounded Zeek JSONL file reader with partial-line safety."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path

from tokentrace.domain.events.network_observation import NetworkObservationEvent
from tokentrace.infrastructure.zeek.normalizer import normalize_zeek_record
from tokentrace.infrastructure.zeek.parser import ZeekLogParser
from tokentrace.infrastructure.zeek.schemas import (
    CaptureScope,
    DEFAULT_ZEEK_LIMITS,
    SUPPORTED_ZEEK_LOGS,
    ZeekResourceLimits,
)


@dataclass(frozen=True, slots=True)
class LogReadChunk:
    log_name: str
    file_signature: str
    new_offset: int
    events: list[NetworkObservationEvent]
    parsed_count: int
    skipped_count: int
    rotated: bool = False


def compute_file_signature(file_path: Path) -> str:
    with file_path.open("rb") as fh:
        head = fh.read(256)
    return hashlib.sha256(head).hexdigest()


def measure_directory_bytes(log_dir: Path) -> int:
    if not log_dir.exists():
        return 0
    total = 0
    for item in log_dir.iterdir():
        if item.is_file():
            try:
                total += item.stat().st_size
            except OSError:
                continue
    return total


def read_zeek_log_incremental(
    file_path: Path,
    *,
    log_name: str,
    run_id: str,
    last_signature: str | None = None,
    last_offset: int = 0,
    capture_interface: str = "eth0",
    capture_scope: CaptureScope = CaptureScope.DOCKER_VISIBLE_TRAFFIC,
    limits: ZeekResourceLimits = DEFAULT_ZEEK_LIMITS,
    remaining_run_budget: int | None = None,
) -> LogReadChunk | None:
    """
    Read only complete newline-terminated lines from `file_path`.
    Handles file rotation/truncation safely and never checkpoints partial final lines.
    """
    if not file_path.exists() or not file_path.is_file():
        return None

    try:
        file_size = file_path.stat().st_size
    except OSError:
        return None

    if file_size == 0:
        return LogReadChunk(
            log_name=log_name,
            file_signature="",
            new_offset=0,
            events=[],
            parsed_count=0,
            skipped_count=0,
            rotated=False,
        )

    current_sig = compute_file_signature(file_path)
    rotated = False
    offset = max(0, int(last_offset))
    if last_signature and current_sig != last_signature:
        offset = 0
        rotated = True
    elif file_size < offset:
        offset = 0
        rotated = True

    if offset >= file_size:
        return LogReadChunk(
            log_name=log_name,
            file_signature=current_sig,
            new_offset=offset,
            events=[],
            parsed_count=0,
            skipped_count=0,
            rotated=rotated,
        )

    budget = limits.max_observations_per_run if remaining_run_budget is None else max(0, remaining_run_budget)
    events: list[NetworkObservationEvent] = []
    parsed_count = 0
    skipped_count = 0
    new_offset = offset

    with file_path.open("rb") as fh:
        fh.seek(offset)
        while len(events) < budget:
            pos_before = fh.tell()
            raw_line = fh.readline(limits.max_log_line_bytes + 2)
            if not raw_line:
                break
            # Partial final line without newline: stop before this line so next poll completes it.
            if not raw_line.endswith(b"\n"):
                if len(raw_line) > limits.max_log_line_bytes:
                    # Over-1MiB line without newline: drain remainder of oversized line and skip safely.
                    while True:
                        extra = fh.readline(65536)
                        if not extra or extra.endswith(b"\n"):
                            break
                    skipped_count += 1
                    new_offset = fh.tell()
                    continue
                new_offset = pos_before
                break

            new_offset = fh.tell()
            line_stripped = raw_line.rstrip(b"\r\n")
            if not line_stripped:
                continue

            if len(line_stripped) > limits.max_log_line_bytes:
                skipped_count += 1
                continue

            parsed_dict = ZeekLogParser.parse_json_line(line_stripped, max_line_bytes=limits.max_log_line_bytes)
            if parsed_dict is None:
                skipped_count += 1
                continue

            normalized = normalize_zeek_record(
                parsed_dict,
                log_name=log_name,
                run_id=run_id,
                capture_interface=capture_interface,
                capture_scope=capture_scope,
            )
            if normalized is None:
                skipped_count += 1
                continue

            events.append(normalized)
            parsed_count += 1

    return LogReadChunk(
        log_name=log_name,
        file_signature=current_sig,
        new_offset=new_offset,
        events=events,
        parsed_count=parsed_count,
        skipped_count=skipped_count,
        rotated=rotated,
    )


def discover_supported_log_files(log_dir: Path) -> list[tuple[str, str, Path]]:
    """
    Return `(checkpoint_filename, base_log_name, path)` for all active and rotated supported Zeek logs.
    Example: `("http.2026-12-06-05-37-07.log", "http.log", Path(...))`.
    """
    if not log_dir.exists() or not log_dir.is_dir():
        return []
    found: list[tuple[str, str, Path]] = []
    for base_log in SUPPORTED_ZEEK_LOGS:
        stem = base_log[:-4]
        rotated = sorted(
            (p for p in log_dir.glob(f"{stem}.*.log") if p.is_file()),
            key=lambda p: p.name,
        )
        for p in rotated:
            found.append((p.name, base_log, p))
        active = log_dir / base_log
        if active.exists() and active.is_file():
            found.append((active.name, base_log, active))
    return found

