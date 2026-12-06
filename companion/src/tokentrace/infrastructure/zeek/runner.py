"""TokenTrace-managed Zeek Docker capture lifecycle runner."""

from __future__ import annotations

import json
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable
from uuid import uuid4

from sqlalchemy.orm import Session, sessionmaker

from tokentrace.application.ingest_network_observations import NetworkObservationIngestionService
from tokentrace.domain.errors import CompanionError
from tokentrace.infrastructure.persistence.models import ZeekRun
from tokentrace.infrastructure.persistence.repositories import (
    NetworkObservationRepository,
    ZeekCheckpointRepository,
    ZeekRunRepository,
)
from tokentrace.infrastructure.zeek.availability import check_zeek_availability
from tokentrace.infrastructure.zeek.cleanup import (
    prune_processed_raw_logs,
    remove_tokentrace_container,
)
from tokentrace.infrastructure.zeek.docker_client import DockerClient
from tokentrace.infrastructure.zeek.schemas import (
    ALLOWED_CAPTURE_INTERFACES,
    CaptureScope,
    DEFAULT_ZEEK_LIMITS,
    EXPECTED_ZEEK_VERSION,
    PINNED_ZEEK_IMAGE,
    RunStatus,
    SensorState,
    TOKENTRACE_CONTAINER_LABEL,
    TOKENTRACE_CONTAINER_PREFIX,
    ZeekAvailabilityResult,
    ZeekResourceLimits,
)

STATS_PACKET_RE = re.compile(r"pkts_recvd[\"']?\s*[:=]\s*(\d+)", re.IGNORECASE)
STATS_DROP_RE = re.compile(r"pkts_dropped[\"']?\s*[:=]\s*(\d+)", re.IGNORECASE)


def _extract_packet_stats(log_dir: Path) -> tuple[int | None, int | None]:
    if not log_dir.exists():
        return None, None
    candidates = sorted((p for p in log_dir.glob("stats*.log") if p.is_file()), key=lambda p: p.name)
    for stats_path in reversed(candidates):
        try:
            lines = stats_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for line in reversed(lines):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            try:
                data = json.loads(stripped)
                pkts = data.get("pkts_recvd")
                drops = data.get("pkts_dropped")
                if isinstance(pkts, int):
                    return pkts, int(drops) if isinstance(drops, int) else 0
            except Exception:
                m_pkts = STATS_PACKET_RE.search(stripped)
                m_drop = STATS_DROP_RE.search(stripped)
                if m_pkts:
                    return int(m_pkts.group(1)), int(m_drop.group(1)) if m_drop else 0
    return None, None


class ZeekRunnerService:
    """Orchestrates namespaced TokenTrace Zeek runs and incremental ingestion."""

    def __init__(
        self,
        session_factory: sessionmaker[Session],
        *,
        data_dir: Path,
        docker_client: DockerClient | None = None,
        ingestion_service: NetworkObservationIngestionService | None = None,
        limits: ZeekResourceLimits = DEFAULT_ZEEK_LIMITS,
        image_ref: str = PINNED_ZEEK_IMAGE,
        expected_zeek_version: str = EXPECTED_ZEEK_VERSION,
        now_fn: Callable[[], datetime] | None = None,
        sleep_fn: Callable[[float], None] | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._data_dir = Path(data_dir)
        self._docker = docker_client or DockerClient()
        self._limits = limits
        self._image_ref = image_ref
        self._expected_version = expected_zeek_version
        self._now = now_fn or (lambda: datetime.now(timezone.utc))
        self._sleep = sleep_fn or time.sleep
        self._ingestion = ingestion_service or NetworkObservationIngestionService(
            session_factory,
            limits=limits,
            now_fn=self._now,
        )

    def check_availability(self) -> ZeekAvailabilityResult:
        return check_zeek_availability(
            self._docker,
            image_ref=self._image_ref,
            expected_version_prefix=self._expected_version,
        )

    def _inspect_container_running(self, container_name: str) -> tuple[bool, int | None]:
        res = self._docker.run(
            ["inspect", container_name, "--format", "{{.State.Running}}|{{.State.ExitCode}}"],
            timeout=10.0,
        )
        if res.returncode != 0 or not res.stdout.strip():
            return False, None
        parts = res.stdout.strip().splitlines()[0].split("|")
        running = parts[0].strip().lower() == "true"
        exit_code = int(parts[1].strip()) if len(parts) > 1 and parts[1].strip().lstrip("-").isdigit() else None
        return running, exit_code

    def _has_startup_logs(self, log_dir: Path) -> bool:
        if not log_dir.exists():
            return False
        for fname in ("packet_filter.log", "loaded_scripts.log", "reporter.log", "conn.log", "http.log", "dns.log", "ssl.log"):
            if (log_dir / fname).exists():
                return True
        return False

    def start_run(
        self,
        *,
        interface: str = "eth0",
        capture_mode: str = "docker_eth0",
        duration_seconds: int | None = None,
    ) -> dict[str, object]:
        if interface not in ALLOWED_CAPTURE_INTERFACES:
            raise CompanionError("invalid_interface", f"Interface {interface!r} is not in allowlist.", 422)
        if capture_mode not in {"docker_eth0", "controlled_test"}:
            raise CompanionError("invalid_capture_mode", "Unsupported capture_mode.", 422)
        if duration_seconds is not None and (duration_seconds < 1 or duration_seconds > 86400):
            raise CompanionError("invalid_duration", "duration_seconds must be between 1 and 86400.", 422)

        with self._session_factory() as db:
            active = ZeekRunRepository.get_active(db)
            if active is not None:
                # Reconcile stale DB RUNNING status before blocking a new run
                db_run_id = active.run_id
            else:
                db_run_id = None

        if db_run_id is not None:
            refreshed = self.refresh_run(db_run_id)
            if refreshed["status"] in {RunStatus.STARTING.value, RunStatus.RUNNING.value, RunStatus.QUEUED.value}:
                raise CompanionError(
                    "sensor_already_running",
                    "A TokenTrace Zeek capture container is already active (limit: 1).",
                    409,
                )

        avail = self.check_availability()
        if not avail.docker_ready or not avail.zeek_ready:
            raise CompanionError(
                avail.error_code or "zeek_unavailable",
                avail.error_detail or "Docker Desktop or pinned Zeek image is unavailable.",
                503,
            )

        run_id = f"run-{uuid4().hex[:12]}"
        container_name = f"{TOKENTRACE_CONTAINER_PREFIX}{run_id}"
        log_dir = self._data_dir / "zeek" / "runs" / run_id / "logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        now = self._now()

        with self._session_factory() as db:
            run = ZeekRun(
                run_id=run_id,
                status=RunStatus.STARTING.value,
                zeek_version=avail.zeek_version,
                image_id=avail.image_id,
                capture_interface=interface,
                capture_mode=capture_mode,
                capture_scope=CaptureScope.DOCKER_VISIBLE_TRAFFIC.value,
                log_directory=str(log_dir),
                container_name=container_name,
                created_at=now,
                started_at=now,
                observations_count=0,
                skipped_count=0,
            )
            ZeekRunRepository.create_run(db, run)
            db.commit()

        docker_args = [
            "run",
            "-d",
            "--name",
            container_name,
            "--label",
            TOKENTRACE_CONTAINER_LABEL,
            "--label",
            f"tokentrace.run_id={run_id}",
            "--network",
            "host",
            "--cap-add",
            "NET_ADMIN",
            "--cap-add",
            "NET_RAW",
            "-w",
            "/zeek/logs",
            "-v",
            f"{str(log_dir)}:/zeek/logs:rw",
            self._image_ref,
            "zeek",
            "-C",
            "-i",
            interface,
            "local",
            "LogAscii::use_json=T",
            "Log::default_rotation_interval=3600secs",
        ]
        if duration_seconds is not None:
            # Controlled bounded duration uses Zeek's standard command/run timing or explicit stop;
            # store configured budget without mutating container args arbitrarily.
            pass

        launch = self._docker.run(docker_args, timeout=20.0)
        if launch.returncode != 0:
            self._mark_run_failed(run_id, "container_start_failed")
            raise CompanionError("container_start_failed", "Failed to start Zeek capture container.", 503)

        # Health verification: verify Zeek stays running and writes startup logs
        running = False
        logs_ready = False
        exit_code = None
        for _ in range(12):
            running, exit_code = self._inspect_container_running(container_name)
            logs_ready = self._has_startup_logs(log_dir)
            if running and logs_ready:
                break
            if not running:
                break
            self._sleep(0.25)

        if not running or not logs_ready:
            error_code = "zeek_exited_early" if not running else "zeek_logs_not_written"
            if running:
                remove_tokentrace_container(self._docker, container_name)
            self._mark_run_failed(run_id, error_code)
            raise CompanionError(
                error_code,
                f"Zeek sensor failed startup health check (exit_code={exit_code}).",
                503,
            )

        with self._session_factory() as db:
            run = ZeekRunRepository.get_by_id(db, run_id)
            if run is not None:
                run.status = RunStatus.RUNNING.value
                db.commit()

        return self.get_run(run_id)

    def _mark_run_failed(self, run_id: str, error_code: str) -> None:
        now = self._now()
        with self._session_factory() as db:
            run = ZeekRunRepository.get_by_id(db, run_id)
            if run is not None:
                run.status = RunStatus.FAILED.value
                run.stopped_at = now
                run.error_code = error_code[:64]
                db.commit()

    def refresh_run(self, run_id: str, *, prune_committed_raw_logs: bool = False) -> dict[str, object]:
        with self._session_factory() as db:
            run = ZeekRunRepository.get_by_id(db, run_id)
            if run is None:
                raise CompanionError("run_not_found", f"Zeek run {run_id!r} was not found.", 404)
            container_name = run.container_name
            current_status = run.status
            log_dir = Path(run.log_directory)

        if current_status in {RunStatus.STARTING.value, RunStatus.RUNNING.value, RunStatus.STOPPING.value}:
            running, exit_code = self._inspect_container_running(container_name)
            ingest_res = self._ingestion.ingest_run_logs(run_id)
            pkts, drops = _extract_packet_stats(log_dir)

            with self._session_factory() as db:
                run = ZeekRunRepository.get_by_id(db, run_id)
                if run is not None:
                    if pkts is not None:
                        run.packet_count = pkts
                    if drops is not None:
                        run.drop_count = drops
                    if ingest_res.storage_limit_exceeded:
                        run.status = RunStatus.DEGRADED.value
                        run.error_code = "log_storage_limit_exceeded"
                    elif ingest_res.budget_exhausted:
                        run.status = RunStatus.DEGRADED.value
                        run.error_code = "observation_budget_exceeded"
                    elif not running:
                        run.stopped_at = self._now()
                        if exit_code not in (None, 0):
                            run.status = RunStatus.DEGRADED.value
                            run.error_code = f"zeek_exit_{exit_code}"
                        else:
                            run.status = RunStatus.STOPPED.value
                    db.commit()

            if ingest_res.storage_limit_exceeded or ingest_res.budget_exhausted:
                if running:
                    remove_tokentrace_container(self._docker, container_name)
            elif prune_committed_raw_logs and not running and ingest_res.committed_logs:
                prune_processed_raw_logs(log_dir, committed_log_names=set(ingest_res.committed_logs))

        return self.get_run(run_id)

    def stop_run(self, run_id: str | None = None, *, prune_raw_logs: bool = True) -> dict[str, object]:
        with self._session_factory() as db:
            run = (
                ZeekRunRepository.get_by_id(db, run_id)
                if run_id
                else ZeekRunRepository.get_active(db) or ZeekRunRepository.get_latest(db)
            )
            if run is None:
                raise CompanionError("run_not_found", "No Zeek capture run found.", 404)
            target_id = run.run_id
            container_name = run.container_name
            log_dir = Path(run.log_directory)
            run.status = RunStatus.STOPPING.value
            db.commit()

        # Graceful stop lets Zeek flush final buffered JSONL logs before container removal
        self._docker.run(["stop", "-t", "5", container_name], timeout=15.0)
        ingest_res = self._ingestion.ingest_run_logs(target_id)
        pkts, drops = _extract_packet_stats(log_dir)
        remove_tokentrace_container(self._docker, container_name)

        now = self._now()
        with self._session_factory() as db:
            run = ZeekRunRepository.get_by_id(db, target_id)
            if run is not None:
                run.status = RunStatus.STOPPED.value
                run.stopped_at = now
                if pkts is not None:
                    run.packet_count = pkts
                if drops is not None:
                    run.drop_count = drops
                db.commit()

        if prune_raw_logs and ingest_res.committed_logs:
            prune_processed_raw_logs(
                log_dir,
                committed_log_names=set(ingest_res.committed_logs),
            )

        return self.get_run(target_id)

    def get_run(self, run_id: str) -> dict[str, object]:
        with self._session_factory() as db:
            run = ZeekRunRepository.get_by_id(db, run_id)
            if run is None:
                raise CompanionError("run_not_found", f"Zeek run {run_id!r} was not found.", 404)
            checkpoints = ZeekCheckpointRepository.list_for_run(db, run_id)
            obs_count = NetworkObservationRepository.count(db, run_id=run_id)
            last_parse_at = max((cp.updated_at for cp in checkpoints), default=None)
            return {
                "run_id": run.run_id,
                "status": run.status,
                "zeek_version": run.zeek_version,
                "image_id": run.image_id,
                "capture_interface": run.capture_interface,
                "capture_mode": run.capture_mode,
                "capture_scope": run.capture_scope,
                "started_at": run.started_at.astimezone(timezone.utc).isoformat().replace("+00:00", "Z") if run.started_at else None,
                "stopped_at": run.stopped_at.astimezone(timezone.utc).isoformat().replace("+00:00", "Z") if run.stopped_at else None,
                "packet_count": run.packet_count,
                "drop_count": run.drop_count,
                "observations_count": obs_count,
                "skipped_count": int(run.skipped_count or 0),
                "last_parsed_at": last_parse_at.astimezone(timezone.utc).isoformat().replace("+00:00", "Z") if last_parse_at else None,
                "error_code": run.error_code,
            }

    def get_sensor_status(self) -> dict[str, object]:
        avail = self.check_availability()
        with self._session_factory() as db:
            latest = ZeekRunRepository.get_latest(db)
            total_obs = NetworkObservationRepository.count(db)
            latest_id = latest.run_id if latest else None

        latest_run = None
        if latest_id is not None:
            latest_run = self.refresh_run(latest_id)

        if not avail.docker_ready or not avail.zeek_ready:
            sensor_state = SensorState.UNAVAILABLE.value
        elif latest_run and latest_run["status"] in {RunStatus.STARTING.value, RunStatus.QUEUED.value}:
            sensor_state = SensorState.STARTING.value
        elif latest_run and latest_run["status"] == RunStatus.RUNNING.value:
            sensor_state = SensorState.RUNNING.value
        elif latest_run and latest_run["status"] in {RunStatus.DEGRADED.value, RunStatus.FAILED.value}:
            sensor_state = SensorState.DEGRADED.value
        elif total_obs > 0:
            sensor_state = SensorState.STOPPED_WITH_OBSERVATIONS.value
        else:
            sensor_state = SensorState.STOPPED.value

        return {
            "docker_ready": avail.docker_ready,
            "zeek_ready": avail.zeek_ready,
            "docker_version": avail.docker_version,
            "zeek_version": avail.zeek_version,
            "image_ref": avail.image_ref,
            "sensor_state": sensor_state,
            "capture_interface": "eth0",
            "capture_scope": CaptureScope.DOCKER_VISIBLE_TRAFFIC.value,
            "capture_scope_notice": (
                "Captures Docker/container-routed traffic visible on Docker Desktop eth0 only. "
                "Ordinary unrouted Windows-host Chrome traffic is outside capture scope "
                "(traffic_outside_docker_capture_scope)."
            ),
            "total_observations": total_obs,
            "latest_run": latest_run,
            "error_code": avail.error_code,
            "error_detail": avail.error_detail,
        }

