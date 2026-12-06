"""Phase 5 Exposure Replay Lab orchestrator (Track B Docker/Zeek replay + session view)."""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from uuid import uuid4

from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from tokentrace.domain.errors import CompanionError
from tokentrace.domain.events.correlation import validate_canonical_uuid
from tokentrace.infrastructure.persistence.models import NetworkObservation, ZeekRun
from tokentrace.infrastructure.persistence.repositories import (
    BrowserObservationRepository,
    ExposureCorrelationRepository,
    MetadataRepository,
    NetworkObservationRepository,
    ZeekRunRepository,
)
from tokentrace.infrastructure.zeek.docker_client import DockerClient
from tokentrace.infrastructure.zeek.runner import ZeekRunnerService, remove_tokentrace_container
from tokentrace.infrastructure.zeek.schemas import (
    PINNED_ZEEK_IMAGE,
    TOKENTRACE_CONTAINER_LABEL,
    TOKENTRACE_CONTAINER_PREFIX,
)

LAB_METADATA_KEY = "last_lab_session"
ALLOWED_REPLAY_SCENARIOS = frozenset({"http_get_post_dns", "http_get", "http_post"})
CONTROLLED_LAB_TARGET_URL = "http://example.com/"
REPLAY_CONTAINER_PREFIX = f"{TOKENTRACE_CONTAINER_PREFIX}lab-replay-"


def _iso_utc(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


class ReplayLabService:
    """Manages sanitized lab session state and independent Docker-originated Zeek replays."""

    def __init__(
        self,
        session_factory: sessionmaker[Session],
        zeek_runner: ZeekRunnerService,
        *,
        docker_client: DockerClient | None = None,
        now_fn=None,
        sleep_fn=None,
    ) -> None:
        self._session_factory = session_factory
        self._zeek_runner = zeek_runner
        self._docker = docker_client or DockerClient()
        self._now = now_fn or (lambda: datetime.now(timezone.utc))
        self._sleep = sleep_fn or time.sleep

    def start_session(self, *, lab_session_id: str | None = None) -> dict[str, object]:
        session_id = str(validate_canonical_uuid(lab_session_id)) if lab_session_id is not None else str(uuid4())
        now = self._now()
        payload = {
            "lab_session_id": session_id,
            "status": "ready",
            "mode": "two_track_independent",
            "updated_at": _iso_utc(now),
            "zeek_run_id": None,
            "scenario": None,
            "track_b_observations": 0,
            "track_b_event_types": {},
            "note": "Session grouping never implies browser-to-network request correlation.",
        }
        with self._session_factory() as db:
            MetadataRepository.upsert(
                db,
                LAB_METADATA_KEY,
                json.dumps(payload, separators=(",", ":")),
                now,
            )
            db.commit()
        return self.get_status()

    def run_docker_replay(
        self,
        *,
        lab_session_id: str | None = None,
        scenario: str = "http_get_post_dns",
        duration_seconds: int = 30,
    ) -> dict[str, object]:
        if scenario not in ALLOWED_REPLAY_SCENARIOS:
            raise CompanionError(
                "invalid_lab_scenario",
                f"Scenario must be one of {sorted(ALLOWED_REPLAY_SCENARIOS)}.",
                422,
            )
        if duration_seconds < 10 or duration_seconds > 120:
            raise CompanionError(
                "invalid_duration",
                "duration_seconds must be between 10 and 120.",
                422,
            )

        session_id = str(validate_canonical_uuid(lab_session_id)) if lab_session_id is not None else str(uuid4())
        avail = self._zeek_runner.check_availability()
        if not avail.docker_ready or not avail.zeek_ready:
            raise CompanionError(
                avail.error_code or "zeek_unavailable",
                avail.error_detail or "Docker Desktop or pinned Zeek 9.0.2 image is unavailable.",
                503,
            )

        replay_container = f"{REPLAY_CONTAINER_PREFIX}{uuid4().hex[:12]}"
        zeek_run_id: str | None = None
        traffic_exit_code = 1
        replay_error: str | None = None

        # Start existing Phase 3 ZeekRunnerService without altering capture architecture
        started = self._zeek_runner.start_run(
            interface="eth0",
            capture_mode="controlled_test",
            duration_seconds=duration_seconds,
        )
        zeek_run_id = str(started["run_id"])

        try:
            # Generate deterministic Docker-originated DNS + HTTP traffic over eth0 using cached pinned image
            py_script = self._build_container_http_script(scenario)
            cmd = [
                "run",
                "--pull=never",
                "--name",
                replay_container,
                "--label",
                TOKENTRACE_CONTAINER_LABEL,
                "--label",
                f"tokentrace.lab_session={session_id}",
                "--network",
                "host",
                PINNED_ZEEK_IMAGE,
                "python3",
                "-c",
                py_script,
            ]
            exec_res = self._docker.run(cmd, timeout=25.0)
            traffic_exit_code = exec_res.returncode
            if exec_res.returncode != 0:
                replay_error = "docker_replay_request_failed"
            # Allow Zeek brief log flush window before graceful stop & ingestion
            self._sleep(2.0)
        finally:
            try:
                remove_tokentrace_container(self._docker, replay_container)
            except Exception:
                pass
            if zeek_run_id is not None:
                try:
                    self._zeek_runner.stop_run(run_id=zeek_run_id, prune_raw_logs=True)
                except Exception:
                    replay_error = replay_error or "zeek_stop_failed"

        with self._session_factory() as db:
            run_obs_count = NetworkObservationRepository.count(db, run_id=zeek_run_id)
            type_rows = db.execute(
                select(NetworkObservation.event_type, func.count())
                .where(NetworkObservation.run_id == zeek_run_id)
                .group_by(NetworkObservation.event_type)
            ).all()
            event_types = {str(t): int(c) for t, c in type_rows}

            now = self._now()
            summary = {
                "lab_session_id": session_id,
                "status": "completed" if traffic_exit_code == 0 and replay_error is None else "degraded",
                "mode": "two_track_independent",
                "updated_at": _iso_utc(now),
                "zeek_run_id": zeek_run_id,
                "scenario": scenario,
                "track_b_observations": run_obs_count,
                "track_b_event_types": event_types,
                "error_code": replay_error,
                "note": "Docker-originated network observations are independent of Windows Chrome loopback events.",
            }
            MetadataRepository.upsert(
                db,
                LAB_METADATA_KEY,
                json.dumps(summary, separators=(",", ":")),
                now,
            )
            db.commit()

        if replay_error == "docker_replay_request_failed":
            raise CompanionError(
                "docker_replay_request_failed",
                "Docker-originated replay request failed (containers and raw logs cleaned up).",
                502,
            )

        return self.get_status()

    def get_status(self) -> dict[str, object]:
        sensor_status = self._zeek_runner.get_sensor_status()
        with self._session_factory() as db:
            meta = MetadataRepository.get(db, LAB_METADATA_KEY)
            lab_session = None
            if meta is not None:
                try:
                    lab_session = json.loads(meta.value)
                except ValueError:
                    lab_session = None

            browser_count = BrowserObservationRepository.count(db)
            network_count = NetworkObservationRepository.count(db)
            outcome_counts = ExposureCorrelationRepository.count_by_outcome(db)
            scope_rows = list(
                db.scalars(select(ZeekRun.capture_scope).distinct()).all()
            )
            obs_scope_rows = list(
                db.scalars(select(NetworkObservation.capture_scope).distinct()).all()
            )
            scopes = sorted({str(s) for s in [*scope_rows, *obs_scope_rows] if s})

        lingering = self._list_managed_containers()
        return {
            "lab_session": lab_session,
            "sensor_status": {
                "sensor_state": sensor_status.get("sensor_state"),
                "docker_ready": sensor_status.get("docker_ready"),
                "zeek_ready": sensor_status.get("zeek_ready"),
                "zeek_version": sensor_status.get("zeek_version"),
                "capture_interface": sensor_status.get("capture_interface"),
                "capture_scope": sensor_status.get("capture_scope"),
            },
            "evidence_availability": {
                "browser_observations_count": browser_count,
                "network_observations_count": network_count,
                "correlation_counts_by_outcome": outcome_counts,
                "capture_scopes_present": scopes,
                "cross_source_correlation_verified": False,
                "reason": (
                    "Track A (Windows Chrome loopback) and Track B (Docker eth0) are independent "
                    "streams; lab_session_id groups session outputs without proving request identity."
                ),
            },
            "lingering_containers": lingering,
        }

    def cleanup(self) -> dict[str, object]:
        removed: list[str] = []
        stopped_run_id: str | None = None

        with self._session_factory() as db:
            active = ZeekRunRepository.get_active(db)
            active_id = active.run_id if active is not None else None

        if active_id is not None:
            try:
                res = self._zeek_runner.stop_run(run_id=active_id, prune_raw_logs=True)
                stopped_run_id = str(res.get("run_id"))
            except Exception:
                pass

        for name in self._list_managed_containers():
            remove_tokentrace_container(self._docker, name)
            removed.append(name)

        return {
            "stopped_zeek_run_id": stopped_run_id,
            "removed_containers": removed,
            "lingering_containers": self._list_managed_containers(),
        }

    def _list_managed_containers(self) -> list[str]:
        try:
            res = self._docker.run(
                ["ps", "-a", "--filter", f"label={TOKENTRACE_CONTAINER_LABEL}", "--format", "{{.Names}}"],
                timeout=8.0,
            )
        except Exception:
            return []
        if res.returncode != 0 or not res.stdout.strip():
            return []
        return [line.strip() for line in res.stdout.splitlines() if line.strip()]

    @staticmethod
    def _build_container_http_script(scenario: str) -> str:
        # Synthetic non-secret metadata request only (never sends credentials or secrets)
        if scenario == "http_get":
            return (
                "import urllib.request, urllib.error\n"
                "try:\n"
                f"    with urllib.request.urlopen('{CONTROLLED_LAB_TARGET_URL}', timeout=10) as r:\n"
                "        print('GET', r.status)\n"
                "except urllib.error.HTTPError as e:\n"
                "    print('GET', e.code)\n"
            )
        if scenario == "http_post":
            return (
                "import urllib.request, urllib.error\n"
                f"req = urllib.request.Request('{CONTROLLED_LAB_TARGET_URL}', "
                "data=b'{\"lab\":\"track_b\",\"synthetic\":true}', "
                "headers={'Content-Type':'application/json'}, method='POST')\n"
                "try:\n"
                "    with urllib.request.urlopen(req, timeout=10) as r:\n"
                "        print('POST', r.status)\n"
                "except urllib.error.HTTPError as e:\n"
                "    print('POST', e.code)\n"
            )
        return (
            "import urllib.request, urllib.error\n"
            "try:\n"
            f"    with urllib.request.urlopen('{CONTROLLED_LAB_TARGET_URL}', timeout=10) as r:\n"
            "        print('GET', r.status)\n"
            "except urllib.error.HTTPError as e:\n"
            "    print('GET', e.code)\n"
            f"req = urllib.request.Request('{CONTROLLED_LAB_TARGET_URL}', "
            "data=b'{\"lab\":\"track_b\",\"synthetic\":true}', "
            "headers={'Content-Type':'application/json'}, method='POST')\n"
            "try:\n"
            "    with urllib.request.urlopen(req, timeout=10) as r:\n"
            "        print('POST', r.status)\n"
            "except urllib.error.HTTPError as e:\n"
            "    print('POST', e.code)\n"
        )
