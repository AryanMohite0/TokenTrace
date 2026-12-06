"""Windows user-level CLI for TokenTrace Companion (Phase 2)."""

from __future__ import annotations

import argparse
import json
import socket
import sys
from pathlib import Path

import uvicorn

from tokentrace import __version__
from tokentrace.api.app import create_app
from tokentrace.application.correlation_service import CorrelationService
from tokentrace.application.gemini_copilot_service import GeminiCopilotService
from tokentrace.application.replay_lab_service import ReplayLabService
from tokentrace.application.retention_service import RetentionService
from tokentrace.config import CompanionSettings, LOOPBACK_BIND_HOST, default_data_dir
from tokentrace.infrastructure.persistence.database import (
    create_session_factory,
    create_sqlite_engine,
    get_schema_status,
    upgrade_database,
)
from tokentrace.infrastructure.persistence.repositories import BrowserObservationRepository
from tokentrace.infrastructure.zeek.availability import check_zeek_availability
from tokentrace.infrastructure.zeek.docker_client import DockerClient
from tokentrace.infrastructure.zeek.runner import ZeekRunnerService


def _check_port_available(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 0)
        try:
            sock.bind((host, port))
            return True
        except OSError:
            return False


def _add_common_db_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=None,
        help="Override local TokenTrace data directory (defaults to %%LOCALAPPDATA%%\\TokenTrace).",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="tokentrace", description="TokenTrace 2.0 Local Companion CLI")
    sub = parser.add_subparsers(dest="group", required=True)

    comp = sub.add_parser("companion", help="Manage local FastAPI companion")
    comp_sub = comp.add_subparsers(dest="action", required=True)

    comp_start = comp_sub.add_parser("start", help="Start local loopback FastAPI companion")
    comp_start.add_argument("--host", default=LOOPBACK_BIND_HOST, help="Loopback bind host (must be 127.0.0.1)")
    comp_start.add_argument("--port", type=int, default=8765, help="Loopback TCP port (default: 8765)")
    comp_start.add_argument("--extension-id", default=None, help="Configured 32-char Chrome extension ID")
    comp_start.add_argument("--enable-docs", action="store_true", help="Enable local OpenAPI docs (off by default)")
    comp_start.add_argument(
        "--gemini-enabled",
        action="store_true",
        default=None,
        help="Opt-in Gemini Copilot routes (still requires explicit per-incident preview consent and API key env)",
    )
    _add_common_db_args(comp_start)

    comp_status = comp_sub.add_parser("status", help="Check local companion readiness and database state")
    comp_status.add_argument("--port", type=int, default=8765)
    comp_status.add_argument("--extension-id", default=None)
    _add_common_db_args(comp_status)

    comp_diag = comp_sub.add_parser("diagnostics", help="Print safe companion diagnostics without secrets or DB path")
    comp_diag.add_argument("--port", type=int, default=8765)
    comp_diag.add_argument("--extension-id", default=None)
    _add_common_db_args(comp_diag)

    db_cmd = sub.add_parser("db", help="Inspect or upgrade SQLite schema via Alembic")
    db_sub = db_cmd.add_subparsers(dest="action", required=True)
    db_status = db_sub.add_parser("status", help="Check Alembic migration head status")
    _add_common_db_args(db_status)
    db_upgrade = db_sub.add_parser("upgrade", help="Upgrade SQLite database to Alembic head")
    _add_common_db_args(db_upgrade)

    data_cmd = sub.add_parser("data", help="Retention maintenance operations")
    data_sub = data_cmd.add_subparsers(dest="action", required=True)
    data_prune = data_sub.add_parser("prune", help="Delete expired browser and network observations")
    data_prune.add_argument("--retention-days", type=int, default=30)
    data_prune.add_argument("--network-retention-days", type=int, default=7)
    _add_common_db_args(data_prune)

    sensor_cmd = sub.add_parser("sensor", help="Manage Docker Desktop Zeek network sensor")
    sensor_sub = sensor_cmd.add_subparsers(dest="action", required=True)

    sensor_check = sensor_sub.add_parser("check", help="Verify Docker Desktop and pinned Zeek image readiness")
    _add_common_db_args(sensor_check)

    sensor_start = sensor_sub.add_parser("start", help="Start namespaced TokenTrace Zeek capture container")
    sensor_start.add_argument("--duration", type=int, default=180, help="Configured capture budget in seconds")
    _add_common_db_args(sensor_start)

    sensor_status = sensor_sub.add_parser("status", help="Inspect Zeek sensor status and ingest latest logs")
    _add_common_db_args(sensor_status)

    sensor_stop = sensor_sub.add_parser("stop", help="Stop active TokenTrace Zeek container and ingest final logs")
    sensor_stop.add_argument("--run-id", default=None)
    _add_common_db_args(sensor_stop)

    corr_cmd = sub.add_parser("correlate", help="Run or inspect deterministic Phase 4 evidence correlations")
    corr_sub = corr_cmd.add_subparsers(dest="action", required=True)

    corr_run = corr_sub.add_parser("run", help="Evaluate deterministic browser-to-Zeek correlations")
    corr_run.add_argument("--window", type=int, default=10, help="Bounded matching window in seconds (default: 10)")
    corr_run.add_argument("--limit", type=int, default=200, help="Maximum browser events to evaluate")
    _add_common_db_args(corr_run)

    corr_list = corr_sub.add_parser("list", help="List persisted correlation evaluations")
    corr_list.add_argument("--outcome", default=None, help="Filter by correlation outcome")
    corr_list.add_argument("--limit", type=int, default=50)
    _add_common_db_args(corr_list)

    lab_cmd = sub.add_parser("lab", help="Manage Phase 5 Exposure Replay Lab (Track B & status)")
    lab_sub = lab_cmd.add_subparsers(dest="action", required=True)

    lab_status = lab_sub.add_parser("status", help="Inspect lab session, sensor, and evidence availability")
    _add_common_db_args(lab_status)

    lab_replay = lab_sub.add_parser("replay-docker", help="Run independent Docker-originated Zeek replay (Track B)")
    lab_replay.add_argument("--scenario", default="http_get_post_dns", choices=["http_get_post_dns", "http_get", "http_post"])
    lab_replay.add_argument("--duration", type=int, default=30)
    _add_common_db_args(lab_replay)

    lab_clean = lab_sub.add_parser("cleanup", help="Stop and remove managed TokenTrace containers and temp lab logs")
    _add_common_db_args(lab_clean)

    ai_cmd = sub.add_parser("ai", help="Inspect or run opt-in Phase 6 Gemini Investigation Copilot")
    ai_sub = ai_cmd.add_subparsers(dest="action", required=True)

    ai_status = ai_sub.add_parser("status", help="Inspect Gemini Copilot readiness and API key status safely")
    ai_status.add_argument("--gemini-enabled", action="store_true", default=None)
    _add_common_db_args(ai_status)

    ai_preview = ai_sub.add_parser("preview", help="Build sanitized evidence preview for an incident (local/offline)")
    ai_preview.add_argument("--event-id", required=True, help="Canonical UUID of a browser exposure observation")
    ai_preview.add_argument("--gemini-enabled", action="store_true", default=None)
    _add_common_db_args(ai_preview)

    ai_analyze = ai_sub.add_parser("analyze", help="Submit consented sanitized preview to Gemini API")
    ai_analyze.add_argument("--event-id", required=True, help="Canonical UUID of a browser exposure observation")
    ai_analyze.add_argument("--preview-digest", required=True, help="64-hex SHA-256 preview_digest from preview")
    ai_analyze.add_argument("--consent", action="store_true", help="Explicit confirmation that previewed data may be sent")
    ai_analyze.add_argument("--gemini-enabled", action="store_true", default=None)
    _add_common_db_args(ai_analyze)

    return parser


def _resolve_db_path(data_dir: Path | None) -> Path:
    base = Path(data_dir) if data_dir is not None else default_data_dir()
    return base / "data" / "tokentrace.db"


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.group == "db":
        db_path = _resolve_db_path(args.data_dir)
        if args.action == "upgrade":
            upgrade_database(db_path)
            print("Database schema upgraded to Alembic head.")
            return 0
        if args.action == "status":
            if not db_path.exists():
                print(json.dumps({"database_exists": False, "upgraded": False}))
                return 1
            engine = create_sqlite_engine(db_path)
            try:
                status = get_schema_status(engine, db_path)
            finally:
                engine.dispose()
            print(json.dumps({"database_exists": True, **status}))
            return 0 if status["upgraded"] else 1

    if args.group == "data" and args.action == "prune":
        db_path = _resolve_db_path(args.data_dir)
        if not db_path.exists():
            print("Database has not been initialized yet; run 'tokentrace db upgrade' first.", file=sys.stderr)
            return 1
        engine = create_sqlite_engine(db_path)
        try:
            schema = get_schema_status(engine, db_path)
            if not schema["upgraded"]:
                print("Database schema is not upgraded; run 'tokentrace db upgrade' first.", file=sys.stderr)
                return 1
            session_factory = create_session_factory(engine)
            summary = RetentionService(
                session_factory,
                retention_days=args.retention_days,
                network_retention_days=args.network_retention_days,
            ).prune_expired()
            print(json.dumps(summary))
            return 0
        finally:
            engine.dispose()

    if args.group == "correlate":
        data_dir = Path(args.data_dir) if args.data_dir is not None else default_data_dir()
        db_path = data_dir / "data" / "tokentrace.db"
        if not db_path.exists():
            print("Database has not been initialized yet; run 'python -m tokentrace db upgrade' first.", file=sys.stderr)
            return 1
        engine = create_sqlite_engine(db_path)
        try:
            schema = get_schema_status(engine, db_path)
            if not schema["upgraded"]:
                print("Database schema is not at Alembic head; run 'python -m tokentrace db upgrade' first.", file=sys.stderr)
                return 1
            session_factory = create_session_factory(engine)
            service = CorrelationService(session_factory)
            if args.action == "run":
                res = service.correlate_observations(time_window_seconds=args.window, limit=args.limit)
                print(json.dumps(res))
                return 0
            if args.action == "list":
                res = service.list_correlations(outcome=args.outcome, limit=args.limit)
                print(json.dumps(res))
                return 0
        finally:
            engine.dispose()

    if args.group == "lab":
        data_dir = Path(args.data_dir) if args.data_dir is not None else default_data_dir()
        db_path = data_dir / "data" / "tokentrace.db"
        if not db_path.exists():
            print("Database has not been initialized yet; run 'python -m tokentrace db upgrade' first.", file=sys.stderr)
            return 1
        engine = create_sqlite_engine(db_path)
        try:
            schema = get_schema_status(engine, db_path)
            if not schema["upgraded"]:
                print("Database schema is not at Alembic head; run 'python -m tokentrace db upgrade' first.", file=sys.stderr)
                return 1
            session_factory = create_session_factory(engine)
            runner = ZeekRunnerService(session_factory, data_dir=data_dir)
            lab = ReplayLabService(session_factory, runner)
            if args.action == "status":
                print(json.dumps(lab.get_status()))
                return 0
            if args.action == "replay-docker":
                print(json.dumps(lab.run_docker_replay(scenario=args.scenario, duration_seconds=args.duration)))
                return 0
            if args.action == "cleanup":
                print(json.dumps(lab.cleanup()))
                return 0
        except Exception as exc:
            print(f"Lab error: {getattr(exc, 'message', str(exc))}", file=sys.stderr)
            return 1
        finally:
            engine.dispose()

    if args.group == "sensor":
        if args.action == "check":
            avail = check_zeek_availability(DockerClient())
            print(
                json.dumps(
                    {
                        "docker_ready": avail.docker_ready,
                        "zeek_ready": avail.zeek_ready,
                        "docker_version": avail.docker_version,
                        "zeek_version": avail.zeek_version,
                        "image_ref": avail.image_ref,
                        "image_id": avail.image_id,
                        "error_code": avail.error_code,
                        "error_detail": avail.error_detail,
                    }
                )
            )
            return 0 if (avail.docker_ready and avail.zeek_ready) else 1

        data_dir = Path(args.data_dir) if args.data_dir is not None else default_data_dir()
        db_path = data_dir / "data" / "tokentrace.db"
        if not db_path.exists():
            print("Database has not been initialized yet; run 'python -m tokentrace db upgrade' first.", file=sys.stderr)
            return 1
        engine = create_sqlite_engine(db_path)
        try:
            schema = get_schema_status(engine, db_path)
            if not schema["upgraded"]:
                print("Database schema is not at Alembic head; run 'python -m tokentrace db upgrade' first.", file=sys.stderr)
                return 1
            session_factory = create_session_factory(engine)
            runner = ZeekRunnerService(session_factory, data_dir=data_dir)
            if args.action == "start":
                res = runner.start_run(duration_seconds=args.duration)
                print(json.dumps(res))
                return 0
            if args.action == "status":
                res = runner.get_sensor_status()
                print(json.dumps(res))
                return 0
            if args.action == "stop":
                res = runner.stop_run(run_id=args.run_id)
                print(json.dumps(res))
                return 0
        except Exception as exc:
            print(f"Sensor error: {getattr(exc, 'message', str(exc))}", file=sys.stderr)
            return 1
        finally:
            engine.dispose()

    if args.group == "correlate":
        data_dir = Path(args.data_dir) if args.data_dir is not None else default_data_dir()
        db_path = data_dir / "data" / "tokentrace.db"
        if not db_path.exists():
            print("Database has not been initialized yet; run 'python -m tokentrace db upgrade' first.", file=sys.stderr)
            return 1
        engine = create_sqlite_engine(db_path)
        try:
            schema = get_schema_status(engine, db_path)
            if not schema["upgraded"]:
                print("Database schema is not at Alembic head; run 'python -m tokentrace db upgrade' first.", file=sys.stderr)
                return 1
            session_factory = create_session_factory(engine)
            service = CorrelationService(session_factory)
            if args.action == "run":
                res = service.correlate_observations(time_window_seconds=args.window, limit=args.limit)
                print(json.dumps(res))
                return 0
            if args.action == "list":
                res = service.list_correlations(outcome=args.outcome, limit=args.limit)
                print(json.dumps(res))
                return 0
        finally:
            engine.dispose()

    if args.group == "lab":
        data_dir = Path(args.data_dir) if args.data_dir is not None else default_data_dir()
        db_path = data_dir / "data" / "tokentrace.db"
        if not db_path.exists():
            print("Database has not been initialized yet; run 'python -m tokentrace db upgrade' first.", file=sys.stderr)
            return 1
        engine = create_sqlite_engine(db_path)
        try:
            schema = get_schema_status(engine, db_path)
            if not schema["upgraded"]:
                print("Database schema is not at Alembic head; run 'python -m tokentrace db upgrade' first.", file=sys.stderr)
                return 1
            session_factory = create_session_factory(engine)
            runner = ZeekRunnerService(session_factory, data_dir=data_dir)
            lab = ReplayLabService(session_factory, runner)
            if args.action == "status":
                print(json.dumps(lab.get_status()))
                return 0
            if args.action == "replay-docker":
                print(json.dumps(lab.run_docker_replay(scenario=args.scenario, duration_seconds=args.duration)))
                return 0
            if args.action == "cleanup":
                print(json.dumps(lab.cleanup()))
                return 0
        except Exception as exc:
            print(f"Lab error: {getattr(exc, 'message', str(exc))}", file=sys.stderr)
            return 1
        finally:
            engine.dispose()

    if args.group == "companion":
        if args.action == "start":
            try:
                settings = CompanionSettings.from_env(
                    host=args.host,
                    port=args.port,
                    extension_id=args.extension_id,
                    data_dir=args.data_dir,
                    enable_docs=args.enable_docs,
                    gemini_enabled=True if args.gemini_enabled else None,
                )
            except ValueError as exc:
                print(f"Configuration error: {exc}", file=sys.stderr)
                print(
                    "Set TOKENTRACE_EXTENSION_ID or pass --extension-id <32-char Chrome extension ID>.",
                    file=sys.stderr,
                )
                return 2

            if not _check_port_available(settings.host, settings.port):
                print(
                    f"Port {settings.host}:{settings.port} is already in use. Specify --port <port> or stop the other process.",
                    file=sys.stderr,
                )
                return 1

            engine = create_sqlite_engine(settings.db_path)
            try:
                schema = get_schema_status(engine, settings.db_path)
            except Exception:
                schema = {"upgraded": False}
            if not schema.get("upgraded"):
                engine.dispose()
                print(
                    "Database schema is not at Alembic head. Run 'python -m tokentrace db upgrade' first.",
                    file=sys.stderr,
                )
                return 1

            app = create_app(settings, engine=engine, issue_pairing_on_init=False)
            pairing_code, expires_at = app.state.pairing_service.issue_pairing_code()

            print(f"TokenTrace Companion v{__version__} starting on http://{settings.host}:{settings.port}", flush=True)
            print(f"Allowed Extension Origin: {settings.allowed_extension_origin}", flush=True)
            print(f"One-time Pairing Code: {pairing_code} (expires UTC {expires_at.isoformat().replace('+00:00', 'Z')})", flush=True)
            print("Press Ctrl+C to stop.", flush=True)

            try:
                uvicorn.run(
                    app,
                    host=settings.host,
                    port=settings.port,
                    log_level="warning",
                    access_log=False,
                )
            except KeyboardInterrupt:
                pass
            finally:
                engine.dispose()
            return 0

        if args.action in {"status", "diagnostics"}:
            db_path = _resolve_db_path(args.data_dir)
            exists = db_path.exists()
            upgraded = False
            obs_count = 0
            if exists:
                engine = create_sqlite_engine(db_path)
                try:
                    schema = get_schema_status(engine, db_path)
                    upgraded = bool(schema["upgraded"])
                    if upgraded:
                        sf = create_session_factory(engine)
                        with sf() as db:
                            obs_count = BrowserObservationRepository.count(db)
                finally:
                    engine.dispose()
            payload = {
                "companion_version": __version__,
                "bind_host": LOOPBACK_BIND_HOST,
                "port": args.port,
                "database_exists": exists,
                "schema_upgraded": upgraded,
                "observation_count": obs_count,
                "port_listening": not _check_port_available(LOOPBACK_BIND_HOST, args.port),
            }
            print(json.dumps(payload))
            return 0

    if args.group == "ai":
        data_dir = Path(args.data_dir) if args.data_dir is not None else default_data_dir()
        db_path = data_dir / "data" / "tokentrace.db"
        if not db_path.exists():
            print("Database has not been initialized yet; run 'python -m tokentrace db upgrade' first.", file=sys.stderr)
            return 1
        engine = create_sqlite_engine(db_path)
        try:
            schema = get_schema_status(engine, db_path)
            if not schema["upgraded"]:
                print("Database schema is not at Alembic head; run 'python -m tokentrace db upgrade' first.", file=sys.stderr)
                return 1
            settings = CompanionSettings.from_env(
                extension_id="a" * 32,
                data_dir=data_dir,
                gemini_enabled=True if args.gemini_enabled else None,
            )
            session_factory = create_session_factory(engine)
            copilot = GeminiCopilotService(session_factory, settings)
            if args.action == "status":
                print(json.dumps(copilot.get_status()))
                return 0
            if args.action == "preview":
                print(json.dumps(copilot.build_sanitized_preview(args.event_id)))
                return 0
            if args.action == "analyze":
                print(
                    json.dumps(
                        copilot.analyze_with_consent(
                            browser_event_id=args.event_id,
                            consent_granted=bool(args.consent),
                            preview_digest=args.preview_digest,
                        )
                    )
                )
                return 0
        except Exception as exc:
            print(f"AI Copilot error: {getattr(exc, 'message', str(exc))}", file=sys.stderr)
            return 1
        finally:
            engine.dispose()

    return 1


if __name__ == "__main__":
    raise SystemExit(main())

