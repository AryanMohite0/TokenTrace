"""FastAPI application factory with strict loopback, CORS, Origin, and size-limit middleware."""

from __future__ import annotations

from datetime import datetime
from typing import Callable

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import Engine

from tokentrace import __version__
from tokentrace.application.companion_status import CompanionStatusService
from tokentrace.application.correlation_service import CorrelationService
from tokentrace.application.gemini_copilot_service import GeminiCopilotService
from tokentrace.application.ingest_browser_events import BrowserEventIngestionService
from tokentrace.application.ingest_network_observations import NetworkObservationIngestionService
from tokentrace.application.pairing_service import PairingService
from tokentrace.application.replay_lab_service import ReplayLabService
from tokentrace.application.retention_service import RetentionService
from tokentrace.config import CompanionSettings
from tokentrace.domain.errors import CompanionError
from tokentrace.infrastructure.gemini.client import GeminiClientProtocol
from tokentrace.infrastructure.persistence.database import create_session_factory, create_sqlite_engine
from tokentrace.infrastructure.zeek.docker_client import DockerClient
from tokentrace.infrastructure.zeek.runner import ZeekRunnerService
from tokentrace.api.middleware.host_validation import HostValidationMiddleware
from tokentrace.api.middleware.origin_validation import OriginValidationMiddleware
from tokentrace.api.middleware.request_limits import RequestBodyLimitMiddleware
from tokentrace.api.routes import ai_copilot, browser_events, companion, correlations, health, network_sensor, pairing


def create_app(
    settings: CompanionSettings,
    *,
    engine: Engine | None = None,
    docker_client: DockerClient | None = None,
    gemini_client: GeminiClientProtocol | None = None,
    now_fn: Callable[[], datetime] | None = None,
    issue_pairing_on_init: bool = True,
) -> FastAPI:
    db_engine = engine if engine is not None else create_sqlite_engine(settings.db_path)
    session_factory = create_session_factory(db_engine)

    pairing_service = PairingService(
        session_factory,
        extension_id=settings.extension_id,
        pairing_ttl_seconds=settings.pairing_ttl_seconds,
        pairing_max_attempts=settings.pairing_max_attempts,
        session_ttl_seconds=settings.session_ttl_seconds,
        now_fn=now_fn,
    )
    if issue_pairing_on_init:
        pairing_service.issue_pairing_code()

    ingestion_service = BrowserEventIngestionService(
        session_factory,
        max_batch_events=settings.max_batch_events,
        max_event_bytes=settings.max_event_bytes,
        now_fn=now_fn,
    )
    retention_service = RetentionService(
        session_factory,
        retention_days=settings.retention_days,
        now_fn=now_fn,
    )
    network_ingestion_service = NetworkObservationIngestionService(
        session_factory,
        now_fn=now_fn,
    )
    zeek_runner = ZeekRunnerService(
        session_factory,
        data_dir=settings.data_dir,
        docker_client=docker_client,
        ingestion_service=network_ingestion_service,
        now_fn=now_fn,
    )
    correlation_service = CorrelationService(
        session_factory,
        now_fn=now_fn,
    )
    replay_lab_service = ReplayLabService(
        session_factory,
        zeek_runner,
        docker_client=zeek_runner._docker,
        now_fn=now_fn,
    )
    gemini_copilot_service = GeminiCopilotService(
        session_factory,
        settings,
        gemini_client=gemini_client,
        now_fn=now_fn,
    )
    status_service = CompanionStatusService(
        settings,
        db_engine,
        session_factory,
        pairing_service,
        now_fn=now_fn,
    )

    docs_url = "/docs" if settings.enable_docs else None
    redoc_url = "/redoc" if settings.enable_docs else None
    openapi_url = "/openapi.json" if settings.enable_docs else None

    app = FastAPI(
        title="TokenTrace 2.0 Local Companion",
        version=__version__,
        docs_url=docs_url,
        redoc_url=redoc_url,
        openapi_url=openapi_url,
    )

    app.state.settings = settings
    app.state.engine = db_engine
    app.state.session_factory = session_factory
    app.state.pairing_service = pairing_service
    app.state.ingestion_service = ingestion_service
    app.state.network_ingestion_service = network_ingestion_service
    app.state.zeek_runner = zeek_runner
    app.state.correlation_service = correlation_service
    app.state.replay_lab_service = replay_lab_service
    app.state.gemini_copilot_service = gemini_copilot_service
    app.state.retention_service = retention_service
    app.state.status_service = status_service

    @app.exception_handler(CompanionError)
    async def handle_companion_error(_request: Request, exc: CompanionError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.message, "errorCode": exc.code},
            headers={"Cache-Control": "no-store"},
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(_request: Request, _exc: RequestValidationError) -> JSONResponse:
        # Never echo raw invalid payloads back in error responses.
        return JSONResponse(
            status_code=422,
            content={"detail": "Request payload failed validation.", "errorCode": "validation_error"},
            headers={"Cache-Control": "no-store"},
        )

    app.include_router(health.router)
    app.include_router(pairing.router)
    app.include_router(browser_events.router)
    app.include_router(companion.router)
    app.include_router(network_sensor.router)
    app.include_router(correlations.router)
    app.include_router(ai_copilot.router)

    # Added from innermost to outermost:
    # 1. RequestBodyLimitMiddleware (innermost)
    # 2. OriginValidationMiddleware
    # 3. CORSMiddleware
    # 4. HostValidationMiddleware (outermost)
    app.add_middleware(RequestBodyLimitMiddleware, max_body_bytes=settings.max_batch_bytes)
    app.add_middleware(OriginValidationMiddleware, allowed_origin=settings.allowed_extension_origin)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[settings.allowed_extension_origin],
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-TokenTrace-Client"],
    )
    app.add_middleware(HostValidationMiddleware, expected_host=settings.expected_host_header)

    return app

