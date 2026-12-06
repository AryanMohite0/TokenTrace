"""Strict allowlist normalizer converting Zeek JSON dicts into TokenTrace network events."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any
from uuid import NAMESPACE_URL, uuid5

from tokentrace.domain.events.network_observation import (
    NetworkConnectionEvent,
    NetworkConnectionPayload,
    NetworkDnsEvent,
    NetworkDnsPayload,
    NetworkHttpEvent,
    NetworkHttpPayload,
    NetworkObservationEvent,
    NetworkProducerModel,
    NetworkProtocolAnomalyEvent,
    NetworkProtocolAnomalyPayload,
    NetworkTlsEvent,
    NetworkTlsPayload,
    sanitize_hostname,
)
from tokentrace.infrastructure.zeek.schemas import CaptureScope

APPROVED_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
ALLOWED_PROTOCOLS = frozenset({"tcp", "udp", "icmp"})


def _normalize_zeek_timestamp(raw_ts: Any) -> str | None:
    if isinstance(raw_ts, (int, float)) and not isinstance(raw_ts, bool):
        if raw_ts <= 0:
            return None
        try:
            dt = datetime.fromtimestamp(float(raw_ts), tz=timezone.utc)
            return dt.isoformat().replace("+00:00", "Z")
        except (OSError, OverflowError, ValueError):
            return None
    if isinstance(raw_ts, str):
        text = raw_ts.strip()
        if not text:
            return None
        try:
            dt = datetime.fromtimestamp(float(text), tz=timezone.utc)
            return dt.isoformat().replace("+00:00", "Z")
        except ValueError:
            pass
        try:
            normalized = text[:-1] + "+00:00" if text.endswith("Z") else text
            dt = datetime.fromisoformat(normalized)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        except ValueError:
            return None
    return None


def _safe_int(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def _safe_float(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.strip())
        except ValueError:
            return None
    return None


def _safe_short_token(value: Any, max_len: int = 32) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    if not cleaned or cleaned == "-" or len(cleaned) > max_len:
        return None
    if any(ch in cleaned for ch in ("?", "#", "@", "\r", "\n", "\x00")):
        return None
    return cleaned


def _stable_event_id(run_id: str, log_name: str, key_material: str) -> str:
    digest = hashlib.sha256(f"{run_id}:{log_name}:{key_material}".encode("utf-8")).hexdigest()
    return str(uuid5(NAMESPACE_URL, f"urn:tokentrace:zeek:{digest}"))


def normalize_zeek_record(
    raw: dict[str, Any],
    *,
    log_name: str,
    run_id: str,
    sensor_id: str = "tokentrace-zeek-eth0",
    capture_interface: str = "eth0",
    capture_scope: CaptureScope | str = CaptureScope.DOCKER_VISIBLE_TRAFFIC,
) -> NetworkObservationEvent | None:
    """
    Convert a raw parsed Zeek dict from conn.log/dns.log/ssl.log/http.log/weird.log
    into a strictly allowlisted, validated NetworkObservationEvent. Returns None if invalid/incomplete.
    """
    if not isinstance(raw, dict):
        return None

    occurred_at = _normalize_zeek_timestamp(raw.get("ts"))
    if not occurred_at:
        return None

    scope_val = capture_scope.value if isinstance(capture_scope, CaptureScope) else str(capture_scope)
    producer = NetworkProducerModel(component="docker-zeek-parser", version="2.0.0")
    uid = _safe_short_token(raw.get("uid"), 64)

    try:
        if log_name == "conn.log":
            if not uid:
                return None
            src_ip = raw.get("id.orig_h")
            dst_ip = raw.get("id.resp_h")
            src_port = _safe_int(raw.get("id.orig_p"))
            dst_port = _safe_int(raw.get("id.resp_p"))
            if not isinstance(src_ip, str) or not isinstance(dst_ip, str) or src_port is None or dst_port is None:
                return None
            raw_proto = str(raw.get("proto") or "unknown").strip().lower()
            proto = raw_proto if raw_proto in ALLOWED_PROTOCOLS else "unknown"
            event_id = _stable_event_id(run_id, log_name, f"{uid}:{src_ip}:{src_port}:{dst_ip}:{dst_port}")
            return NetworkConnectionEvent(
                schema_version="1.0",
                event_id=event_id,
                occurred_at=occurred_at,
                producer=producer,
                zeek_run_id=run_id,
                sensor_id=sensor_id,
                capture_interface=capture_interface,
                capture_scope=scope_val,
                payload=NetworkConnectionPayload(
                    zeek_uid=uid,
                    source_ip=src_ip,
                    source_port=src_port,
                    destination_ip=dst_ip,
                    destination_port=dst_port,
                    protocol=proto,
                    service=_safe_short_token(raw.get("service"), 32),
                    duration=_safe_float(raw.get("duration")),
                    orig_bytes=_safe_int(raw.get("orig_bytes")),
                    resp_bytes=_safe_int(raw.get("resp_bytes")),
                    conn_state=_safe_short_token(raw.get("conn_state"), 16),
                ),
            )

        if log_name == "dns.log":
            query_name = sanitize_hostname(raw.get("query"))
            if not query_name:
                return None
            raw_answers = raw.get("answers")
            answers: list[str] = []
            if isinstance(raw_answers, list):
                for item in raw_answers[:32]:
                    cleaned = sanitize_hostname(str(item)) if isinstance(item, str) else None
                    if cleaned:
                        answers.append(cleaned)
            trans_id = _safe_int(raw.get("trans_id"))
            key_mat = f"{uid or 'no-uid'}:{trans_id or 0}:{occurred_at}:{query_name}:{_safe_short_token(raw.get('qtype_name'), 16) or ''}"
            event_id = _stable_event_id(run_id, log_name, key_mat)
            return NetworkDnsEvent(
                schema_version="1.0",
                event_id=event_id,
                occurred_at=occurred_at,
                producer=producer,
                zeek_run_id=run_id,
                sensor_id=sensor_id,
                capture_interface=capture_interface,
                capture_scope=scope_val,
                payload=NetworkDnsPayload(
                    zeek_uid=uid,
                    query_name=query_name,
                    query_type=_safe_short_token(raw.get("qtype_name"), 16),
                    response_code=_safe_short_token(raw.get("rcode_name"), 32),
                    answers=answers,
                ),
            )

        if log_name == "ssl.log":
            if not uid:
                return None
            established = raw.get("established")
            if not isinstance(established, bool):
                established = str(established).lower() in {"t", "true", "1"}
            event_id = _stable_event_id(run_id, log_name, f"{uid}:{occurred_at}")
            return NetworkTlsEvent(
                schema_version="1.0",
                event_id=event_id,
                occurred_at=occurred_at,
                producer=producer,
                zeek_run_id=run_id,
                sensor_id=sensor_id,
                capture_interface=capture_interface,
                capture_scope=scope_val,
                payload=NetworkTlsPayload(
                    zeek_uid=uid,
                    server_name=sanitize_hostname(raw.get("server_name")),
                    tls_version=_safe_short_token(raw.get("version"), 32),
                    negotiated_protocol=_safe_short_token(raw.get("next_protocol"), 32),
                    established=established,
                ),
            )

        if log_name == "http.log":
            if not uid:
                return None
            # Never extract uri, query, headers, cookies, or body!
            hostname = sanitize_hostname(raw.get("host")) or sanitize_hostname(raw.get("id.resp_h"))
            if not hostname:
                return None
            raw_method = str(raw.get("method") or "OTHER").strip().upper()
            method = raw_method if raw_method in APPROVED_HTTP_METHODS else "OTHER"
            status_code = _safe_int(raw.get("status_code"))
            if status_code is not None and not (100 <= status_code <= 599):
                status_code = None
            trans_depth = _safe_int(raw.get("trans_depth")) or 0
            event_id = _stable_event_id(run_id, log_name, f"{uid}:{trans_depth}:{occurred_at}:{method}:{hostname}")
            return NetworkHttpEvent(
                schema_version="1.0",
                event_id=event_id,
                occurred_at=occurred_at,
                producer=producer,
                zeek_run_id=run_id,
                sensor_id=sensor_id,
                capture_interface=capture_interface,
                capture_scope=scope_val,
                payload=NetworkHttpPayload(
                    zeek_uid=uid,
                    hostname=hostname,
                    http_method=method,
                    response_status=status_code,
                ),
            )

        if log_name == "weird.log":
            anomaly_name = _safe_short_token(raw.get("name"), 64)
            if not anomaly_name:
                return None
            notice_code = anomaly_name
            proto = _safe_short_token(raw.get("source") or raw.get("proto"), 32)
            event_id = _stable_event_id(run_id, log_name, f"{uid or 'no-uid'}:{occurred_at}:{anomaly_name}")
            return NetworkProtocolAnomalyEvent(
                schema_version="1.0",
                event_id=event_id,
                occurred_at=occurred_at,
                producer=producer,
                zeek_run_id=run_id,
                sensor_id=sensor_id,
                capture_interface=capture_interface,
                capture_scope=scope_val,
                payload=NetworkProtocolAnomalyPayload(
                    zeek_uid=uid,
                    anomaly_type=anomaly_name,
                    protocol=proto,
                    notice_code=notice_code,
                ),
            )
    except Exception:
        return None

    return None

