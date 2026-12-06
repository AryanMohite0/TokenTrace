"""Deterministic Phase 4 cross-layer correlation and bounded investigation timeline service."""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from sqlalchemy import and_, exists, func, literal, or_, select, union_all
from sqlalchemy.orm import Session, sessionmaker

from tokentrace.domain.errors import CompanionError
from tokentrace.domain.events.correlation import (
    MAX_CANDIDATE_NETWORK_EVENT_IDS,
    MAX_CANDIDATE_RUN_IDS,
    MAX_CANDIDATE_ZEEK_UIDS,
    CorrelationOutcome,
    CorrelationProvenance,
    ExposureCorrelationEvent,
)
from tokentrace.infrastructure.persistence.models import (
    BrowserObservation,
    ExposureCorrelation,
    ExposureCorrelationCandidate,
    NetworkObservation,
    ZeekRun,
)
from tokentrace.infrastructure.persistence.repositories import ExposureCorrelationRepository
from tokentrace.infrastructure.zeek.schemas import CaptureScope

DEFAULT_TIME_WINDOW_SECONDS = 10
MIN_TIME_WINDOW_SECONDS = 1
MAX_TIME_WINDOW_SECONDS = 300
MAX_CORRELATION_BATCH = 200
MAX_NETWORK_ROWS_PER_WINDOW = 2000
MAX_TIMELINE_RANGE_DAYS = 31
MAX_TIMELINE_LIMIT = 200
MAX_TIMELINE_OFFSET = 10000


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _require_aware_utc(dt: datetime, field_name: str) -> datetime:
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise CompanionError(
            "invalid_timestamp",
            f"{field_name} must be a timezone-aware ISO-8601 timestamp.",
            422,
        )
    return dt.astimezone(timezone.utc)


def _iso_utc(dt: datetime) -> str:
    return _ensure_utc(dt).isoformat().replace("+00:00", "Z")


def _parse_json_list(raw: str | None) -> list[str]:
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, list):
            return [str(item) for item in parsed]
    except ValueError:
        pass
    return []


def _parse_json_dict(raw: str | None) -> dict[str, object]:
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            return parsed
    except ValueError:
        pass
    return {}


def _parse_destination_origin(origin: str) -> tuple[str, str, int] | None:
    try:
        parsed = urlsplit(origin.strip())
    except ValueError:
        return None
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        return None
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    if port is None:
        port = 443 if scheme == "https" else 80
    return scheme, host, port


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _merge_time_intervals(
    intervals: list[tuple[datetime, datetime]],
) -> list[tuple[datetime, datetime]]:
    if not intervals:
        return []
    ordered = sorted(intervals, key=lambda pair: (pair[0], pair[1]))
    merged: list[tuple[datetime, datetime]] = [ordered[0]]
    for start, end in ordered[1:]:
        prev_start, prev_end = merged[-1]
        if start <= prev_end:
            merged[-1] = (prev_start, max(prev_end, end))
        else:
            merged.append((start, end))
    return merged


@dataclass
class _ConnectionGroup:
    run_id: str
    zeek_uid: str
    capture_scope: str
    records: list[NetworkObservation] = field(default_factory=list)
    conn_records: list[tuple[NetworkObservation, dict[str, object]]] = field(default_factory=list)
    http_records: list[tuple[NetworkObservation, dict[str, object]]] = field(default_factory=list)
    tls_records: list[tuple[NetworkObservation, dict[str, object]]] = field(default_factory=list)
    dns_records: list[tuple[NetworkObservation, dict[str, object]]] = field(default_factory=list)

    def add_record(self, obs: NetworkObservation) -> None:
        payload = _parse_json_dict(obs.sanitized_payload)
        self.records.append(obs)
        if obs.event_type == "network.connection.observed":
            self.conn_records.append((obs, payload))
        elif obs.event_type == "network.http.observed":
            self.http_records.append((obs, payload))
        elif obs.event_type == "network.tls.observed":
            self.tls_records.append((obs, payload))
        elif obs.event_type == "network.dns.observed":
            self.dns_records.append((obs, payload))

    @property
    def event_ids(self) -> list[str]:
        return [rec.event_id for rec in self.records]


@dataclass
class _GroupEvaluation:
    group: _ConnectionGroup
    matched_signals: list[str]
    contradictions: list[str]
    unavailable_fields: list[str]
    corroborating_dns_ids: list[str]
    host_matched: bool
    compatible_flow: bool
    partial_host_only: bool

    @property
    def all_event_ids(self) -> list[str]:
        seen: set[str] = set()
        ordered: list[str] = []
        for eid in [*self.group.event_ids, *self.corroborating_dns_ids]:
            if eid not in seen:
                seen.add(eid)
                ordered.append(eid)
        return ordered


class CorrelationService:
    """Evaluates and persists conservative, scope-honest browser-to-Zeek correlations."""

    def __init__(
        self,
        session_factory: sessionmaker[Session],
        *,
        now_fn=None,
    ) -> None:
        self._session_factory = session_factory
        self._now_fn = now_fn or (lambda: datetime.now(timezone.utc))

    def correlate_observations(
        self,
        *,
        time_window_seconds: int = DEFAULT_TIME_WINDOW_SECONDS,
        browser_event_id: str | None = None,
        limit: int = 100,
    ) -> dict[str, object]:
        window_seconds = max(
            MIN_TIME_WINDOW_SECONDS,
            min(int(time_window_seconds), MAX_TIME_WINDOW_SECONDS),
        )
        bounded_limit = max(1, min(int(limit), MAX_CORRELATION_BATCH))
        evaluated_at = _ensure_utc(self._now_fn())

        # Read phase outside write lock where practical, or keep single transaction compact
        # with runs loaded once and bounded interval queries.
        with self._session_factory() as session:
            stmt = select(BrowserObservation).order_by(
                BrowserObservation.occurred_at.desc(),
                BrowserObservation.event_id.asc(),
            )
            if browser_event_id is not None:
                stmt = stmt.where(BrowserObservation.event_id == browser_event_id)
            stmt = stmt.limit(bounded_limit)
            browser_rows = list(session.scalars(stmt).all())

            if not browser_rows:
                return {
                    "evaluated_count": 0,
                    "time_window_seconds": window_seconds,
                    "rule_version": "1.0",
                    "evaluated_at": _iso_utc(evaluated_at),
                    "counts_by_outcome": {},
                    "correlations": [],
                }

            runs_by_id = self._load_runs_by_id(session)
            runs_list = list(runs_by_id.values())

            intervals = [
                (
                    _ensure_utc(row.occurred_at) - timedelta(seconds=window_seconds),
                    _ensure_utc(row.occurred_at) + timedelta(seconds=window_seconds),
                )
                for row in browser_rows
            ]
            merged_intervals = _merge_time_intervals(intervals)
            interval_observations, truncated_intervals = self._fetch_bounded_interval_observations(
                session,
                merged_intervals,
            )

        evaluated_items: list[tuple[ExposureCorrelationEvent, list[dict[str, object]]]] = []
        for browser_row in browser_rows:
            b_ts = _ensure_utc(browser_row.occurred_at)
            t_min = b_ts - timedelta(seconds=window_seconds)
            t_max = b_ts + timedelta(seconds=window_seconds)
            window_net_rows, window_hit_cap = self._slice_window_observations(
                interval_observations,
                truncated_intervals,
                t_min,
                t_max,
            )
            overlapping_runs = self._find_overlapping_runs(runs_list, t_min, t_max)
            event, candidate_links = self._evaluate_browser_observation(
                browser_row=browser_row,
                runs_by_id=runs_by_id,
                overlapping_runs=overlapping_runs,
                net_rows=window_net_rows,
                window_rows_truncated=window_hit_cap,
                time_window_seconds=window_seconds,
                evaluated_at=evaluated_at,
            )
            evaluated_items.append((event, candidate_links))

        results: list[dict[str, object]] = []
        counts_by_outcome: dict[str, int] = {}
        with self._session_factory() as session:
            try:
                persisted_ids: list[str] = []
                persisted_rows: list[ExposureCorrelation] = []
                for event, candidate_links in evaluated_items:
                    persisted = ExposureCorrelationRepository.upsert_correlation(
                        session,
                        event,
                        candidate_links=candidate_links,
                    )
                    persisted_ids.append(persisted.correlation_id)
                    persisted_rows.append(persisted)

                candidates_map = ExposureCorrelationRepository.list_candidates_for_correlations(
                    session, persisted_ids
                )
                for persisted in persisted_rows:
                    serialized = self._correlation_row_to_dict(
                        persisted, candidates_map.get(persisted.correlation_id, [])
                    )
                    results.append(serialized)
                    outcome_key = str(serialized["outcome"])
                    counts_by_outcome[outcome_key] = counts_by_outcome.get(outcome_key, 0) + 1
                session.commit()
            except Exception:
                session.rollback()
                raise

        return {
            "evaluated_count": len(results),
            "time_window_seconds": window_seconds,
            "rule_version": "1.0",
            "evaluated_at": _iso_utc(evaluated_at),
            "counts_by_outcome": counts_by_outcome,
            "correlations": results,
        }

    def list_correlations(
        self,
        *,
        outcome: str | None = None,
        capture_scope: str | None = None,
        zeek_run_id: str | None = None,
        evidence_status: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, object]:
        bounded_limit = max(1, min(int(limit), MAX_TIMELINE_LIMIT))
        bounded_offset = max(0, min(int(offset), MAX_TIMELINE_OFFSET))
        with self._session_factory() as session:
            rows = ExposureCorrelationRepository.list_correlations(
                session,
                outcome=outcome,
                capture_scope=capture_scope,
                zeek_run_id=zeek_run_id,
                evidence_status=evidence_status,
                limit=bounded_limit,
                offset=bounded_offset,
            )
            total = ExposureCorrelationRepository.count(
                session,
                outcome=outcome,
                capture_scope=capture_scope,
                zeek_run_id=zeek_run_id,
                evidence_status=evidence_status,
            )
            counts_by_outcome = ExposureCorrelationRepository.count_by_outcome(
                session,
                capture_scope=capture_scope,
                zeek_run_id=zeek_run_id,
                evidence_status=evidence_status,
            )
            candidates_map = ExposureCorrelationRepository.list_candidates_for_correlations(
                session, [row.correlation_id for row in rows]
            )
            items = [
                self._correlation_row_to_dict(row, candidates_map.get(row.correlation_id, []))
                for row in rows
            ]
        return {
            "total": total,
            "limit": bounded_limit,
            "offset": bounded_offset,
            "counts_by_outcome": counts_by_outcome,
            "items": items,
        }

    def build_timeline(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        outcome: str | None = None,
        source_origin: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        cursor_occurred_at: datetime | None = None,
        cursor_event_id: str | None = None,
    ) -> dict[str, object]:
        bounded_limit = max(1, min(int(limit), MAX_TIMELINE_LIMIT))
        bounded_offset = max(0, int(offset))
        if bounded_offset > MAX_TIMELINE_OFFSET:
            raise CompanionError(
                "offset_too_large",
                f"offset cannot exceed {MAX_TIMELINE_OFFSET}; use cursor pagination for deeper history.",
                422,
            )

        since_utc = _require_aware_utc(since, "since") if since is not None else None
        until_utc = _require_aware_utc(until, "until") if until is not None else None
        if since_utc is not None and until_utc is not None:
            if since_utc > until_utc:
                raise CompanionError(
                    "invalid_time_range",
                    "since must not be greater than until.",
                    422,
                )
            if (until_utc - since_utc) > timedelta(days=MAX_TIMELINE_RANGE_DAYS):
                raise CompanionError(
                    "time_range_too_large",
                    f"Timeline query range cannot exceed {MAX_TIMELINE_RANGE_DAYS} days.",
                    422,
                )

        if (cursor_occurred_at is None) != (cursor_event_id is None):
            raise CompanionError(
                "invalid_cursor",
                "Both cursor_occurred_at and cursor_event_id are required together.",
                422,
            )
        cursor_ts = (
            _require_aware_utc(cursor_occurred_at, "cursor_occurred_at")
            if cursor_occurred_at is not None
            else None
        )

        with self._session_factory() as session:
            # SQL-side filtered BrowserObservation branch
            b_filters = []
            if source_origin:
                b_filters.append(BrowserObservation.source_origin == source_origin)
            if since_utc is not None:
                b_filters.append(BrowserObservation.occurred_at >= since_utc)
            if until_utc is not None:
                b_filters.append(BrowserObservation.occurred_at <= until_utc)
            if outcome == "not_evaluated":
                b_filters.append(ExposureCorrelation.correlation_id.is_(None))
            elif outcome:
                b_filters.append(ExposureCorrelation.outcome == outcome)

            browser_count_stmt = (
                select(func.count())
                .select_from(BrowserObservation)
                .outerjoin(
                    ExposureCorrelation,
                    ExposureCorrelation.browser_event_id == BrowserObservation.event_id,
                )
            )
            if b_filters:
                browser_count_stmt = browser_count_stmt.where(*b_filters)
            browser_total = int(session.scalar(browser_count_stmt) or 0)

            outcome_counts_stmt = (
                select(ExposureCorrelation.outcome, func.count())
                .select_from(BrowserObservation)
                .outerjoin(
                    ExposureCorrelation,
                    ExposureCorrelation.browser_event_id == BrowserObservation.event_id,
                )
                .group_by(ExposureCorrelation.outcome)
            )
            if b_filters:
                outcome_counts_stmt = outcome_counts_stmt.where(*b_filters)
            counts_by_outcome: dict[str, int] = {}
            for raw_outcome, cnt in session.execute(outcome_counts_stmt).all():
                key = str(raw_outcome) if raw_outcome is not None else "not_evaluated"
                counts_by_outcome[key] = int(cnt)

            include_unlinked_network = (outcome is None) and (not source_origin)
            linked_candidate_exists = exists().where(
                ExposureCorrelationCandidate.network_observation_id == NetworkObservation.event_id
            )
            n_filters = [~linked_candidate_exists]
            if since_utc is not None:
                n_filters.append(NetworkObservation.occurred_at >= since_utc)
            if until_utc is not None:
                n_filters.append(NetworkObservation.occurred_at <= until_utc)

            network_total = 0
            if include_unlinked_network:
                net_count_stmt = select(func.count()).select_from(NetworkObservation).where(*n_filters)
                network_total = int(session.scalar(net_count_stmt) or 0)

            total = browser_total + network_total

            # Cursor filters for keyset continuation
            b_page_filters = list(b_filters)
            n_page_filters = list(n_filters)
            if cursor_ts is not None and cursor_event_id is not None:
                b_page_filters.append(
                    or_(
                        BrowserObservation.occurred_at < cursor_ts,
                        and_(
                            BrowserObservation.occurred_at == cursor_ts,
                            BrowserObservation.event_id > cursor_event_id,
                        ),
                    )
                )
                n_page_filters.append(
                    or_(
                        NetworkObservation.occurred_at < cursor_ts,
                        and_(
                            NetworkObservation.occurred_at == cursor_ts,
                            NetworkObservation.event_id > cursor_event_id,
                        ),
                    )
                )

            b_proj = (
                select(
                    literal("browser_exposure").label("entry_type"),
                    BrowserObservation.occurred_at.label("occurred_at"),
                    BrowserObservation.event_id.label("event_id"),
                )
                .select_from(BrowserObservation)
                .outerjoin(
                    ExposureCorrelation,
                    ExposureCorrelation.browser_event_id == BrowserObservation.event_id,
                )
            )
            if b_page_filters:
                b_proj = b_proj.where(*b_page_filters)

            if include_unlinked_network:
                n_proj = select(
                    literal("network_observation").label("entry_type"),
                    NetworkObservation.occurred_at.label("occurred_at"),
                    NetworkObservation.event_id.label("event_id"),
                ).where(*n_page_filters)
                combined = union_all(b_proj, n_proj).subquery()
            else:
                combined = b_proj.subquery()

            page_stmt = (
                select(combined.c.entry_type, combined.c.occurred_at, combined.c.event_id)
                .order_by(combined.c.occurred_at.desc(), combined.c.event_id.asc())
                .limit(bounded_limit + 1)
                .offset(bounded_offset if cursor_ts is None else 0)
            )
            raw_page_keys = list(session.execute(page_stmt).all())
            has_more = len(raw_page_keys) > bounded_limit
            page_keys = raw_page_keys[:bounded_limit]

            # Hydrate ONLY the <= bounded_limit selected records by PK IN (...)
            page_browser_ids = [eid for etype, _, eid in page_keys if etype == "browser_exposure"]
            page_net_ids = [eid for etype, _, eid in page_keys if etype == "network_observation"]

            browser_map: dict[str, BrowserObservation] = {}
            corr_map: dict[str, ExposureCorrelation] = {}
            candidates_map: dict[str, list[ExposureCorrelationCandidate]] = {}
            net_map: dict[str, NetworkObservation] = {}

            if page_browser_ids:
                for b_row in session.scalars(
                    select(BrowserObservation).where(BrowserObservation.event_id.in_(page_browser_ids))
                ).all():
                    browser_map[b_row.event_id] = b_row

                corr_rows = list(
                    session.scalars(
                        select(ExposureCorrelation).where(
                            ExposureCorrelation.browser_event_id.in_(page_browser_ids)
                        )
                    ).all()
                )
                corr_ids: list[str] = []
                linked_net_ids_to_fetch: set[str] = set()
                for c_row in corr_rows:
                    corr_map[c_row.browser_event_id] = c_row
                    corr_ids.append(c_row.correlation_id)

                if corr_ids:
                    candidates_map = ExposureCorrelationRepository.list_candidates_for_correlations(
                        session, corr_ids
                    )
                    for c_row in corr_rows:
                        cand_rows = candidates_map.get(c_row.correlation_id, [])
                        for cand in cand_rows:
                            linked_net_ids_to_fetch.add(cand.network_observation_id)
                        for nid in _parse_json_list(c_row.candidate_network_event_ids):
                            linked_net_ids_to_fetch.add(nid)
                page_net_ids.extend(linked_net_ids_to_fetch)

            unique_net_ids = list(dict.fromkeys(page_net_ids))
            if unique_net_ids:
                for n_row in session.scalars(
                    select(NetworkObservation).where(NetworkObservation.event_id.in_(unique_net_ids))
                ).all():
                    net_map[n_row.event_id] = n_row

            items: list[dict[str, object]] = []
            for etype, _ts, eid in page_keys:
                if etype == "browser_exposure":
                    b_row = browser_map.get(eid)
                    if b_row is None:
                        continue
                    corr = corr_map.get(b_row.event_id)
                    cand_rows = (
                        candidates_map.get(corr.correlation_id, [])
                        if corr is not None
                        else []
                    )
                    corr_dict = (
                        self._correlation_row_to_dict(corr, cand_rows)
                        if corr is not None
                        else None
                    )
                    linked_nets: list[dict[str, object]] = []
                    if corr is not None and corr.evidence_status == "active":
                        seen_linked: set[str] = set()
                        ordered_link_ids = [
                            *[c.network_observation_id for c in cand_rows],
                            *_parse_json_list(corr.candidate_network_event_ids),
                        ]
                        for net_id in ordered_link_ids:
                            if net_id in seen_linked:
                                continue
                            seen_linked.add(net_id)
                            n_row = net_map.get(net_id)
                            if n_row is not None:
                                linked_nets.append(self._network_row_to_summary(n_row))
                    items.append(
                        {
                            "entry_type": "browser_exposure",
                            "occurred_at": _iso_utc(b_row.occurred_at),
                            "event_id": b_row.event_id,
                            "source_origin": b_row.source_origin,
                            "destination_origin": b_row.destination_origin,
                            "request_method": b_row.request_method,
                            "candidate_source": b_row.candidate_source,
                            "candidate_kind": b_row.candidate_kind,
                            "candidate_label": b_row.candidate_label,
                            "match_type": b_row.match_type,
                            "correlation": corr_dict,
                            "linked_network_observations": linked_nets,
                        }
                    )
                else:
                    n_row = net_map.get(eid)
                    if n_row is None:
                        continue
                    items.append(
                        {
                            "entry_type": "network_observation",
                            "occurred_at": _iso_utc(n_row.occurred_at),
                            "event_id": n_row.event_id,
                            "zeek_run_id": n_row.run_id,
                            "network_event_type": n_row.event_type,
                            "zeek_uid": n_row.zeek_uid,
                            "hostname": n_row.hostname,
                            "destination_ip": n_row.destination_ip,
                            "destination_port": n_row.destination_port,
                            "protocol": n_row.protocol,
                            "service": n_row.service,
                            "capture_scope": n_row.capture_scope,
                            "correlation_status": "unlinked",
                        }
                    )

        next_cursor = None
        if has_more and items:
            last = items[-1]
            next_cursor = {
                "occurred_at": last["occurred_at"],
                "event_id": last["event_id"],
            }

        return {
            "total": total,
            "limit": bounded_limit,
            "offset": bounded_offset if cursor_ts is None else 0,
            "has_more": has_more,
            "next_cursor": next_cursor,
            "counts_by_outcome": counts_by_outcome,
            "items": items,
        }

    def _fetch_bounded_interval_observations(
        self,
        session: Session,
        merged_intervals: list[tuple[datetime, datetime]],
    ) -> tuple[list[NetworkObservation], set[tuple[datetime, datetime]]]:
        """Fetch NetworkObservations across merged bounded windows once per interval."""
        collected: dict[str, NetworkObservation] = {}
        truncated_intervals: set[tuple[datetime, datetime]] = set()
        for start, end in merged_intervals:
            stmt = (
                select(NetworkObservation)
                .where(
                    NetworkObservation.occurred_at >= start,
                    NetworkObservation.occurred_at <= end,
                )
                .order_by(NetworkObservation.occurred_at.asc(), NetworkObservation.event_id.asc())
                .limit(MAX_NETWORK_ROWS_PER_WINDOW + 1)
            )
            rows = list(session.scalars(stmt).all())
            if len(rows) > MAX_NETWORK_ROWS_PER_WINDOW:
                truncated_intervals.add((start, end))
                rows = rows[:MAX_NETWORK_ROWS_PER_WINDOW]
            for row in rows:
                collected[row.event_id] = row
        ordered = sorted(
            collected.values(),
            key=lambda r: (_ensure_utc(r.occurred_at), r.event_id),
        )
        return ordered, truncated_intervals

    @staticmethod
    def _slice_window_observations(
        interval_observations: list[NetworkObservation],
        truncated_intervals: set[tuple[datetime, datetime]],
        t_min: datetime,
        t_max: datetime,
    ) -> tuple[list[NetworkObservation], bool]:
        matched = [
            obs
            for obs in interval_observations
            if t_min <= _ensure_utc(obs.occurred_at) <= t_max
        ]
        hit_cap = len(matched) >= MAX_NETWORK_ROWS_PER_WINDOW or any(
            not (end < t_min or start > t_max)
            for start, end in truncated_intervals
        )
        return matched, hit_cap

    def _evaluate_browser_observation(
        self,
        *,
        browser_row: BrowserObservation,
        runs_by_id: dict[str, ZeekRun],
        overlapping_runs: list[ZeekRun],
        net_rows: list[NetworkObservation],
        window_rows_truncated: bool,
        time_window_seconds: int,
        evaluated_at: datetime,
    ) -> tuple[ExposureCorrelationEvent, list[dict[str, object]]]:
        parsed_dest = _parse_destination_origin(browser_row.destination_origin)

        if parsed_dest is None:
            return (
                ExposureCorrelationEvent(
                    correlation_id=uuid4(),
                    evaluated_at=evaluated_at,
                    browser_event_id=UUID(browser_row.event_id),
                    zeek_run_id=None,
                    outcome=CorrelationOutcome.INSUFFICIENT_EVIDENCE,
                    capture_scope=CaptureScope.UNKNOWN_CAPTURE_SCOPE.value,
                    provenance=CorrelationProvenance(
                        time_window_seconds=time_window_seconds,
                        evidence_status="not_applicable",
                        candidates_truncated=False,
                        matched_signals=[],
                        unavailable_fields=["destination_origin_components"],
                        contradictions=[],
                        candidate_count=0,
                        candidate_run_ids=[],
                        candidate_zeek_uids=[],
                        candidate_network_event_ids=[],
                        explanation="Browser observation lacks parseable HTTP/HTTPS destination scheme, host, or port.",
                    ),
                ),
                [],
            )

        scheme, dest_host, dest_port = parsed_dest

        if not net_rows:
            outside_run = next(
                (
                    run
                    for run in overlapping_runs
                    if run.capture_scope == CaptureScope.WINDOWS_HOST_OUTSIDE_CAPTURE_SCOPE.value
                ),
                None,
            )
            if outside_run is not None:
                return (
                    ExposureCorrelationEvent(
                        correlation_id=uuid4(),
                        evaluated_at=evaluated_at,
                        browser_event_id=UUID(browser_row.event_id),
                        zeek_run_id=outside_run.run_id,
                        outcome=CorrelationOutcome.OUTSIDE_CAPTURE_SCOPE,
                        capture_scope=CaptureScope.WINDOWS_HOST_OUTSIDE_CAPTURE_SCOPE.value,
                        provenance=CorrelationProvenance(
                            time_window_seconds=time_window_seconds,
                            evidence_status="not_applicable",
                            candidates_truncated=False,
                            matched_signals=[],
                            unavailable_fields=["docker_visible_network_observations"],
                            contradictions=[],
                            candidate_count=0,
                            candidate_run_ids=[],
                            candidate_zeek_uids=[],
                            candidate_network_event_ids=[],
                            explanation=(
                                "Active run marks host traffic outside Zeek capture scope "
                                "(windows_host_outside_capture_scope)."
                            ),
                        ),
                    ),
                    [],
                )

            scope = (
                overlapping_runs[0].capture_scope
                if overlapping_runs and overlapping_runs[0].capture_scope in {s.value for s in CaptureScope}
                else CaptureScope.UNKNOWN_CAPTURE_SCOPE.value
            )
            run_id = overlapping_runs[0].run_id if len(overlapping_runs) == 1 else None
            return (
                ExposureCorrelationEvent(
                    correlation_id=uuid4(),
                    evaluated_at=evaluated_at,
                    browser_event_id=UUID(browser_row.event_id),
                    zeek_run_id=run_id,
                    outcome=CorrelationOutcome.NETWORK_TELEMETRY_UNAVAILABLE,
                    capture_scope=scope,  # type: ignore[arg-type]
                    provenance=CorrelationProvenance(
                        time_window_seconds=time_window_seconds,
                        evidence_status="not_applicable",
                        candidates_truncated=False,
                        matched_signals=[],
                        unavailable_fields=["network_observations_in_window"],
                        contradictions=[],
                        candidate_count=0,
                        candidate_run_ids=[],
                        candidate_zeek_uids=[],
                        candidate_network_event_ids=[],
                        explanation="No Zeek network observations were present within the configured time window.",
                    ),
                ),
                [],
            )

        # Index DNS records per run_id (keeping timestamp & response_code for temporal check)
        dns_index_by_run: dict[str, dict[str, list[tuple[NetworkObservation, set[str]]]]] = {}
        standalone_dns_host_matches: list[NetworkObservation] = []
        groups: dict[tuple[str, str], _ConnectionGroup] = {}
        observed_scopes: set[str] = set()
        observed_run_ids: set[str] = set()

        for obs in net_rows:
            run_scope = self._resolve_observation_scope(obs, runs_by_id)
            observed_scopes.add(run_scope)
            observed_run_ids.add(obs.run_id)
            if obs.event_type == "network.dns.observed":
                payload = _parse_json_dict(obs.sanitized_payload)
                query_name = str(payload.get("query_name") or obs.hostname or "").lower().rstrip(".")
                rcode = str(payload.get("response_code") or "").upper()
                raw_answers = payload.get("answers")
                ans_ips: set[str] = set()
                if isinstance(raw_answers, list):
                    for ans in raw_answers:
                        if isinstance(ans, str) and _is_ip_literal(ans):
                            ans_ips.add(ans)
                if query_name and ans_ips and rcode in ("", "NOERROR"):
                    run_dns = dns_index_by_run.setdefault(obs.run_id, {})
                    run_dns.setdefault(query_name, []).append((obs, ans_ips))
                if query_name and query_name == dest_host:
                    standalone_dns_host_matches.append(obs)
                if not obs.zeek_uid:
                    continue

            if not obs.zeek_uid:
                continue
            key = (obs.run_id, obs.zeek_uid)
            grp = groups.get(key)
            if grp is None:
                grp = _ConnectionGroup(
                    run_id=obs.run_id,
                    zeek_uid=obs.zeek_uid,
                    capture_scope=run_scope,
                )
                groups[key] = grp
            grp.add_record(obs)

        # Evaluate ONLY groups whose capture scope is NOT outside Windows-host Chrome scope:
        # docker_visible_traffic captures Docker-routed eth0 traffic only, NOT ordinary Windows Chrome.
        outside_scopes = {
            CaptureScope.WINDOWS_HOST_OUTSIDE_CAPTURE_SCOPE.value,
            CaptureScope.DOCKER_VISIBLE_TRAFFIC.value,
        }

        has_non_outside_scope = bool(observed_scopes - outside_scopes)
        if not has_non_outside_scope:
            # All observations in window came from docker_visible_traffic or windows_host_outside_capture_scope.
            # Ordinary Windows Chrome BrowserObservation lacks provenance tying it into Docker eth0,
            # so even matching destination/IP/port/TLS/timestamp flows MUST NOT correlate or attach candidates.
            scope = (
                CaptureScope.WINDOWS_HOST_OUTSIDE_CAPTURE_SCOPE.value
                if CaptureScope.WINDOWS_HOST_OUTSIDE_CAPTURE_SCOPE.value in observed_scopes
                else CaptureScope.DOCKER_VISIBLE_TRAFFIC.value
            )
            single_run = next(iter(observed_run_ids)) if len(observed_run_ids) == 1 else None
            return (
                ExposureCorrelationEvent(
                    correlation_id=uuid4(),
                    evaluated_at=evaluated_at,
                    browser_event_id=UUID(browser_row.event_id),
                    zeek_run_id=single_run,
                    outcome=CorrelationOutcome.OUTSIDE_CAPTURE_SCOPE,
                    capture_scope=scope,  # type: ignore[arg-type]
                    provenance=CorrelationProvenance(
                        time_window_seconds=time_window_seconds,
                        evidence_status="not_applicable",
                        candidates_truncated=False,
                        matched_signals=[],
                        unavailable_fields=[
                            "browser_capture_scope_provenance",
                            "shared_request_flow_identifier",
                        ],
                        contradictions=[],
                        candidate_count=0,
                        candidate_run_ids=[],
                        candidate_zeek_uids=[],
                        candidate_network_event_ids=[],
                        explanation=(
                            "Zeek observed Docker-visible eth0 traffic only; Windows Chrome browser "
                            "observations lack capture-scope and shared request identity provenance "
                            "and cannot be attributed to Docker network flows."
                        ),
                    ),
                ),
                [],
            )

        # Remaining telemetry includes container_originated_traffic / unknown_capture_scope.
        compatible_flows: list[_GroupEvaluation] = []
        partial_candidates: list[_GroupEvaluation] = []
        contradicted_same_host: list[_GroupEvaluation] = []
        used_dns_ids: set[str] = set()

        for grp in groups.values():
            if grp.capture_scope in outside_scopes:
                continue
            if not grp.conn_records and not grp.http_records and not grp.tls_records:
                continue

            ev = self._evaluate_group(
                grp=grp,
                scheme=scheme,
                dest_host=dest_host,
                dest_port=dest_port,
                request_method=browser_row.request_method,
                dns_records_for_run=dns_index_by_run.get(grp.run_id, {}),
            )
            if ev.compatible_flow:
                compatible_flows.append(ev)
                used_dns_ids.update(ev.corroborating_dns_ids)
            elif ev.partial_host_only:
                partial_candidates.append(ev)
                used_dns_ids.update(ev.corroborating_dns_ids)
            elif ev.host_matched and ev.contradictions:
                contradicted_same_host.append(ev)
                used_dns_ids.update(ev.corroborating_dns_ids)

        # IMPORTANT: In Phase 4 architecture, BrowserObservation lacks shared socket/request ID
        # and host-vs-container provenance. Even container_originated_traffic + compatible
        # destination/port/protocol/TLS/time CANNOT establish CorrelationOutcome.CORRELATED.
        if len(compatible_flows) >= 2 or (len(compatible_flows) == 1 and window_rows_truncated):
            (
                cand_run_ids,
                cand_uids,
                cand_net_ids,
                cand_links,
                truncated,
            ) = self._build_bounded_candidate_set(compatible_flows, window_rows_truncated)
            scopes = {m.group.capture_scope for m in compatible_flows}
            combined_signals = sorted({sig for m in compatible_flows for sig in m.matched_signals})[:16]
            return (
                ExposureCorrelationEvent(
                    correlation_id=uuid4(),
                    evaluated_at=evaluated_at,
                    browser_event_id=UUID(browser_row.event_id),
                    zeek_run_id=cand_run_ids[0] if len(cand_run_ids) == 1 else None,
                    outcome=CorrelationOutcome.AMBIGUOUS,
                    capture_scope=(
                        next(iter(scopes))
                        if len(scopes) == 1
                        else CaptureScope.UNKNOWN_CAPTURE_SCOPE.value
                    ),  # type: ignore[arg-type]
                    provenance=CorrelationProvenance(
                        time_window_seconds=time_window_seconds,
                        evidence_status="active",
                        candidates_truncated=truncated,
                        matched_signals=combined_signals,
                        unavailable_fields=[
                            "browser_capture_scope_provenance",
                            "shared_request_flow_identifier",
                        ],
                        contradictions=[],
                        candidate_count=len(compatible_flows),
                        candidate_run_ids=cand_run_ids,
                        candidate_zeek_uids=cand_uids,
                        candidate_network_event_ids=[UUID(eid) for eid in cand_net_ids],
                        explanation=(
                            f"{len(compatible_flows)} Zeek connection groups appeared destination- and "
                            "time-compatible without shared request identity; retained as ambiguous candidates"
                            + (" (truncated to bounded candidate limits)." if truncated else ".")
                        ),
                    ),
                ),
                cand_links,
            )

        if len(compatible_flows) == 1:
            candidate = compatible_flows[0]
            (
                cand_run_ids,
                cand_uids,
                cand_net_ids,
                cand_links,
                truncated,
            ) = self._build_bounded_candidate_set([candidate], window_rows_truncated)
            return (
                ExposureCorrelationEvent(
                    correlation_id=uuid4(),
                    evaluated_at=evaluated_at,
                    browser_event_id=UUID(browser_row.event_id),
                    zeek_run_id=candidate.group.run_id,
                    outcome=CorrelationOutcome.INSUFFICIENT_EVIDENCE,
                    capture_scope=candidate.group.capture_scope,  # type: ignore[arg-type]
                    provenance=CorrelationProvenance(
                        time_window_seconds=time_window_seconds,
                        evidence_status="active",
                        candidates_truncated=truncated,
                        matched_signals=candidate.matched_signals[:16],
                        unavailable_fields=[
                            "browser_capture_scope_provenance",
                            "shared_request_flow_identifier",
                        ],
                        contradictions=[],
                        candidate_count=1,
                        candidate_run_ids=cand_run_ids,
                        candidate_zeek_uids=cand_uids,
                        candidate_network_event_ids=[UUID(eid) for eid in cand_net_ids],
                        explanation=(
                            "Destination host, port, protocol, and time-window compatibility observed, "
                            "but shared request/flow identity and browser capture-scope provenance are absent."
                        ),
                    ),
                ),
                cand_links,
            )

        if partial_candidates:
            (
                cand_run_ids,
                cand_uids,
                cand_net_ids,
                cand_links,
                truncated,
            ) = self._build_bounded_candidate_set(partial_candidates, window_rows_truncated)
            scopes = {p.group.capture_scope for p in partial_candidates}
            unavail = sorted(
                {
                    "browser_capture_scope_provenance",
                    "shared_request_flow_identifier",
                    *[u for p in partial_candidates for u in p.unavailable_fields],
                }
            )[:16]
            return (
                ExposureCorrelationEvent(
                    correlation_id=uuid4(),
                    evaluated_at=evaluated_at,
                    browser_event_id=UUID(browser_row.event_id),
                    zeek_run_id=cand_run_ids[0] if len(cand_run_ids) == 1 else None,
                    outcome=CorrelationOutcome.INSUFFICIENT_EVIDENCE,
                    capture_scope=(
                        next(iter(scopes))
                        if len(scopes) == 1
                        else CaptureScope.UNKNOWN_CAPTURE_SCOPE.value
                    ),  # type: ignore[arg-type]
                    provenance=CorrelationProvenance(
                        time_window_seconds=time_window_seconds,
                        evidence_status="active",
                        candidates_truncated=truncated,
                        matched_signals=sorted({s for p in partial_candidates for s in p.matched_signals})[:16],
                        unavailable_fields=unavail,
                        contradictions=[],
                        candidate_count=len(partial_candidates),
                        candidate_run_ids=cand_run_ids,
                        candidate_zeek_uids=cand_uids,
                        candidate_network_event_ids=[UUID(eid) for eid in cand_net_ids],
                        explanation=(
                            "Only partial hostname agreement was found without conn.log port/transport "
                            "or shared request identity corroboration."
                        ),
                    ),
                ),
                cand_links,
            )

        if contradicted_same_host:
            run_ids = {c.group.run_id for c in contradicted_same_host}
            scopes = {c.group.capture_scope for c in contradicted_same_host}
            return (
                ExposureCorrelationEvent(
                    correlation_id=uuid4(),
                    evaluated_at=evaluated_at,
                    browser_event_id=UUID(browser_row.event_id),
                    zeek_run_id=next(iter(run_ids)) if len(run_ids) == 1 else None,
                    outcome=CorrelationOutcome.UNCORRELATED,
                    capture_scope=(
                        next(iter(scopes))
                        if len(scopes) == 1
                        else CaptureScope.UNKNOWN_CAPTURE_SCOPE.value
                    ),  # type: ignore[arg-type]
                    provenance=CorrelationProvenance(
                        time_window_seconds=time_window_seconds,
                        evidence_status="not_applicable",
                        candidates_truncated=window_rows_truncated,
                        matched_signals=sorted({s for c in contradicted_same_host for s in c.matched_signals})[:16],
                        unavailable_fields=[],
                        contradictions=sorted({x for c in contradicted_same_host for x in c.contradictions})[:16],
                        candidate_count=0,
                        candidate_run_ids=[],
                        candidate_zeek_uids=[],
                        candidate_network_event_ids=[],
                        explanation=(
                            "Same-host network observations existed in the time window, but port, "
                            "protocol, or HTTP method attributes contradicted the browser observation."
                        ),
                    ),
                ),
                [],
            )

        unlinked_dns = [d for d in standalone_dns_host_matches if d.event_id not in used_dns_ids]
        if unlinked_dns:
            dns_run_ids = sorted({d.run_id for d in unlinked_dns})
            dns_scopes = {self._resolve_observation_scope(d, runs_by_id) for d in unlinked_dns}
            dns_uids = list(dict.fromkeys(d.zeek_uid for d in unlinked_dns if d.zeek_uid))
            dns_net_ids = [d.event_id for d in unlinked_dns]
            truncated = (
                len(dns_run_ids) > MAX_CANDIDATE_RUN_IDS
                or len(dns_uids) > MAX_CANDIDATE_ZEEK_UIDS
                or len(dns_net_ids) > MAX_CANDIDATE_NETWORK_EVENT_IDS
                or window_rows_truncated
            )
            links = [
                {
                    "zeek_run_id": d.run_id,
                    "network_observation_id": d.event_id,
                    "zeek_uid": d.zeek_uid,
                    "capture_scope": self._resolve_observation_scope(d, runs_by_id),
                    "matched_signals": ["destination_host:dns_query"],
                }
                for d in unlinked_dns[:MAX_CANDIDATE_NETWORK_EVENT_IDS]
            ]
            return (
                ExposureCorrelationEvent(
                    correlation_id=uuid4(),
                    evaluated_at=evaluated_at,
                    browser_event_id=UUID(browser_row.event_id),
                    zeek_run_id=dns_run_ids[0] if len(dns_run_ids) == 1 else None,
                    outcome=CorrelationOutcome.INSUFFICIENT_EVIDENCE,
                    capture_scope=(
                        next(iter(dns_scopes))
                        if len(dns_scopes) == 1
                        else CaptureScope.UNKNOWN_CAPTURE_SCOPE.value
                    ),  # type: ignore[arg-type]
                    provenance=CorrelationProvenance(
                        time_window_seconds=time_window_seconds,
                        evidence_status="active",
                        candidates_truncated=truncated,
                        matched_signals=["destination_host:dns_query"],
                        unavailable_fields=[
                            "conn_port_transport",
                            "browser_capture_scope_provenance",
                            "shared_request_flow_identifier",
                        ],
                        contradictions=[],
                        candidate_count=len(unlinked_dns),
                        candidate_run_ids=dns_run_ids[:MAX_CANDIDATE_RUN_IDS],
                        candidate_zeek_uids=dns_uids[:MAX_CANDIDATE_ZEEK_UIDS],
                        candidate_network_event_ids=[
                            UUID(eid) for eid in dns_net_ids[:MAX_CANDIDATE_NETWORK_EVENT_IDS]
                        ],
                        explanation=(
                            "Only DNS query name matched the browser destination host without any "
                            "associated TCP connection or shared request identity."
                        ),
                    ),
                ),
                links,
            )

        in_scope_runs = {
            obs.run_id
            for obs in net_rows
            if self._resolve_observation_scope(obs, runs_by_id) not in outside_scopes
        }
        in_scope_scopes = observed_scopes - outside_scopes
        scope = (
            next(iter(in_scope_scopes))
            if len(in_scope_scopes) == 1
            else CaptureScope.UNKNOWN_CAPTURE_SCOPE.value
        )
        return (
            ExposureCorrelationEvent(
                correlation_id=uuid4(),
                evaluated_at=evaluated_at,
                browser_event_id=UUID(browser_row.event_id),
                zeek_run_id=next(iter(in_scope_runs)) if len(in_scope_runs) == 1 else None,
                outcome=CorrelationOutcome.UNCORRELATED,
                capture_scope=scope,  # type: ignore[arg-type]
                provenance=CorrelationProvenance(
                    time_window_seconds=time_window_seconds,
                    evidence_status="not_applicable",
                    candidates_truncated=window_rows_truncated,
                    matched_signals=[],
                    unavailable_fields=[],
                    contradictions=[],
                    candidate_count=0,
                    candidate_run_ids=[],
                    candidate_zeek_uids=[],
                    candidate_network_event_ids=[],
                    explanation="No Zeek connection in the time window matched the browser destination host and attributes.",
                ),
            ),
            [],
        )

    @staticmethod
    def _build_bounded_candidate_set(
        evaluations: list[_GroupEvaluation],
        window_rows_truncated: bool,
    ) -> tuple[list[str], list[str], list[str], list[dict[str, object]], bool]:
        all_run_ids = sorted({ev.group.run_id for ev in evaluations})
        all_uids = list(dict.fromkeys(ev.group.zeek_uid for ev in evaluations))
        links: list[dict[str, object]] = []
        seen_obs: set[str] = set()
        for ev in evaluations:
            for eid in ev.all_event_ids:
                if eid in seen_obs:
                    continue
                seen_obs.add(eid)
                links.append(
                    {
                        "zeek_run_id": ev.group.run_id,
                        "network_observation_id": eid,
                        "zeek_uid": ev.group.zeek_uid,
                        "capture_scope": ev.group.capture_scope,
                        "matched_signals": ev.matched_signals[:16],
                    }
                )
        all_net_ids = [str(item["network_observation_id"]) for item in links]
        truncated = (
            window_rows_truncated
            or len(all_run_ids) > MAX_CANDIDATE_RUN_IDS
            or len(all_uids) > MAX_CANDIDATE_ZEEK_UIDS
            or len(all_net_ids) > MAX_CANDIDATE_NETWORK_EVENT_IDS
        )
        return (
            all_run_ids[:MAX_CANDIDATE_RUN_IDS],
            all_uids[:MAX_CANDIDATE_ZEEK_UIDS],
            all_net_ids[:MAX_CANDIDATE_NETWORK_EVENT_IDS],
            links[:MAX_CANDIDATE_NETWORK_EVENT_IDS],
            truncated,
        )

    def _evaluate_group(
        self,
        *,
        grp: _ConnectionGroup,
        scheme: str,
        dest_host: str,
        dest_port: int,
        request_method: str,
        dns_records_for_run: dict[str, list[tuple[NetworkObservation, set[str]]]],
    ) -> _GroupEvaluation:
        matched_signals: list[str] = []
        contradictions: list[str] = []
        unavailable_fields: list[str] = []
        corroborating_dns_ids: list[str] = []

        # 1. Exact host match check (never substring!)
        host_signal: str | None = None
        for _, payload in grp.http_records:
            host_val = str(payload.get("hostname") or "").lower().rstrip(".")
            if host_val and host_val == dest_host:
                host_signal = "destination_host:http"
                break

        if host_signal is None:
            for _, payload in grp.tls_records:
                sni = str(payload.get("server_name") or "").lower().rstrip(".")
                if sni and sni == dest_host:
                    host_signal = "destination_host:tls_sni"
                    break

        if host_signal is None and grp.conn_records:
            dns_entries = dns_records_for_run.get(dest_host, [])
            for conn_obs, payload in grp.conn_records:
                conn_ts = _ensure_utc(conn_obs.occurred_at)
                dest_ip = str(payload.get("destination_ip") or conn_obs.destination_ip or "")
                for dns_obs, ans_ips in dns_entries:
                    dns_ts = _ensure_utc(dns_obs.occurred_at)
                    # Require DNS lookup prior to (or within 2s clock skew of) connection
                    if dest_ip and dest_ip in ans_ips and dns_ts <= conn_ts + timedelta(seconds=2):
                        host_signal = "destination_host:dns_resolved_ip"
                        corroborating_dns_ids.append(dns_obs.event_id)
                        break
                if host_signal is not None:
                    break
                if _is_ip_literal(dest_host) and dest_ip == dest_host:
                    host_signal = "destination_host:destination_ip"
                    break

        if host_signal is not None:
            matched_signals.append(host_signal)
        host_matched = host_signal is not None

        # 2. Port & transport match (requires conn.log!)
        port_matched = False
        transport_matched = False
        if not grp.conn_records:
            unavailable_fields.append("conn_port_transport")
        else:
            conn_obs, conn_payload = grp.conn_records[0]
            obs_port = conn_payload.get("destination_port")
            if obs_port is None:
                obs_port = conn_obs.destination_port
            obs_proto = str(conn_payload.get("protocol") or conn_obs.protocol or "").lower()

            if obs_port == dest_port:
                port_matched = True
                matched_signals.append("destination_port")
            else:
                contradictions.append("destination_port_mismatch")

            if obs_proto == "tcp":
                transport_matched = True
                matched_signals.append("transport_protocol")
            else:
                contradictions.append("transport_protocol_mismatch")

        # 3. Scheme / Protocol / HTTP Method check
        scheme_matched = False
        if scheme == "http":
            has_tls = bool(grp.tls_records) or any(
                (str(p.get("service") or obs.service or "").lower() in ("ssl", "tls"))
                for obs, p in grp.conn_records
            )
            if has_tls:
                contradictions.append("scheme_tls_mismatch")
            elif grp.http_records:
                scheme_matched = True
                matched_signals.append("protocol_scheme:http")
                methods = {str(p.get("http_method") or "") for _, p in grp.http_records}
                if request_method != "OTHER":
                    if request_method in methods:
                        matched_signals.append("http_method")
                    else:
                        contradictions.append("http_method_mismatch")
            elif any(str(p.get("service") or obs.service or "").lower() == "http" for obs, p in grp.conn_records):
                scheme_matched = True
                matched_signals.append("protocol_scheme:conn_http")
            else:
                unavailable_fields.append("http_protocol_metadata")
        elif scheme == "https":
            has_cleartext_http = bool(grp.http_records) and not grp.tls_records
            if has_cleartext_http:
                contradictions.append("scheme_cleartext_http_mismatch")
            elif grp.tls_records or any(
                str(p.get("service") or obs.service or "").lower() in ("ssl", "tls")
                for obs, p in grp.conn_records
            ):
                scheme_matched = True
                matched_signals.append("protocol_scheme:tls")
            else:
                unavailable_fields.append("tls_protocol_metadata")

        # 4. Bounded time window check (records already filtered to +-window)
        matched_signals.append("time_window")

        compatible_flow = (
            host_matched
            and port_matched
            and transport_matched
            and scheme_matched
            and not contradictions
            and len(matched_signals) >= 3
        )
        partial_host_only = (
            not compatible_flow
            and host_matched
            and not contradictions
            and not grp.conn_records
        )

        return _GroupEvaluation(
            group=grp,
            matched_signals=matched_signals,
            contradictions=contradictions,
            unavailable_fields=unavailable_fields,
            corroborating_dns_ids=corroborating_dns_ids,
            host_matched=host_matched,
            compatible_flow=compatible_flow,
            partial_host_only=partial_host_only,
        )

    @staticmethod
    def _load_runs_by_id(session: Session) -> dict[str, ZeekRun]:
        rows = list(
            session.scalars(
                select(ZeekRun).order_by(ZeekRun.created_at.desc()).limit(5000)
            ).all()
        )
        return {row.run_id: row for row in rows}

    @staticmethod
    def _resolve_observation_scope(obs: NetworkObservation, runs_by_id: dict[str, ZeekRun]) -> str:
        run = runs_by_id.get(obs.run_id)
        valid_scopes = {scope.value for scope in CaptureScope}
        if run is not None and run.capture_scope in valid_scopes:
            return run.capture_scope
        if obs.capture_scope in valid_scopes:
            return obs.capture_scope
        return CaptureScope.UNKNOWN_CAPTURE_SCOPE.value

    @staticmethod
    def _find_overlapping_runs(
        runs: list[ZeekRun],
        t_min: datetime,
        t_max: datetime,
    ) -> list[ZeekRun]:
        overlapping: list[ZeekRun] = []
        for run in runs:
            start = _ensure_utc(run.started_at or run.created_at)
            if start > t_max:
                continue
            if run.stopped_at is not None:
                stop = _ensure_utc(run.stopped_at)
                if stop < t_min:
                    continue
            elif run.status in ("STOPPED", "FAILED", "DEGRADED"):
                created = _ensure_utc(run.created_at)
                if created < t_min:
                    continue
            overlapping.append(run)
        overlapping.sort(key=lambda r: _ensure_utc(r.created_at), reverse=True)
        return overlapping

    @staticmethod
    def _correlation_row_to_dict(
        row: ExposureCorrelation,
        candidate_rows: list[ExposureCorrelationCandidate] | None = None,
    ) -> dict[str, object]:
        candidates = [
            {
                "zeek_run_id": c.zeek_run_id,
                "network_observation_id": c.network_observation_id,
                "zeek_uid": c.zeek_uid,
                "capture_scope": c.capture_scope,
            }
            for c in (candidate_rows or [])
        ]
        return {
            "correlation_id": row.correlation_id,
            "schema_version": row.schema_version,
            "event_type": row.event_type,
            "browser_event_id": row.browser_event_id,
            "zeek_run_id": row.zeek_run_id,
            "outcome": row.outcome,
            "capture_scope": row.capture_scope,
            "rule_version": row.rule_version,
            "time_window_seconds": row.time_window_seconds,
            "evidence_status": row.evidence_status,
            "candidates_truncated": bool(row.candidates_truncated),
            "matched_signals": _parse_json_list(row.matched_signals),
            "unavailable_fields": _parse_json_list(row.unavailable_fields),
            "contradictions": _parse_json_list(row.contradictions),
            "candidate_run_ids": _parse_json_list(row.candidate_run_ids),
            "candidate_zeek_uids": _parse_json_list(row.candidate_zeek_uids),
            "candidate_network_event_ids": _parse_json_list(row.candidate_network_event_ids),
            "candidates": candidates,
            "candidate_count": row.candidate_count,
            "explanation": row.explanation,
            "evaluated_at": _iso_utc(row.evaluated_at),
        }

    @staticmethod
    def _network_row_to_summary(row: NetworkObservation) -> dict[str, object]:
        return {
            "event_id": row.event_id,
            "zeek_run_id": row.run_id,
            "network_event_type": row.event_type,
            "zeek_uid": row.zeek_uid,
            "occurred_at": _iso_utc(row.occurred_at),
            "destination_ip": row.destination_ip,
            "destination_port": row.destination_port,
            "hostname": row.hostname,
            "protocol": row.protocol,
            "service": row.service,
            "capture_scope": row.capture_scope,
        }
