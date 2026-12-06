"""
Adapted & hardened from PrivacyLENS (`apps/api/app/services/zeek_log_parser.py`).
Retains PrivacyLENS `ZeekLogParser` (`parse_zeek_tsv`, `parse_zeek_json_lines`, `detect_cname_cloaking`)
while adding 1 MiB line bounds, safe malformed-JSON recovery, and standard Zeek log support
without retaining raw HTTP URIs or request payloads.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from tokentrace.infrastructure.zeek.schemas import DEFAULT_ZEEK_LIMITS


@dataclass(frozen=True, slots=True)
class ZeekParsedRecord:
    """Intermediate sanitized record emitted by ZeekLogParser prior to network normalization."""

    ts: str | float | int | None
    uid: str
    proto: str
    host: str = ""
    method: str | None = None
    raw_fields: dict[str, Any] | None = None


class ZeekLogParser:
    """
    Reused and hardened PrivacyLENS ZeekLogParser supporting:
    - Standard Zeek JSONL logs (`conn.log`, `dns.log`, `ssl.log`, `http.log`, `weird.log`)
    - Legacy Zeek ASCII TSV (`parse_zeek_tsv`) & CNAME cloaking detection (`detect_cname_cloaking`)
    """

    @staticmethod
    def parse_zeek_tsv(
        tsv_content: str,
        *,
        max_line_bytes: int = DEFAULT_ZEEK_LIMITS.max_log_line_bytes,
    ) -> list[ZeekParsedRecord]:
        records: list[ZeekParsedRecord] = []
        fields: list[str] = []

        for line in tsv_content.splitlines():
            if len(line.encode("utf-8", errors="replace")) > max_line_bytes:
                continue
            stripped = line.strip()
            if not stripped:
                continue
            if stripped.startswith("#fields"):
                fields = stripped.split("\t")[1:]
                continue
            if stripped.startswith("#"):
                continue
            if not fields:
                continue

            parts = stripped.split("\t")
            if len(parts) != len(fields):
                parts = re.split(r"\s+", stripped)
                if len(parts) != len(fields):
                    continue

            row = {
                k: (None if v == "-" else v)
                for k, v in zip(fields, parts)
            }
            # Explicitly drop sensitive URI/header fields even if present in TSV
            row.pop("uri", None)
            row.pop("cookie", None)
            row.pop("authorization", None)
            records.append(
                ZeekParsedRecord(
                    ts=row.get("ts"),
                    uid=str(row.get("uid") or f"zeek-{len(records)}"),
                    proto=str(row.get("proto") or "http"),
                    host=str(row.get("host") or ""),
                    method=row.get("method"),
                    raw_fields=row,
                )
            )
        return records

    @staticmethod
    def parse_json_line(
        line_bytes: bytes,
        *,
        max_line_bytes: int = DEFAULT_ZEEK_LIMITS.max_log_line_bytes,
    ) -> dict[str, Any] | None:
        if not line_bytes or len(line_bytes) > max_line_bytes:
            return None
        try:
            text = line_bytes.decode("utf-8", errors="strict").strip()
        except UnicodeDecodeError:
            return None
        if not text:
            return None
        try:
            parsed = json.loads(text)
        except Exception:
            return None
        if not isinstance(parsed, dict):
            return None
        return parsed

    @staticmethod
    def parse_zeek_json_lines(
        json_content: str,
        *,
        max_line_bytes: int = DEFAULT_ZEEK_LIMITS.max_log_line_bytes,
    ) -> list[ZeekParsedRecord]:
        records: list[ZeekParsedRecord] = []
        for raw_line in json_content.splitlines():
            raw_bytes = raw_line.encode("utf-8", errors="replace")
            data = ZeekLogParser.parse_json_line(raw_bytes, max_line_bytes=max_line_bytes)
            if data is None:
                continue
            # Strip raw HTTP URI/cookie/auth fields immediately at parser boundary
            safe_data = {
                k: v
                for k, v in data.items()
                if k not in {"uri", "original_URI", "unescaped_URI", "cookie", "cookies", "authorization", "request_body", "body"}
            }
            records.append(
                ZeekParsedRecord(
                    ts=safe_data.get("ts"),
                    uid=str(safe_data.get("uid") or f"zeek-{len(records)}"),
                    proto=str(safe_data.get("proto") or "http"),
                    host=str(safe_data.get("host") or safe_data.get("server_name") or safe_data.get("query") or ""),
                    method=safe_data.get("method") if isinstance(safe_data.get("method"), str) else None,
                    raw_fields=safe_data,
                )
            )
        return records

    @staticmethod
    def detect_cname_cloaking(dns_tsv: str) -> dict[str, str]:
        """Preserved PrivacyLENS helper for CNAME alias-to-tracker mapping."""
        cloaked_map: dict[str, str] = {}
        for line in dns_tsv.strip().splitlines():
            if line.startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) >= 3:
                query = parts[0].strip().lower()
                qtype_name = parts[1].strip()
                answers = parts[2].strip()
                if "CNAME" in qtype_name or "cname" in parts:
                    for target in answers.split(","):
                        target_clean = target.strip().lower()
                        if any(trk in target_clean for trk in ["clarity.ms", "hotjar", "criteo", "eulerian", "wt-eu02.net"]):
                            cloaked_map[query] = target_clean
        return cloaked_map

