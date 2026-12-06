"""Tests G & H: ZeekLogParser compatibility, streaming incremental reads, and malformed record recovery."""

from __future__ import annotations

import json
from pathlib import Path

from tokentrace.infrastructure.zeek.log_reader import read_zeek_log_incremental
from tokentrace.infrastructure.zeek.parser import ZeekLogParser
from tokentrace.infrastructure.zeek.schemas import ZeekResourceLimits


def test_g_parser_handles_all_supported_zeek_logs_and_privacylens_helpers(tmp_path: Path) -> None:
    # 1. PrivacyLENS TSV & CNAME cloaking compatibility
    tsv = (
        "#separator \\x09\n"
        "#fields\tts\tuid\tproto\thost\turi\tmethod\n"
        "1765000000.1\tCuid1\thttp\texample.com\t/secret?token=abc\tGET\n"
    )
    tsv_records = ZeekLogParser.parse_zeek_tsv(tsv)
    assert len(tsv_records) == 1
    assert tsv_records[0].host == "example.com"
    assert "uri" not in (tsv_records[0].raw_fields or {})

    cloaked = ZeekLogParser.detect_cname_cloaking("metrics.site.com\tCNAME\tcollector.clarity.ms\n")
    assert cloaked == {"metrics.site.com": "collector.clarity.ms"}

    # 2. All 5 Zeek JSONL logs via incremental streaming reader
    files_payloads = {
        "conn.log": {
            "ts": 1765000001.25,
            "uid": "Cconn1",
            "id.orig_h": "192.168.65.3",
            "id.orig_p": 44614,
            "id.resp_h": "172.66.147.243",
            "id.resp_p": 80,
            "proto": "tcp",
            "service": "http",
            "duration": 0.12,
            "orig_bytes": 120,
            "resp_bytes": 512,
            "conn_state": "SF",
        },
        "dns.log": {
            "ts": 1765000001.10,
            "uid": "Cdns1",
            "trans_id": 42,
            "query": "collector.example.",
            "qtype_name": "A",
            "rcode_name": "NOERROR",
            "answers": ["172.66.147.243"],
        },
        "ssl.log": {
            "ts": 1765000002.00,
            "uid": "Css1",
            "server_name": "api.collector.example",
            "version": "TLSv13",
            "next_protocol": "h2",
            "established": True,
        },
        "http.log": {
            "ts": 1765000003.00,
            "uid": "Chttp1",
            "host": "collector.example",
            "method": "POST",
            "status_code": 204,
            "uri": "/collect?token=TOPSECRET",
        },
        "weird.log": {
            "ts": 1765000004.00,
            "uid": "Cweird1",
            "name": "bad_HTTP_request",
            "source": "HTTP",
        },
    }

    parsed_types = set()
    for log_name, rec in files_payloads.items():
        p = tmp_path / log_name
        p.write_text(json.dumps(rec) + "\n", encoding="utf-8")
        chunk = read_zeek_log_incremental(p, log_name=log_name, run_id="run-g")
        assert chunk is not None
        assert chunk.parsed_count == 1
        assert chunk.skipped_count == 0
        parsed_types.add(chunk.events[0].event_type)

    assert parsed_types == {
        "network.connection.observed",
        "network.dns.observed",
        "network.tls.observed",
        "network.http.observed",
        "network.protocol_anomaly.observed",
    }


def test_h_malformed_partial_truncated_and_oversized_lines(tmp_path: Path) -> None:
    log_path = tmp_path / "conn.log"
    valid1 = json.dumps(
        {
            "ts": 1765000010.0,
            "uid": "Cok1",
            "id.orig_h": "192.168.65.3",
            "id.orig_p": 50000,
            "id.resp_h": "1.1.1.1",
            "id.resp_p": 443,
            "proto": "tcp",
        }
    )
    bad_ip = json.dumps(
        {
            "ts": 1765000011.0,
            "uid": "Cbadip",
            "id.orig_h": "999.999.999.999",
            "id.orig_p": 50000,
            "id.resp_h": "1.1.1.1",
            "id.resp_p": 443,
            "proto": "tcp",
        }
    )
    bad_port = json.dumps(
        {
            "ts": 1765000012.0,
            "uid": "Cbadport",
            "id.orig_h": "192.168.65.3",
            "id.orig_p": "not_a_number",
            "id.resp_h": "1.1.1.1",
            "id.resp_p": 443,
            "proto": "tcp",
        }
    )
    missing_uid = json.dumps({"ts": 1765000013.0, "id.orig_h": "192.168.65.3"})
    oversized = json.dumps({"ts": 1765000014.0, "uid": "Cbig", "pad": "x" * 2048})
    valid2 = json.dumps(
        {
            "ts": 1765000015.0,
            "uid": "Cok2",
            "id.orig_h": "192.168.65.3",
            "id.orig_p": 50001,
            "id.resp_h": "8.8.8.8",
            "id.resp_p": 53,
            "proto": "udp",
        }
    )
    # Last line is truncated (no trailing newline yet)
    partial_line = '{"ts":1765000016.0,"uid":"Cpart"'

    content = "\n".join(["{broken json", "", bad_ip, bad_port, missing_uid, oversized, valid1]) + "\n" + partial_line
    log_path.write_text(content, encoding="utf-8")

    limits = ZeekResourceLimits(max_log_line_bytes=1024)
    chunk1 = read_zeek_log_incremental(log_path, log_name="conn.log", run_id="run-h", limits=limits)
    assert chunk1 is not None
    assert chunk1.parsed_count == 1
    assert chunk1.events[0].payload.zeek_uid == "Cok1"
    assert chunk1.skipped_count == 5  # broken json, bad_ip, bad_port, missing_uid, oversized

    # Complete the partial line cleanly with trailing valid2
    with log_path.open("a", encoding="utf-8") as fh:
        fh.write(',"id.orig_h":"192.168.65.3","id.orig_p":50002,"id.resp_h":"9.9.9.9","id.resp_p":443,"proto":"tcp"}\n')
        fh.write(valid2 + "\n")

    chunk2 = read_zeek_log_incremental(
        log_path,
        log_name="conn.log",
        run_id="run-h",
        last_signature=chunk1.file_signature,
        last_offset=chunk1.new_offset,
        limits=limits,
    )
    assert chunk2 is not None
    assert chunk2.parsed_count == 2
    assert [e.payload.zeek_uid for e in chunk2.events] == ["Cpart", "Cok2"]

