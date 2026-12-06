##! TokenTrace 2.0 — Metadata-only Zeek sensor script (adapted from PrivacyLENS pattern)
##! Enables JSON ASCII logging and hourly log rotation without logging HTTP URIs or secrets.

@load base/protocols/conn
@load base/protocols/dns
@load base/protocols/ssl
@load base/protocols/http
@load base/frameworks/notice/weird

redef LogAscii::use_json = T;
redef Log::default_rotation_interval = 1 hr;

