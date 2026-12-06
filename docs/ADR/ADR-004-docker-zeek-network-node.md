# ADR-004: PrivacyLENS-Style Docker Desktop Zeek Network Node

- **Status:** Accepted (Phase 0 Corrected Baseline — Supersedes native Windows Zeek and standalone Ubuntu VM)
- **Date:** 2026-12-06

## Context
Inspecting `C:\Users\ACER ASPIRE 5\OneDrive\Desktop\PrivacyLens` confirmed its working Zeek sensor runs as a Linux Docker container (`Dockerfile.zeek`, `docker-compose.yml`, `privacylens.zeek`), and Docker Desktop (`29.9.2`, WSL2 kernel `6.18.58.1`) with cached `zeek/zeek:latest` (`Zeek 9.0.2`) is already operational on this Windows 11 host—whereas neither native Windows Zeek nor VirtualBox/VMware Ubuntu VMs exist here.

## Decision
Reuse PrivacyLENS's **Docker Desktop + Zeek container** pattern (`--network host`, least-privilege `cap_add: [NET_ADMIN, NET_RAW]`, non-`privileged`, `-C -i eth0 local`, `LogAscii::use_json=T`, `-w /zeek/logs`) writing to a dedicated Windows bind mount (`%LOCALAPPDATA%\TokenTrace\zeek-logs`), while keeping PrivacyLENS source files untouched. Do not build native Windows Zeek, create a standalone Ubuntu VM, or create a new WSL distro.

## Alternatives Considered
1. **Native Windows Zeek build:** Superseded (experimental MSVC/vcpkg burden).
2. **Standalone Ubuntu VM (VirtualBox/VMware):** Superseded (requires unapproved hypervisor install and duplicates working Docker Desktop).

## Consequences
- Zeek `9.0.2` starts cleanly and captures container/WSL2 `eth0` traffic (`Test B, C, E, F` passed).
- **Explicit Visibility Scope (`Test D`):** Because Docker Desktop runs inside WSL2, `eth0` captures Docker/container-routed traffic and Docker Desktop client↔daemon traffic, **not** ordinary unrouted Windows-host Wi-Fi/Ethernet Chrome traffic. Correlation MUST treat unrouted Windows traffic as outside capture scope rather than fabricating matches.
- Personal Mode remains 100% functional with Docker Desktop stopped or absent.

## Conditions for Reconsideration
- A separately authorized capture architecture if arbitrary unrouted Windows NIC Chrome traffic must be captured live in a future release.
