"""Tests A & B: Docker Desktop availability and pinned Zeek 9.0.2 verification."""

from __future__ import annotations

from tokentrace.infrastructure.zeek.availability import check_zeek_availability
from tokentrace.infrastructure.zeek.docker_client import DockerClient, DockerCommandResult
from tokentrace.infrastructure.zeek.schemas import EXPECTED_ZEEK_VERSION, PINNED_ZEEK_IMAGE


class FakeDockerClient:
    def __init__(self, responses: dict[tuple[str, ...], DockerCommandResult | Exception]) -> None:
        self._responses = responses

    def run(self, args: list[str], *, timeout: float = 15.0) -> DockerCommandResult:
        key = tuple(args[:2])
        if key not in self._responses:
            key = (args[0],)
        val = self._responses[key]
        if isinstance(val, Exception):
            raise val
        return val


def test_a_b_mocked_docker_failure_and_version_mismatch_handling() -> None:
    missing_cli = FakeDockerClient({("info",): FileNotFoundError("no docker")})
    res1 = check_zeek_availability(missing_cli)
    assert res1.docker_ready is False
    assert res1.error_code == "docker_cli_missing"

    daemon_down = FakeDockerClient({("info",): DockerCommandResult(1, "", "daemon not running")})
    res2 = check_zeek_availability(daemon_down)
    assert res2.docker_ready is False
    assert res2.error_code == "docker_daemon_unavailable"

    image_missing = FakeDockerClient(
        {
            ("info",): DockerCommandResult(0, "29.9.2\n", ""),
            ("image", "inspect"): DockerCommandResult(1, "", "No such image"),
        }
    )
    res3 = check_zeek_availability(image_missing)
    assert res3.docker_ready is True
    assert res3.zeek_ready is False
    assert res3.error_code == "zeek_image_missing"

    wrong_version = FakeDockerClient(
        {
            ("info",): DockerCommandResult(0, "29.9.2\n", ""),
            ("image", "inspect"): DockerCommandResult(0, "sha256:abc\n", ""),
            ("run", "--rm"): DockerCommandResult(0, "zeek version 6.0.3\n", ""),
        }
    )
    res4 = check_zeek_availability(wrong_version)
    assert res4.docker_ready is True
    assert res4.zeek_ready is False
    assert res4.error_code == "zeek_version_mismatch"


def test_a_b_live_docker_and_pinned_zeek_version() -> None:
    res = check_zeek_availability(DockerClient())
    assert res.docker_ready is True, res.error_detail
    assert res.zeek_ready is True, res.error_detail
    assert res.image_ref == PINNED_ZEEK_IMAGE
    assert res.zeek_version is not None
    assert res.zeek_version.startswith(EXPECTED_ZEEK_VERSION)
    assert res.image_id and "3e411089767b" in res.image_id

