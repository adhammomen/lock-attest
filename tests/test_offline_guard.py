"""The socket guard itself: if it stopped working, "offline" would be an unchecked claim."""

from __future__ import annotations

import socket
import urllib.request

import pytest

from conftest import NetworkBlocked


def test_create_connection_is_blocked() -> None:
    with pytest.raises(NetworkBlocked):
        socket.create_connection(("pypi.org", 443), timeout=1)


def test_raw_socket_connect_is_blocked() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s, pytest.raises(NetworkBlocked):
        s.connect(("192.0.2.1", 443))  # RFC 5737 TEST-NET-1: never a real host


def test_urllib_is_blocked() -> None:
    with pytest.raises((NetworkBlocked, OSError)) as info:
        urllib.request.urlopen("https://pypi.org/pypi/sampleproject/json", timeout=1)
    # urllib wraps the failure; the guard must be the cause, not a real network error.
    exc: BaseException | None = info.value
    while exc is not None and not isinstance(exc, NetworkBlocked):
        exc = exc.__cause__ or exc.__context__ or getattr(exc, "reason", None)
        if not isinstance(exc, BaseException):
            exc = None
    assert isinstance(exc, NetworkBlocked)
