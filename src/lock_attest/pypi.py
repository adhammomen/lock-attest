"""Read-only access to PyPI's JSON API and Integrity API (DESIGN.md §2.2, §7).

A ``Transport`` answers ``GET url``. Three exist:

- ``LiveTransport`` makes the request. It is the only code in the package that opens a socket, it
  only ever issues GETs to ``https://pypi.org``, and it does not follow redirects.
- ``RecordedTransport`` answers from a directory of recorded responses. It never opens a socket.
  A URL with no recording is an error the pipeline reports as ``api-error``.
- ``RecordingTransport`` wraps the live one and writes every response it sees to a directory in
  the format ``RecordedTransport`` reads. That is how the fixtures under ``tests/fixtures/pypi``
  were made. Release fields the tool never reads (``UNRECORDED``) are left out of the file.

A recorded response is a JSON file at ``<dir>/<host>/<url path>.json``:
``{"url", "accept", "status", "retrieved", "json" | "text", ["dropped"]}``. ``json`` holds a body
that parsed as JSON, ``text`` any other body, byte for byte. ``dropped`` names the ``UNRECORDED``
fields the body had and the file does not.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import quote, unquote, urlsplit

from lock_attest.model import normalize_name

PYPI = "https://pypi.org"
JSON_ACCEPT = "application/json"
INTEGRITY_ACCEPT = "application/vnd.pypi.integrity.v1+json"
# A provenance or release document is kilobytes; anything near this is not a PyPI answer.
MAX_BODY = 32 * 1024 * 1024
TIMEOUT_S = 30.0
# Fields of a JSON API release document that nothing here reads, so a recording leaves them out:
# the long description is the project's README under the project's own licence, and the download
# counts and the vulnerability list are other services' data that go stale.
UNRECORDED = ("info.description", "info.downloads", "urls[].downloads", "vulnerabilities")


@dataclass(frozen=True)
class Response:
    status: int
    body: bytes


class TransportError(Exception):
    """The request could not be answered at all (network failure, no recording)."""


class Transport(Protocol):
    def get(self, url: str, accept: str) -> Response: ...


def release_url(name: str, version: str) -> str:
    return f"{PYPI}/pypi/{quote(normalize_name(name), safe='')}/{quote(version, safe='')}/json"


def provenance_url(name: str, version: str, filename: str) -> str:
    return (
        f"{PYPI}/integrity/{quote(normalize_name(name), safe='')}/{quote(version, safe='')}/"
        f"{quote(filename, safe='')}/provenance"
    )


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        # A redirect is answered as the 3xx it is, which the pipeline treats as an API error.
        return None


class LiveTransport:
    def __init__(self) -> None:
        self._opener = urllib.request.build_opener(_NoRedirect)

    def get(self, url: str, accept: str) -> Response:
        if not url.startswith(PYPI + "/"):
            raise ValueError(f"refusing to fetch a non-PyPI URL: {url}")
        request = urllib.request.Request(
            url, headers={"Accept": accept, "User-Agent": "lock-attest"}, method="GET"
        )
        try:
            with self._opener.open(request, timeout=TIMEOUT_S) as resp:
                return Response(resp.status, _read_capped(resp))
        except urllib.error.HTTPError as err:
            return Response(err.code, _read_capped(err))
        except (urllib.error.URLError, OSError) as err:
            raise TransportError(f"GET {url}: {err}") from err


def _read_capped(stream: Any) -> bytes:
    body: bytes = stream.read(MAX_BODY + 1)
    if len(body) > MAX_BODY:
        raise TransportError(f"response larger than {MAX_BODY} bytes")
    return body


def recording_path(root: Path, url: str) -> Path:
    parts = urlsplit(url)
    segments = [unquote(s) for s in parts.path.split("/") if s]
    for s in segments:
        # A segment is a package name, a version or a filename: never a path of its own.
        if s in {".", ".."} or "/" in s or "\\" in s:
            raise TransportError(f"cannot map {url} to a recording path")
    if not segments:
        raise TransportError(f"cannot map {url} to a recording path")
    return root.joinpath(parts.hostname or "", *segments[:-1], segments[-1] + ".json")


@dataclass
class RecordedTransport:
    root: Path
    # The retrieval dates of every recording served, so a report can say how old its evidence is.
    retrieved: set[str] = field(default_factory=set)

    def get(self, url: str, accept: str) -> Response:
        path = recording_path(self.root, url)
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            raise TransportError(f"no recorded response for {url} (looked for {path})") from None
        except (OSError, ValueError) as err:
            raise TransportError(f"unreadable recording {path}: {err}") from err
        if not isinstance(doc, dict) or doc.get("url") != url or doc.get("accept") != accept:
            raise TransportError(f"recording {path} is not a response to GET {url} ({accept})")
        status = doc.get("status")
        if not isinstance(status, int) or isinstance(status, bool):
            raise TransportError(f"recording {path} has no integer status")
        if isinstance(doc.get("retrieved"), str):
            self.retrieved.add(doc["retrieved"])
        if "json" in doc:
            return Response(status, json.dumps(doc["json"]).encode())
        if isinstance(doc.get("text"), str):
            return Response(status, doc["text"].encode())
        raise TransportError(f"recording {path} has neither 'json' nor 'text'")


@dataclass
class RecordingTransport:
    inner: Transport
    root: Path

    def get(self, url: str, accept: str) -> Response:
        response = self.inner.get(url, accept)
        doc: dict[str, Any] = {
            "url": url,
            "accept": accept,
            "status": response.status,
            "retrieved": datetime.now(UTC).date().isoformat(),
        }
        try:
            body = json.loads(response.body)
        except ValueError:
            doc["text"] = response.body.decode("utf-8", errors="replace")
        else:
            dropped = _drop_unrecorded(body) if accept == JSON_ACCEPT else []
            doc["json"] = body
            if dropped:
                doc["dropped"] = dropped
        path = recording_path(self.root, url)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        return response


def _drop_unrecorded(body: object) -> list[str]:
    """Remove the ``UNRECORDED`` fields from a release document in place; name those removed."""
    if not isinstance(body, dict):
        return []
    dropped: list[str] = []
    info = body.get("info")
    for key in ("description", "downloads"):
        if isinstance(info, dict) and key in info:
            del info[key]
            dropped.append(f"info.{key}")
    urls = body.get("urls")
    files = [f for f in urls if isinstance(f, dict)] if isinstance(urls, list) else []
    if any("downloads" in f for f in files):
        for f in files:
            f.pop("downloads", None)
        dropped.append("urls[].downloads")
    if "vulnerabilities" in body:
        del body["vulnerabilities"]
        dropped.append("vulnerabilities")
    return dropped


@dataclass
class Client:
    """The two GETs of DESIGN.md §2.2, each made at most once per URL."""

    transport: Transport
    _cache: dict[str, Response | TransportError] = field(default_factory=dict)

    def release(self, name: str, version: str) -> tuple[str, Response]:
        url = release_url(name, version)
        return url, self._get(url, JSON_ACCEPT)

    def provenance(self, name: str, version: str, filename: str) -> tuple[str, Response]:
        url = provenance_url(name, version, filename)
        return url, self._get(url, INTEGRITY_ACCEPT)

    def _get(self, url: str, accept: str) -> Response:
        if url not in self._cache:
            try:
                self._cache[url] = self.transport.get(url, accept)
            except TransportError as err:
                self._cache[url] = err
        cached = self._cache[url]
        if isinstance(cached, TransportError):
            raise cached
        return cached
