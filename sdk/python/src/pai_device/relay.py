"""Talking to a relay (spec 8.2).

The relay is not trusted: every response is read with a size cap and checked
for shape before use, and nothing it returns is believed beyond "here are some
bytes". What the bytes say is verified end to end by the caller.
"""
from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request
from typing import Any, Callable
from urllib.parse import urlsplit

from . import crypto
from .envelope import ENVELOPE_SIZES, is_envelope_size

RELAY_AUTH_WINDOW_SECONDS = 300
DROP_MAX_BYTES = 4096
_RELAY_URL_RE = re.compile(r"^https://[^\s/?#]+(?:/[^\s]*)?$")
_OPAQUE_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_LOOPBACK = {"127.0.0.1", "localhost", "[::1]"}


class RelayError(Exception):
    """The relay refused, or could not be reached (status 0), or answered with something unusable (status 0)."""

    def __init__(self, status: int, message: str, retry_after: int | None = None) -> None:
        super().__init__(message)
        self.status = status
        self.retry_after = retry_after


# ---- signed requests ----------------------------------------------------------------


def relay_signing_bytes(method: str, path_and_query: str, ts: int, body: bytes | None) -> bytes:
    return f"PAI-RELAY/0.1\n{method.upper()}\n{path_and_query}\n{ts}\n{crypto.b64u(crypto.blake2b(body or b''))}".encode("utf-8")


def relay_auth_header(method: str, path_and_query: str, body: bytes | None, sign_sk: bytes, now_ms: int) -> str:
    """`Authorization: PAI-Sig ts=<unix seconds>,sig=<base64url>`, signed by the inbox owner's key."""
    ts = now_ms // 1000
    return f"PAI-Sig ts={ts},sig={crypto.b64u(crypto.sign(relay_signing_bytes(method, path_and_query, ts, body), sign_sk))}"


# ---- relay addresses ----------------------------------------------------------------


def normalize_relay_url(url: str) -> str:
    """Checks a relay address (https only) and returns it without a trailing slash. Raises RelayError for anything else."""
    if not isinstance(url, str) or len(url) > 256 or not _RELAY_URL_RE.match(url):
        raise RelayError(0, "A relay address must start with https://")
    try:
        parts = urlsplit(url)
        host = parts.hostname
        port = parts.port
    except ValueError as err:
        raise RelayError(0, "The relay address is not a valid URL.") from err
    if parts.scheme != "https" or not host or parts.username is not None or parts.password is not None or parts.query or parts.fragment or "?" in url or "#" in url:
        raise RelayError(0, "A relay address is an https URL without credentials, query or fragment.")
    if ":" in host:
        host = f"[{host}]"
    else:
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError as err:
            raise RelayError(0, "The relay address is not a valid URL.") from err
    origin = f"https://{host}" + (f":{port}" if port not in (None, 443) else "")
    return origin + parts.path.rstrip("/")


def parse_dev_map(text: str | None) -> dict[str, str]:
    """Reads a PAI_RELAY_DEV_MAP value: "https://relay.example=http://127.0.0.1:4725", comma separated.

    It lets a relay under test run without a certificate. The protocol objects
    keep the https address; only the connection goes to the loopback address.
    A target that is not plain HTTP on a loopback address is refused, so this
    cannot be used to send traffic anywhere else unencrypted.
    """
    out: dict[str, str] = {}
    for entry in filter(None, (e.strip() for e in (text or "").split(","))):
        if "=" not in entry:
            raise ValueError("PAI_RELAY_DEV_MAP entries have the form https://relay=http://127.0.0.1:port")
        source, target = entry.split("=", 1)
        parts = urlsplit(target)
        host = parts.hostname or ""
        host = f"[{host}]" if ":" in host else host
        if parts.scheme != "http" or host not in _LOOPBACK or parts.path not in ("", "/") or parts.query or parts.fragment or parts.username is not None:
            raise ValueError("PAI_RELAY_DEV_MAP may only point at plain HTTP on a loopback address, for example http://127.0.0.1:4725")
        out[normalize_relay_url(source)] = f"http://{host}" + (f":{parts.port}" if parts.port else "")
    return out


_INTERNAL_SUFFIX_RE = re.compile(r"(?:^|\.)(?:localhost|local|internal|lan|home|intranet|corp|test|invalid|example)$")


def is_public_relay_host(url: str) -> bool:
    """Whether a relay address taken from an invitation looks like a public host.

    A service that accepts invitations from its users makes requests to
    whatever host the invitation names, so it must not be pointed at its own
    network: addresses given as numbers, single-label names and internal names
    are refused. This looks at the name only. A service with stricter needs
    passes its own rule, and should also check what the name resolves to.
    """
    try:
        host = (urlsplit(url).hostname or "").lower()
    except ValueError:
        return False
    if not host or ":" in host or re.match(r"^[0-9.]+$", host) or host.startswith("0x"):
        return False
    if "." not in host or host.endswith("."):
        return False
    return not _INTERNAL_SUFFIX_RE.search(host)


# ---- the client ---------------------------------------------------------------------


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:  # noqa: D401
        return None


class RelayClient:
    """A client for the eight requests of spec 8.2 that a device needs."""

    def __init__(self, url: str, *, now: Callable[[], int] | None = None, dev_map: dict[str, str] | None = None, timeout: float = 20.0) -> None:
        self.url = normalize_relay_url(url)
        parts = urlsplit(self.url)
        self._prefix = parts.path.rstrip("/")
        # With a dev mapping the connection goes to the loopback target; paths and signatures stay the same.
        self._connect_to = (dev_map or {}).get(self.url) or f"{parts.scheme}://{parts.netloc}"
        self._now = now or (lambda: int(time.time() * 1000))
        self._timeout = timeout
        self._opener = urllib.request.build_opener(_NoRedirect)

    def _request(self, method: str, path: str, *, body: bytes | None = None, sign_sk: bytes | None = None, content_type: str | None = None, cap: int = 1024) -> tuple[int, bytes, int | None]:
        target = self._prefix + path
        headers: dict[str, str] = {}
        if sign_sk is not None:
            headers["Authorization"] = relay_auth_header(method, target, body, sign_sk, self._now())
        if body is not None and content_type:
            headers["Content-Type"] = content_type
        request = urllib.request.Request(self._connect_to + target, data=body, method=method, headers=headers)
        try:
            with self._opener.open(request, timeout=self._timeout) as response:
                data = response.read(cap + 1)
                if len(data) > cap:
                    raise RelayError(0, "The relay sent more than it should.")
                return response.status, data, None
        except urllib.error.HTTPError as err:
            retry = err.headers.get("Retry-After") if err.headers else None
            err.close()
            return err.code, b"", int(retry) if retry and retry.isdigit() and int(retry) > 0 else None
        except RelayError:
            raise
        except (OSError, ValueError) as err:
            raise RelayError(0, "The relay could not be reached.") from err

    @staticmethod
    def _fail(status: int, retry_after: int | None) -> RelayError:
        return RelayError(status, f"The relay answered {status}.", retry_after)

    @staticmethod
    def _json(data: bytes) -> dict[str, Any]:
        try:
            value = json.loads(data.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as err:
            raise RelayError(0, "The relay sent an unusable answer.") from err
        if not isinstance(value, dict):
            raise RelayError(0, "The relay sent an unusable answer.")
        return value

    def create_inbox(self, inbox_id: str, sign_pk: bytes, sign_sk: bytes) -> None:
        """Creates an inbox owned by the key. Repeating the call has no further effect (spec 8.2)."""
        body = json.dumps({"owner_pk": crypto.b64u(sign_pk)}, separators=(",", ":")).encode("utf-8")
        status, _, retry = self._request("PUT", f"/v1/inboxes/{inbox_id}", body=body, sign_sk=sign_sk, content_type="application/json")
        if status not in (201, 204):
            raise self._fail(status, retry)

    def delete_inbox(self, inbox_id: str, sign_sk: bytes) -> None:
        status, _, retry = self._request("DELETE", f"/v1/inboxes/{inbox_id}", sign_sk=sign_sk)
        if status not in (204, 404):
            raise self._fail(status, retry)

    def deliver(self, inbox_id: str, envelope: bytes) -> str:
        """Delivers one envelope. Unauthenticated: the relay does not learn who sent it."""
        if not is_envelope_size(len(envelope)):
            raise ValueError("Not an envelope")
        status, data, retry = self._request("POST", f"/v1/inboxes/{inbox_id}/messages", body=envelope, content_type="application/octet-stream")
        if status not in (200, 201):
            raise self._fail(status, retry)
        msg_id = self._json(data).get("msg_id")
        if not isinstance(msg_id, str) or not _OPAQUE_RE.match(msg_id):
            raise RelayError(0, "The relay sent an unusable answer.")
        return msg_id

    def fetch_messages(self, inbox_id: str, sign_sk: bytes, *, limit: int = 20) -> list[tuple[str, bytes]]:
        """Fetches waiting messages in arrival order, as (relay message id, envelope). Entries the relay made up badly are dropped here."""
        limit = min(max(limit, 1), 50)
        cap = limit * ((ENVELOPE_SIZES[-1] * 4 + 2) // 3 + 512) + 1024
        status, data, retry = self._request("GET", f"/v1/inboxes/{inbox_id}/messages?limit={limit}", sign_sk=sign_sk, cap=cap)
        if status != 200:
            raise self._fail(status, retry)
        listed = self._json(data).get("messages")
        if not isinstance(listed, list):
            raise RelayError(0, "The relay sent an unusable answer.")
        out: list[tuple[str, bytes]] = []
        for raw in listed[:limit]:
            if not isinstance(raw, dict):
                continue
            msg_id, envelope = raw.get("msg_id"), raw.get("envelope")
            if not isinstance(msg_id, str) or not _OPAQUE_RE.match(msg_id) or not isinstance(envelope, str):
                continue
            try:
                out.append((msg_id, crypto.from_b64u(envelope)))
            except ValueError:
                continue
        return out

    def ack(self, inbox_id: str, sign_sk: bytes, msg_ids: list[str]) -> None:
        """Tells the relay which messages were stored or processed. It deletes them (spec 8.2)."""
        for start in range(0, len(msg_ids), 500):
            body = json.dumps({"msg_ids": msg_ids[start:start + 500]}, separators=(",", ":")).encode("utf-8")
            status, _, retry = self._request("POST", f"/v1/inboxes/{inbox_id}/acks", body=body, sign_sk=sign_sk, content_type="application/json")
            if status not in (200, 204):
                raise self._fail(status, retry)

    def get_drop(self, lookup_id: str) -> bytes | None:
        """Fetches a pairing-code drop, or None if none is stored under this id."""
        status, data, retry = self._request("GET", f"/v1/drops/{lookup_id}", cap=DROP_MAX_BYTES)
        if status == 404:
            return None
        if status != 200:
            raise self._fail(status, retry)
        return data
