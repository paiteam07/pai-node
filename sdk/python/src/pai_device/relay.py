"""Talking to a relay (spec 8.2).

The relay is not trusted: every response is read with a size cap and checked
for shape before use, and nothing it returns is believed beyond "here are some
bytes". What the bytes say is verified end to end by the caller.
"""
from __future__ import annotations

import http.client
import json
import re
import socket
import ssl
import threading
import time
from typing import Any, Callable
from urllib.parse import urlsplit

from . import crypto
from .envelope import ENVELOPE_SIZES, is_envelope_size

RELAY_AUTH_WINDOW_SECONDS = 300
DROP_MAX_BYTES = 4096
# A relay address as this implementation accepts it: https, a host name of plain ASCII labels, an optional
# port, and an optional path of plain segments. The spec's own pattern allows more. Anything outside this
# grammar would have to be rewritten before use (international names, numbers in other bases, "..", percent
# escapes), and two implementations that rewrite differently would disagree about which relay an address
# names. So such an address is refused instead. The TypeScript SDK uses the same expression.
_RELAY_URL_RE = re.compile(
    r"^https://([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*)"
    r"(?::([0-9]{1,5}))?((?:/[A-Za-z0-9_~-][A-Za-z0-9._~-]*)*)/?\Z"
)
_RETRY_RE = re.compile(r"^[0-9]{1,9}\Z")
_OPAQUE_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}\Z")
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


def _relay_parts(url: Any) -> tuple[str, str, str]:
    match = _RELAY_URL_RE.match(url) if isinstance(url, str) and len(url) <= 256 else None
    if not match:
        raise RelayError(0, "A relay address is https://, a host name, and optionally a port and a plain path.")
    port = "" if match.group(2) is None else str(int(match.group(2)))
    if port and not 1 <= int(port) <= 65535:
        raise RelayError(0, "The relay address has a port that does not exist.")
    return match.group(1).lower(), "" if port == "443" else port, match.group(3)


def normalize_relay_url(url: str) -> str:
    """Checks a relay address and returns it in one form: lower-case host, no default port, no trailing slash. Raises RelayError for anything else."""
    host, port, path = _relay_parts(url)
    return f"https://{host}" + (f":{port}" if port else "") + path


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


_INTERNAL_SUFFIX_RE = re.compile(r"(?:^|\.)(?:localhost|local|internal|lan|home|intranet|corp|test|invalid|example)\Z")
_DECIMAL_RE = re.compile(r"^[0-9]+\Z")
_HEX_RE = re.compile(r"^0x[0-9a-f]*\Z")


def is_public_relay_host(url: str) -> bool:
    """Whether a relay address taken from an invitation looks like a public host.

    A service that accepts invitations from its users makes requests to
    whatever host the invitation names, so it must not be pointed at its own
    network: hosts that are or end in a number (in any base), single-label
    names and internal names are refused. This looks at the name only: a
    public name can still resolve to an internal address. A service with other
    services around it passes its own rule, and should check what the name
    resolves to.
    """
    try:
        host, _, _ = _relay_parts(url)
    except RelayError:
        return False
    labels = host.split(".")
    # A host whose last label is a number is read as an IP address by the system's resolver, whatever comes before it.
    if len(labels) < 2 or _DECIMAL_RE.match(labels[-1]) or _HEX_RE.match(labels[-1]):
        return False
    return not _INTERNAL_SUFFIX_RE.search(host)


# ---- the client ---------------------------------------------------------------------


class RelayClient:
    """A client for the requests of spec 8.2 that a device needs.

    Every request has one deadline for the whole exchange, however slowly the
    relay answers. Redirects are not followed, and proxy settings in the
    environment are not used.
    """

    def __init__(self, url: str, *, now: Callable[[], int] | None = None, dev_map: dict[str, str] | None = None, timeout: float = 20.0) -> None:
        self.url = normalize_relay_url(url)
        host, port, path = _relay_parts(self.url)
        self._prefix = path
        # With a dev mapping the connection goes to the loopback target; paths and signatures stay the same.
        mapped = (dev_map or {}).get(self.url)
        if mapped:
            target = urlsplit(mapped)
            self._tls = False
            self._host, self._port = target.hostname or "127.0.0.1", target.port or 80
        else:
            self._tls = True
            self._host, self._port = host, int(port) if port else 443
        self._now = now or (lambda: int(time.time() * 1000))
        self._timeout = timeout

    def _connect(self, deadline: float) -> socket.socket:
        """Opens the connection, trying each address the name resolves to, all within the one deadline."""
        last: Exception = OSError("no address")
        for family, kind, proto, _, address in socket.getaddrinfo(self._host, self._port, type=socket.SOCK_STREAM):
            left = deadline - time.monotonic()
            if left <= 0:
                break
            sock = socket.socket(family, kind, proto)
            try:
                sock.settimeout(left)
                sock.connect(address)
                if self._tls:
                    sock = ssl.create_default_context().wrap_socket(sock, server_hostname=self._host)
                return sock
            except (OSError, ValueError) as err:
                last = err
                sock.close()
        raise last

    def _request(self, method: str, path: str, *, body: bytes | None = None, sign_sk: bytes | None = None, content_type: str | None = None, cap: int = 1024, discard: bool = False) -> tuple[int, bytes, int | None]:
        target = self._prefix + path
        headers: dict[str, str] = {"Accept-Encoding": "identity"}
        if sign_sk is not None:
            headers["Authorization"] = relay_auth_header(method, target, body, sign_sk, self._now())
        if body is not None and content_type:
            headers["Content-Type"] = content_type
        # One deadline for the whole exchange: connecting (to every address tried), sending and reading. The
        # socket timeout alone starts again with every byte, so a relay that sends a byte now and then could
        # hold a request open for as long as it liked. (Looking the name up is the system's, with its own limits.)
        deadline = time.monotonic() + self._timeout
        connection = http.client.HTTPConnection(self._host, self._port, timeout=self._timeout)
        expired = threading.Event()

        def cut() -> None:
            expired.set()
            sock = connection.sock
            if sock is not None:
                # shutdown, not close: the response reads through its own handle on the socket, and only a
                # shutdown wakes a read that is already waiting.
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

        watchdog = threading.Timer(self._timeout, cut)
        watchdog.daemon = True
        watchdog.start()
        try:
            # The connection is opened here, not by http.client, which would give every address its own full timeout.
            connection.sock = self._connect(deadline)
            if expired.is_set():
                raise OSError("too slow")
            connection.sock.settimeout(max(deadline - time.monotonic(), 0.001))
            connection.request(method, target, body=body, headers=headers)
            response = connection.getresponse()
            status = response.status
            if 200 <= status < 300:
                if discard:
                    # Nothing in the answer is needed. It is not read at all, so its size cannot matter.
                    return status, b"", None
                data = response.read(cap + 1)
                if len(data) > cap:
                    raise RelayError(0, "The relay sent more than it should.")
                return status, data, None
            if 300 <= status < 400:
                # A relay does not redirect. One that tries is not followed, and is no use.
                raise RelayError(0, "The relay could not be reached.")
            # Whole seconds only, as the spec's relay sends them. Anything else is read as no advice at all.
            retry = (response.getheader("Retry-After") or "").strip(" \t")
            seconds = int(retry) if _RETRY_RE.match(retry) and int(retry) > 0 else None
            return status, b"", seconds
        except RelayError:
            raise
        except (OSError, http.client.HTTPException, ValueError) as err:
            # Unreachable, cut off, too slow, or not speaking HTTP: all the same to the caller.
            raise RelayError(0, "The relay could not be reached.") from None if expired.is_set() else err
        finally:
            watchdog.cancel()
            connection.close()

    @staticmethod
    def _fail(status: int, retry_after: int | None) -> RelayError:
        return RelayError(status, f"The relay answered {status}.", retry_after)

    @staticmethod
    def _json(data: bytes) -> dict[str, Any]:
        try:
            value = json.loads(data.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, RecursionError) as err:
            raise RelayError(0, "The relay sent an unusable answer.") from err
        if not isinstance(value, dict):
            raise RelayError(0, "The relay sent an unusable answer.")
        return value

    def create_inbox(self, inbox_id: str, sign_pk: bytes, sign_sk: bytes) -> None:
        """Creates an inbox owned by the key. Repeating the call has no further effect (spec 8.2)."""
        body = json.dumps({"owner_pk": crypto.b64u(sign_pk)}, separators=(",", ":")).encode("utf-8")
        status, _, retry = self._request("PUT", f"/v1/inboxes/{inbox_id}", body=body, sign_sk=sign_sk, content_type="application/json", discard=True)
        if status not in (201, 204):
            raise self._fail(status, retry)

    def delete_inbox(self, inbox_id: str, sign_sk: bytes) -> None:
        status, _, retry = self._request("DELETE", f"/v1/inboxes/{inbox_id}", sign_sk=sign_sk, discard=True)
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
            msg_id, cursor, envelope = raw.get("msg_id"), raw.get("cursor"), raw.get("envelope")
            if not isinstance(msg_id, str) or not _OPAQUE_RE.match(msg_id) or not isinstance(cursor, str) or not _OPAQUE_RE.match(cursor) or not isinstance(envelope, str):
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
            status, _, retry = self._request("POST", f"/v1/inboxes/{inbox_id}/acks", body=body, sign_sk=sign_sk, content_type="application/json", discard=True)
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
