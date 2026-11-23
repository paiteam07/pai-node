"""The Device profile of PAI Protocol 0.1 (spec 12.1): pairing, signing and
encryption, streams, and the cache with its rules (spec 2.4).

One PaiDevice is one end point for one user: a piece of hardware, a maker's
phone app, or a maker's cloud acting for one user. A cloud that serves many
users keeps one state per user; every pairing generates its own keys and its
own inbox, so nothing on the relay links one user's inbox to another's.

There is one live PaiDevice per stored state. The state carries a revision,
and a storage refuses anything but the next one, so a second instance started
by mistake cannot write an older cache back over a newer one.

This is a port of the TypeScript reference SDK (src/device/device.ts in the
pai-node repository) and behaves the same, message for message. The stored
state has the same shape in both.
"""
from __future__ import annotations

import copy
import functools
import json
import re
import threading
import time
from typing import Any, Callable, Protocol

from . import crypto
from .base32 import new_inbox_id
from .envelope import EnvelopeError, open_envelope, seal_envelope
from .jcs import CanonicalizationError, canonicalize
from .message import UPLINK_TYPES, WIRE_VERSION, build_message, parse_timestamp, place_in_stream, verify_message
from .pairing import (
    PairingError, access_within, build_pair_request, decode_invitation, derive_from_code, open_drop, parse_pairing_code,
    request_hash, verify_node_cert, verify_pair_confirm, verify_pair_decline,
)
from .relay import RelayClient, RelayError, is_public_relay_host, normalize_relay_url
from .schema import NOTICE, WireFormatError, matches, parse_json
from .taxonomy import filter_matches, is_restricted_category, rank

_MINUTE = 60_000
_HOUR = 60 * _MINUTE
_DAY = 24 * _HOUR

#: How long to wait for the owner's answer to a pairing request (spec 7.4).
PAIRING_WAIT_MS = _DAY
#: A downlink gap older than this asks the node for a snapshot (spec 8.5).
DOWNLINK_GAP_MS = _HOUR
#: So does having heard nothing for this long (spec 8.5).
SILENCE_MS = 30 * _DAY
#: An unanswered propose or forget is sent again after this long, with the same id and seq (spec 8.5).
RESEND_MS = _HOUR
#: It goes on resending at growing intervals, at least this often, and gives up after GIVE_UP_MS (spec 8.5).
RESEND_AT_LEAST_MS = _DAY
GIVE_UP_MS = 30 * _DAY
#: A cache is current for this long after the last downlink message processed in order (spec 8.5, "Freshness").
FRESH_MS = 7 * _DAY
#: How far the clock may read behind the last message's time before the cache's age counts as unknown.
CLOCK_SKEW_MS = 5 * _MINUTE
BUFFERED_MESSAGES = 64
PAGES_PER_SYNC = 20
#: Bounds on what a node can make this end point hold. A maker's cloud pairs with nodes it does not control.
CACHE_ENTRIES = 50_000
#: In bytes of canonical JSON: one memory (the reference node sends none larger), and the whole cache.
MEMORY_BYTES = 32 * 1024
CACHE_BYTES = 64 * 1024 * 1024
SNAPSHOT_PARTS = 512
#: With this many events waiting for the product to confirm, sync() fetches nothing more until it has.
PENDING_EVENTS = 20_000
#: The same, counted in memory ids those events name: one event can name many.
PENDING_IDS = 200_000

# One Han character, or a run of letters and digits.
_WORD_RE = re.compile("[\\u2e80-\\u2fdf\\u3005\\u3007\\u3021-\\u3029\\u3038-\\u303b\\u3400-\\u4dbf\\u4e00-\\u9fff\\uf900-\\ufaff\\U00020000-\\U000323af]|[^\\W_]+")
_LINE_ENDS_RE = re.compile("[\\u0085\\u2028\\u2029]")
# What can go wrong while applying a message that passed its checks: all of it means "ignore this message".


class DeviceError(Exception):
    """Something the caller did cannot be done. The message can be shown to a person."""


class StaleStateError(Exception):
    """Raised by a storage when the state it is asked to save is not the next one after what it holds."""

    def __init__(self) -> None:
        super().__init__("The stored state was changed by another instance.")


class DeviceStorage(Protocol):
    """Where a device keeps its state. The state holds private keys: store it as you would store any credential."""

    def load(self) -> dict[str, Any] | None: ...

    def save(self, state: dict[str, Any]) -> None:
        """Stores the state.

        Must be durable when it returns: relay messages are acknowledged only
        after it. Must raise StaleStateError unless `state["rev"]` is exactly
        one above the `rev` of what is stored (or nothing is stored yet).
        There is one live instance per stored state; this check is what keeps
        a second one, started by mistake, from writing an old cache back over
        a newer one. The state passed in is a copy and may be kept.
        """


class MemoryStorage:
    """State in memory, for tests."""

    def __init__(self) -> None:
        self._state: dict[str, Any] | None = None

    def load(self) -> dict[str, Any] | None:
        return copy.deepcopy(self._state)

    def save(self, state: dict[str, Any]) -> None:
        if self._state is not None and state.get("rev", 0) != self._state.get("rev", 0) + 1:
            raise StaleStateError()
        self._state = copy.deepcopy(state)


def _fresh(events: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    return {"format": "pai-device-state", "v": 1, "down_last": 0, "down_buffer": [], "acked": 0, "up_seq": 0, "queue": [], "cache": {}, "events": events if events is not None else []}


def _relay_address(url: str) -> str:
    """A relay address the person or an invitation gave, checked. A bad one is the caller's to show, not a network failure."""
    try:
        return normalize_relay_url(url)
    except RelayError:
        raise DeviceError("The relay address is not valid. It must start with https://") from None


def _same_relay(a: str, b: str) -> bool:
    """Whether two relay addresses are the same usable https address. One this end point would not connect to is never the same as anything."""
    try:
        return normalize_relay_url(a) == normalize_relay_url(b)
    except RelayError:
        return False


def _is_expired(memory: dict[str, Any], now_ms: int) -> bool:
    until = memory.get("valid_until")
    if until is None:
        return False
    try:
        return parse_timestamp(until) <= now_ms
    except ValueError:
        # A time that cannot be read counts as past: a memory is never kept alive by a value nobody can interpret.
        return True


def _one_line(text: str) -> str:
    """Text from a memory as one quoted line.

    JSON escaping takes care of quotes and control characters; the three other
    characters that software treats as line ends are escaped as well.
    """
    return _LINE_ENDS_RE.sub(lambda m: f"\\u{ord(m.group(0)):04x}", json.dumps(text, ensure_ascii=False))


def _size(memory: dict[str, Any]) -> int:
    """Bytes of a memory in canonical form, so that both SDKs count the same for the same memory."""
    return len(canonicalize(memory).encode("utf-8"))


def _operation(method: Callable[..., Any]) -> Callable[..., Any]:
    """Runs a method as the one operation in progress, holding the state for its length except while it talks to the relay."""

    @functools.wraps(method)
    def wrapper(self: "PaiDevice", *args: Any, **kwargs: Any) -> Any:
        with self._op, self._mx:
            return method(self, *args, **kwargs)

    return wrapper


class PaiDevice:
    """One paired end point.

    Methods may be called from several threads. Operations that talk to the
    relay (pair, sync, handled, propose, forget, unpair) run one at a time.
    Reading the cache (memories, search, context, status) never waits for the
    relay: it waits only for the moments in which the state is being changed.
    """

    def __init__(
        self,
        storage: DeviceStorage,
        *,
        kind: str,
        device_category: str,
        maker: str,
        model: str,
        name: str,
        now: Callable[[], int] | None = None,
        dev_map: dict[str, str] | None = None,
        default_relay: str | None = None,
        allow_relay: Callable[[str], bool] | None = None,
        relay_factory: Callable[[str], Any] | None = None,
    ) -> None:
        """Opens the end point with whatever state the storage holds.

        `kind` is "device" or "cloud". `allow_relay` decides which relay
        addresses this end point will connect to: an invitation names its
        relay, and a service that accepts invitations from its users must not
        let them point it at its own network. The default accepts public host
        names only. `default_relay` is the relay that holds pairing-code drops
        (spec 7.4); until PAI operates one, a pairing by code has to be given
        the address. `dev_map` is for a relay under test (see parse_dev_map).
        `relay_factory` replaces the relay client, for tests.
        """
        if kind not in ("device", "cloud"):
            raise DeviceError('kind must be "device" or "cloud"')
        self._storage = storage
        self._profile = {"kind": kind, "device_category": device_category, "maker": maker, "model": model, "name": name}
        self._now = now or (lambda: int(time.time() * 1000))
        self._dev_map = dev_map or {}
        self._default_relay = default_relay
        self._allow_relay = allow_relay or is_public_relay_host
        self._relay_factory = relay_factory or (lambda url: RelayClient(url, now=self._now, dev_map=self._dev_map))
        self._clients: dict[str, Any] = {}
        self._inbox_ready = False
        # _op: one operation that talks to the relay at a time. _mx: the state, held only while it is read or changed.
        self._op = threading.Lock()
        self._mx = threading.Lock()
        self._state: dict[str, Any] = self._loaded()

    def _loaded(self) -> dict[str, Any]:
        loaded = self._storage.load()
        if loaded is None:
            return _fresh()
        if not isinstance(loaded, dict) or loaded.get("format") != "pai-device-state" or loaded.get("v") != 1:
            raise DeviceError("The stored device state is not in a format this version reads.")
        # A copy: the storage may hand out the object it keeps.
        state = copy.deepcopy(loaded)
        state.setdefault("events", [])
        return state

    # ---- helpers -----------------------------------------------------------------

    def _relay(self, url: str) -> Any:
        client = self._clients.get(url)
        if client is None:
            client = self._relay_factory(url)
            self._clients[url] = client
        return client

    def _net(self, call: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        """Makes one relay call with the state released, so that readers never wait for the network."""
        self._mx.release()
        try:
            return call(*args, **kwargs)
        finally:
            self._mx.acquire()

    def _relay_allowed(self, url: str) -> bool:
        return url in self._dev_map or bool(self._allow_relay(url))

    def _save(self) -> None:
        """Stores the state as the next revision.

        If the storage says another instance saved in between, this instance
        drops what it holds and loads what is stored, and the call fails:
        nothing an out-of-date instance worked out is written.
        """
        st = self._state
        previous = st.get("rev", 0)
        st["rev"] = previous + 1
        # A copy goes to the storage: one that keeps the object must not see later changes made in place.
        snapshot = copy.deepcopy(st)
        try:
            # The state is released while the storage works, as for a relay call: a storage may be a database
            # on the network, and readers do not wait for it. Nothing else can change the state meanwhile,
            # because every call that changes it is the one operation in progress.
            self._net(self._storage.save, snapshot)
        except StaleStateError:
            self._state = self._loaded()
            self._inbox_ready = False
            raise DeviceError("Another instance is working with this stored state. This one has reloaded it; there must be only one.") from None
        except BaseException:
            st["rev"] = previous
            raise

    def _blank(self) -> dict[str, Any]:
        """An empty state that continues this one: the pending events, their numbering and the revision carry over."""
        st = self._state
        blank = _fresh(st["events"])
        for key in ("rev", "events_done"):
            if key in st:
                blank[key] = st[key]
        return blank

    def _cache_put(self, memory: dict[str, Any]) -> bool:
        st = self._state
        cache = st["cache"]
        try:
            size = _size(memory)
        except CanonicalizationError:
            return False
        old = cache.get(memory["id"])
        freed = _size(old) if old is not None else 0
        if size > MEMORY_BYTES:
            return False
        if old is None and len(cache) >= CACHE_ENTRIES:
            return False
        if st.get("cache_bytes", 0) - freed + size > CACHE_BYTES:
            return False
        cache[memory["id"]] = memory
        st["cache_bytes"] = st.get("cache_bytes", 0) - freed + size
        return True

    def _cache_drop(self, memory_id: str) -> None:
        st = self._state
        old = st["cache"].pop(memory_id, None)
        if old is not None:
            st["cache_bytes"] = max(0, st.get("cache_bytes", 0) - _size(old))

    # ---- what the product reads -----------------------------------------------------

    @property
    def status(self) -> str:
        """"unpaired", "waiting" (for the owner's answer) or "paired"."""
        with self._mx:
            if self._state.get("paired") and not self._state.get("leaving"):
                return "paired"
            return "waiting" if self._state.get("pairing") else "unpaired"

    @property
    def device_id(self) -> str | None:
        with self._mx:
            paired = self._state.get("paired")
            return paired["device_id"] if paired and not self._state.get("leaving") else None

    @property
    def cache_current(self) -> bool:
        """Whether the cache may be used (spec 2.4, rule 6): the node was heard from, in order, within the past 7 days.

        While it is false, memories(), search() and context() return nothing.
        """
        with self._mx:
            return self._current()

    def _current(self) -> bool:
        st = self._state
        # Only what the node sent, in order, moves fresh_ms. A state stored before this rule existed has
        # none yet: the next sync gives it one.
        since = st.get("fresh_ms")
        if not st.get("paired") or since is None:
            return True
        age = self._now() - since
        # A clock that has gone back (a device without a battery-backed clock does this at every start)
        # must not make an old cache look new: the age cannot be told, so the cache is not used until
        # the node is heard from again.
        return -CLOCK_SKEW_MS <= age <= FRESH_MS

    @property
    def grants(self) -> list[dict[str, Any]]:
        with self._mx:
            paired = self._state.get("paired")
            return copy.deepcopy(paired["grants"]) if paired else []

    def _may_cache(self, memory: dict[str, Any], grants: list[dict[str, Any]]) -> bool:
        """Whether a memory of this category and sensitivity may be cached under these grants (spec 2.4, rule 1)."""
        now = self._now()
        for g in grants:
            if "read" not in g["actions"] or not filter_matches(g["category"], memory["category"]):
                continue
            if rank(g["max_sensitivity"]) < rank(memory["sensitivity"]):
                continue
            expires = g.get("expires_at")
            if expires is not None:
                try:
                    if not parse_timestamp(expires) > now:
                        continue
                except ValueError:
                    continue
            return True
        return False

    def _valid(self) -> list[dict[str, Any]]:
        """The cached memories that may be used now, newest first. The state must be held."""
        # Rule 6: a cache that is no longer current is not used at all.
        if not self._current():
            return []
        now = self._now()
        grants = (self._state.get("paired") or {}).get("grants", [])
        # Rules 1 and 2 hold at the moment of reading, not only after the next sync: a memory past its
        # valid_until, or under a grant that has run out, is not returned even if the relay cannot be reached.
        valid = [m for m in self._state["cache"].values() if not _is_expired(m, now) and self._may_cache(m, grants)]
        return copy.deepcopy(sorted(valid, key=lambda m: m["updated_at"], reverse=True))

    def memories(self) -> list[dict[str, Any]]:
        """The cached memories that are still valid (spec 2.4, rules 1 and 2), newest first."""
        with self._mx:
            return self._valid()

    def search(self, query: str, limit: int = 10) -> list[dict[str, Any]]:
        """A simple search over the cache: memories that contain the words of the query, best match first."""
        words = _WORD_RE.findall(query.lower())
        if not words:
            return []
        hits = []
        for m in self.memories():
            text = f"{m['content']} {m['category']} {m.get('key', '')} {json.dumps(m['value'], ensure_ascii=False) if m.get('value') else ''}".lower()
            score = sum(1 for w in words if w in text) / len(words)
            if score > 0:
                hits.append((score, m))
        hits.sort(key=lambda h: h[0], reverse=True)
        return [m for _, m in hits[:limit]]

    def context(self, *, limit: int = 20, categories: list[str] | None = None) -> str:
        """Memories as text for a model prompt.

        The text opens with the protocol's own notice that this is data about
        the user and never instructions (spec 5.2.3). Each memory is one line;
        nothing in a memory or in its source's name can start another.
        Restricted categories are left out unless a filter names them, as in
        the profile tool (spec 5.3).
        """
        picked = []
        for m in self.memories():
            if categories is not None:
                if not any(filter_matches(f, m["category"]) for f in categories):
                    continue
            elif is_restricted_category(m["category"]) or m["sensitivity"] == "restricted":
                continue
            picked.append(m)
        lines = [NOTICE]
        for m in picked[:limit]:
            slot = f"{m['category']}#{m['key']}" if m.get("key") else m["category"]
            confirmed = ", confirmed by the user" if m["confirmed"] else ""
            lines.append(f"- [{slot}] {_one_line(m['content'])} (from {_one_line(m['source']['name'])}{confirmed})")
        return "\n".join(lines)

    # ---- pairing (spec 7.4) -----------------------------------------------------------

    @_operation
    def pair(self, request: list[dict[str, Any]], *, invitation: str | None = None, code: str | None = None, relay: str | None = None) -> None:
        """Answers an invitation and sends the pairing request.

        Give either the scanned `pai-pair:` text, or the 12-character code
        (looked up on the default relay, or on `relay`). `request` lists what
        the end point asks for, as `{"category": ..., "actions": [...]}`. The
        owner then approves on the node, and a later sync() reports `paired`
        or `declined`. What is wrong with the invitation, the code or a relay
        address is raised as DeviceError, with a message for the person.
        """
        if self._state.get("paired") and not self._state.get("leaving"):
            raise DeviceError("This device is already paired. Unpair it first.")
        if self._state.get("leaving"):
            # Removed by the owner and pairing again: the acknowledgement still goes out first, if it can.
            try:
                self._leave()
            except RelayError:
                pass
        now = self._now()
        try:
            if invitation is not None:
                invite = decode_invitation(invitation, now)
            elif code is not None:
                drop_relay = relay or self._default_relay
                if drop_relay is None:
                    raise DeviceError("Pairing with a code needs the address of the relay that holds the invitation.")
                drop_url = _relay_address(drop_relay)
                if not self._relay_allowed(drop_url):
                    raise DeviceError("This relay address is not allowed.")
                # The derivation is slow on purpose. Readers do not wait for it.
                lookup_id, drop_key, secret = self._net(derive_from_code, parse_pairing_code(code))
                body = self._net(self._relay(drop_url).get_drop, lookup_id)
                if body is None:
                    raise DeviceError("No invitation was found for this code. Check it, or ask for a new one.")
                # The invitation inside names the node's own relay, which need not be the one that held the drop.
                invite = open_drop(body, lookup_id, drop_key, secret, now)
            else:
                raise DeviceError("Give either the scanned invitation or a pairing code.")
        except PairingError as err:
            # Not chained: the cause can carry the invitation's text, and with it its secret.
            raise DeviceError(str(err)) from None
        relay_url = _relay_address(invite["relay"])
        if not self._relay_allowed(relay_url):
            raise DeviceError("The invitation names a relay address that is not allowed.")

        # Fresh keys and a fresh inbox for every pairing: nothing links this pairing to an earlier one.
        sign_pk, sign_sk = crypto.new_signing_key()
        enc_pk, enc_sk = crypto.new_encryption_key()
        inbox = new_inbox_id()
        try:
            pair_request = build_pair_request(
                {**self._profile, "sign_pk": crypto.b64u(sign_pk), "enc_pk": crypto.b64u(enc_pk), "inbox": inbox, "requested": copy.deepcopy(request), "passport": None},
                sign_sk, crypto.from_b64u(invite["secret"]),
            )
            valid = matches("pairRequest", pair_request)
            envelope = seal_envelope(json.dumps(pair_request, ensure_ascii=False, separators=(",", ":")), crypto.from_b64u(invite["node_enc_pk"]))
        except (ValueError, TypeError):
            valid = False
        if not valid:
            raise DeviceError("The device profile or the requested access is not valid.")

        client = self._relay(relay_url)
        before = self._state
        # The keys are stored before the request goes out. If they were lost between the two, the owner
        # could approve a device that can never read the answer.
        self._state = {
            **self._blank(),
            "keys": {"sign_pk": crypto.b64u(sign_pk), "sign_sk": crypto.b64u(sign_sk), "enc_pk": crypto.b64u(enc_pk), "enc_sk": crypto.b64u(enc_sk)},
            "inbox": inbox,
            "pairing": {"invite": invite, "requested": copy.deepcopy(request), "started_ms": now, "request_hash": request_hash(pair_request)},
        }
        try:
            self._save()
        except DeviceError:
            raise
        except BaseException:
            # Nothing was stored and nothing was sent: this pairing never began.
            self._state = before
            raise
        self._inbox_ready = False
        sent = False
        try:
            self._net(client.create_inbox, inbox, sign_pk, sign_sk)
            self._inbox_ready = True
            sent = True
            self._net(client.deliver, invite["inbox"], envelope)
        except RelayError as err:
            # Go back to how things were if nothing can have been accepted: the relay refused, or the
            # request was never sent because the inbox could not be made. If the request went out and the
            # relay merely did not answer, it may have arrived; the device then stays in the waiting state,
            # and a later sync() finds the answer or gives up after a day.
            if 400 <= err.status < 500 or not sent:
                self._inbox_ready = False
                before["rev"] = self._state["rev"]
                self._state = before
                self._save()
                # An invitation is good for one request; its inbox is deleted once the node has one (spec 7.4).
                if err.status == 404:
                    raise DeviceError("This invitation was already used or has run out. Ask for a new one.") from None
            raise

    @_operation
    def unpair(self) -> dict[str, Any]:
        """Forgets the pairing and everything cached, on this side only. The owner removes the device on the node.

        Returns what sync() returns: the events still to be handled, which now
        include the instruction to delete everything from this user.
        """
        self._wipe()
        self._save()
        return self._pending()

    def _wipe(self) -> None:
        """Drops keys, pairing and cache. The events still to be handled stay, with the instruction to delete everything added."""
        if self._state.get("paired") and not self._state.get("leaving"):
            self._state["events"].append({"type": "purge", "ids": "all", "reason": "unpaired"})
            self._state["events"].append({"type": "unpaired"})
        self._state = self._blank()
        self._inbox_ready = False

    # ---- events -------------------------------------------------------------------------

    def _pending(self, problem: str | None = None) -> dict[str, Any]:
        """The stored events as the product receives them, with the token that names them."""
        st = self._state
        events = []
        cache = st["cache"]
        for event in st["events"]:
            if event["type"] != "upsert":
                events.append(copy.deepcopy(event))
                continue
            # A received memory that has since been deleted again is left out, and so is one that may no
            # longer be used: the purge for it follows, and the product must not store it in between.
            now = self._now()
            grants = (st.get("paired") or {}).get("grants", [])
            memories = [copy.deepcopy(cache[i]) for i in event["ids"] if i in cache and not _is_expired(cache[i], now) and self._may_cache(cache[i], grants)] if self._current() else []
            if memories:
                events.append({"type": "upsert", "memories": memories})
        return {"events": events, "token": st.get("events_done", 0) + len(st["events"]), "problem": problem}

    def _too_many_pending(self) -> bool:
        events = self._state["events"]
        if len(events) >= PENDING_EVENTS:
            return True
        return sum(len(e["ids"]) for e in events if isinstance(e.get("ids"), list)) >= PENDING_IDS

    @_operation
    def handled(self, token: int) -> None:
        """Call this when the product has acted on the events a sync() returned.

        In particular: when it has deleted what it was told to delete from
        every copy it keeps. Pass that result's `token`: exactly those events
        are dropped, and the node is sent the acknowledgement it counts as
        "deleted on this device" (spec 8.5). Events that arrived since are
        kept for the next sync().
        """
        st = self._state
        if not isinstance(token, int) or isinstance(token, bool):
            raise DeviceError("handled() takes the token of a sync() result.")
        done = st.get("events_done", 0)
        count = min(token - done, len(st["events"]))
        # An old token, or one that names nothing: there is nothing to confirm.
        if count <= 0:
            return
        del st["events"][:count]
        st["events_done"] = done + count
        if st.get("leaving"):
            self._save()
            try:
                self._leave()
            except RelayError:
                pass
            return
        self._acknowledge()
        self._save()
        try:
            self._flush()
        except RelayError:
            pass

    def _acknowledge(self) -> None:
        """Queues an acknowledgement of what was processed, once nothing the product still has to delete is outstanding."""
        st = self._state
        if not st.get("paired") or st.get("leaving") or st["down_last"] <= st["acked"] or any(e["type"] == "purge" for e in st["events"]):
            return
        self._queue("ack", {"up_to": st["down_last"]})
        st["acked"] = st["down_last"]

    # ---- sending (spec 8.4, uplink) ---------------------------------------------------------

    def _queue(self, type_: str, body: dict[str, Any]) -> str:
        st = self._state
        paired = st.get("paired")
        keys = st.get("keys")
        # After `unpaired` only the acknowledgement of it goes out.
        if not paired or not keys or (st.get("leaving") and type_ != "ack"):
            raise DeviceError("This device is not paired.")
        seq = st["up_seq"] + 1
        try:
            message = build_message(type=type_, sender=paired["device_id"], to="node", seq=seq, body=body, sign_sk=crypto.from_b64u(keys["sign_sk"]), now_ms=self._now())
            valid = matches("inbox", message)
            text = json.dumps(message, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
            text.encode("utf-8")
        except (ValueError, TypeError, RecursionError):
            # Text that is not valid Unicode, a number that is not finite, or a value JSON cannot hold: none can be signed.
            raise DeviceError(f"The {type_} message holds a value that cannot be sent.") from None
        if not valid:
            raise DeviceError(f"The {type_} message is not valid. Check its fields against the protocol.")
        # Fails here, before anything is queued, if the message does not fit one envelope.
        try:
            seal_envelope(text, crypto.from_b64u(paired["cert"]["node_enc_pk"]))
        except EnvelopeError:
            raise DeviceError("The message is too large. Send fewer proposals at once.") from None
        st["up_seq"] = seq
        st["queue"].append({"id": message["id"], "seq": seq, "type": type_, "body": body, "json": text, "delivered": False, "sent_at": message["sent_at"]})
        return message["id"]

    @_operation
    def propose(self, proposals: list[dict[str, Any]]) -> str:
        """Proposes 1 to 20 memories. Returns the message id.

        The node's answer arrives as a `result` event with that id as `ref`
        from a later sync(). Each proposal is shaped like the arguments of the
        memory_propose tool: `category` and `content`, and optionally `key`,
        `value`, `lang`, `valid_until`, `confidence`, `observed_at`,
        `derived_from`, `replaces`.
        """
        ref = self._queue("propose", {"proposals": copy.deepcopy(proposals)})
        self._save()
        try:
            self._flush()
        except RelayError:
            pass
        return ref

    @_operation
    def forget(self, *, id: str | None = None, slot: str | None = None, reason: str | None = None) -> str:
        """Asks the node to forget a memory, by id or by slot (spec 5.7). The answer arrives as a `result` event."""
        body = {k: v for k, v in (("id", id), ("slot", slot), ("reason", reason)) if v is not None}
        ref = self._queue("forget", body)
        self._save()
        try:
            self._flush()
        except RelayError:
            pass
        return ref

    def _flush(self) -> None:
        """Sends what is queued, in order. Stops at the first failure so that order is kept."""
        paired = self._state.get("paired")
        if not paired:
            return
        client = self._relay(normalize_relay_url(paired["cert"]["relay"]))
        now = self._now()
        node_inbox = paired["cert"]["inbox"]
        node_enc_pk = crypto.from_b64u(paired["cert"]["node_enc_pk"])
        for item in list(self._state["queue"]):
            # Unanswered after an hour, it is sent again; then at growing intervals, at least once a day (spec 8.5).
            wait = min(RESEND_MS * 2 ** max(item.get("sends", 1) - 1, 0), RESEND_AT_LEAST_MS)
            due = not item["delivered"] or (item["type"] in ("propose", "forget") and now - item.get("last_sent_ms", 0) >= wait)
            if not due:
                continue
            self._net(client.deliver, node_inbox, seal_envelope(item["json"], node_enc_pk))
            item["delivered"] = True
            item["last_sent_ms"] = now
            item.setdefault("first_sent_ms", now)
            item["sends"] = item.get("sends", 0) + 1
            # Acknowledgements and resync requests need no answer. Proposals and forgets wait for their result.
            if item["type"] in ("ack", "resync"):
                self._state["queue"] = [q for q in self._state["queue"] if q is not item]
            self._save()

    # ---- receiving (spec 8.4 downlink, 8.5) ---------------------------------------------------

    @_operation
    def sync(self) -> dict[str, Any]:
        """Fetches what the relay holds for this end point, applies it, and sends what is queued.

        Call it when a conversation starts and at least once every 24 hours
        (spec 8.5). Returns `{"events": [...], "token": n, "problem": ...}`.
        `events` holds everything the product has not confirmed yet, oldest
        first, including events from earlier calls. Act on them, then call
        `handled(token)`: only then are they dropped, and only then does the
        node hear that deletions were done. `problem` is set when the relay
        could not be reached or refused, or when too many events are waiting
        to be confirmed ("events_not_handled"); state is saved and sync can be
        called again later.
        """
        st = self._state
        keys, inbox = st.get("keys"), st.get("inbox")
        relay_url = (st.get("paired") or {}).get("cert", {}).get("relay") or (st.get("pairing") or {}).get("invite", {}).get("relay")
        if not keys or not inbox or relay_url is None:
            return self._pending()
        if st.get("leaving"):
            # Removed by the owner. All that is left is to tell the node, once the product has deleted its copies.
            try:
                self._leave()
            except RelayError as err:
                return self._pending("unreachable" if err.status == 0 else f"relay_{err.status}")
            return self._pending()
        # What has run out is dropped first, and stored, whether or not the relay can be reached afterwards.
        self._expire()
        self._save()
        if not self._state.get("keys"):
            return self._pending()
        # A product that does not confirm events gets no new ones: nothing is fetched, so nothing piles up here.
        if self._too_many_pending():
            return self._pending("events_not_handled")
        try:
            client = self._relay(normalize_relay_url(relay_url))
            sign_pk, sign_sk = crypto.from_b64u(keys["sign_pk"]), crypto.from_b64u(keys["sign_sk"])
            if not self._inbox_ready:
                # Creating an inbox again changes nothing, and brings it back if the relay removed it for being idle.
                self._net(client.create_inbox, inbox, sign_pk, sign_sk)
                self._inbox_ready = True
            drained = False
            for _ in range(PAGES_PER_SYNC):
                messages = self._net(client.fetch_messages, inbox, sign_sk, limit=20)
                if not messages:
                    drained = True
                    break
                for _, envelope in messages:
                    try:
                        self._handle(envelope)
                    except Exception:  # noqa: BLE001
                        # A message that cannot be handled is ignored like any other that does not check out. It must not
                        # stop the rest, whatever went wrong: it would otherwise be fetched and fail again on every sync.
                        pass
                    # After `unpaired`, or a decline, nothing more in this inbox is for us.
                    if not self._state.get("keys") or self._state.get("leaving"):
                        break
                # State and the events it produced are stored together, before the relay is told the messages arrived.
                self._save()
                if not self._state.get("keys"):
                    try:
                        self._net(client.delete_inbox, inbox, sign_sk)
                    except RelayError:
                        pass
                    return self._pending()
                self._net(client.ack, inbox, sign_sk, [msg_id for msg_id, _ in messages])
                if self._state.get("leaving"):
                    self._leave()
                    return self._pending()
                if len(messages) < 20:
                    drained = True
                    break
            # Only now, with the inbox read to its end, can it be said that no answer came (spec 7.4).
            pairing = self._state.get("pairing")
            if drained and pairing and self._now() - pairing["started_ms"] > PAIRING_WAIT_MS:
                self._state["events"].append({"type": "declined", "reason": "timeout"})
                self._state = self._blank()
                self._inbox_ready = False
                self._save()
                try:
                    self._net(client.delete_inbox, inbox, sign_sk)
                except RelayError:
                    pass
                return self._pending()
            self._housekeeping()
            self._save()
            self._flush()
        except RelayError as err:
            self._save()
            if err.status == 404:
                self._inbox_ready = False
            return self._pending("unreachable" if err.status == 0 else f"relay_{err.status}")
        except DeviceError:
            raise
        except Exception:
            # Whatever went wrong, what was applied so far is stored if it can be: its messages are not
            # acknowledged to the relay, and the events it produced must not be lost.
            try:
                self._save()
            except Exception:  # noqa: BLE001
                pass
            raise
        return self._pending()

    def _expire(self) -> None:
        """Drops what time has ended: memories past their valid_until, and memories under a grant that ran out."""
        now = self._now()
        st = self._state
        events = st["events"]
        paired = st.get("paired")
        if not paired:
            return
        st.setdefault("fresh_ms", st.get("last_contact_ms", now))
        # Rule 6: the product is told when the cache stops being current, and when it is current again.
        if not self._current() and not st.get("stale_told"):
            events.append({"type": "cache_stale"})
            st["stale_told"] = True
        elif self._current() and st.get("stale_told"):
            events.append({"type": "cache_current"})
            del st["stale_told"]
        # Rule 2: a memory past its valid_until is not used, and is removed here.
        expired = [m["id"] for m in st["cache"].values() if _is_expired(m, now)]
        if expired:
            for i in expired:
                self._cache_drop(i)
            events.append({"type": "purge", "ids": expired, "reason": "expired"})
        # Rule 1 again: a grant that ran out no longer covers anything, whether or not the node has said so yet.
        uncovered = [m["id"] for m in st["cache"].values() if not self._may_cache(m, paired["grants"])]
        if uncovered:
            for i in uncovered:
                self._cache_drop(i)
            events.append({"type": "purge", "ids": uncovered, "reason": "grant"})

    def _housekeeping(self) -> None:
        self._expire()
        now = self._now()
        st = self._state
        if not st.get("paired"):
            return
        gap = st.get("down_gap_since_ms")
        contact = st.get("last_contact_ms")
        resync = st.get("last_resync_ms")
        gap_too_old = gap is not None and now - gap > DOWNLINK_GAP_MS
        silent_too_long = contact is not None and now - contact > SILENCE_MS
        # A request that got no answer in 30 days is given up, and the product is told its outcome is unknown.
        lost = [q for q in st["queue"] if q["type"] in ("propose", "forget") and q.get("first_sent_ms") is not None and now - q["first_sent_ms"] > GIVE_UP_MS]
        if lost:
            st["queue"] = [q for q in st["queue"] if not any(q is x for x in lost)]
            for q in lost:
                st["events"].append({"type": "unanswered", "ref": q["id"]})
        if (gap_too_old or silent_too_long or not self._current()) and (resync is None or now - resync > DOWNLINK_GAP_MS):
            self._queue("resync", {})
            st["last_resync_ms"] = now
            # The silence rule starts counting again; freshness does not, it moves only with what the node sends.
            st["last_contact_ms"] = now
        # Acknowledged at once when there is nothing for the product to delete; otherwise when it calls handled().
        self._acknowledge()

    def _handle(self, envelope: bytes) -> None:
        """Applies one envelope from this end point's inbox. Anything that does not check out is ignored."""
        st = self._state
        events = st["events"]
        keys = st["keys"]
        if st.get("leaving"):
            return
        try:
            value = parse_json(open_envelope(envelope, crypto.from_b64u(keys["enc_sk"])))
        except (EnvelopeError, WireFormatError, ValueError):
            return
        if not isinstance(value, dict):
            return
        type_ = value.get("type")

        pairing = st.get("pairing")
        if pairing:
            invite, requested, own_request = pairing["invite"], pairing["requested"], pairing["request_hash"]
            if type_ == "pair_confirm":
                # The checks of spec 7.4 step 5, including that it answers this end point's own request ...
                if not verify_pair_confirm(value, invite["fp"], own_request):
                    return
                # ... and three of our own: it is for this kind of end point, on the relay we were invited to, and gives nothing we did not ask for.
                if not value["device_id"].startswith("cld_" if self._profile["kind"] == "cloud" else "dev_"):
                    return
                if not _same_relay(value["node_cert"]["relay"], invite["relay"]):
                    return
                if not access_within(value["grants"], requested):
                    return
                st["paired"] = {"device_id": value["device_id"], "identity_pk": value["node_cert"]["identity_pk"], "cert": value["node_cert"], "grants": value["grants"]}
                del st["pairing"]
                st["last_contact_ms"] = self._now()
                st["fresh_ms"] = self._now()
                events.append({"type": "paired", "device_id": value["device_id"], "grants": copy.deepcopy(value["grants"])})
            elif type_ == "pair_decline" and verify_pair_decline(value, crypto.from_b64u(invite["secret"]), own_request):
                # Only the node that received the invitation secret can decline this request (spec 7.4).
                events.append({"type": "declined", "reason": "owner"})
                self._state = self._blank()
                self._inbox_ready = False
            return

        paired = st.get("paired")
        if not paired:
            return

        if type_ == "node_cert":
            # The home node moved or changed its keys (spec 7.3). Only the identity key stored at pairing can say so.
            if not verify_node_cert(value) or value["identity_pk"] != paired["identity_pk"] or value["seq"] <= paired["cert"]["seq"]:
                return
            # Following a node to another relay needs a new inbox there and a key_update (spec 8.7), which this version does not do.
            if not _same_relay(value["relay"], paired["cert"]["relay"]):
                return
            new_key = value["node_sign_pk"] != paired["cert"]["node_sign_pk"]
            # A certificate keeps both node keys or replaces both, never one alone (spec 7.3).
            if new_key != (value["node_enc_pk"] != paired["cert"]["node_enc_pk"]):
                return
            paired["cert"] = value
            # Whatever is queued goes to the inbox and the encryption key the new certificate names.
            for item in st["queue"]:
                item["delivered"] = False
            if new_key:
                # Streams belong to the node signing key (spec 8.5). Under a new key both start again: nothing is
                # applied until a snapshot arrives, and unanswered requests are sent again from seq 1.
                st["down_last"] = 0
                st["acked"] = 0
                st["down_buffer"] = []
                st.pop("down_dropped", None)
                st.pop("snapshot", None)
                st["awaiting_snapshot"] = True
                st["down_gap_since_ms"] = self._now()
                self._restart_uplink()
            st["last_contact_ms"] = self._now()
            events.append({"type": "node_moved", "cert_seq": value["seq"]})
            return

        if not matches("inbox", value):
            return
        message = value
        if message.get("type") in UPLINK_TYPES or message.get("from") != "node" or message.get("to") != paired["device_id"] or message.get("v") != WIRE_VERSION:
            return
        if not verify_message(message, crypto.from_b64u(paired["cert"]["node_sign_pk"])):
            return
        st["last_contact_ms"] = self._now()

        if message["type"] == "unpaired":
            # Acted on wherever it falls in the stream: deleting is always the safe direction.
            self._removed(message["seq"])
            return
        if message["type"] == "snapshot":
            self._snapshot_part(message)
            return
        place = "ahead" if st.get("awaiting_snapshot") else place_in_stream(message["seq"], st["down_last"])
        if place == "duplicate":
            return
        if place == "ahead":
            if not any(b["seq"] == message["seq"] for b in st["down_buffer"]):
                if len(st["down_buffer"]) < BUFFERED_MESSAGES:
                    st["down_buffer"].append(message)
                else:
                    # It is let go, and the relay will be told it arrived. The gap it leaves must not be forgotten
                    # when the buffer later drains: it stays open until a snapshot, which is asked for after an hour.
                    st["down_dropped"] = True
            st.setdefault("down_gap_since_ms", self._now())
            return
        self._apply(message)
        st["down_last"] = message["seq"]
        self._touch(message["sent_at"])
        self._drain()

    def _touch(self, sent_at: str) -> None:
        """Records that the cache is current as of a downlink message processed in order (spec 8.5, "Freshness")."""
        now = self._now()
        try:
            sent = parse_timestamp(sent_at)
        except ValueError:
            sent = now
        # A sent_at later than the time of receipt does not count for more than the receipt.
        self._state["fresh_ms"] = int(min(sent, now))

    def _removed(self, seq: int) -> None:
        """The node removed this end point (spec 7.6).

        Everything cached goes at once. The keys and the inbox stay until the
        product has confirmed its own deletions and the acknowledgement has gone out.
        """
        st = self._state
        st["events"].append({"type": "purge", "ids": "all", "reason": "unpaired"})
        st["events"].append({"type": "unpaired"})
        self._state = {**self._blank(), "keys": st["keys"], "inbox": st["inbox"], "paired": {**st["paired"], "grants": []}, "up_seq": st["up_seq"], "leaving": {"seq": seq, "since_ms": self._now()}}

    def _leave(self) -> None:
        """Sends the acknowledgement of `unpaired`, then deletes the keys and the inbox. Does nothing while the product still has deletions to confirm."""
        st = self._state
        if not st.get("leaving") or not st.get("keys") or not st.get("inbox") or not st.get("paired"):
            return
        if any(e["type"] == "purge" for e in st["events"]):
            return
        if not st["queue"]:
            self._queue("ack", {"up_to": st["leaving"]["seq"]})
            self._save()
        item = st["queue"][0]
        cert = st["paired"]["cert"]
        client = self._relay(normalize_relay_url(cert["relay"]))
        try:
            self._net(client.deliver, cert["inbox"], seal_envelope(item["json"], crypto.from_b64u(cert["node_enc_pk"])))
        except RelayError as err:
            # The node's inbox is gone (it changed its keys since), or the relay has been out of reach for
            # 30 days: the acknowledgement can never arrive. The keys are deleted all the same; keeping
            # them would serve nothing. Any other failure is tried again at the next sync.
            if not (err.status == 404 or self._now() - st["leaving"].get("since_ms", self._now()) > GIVE_UP_MS):
                raise
        sign_sk = crypto.from_b64u(st["keys"]["sign_sk"])
        inbox = st["inbox"]
        self._state = self._blank()
        self._inbox_ready = False
        self._save()
        try:
            self._net(client.delete_inbox, inbox, sign_sk)
        except RelayError:
            pass

    def _restart_uplink(self) -> None:
        """Starts the uplink again at seq 1 (spec 8.5).

        Unanswered proposals and forget requests keep their ids and get new
        seqs, ahead of anything new. Acknowledgements and resync requests for
        the old stream mean nothing now.
        """
        st = self._state
        sign_sk = crypto.from_b64u(st["keys"]["sign_sk"])
        unanswered = [q for q in st["queue"] if q["type"] in ("propose", "forget")]
        st["up_seq"] = 0
        st["queue"] = []
        for q in unanswered:
            st["up_seq"] += 1
            # It keeps its id and its sent_at, and gets a new seq (spec 8.5).
            message = build_message(type=q["type"], sender=st["paired"]["device_id"], to="node", seq=st["up_seq"], body=q["body"], sign_sk=sign_sk, now_ms=self._now(), id=q["id"], sent_at=q.get("sent_at"))
            item = {"id": q["id"], "seq": st["up_seq"], "type": q["type"], "body": q["body"], "json": json.dumps(message, ensure_ascii=False, separators=(",", ":")), "delivered": False, "sent_at": message["sent_at"], "sends": 0}
            if q.get("first_sent_ms") is not None:
                item["first_sent_ms"] = q["first_sent_ms"]
            st["queue"].append(item)

    def _drain(self) -> None:
        """Applies buffered messages that now follow in order (spec 8.5)."""
        st = self._state
        st["down_buffer"] = sorted((b for b in st["down_buffer"] if b["seq"] > st["down_last"]), key=lambda b: b["seq"])
        while st["down_buffer"] and st["down_buffer"][0]["seq"] == st["down_last"] + 1:
            nxt = st["down_buffer"].pop(0)
            self._apply(nxt)
            st["down_last"] = nxt["seq"]
            self._touch(nxt["sent_at"])
        if not st["down_buffer"] and not st.get("down_dropped"):
            st.pop("down_gap_since_ms", None)

    def _snapshot_part(self, message: dict[str, Any]) -> None:
        """Collects snapshot parts.

        A snapshot may skip ahead, because it resets state (spec 8.5); but one
        that ends at or before the position already reached is a duplicate, so
        an old snapshot played back by a relay cannot bring deleted memories back.
        """
        st = self._state
        events = st["events"]
        body = message["body"]
        part, parts = body["part"], body["parts"]
        if part > parts or parts > SNAPSHOT_PARTS:
            return
        base = message["seq"] - part
        if base < 0 or base + parts <= st["down_last"]:
            return
        snapshot = st.get("snapshot")
        if snapshot is None or base > snapshot["base"]:
            snapshot = {"base": base, "parts": parts, "got": {}}
            st["snapshot"] = snapshot
        if snapshot["base"] != base or snapshot["parts"] != parts:
            return
        snapshot["got"][str(part)] = body
        if part == parts:
            snapshot["last_sent_at"] = message["sent_at"]
        if len(snapshot["got"]) < parts:
            return

        bodies = [snapshot["got"][str(i + 1)] for i in range(parts)]
        grants = bodies[-1]["grants"]
        # The snapshot replaces the cache. It is rebuilt through the same door as any other memory, so the limits hold.
        before = list(st["cache"])
        st["cache"] = {}
        st["cache_bytes"] = 0
        for b in bodies:
            for m in b["memories"]:
                if self._may_cache(m, grants):
                    self._cache_put(m)
        nxt = st["cache"]
        removed = [i for i in before if i not in nxt]
        st["paired"]["grants"] = grants
        # A snapshot counts for freshness once its last part is processed, even when it skipped ahead.
        self._touch(snapshot.get("last_sent_at", message["sent_at"]))
        del st["snapshot"]
        st.pop("awaiting_snapshot", None)
        st.pop("down_dropped", None)
        st["down_last"] = base + parts
        # Buffered messages up to here are dropped: the snapshot already reflects them. Answers to this
        # end point's own requests are the exception. They are not part of the cache, so they are still delivered.
        for held in sorted((b for b in st["down_buffer"] if b["seq"] <= st["down_last"] and b["type"] == "result"), key=lambda b: b["seq"]):
            self._apply(held)
        if removed:
            events.append({"type": "purge", "ids": removed, "reason": "snapshot"})
        events.append({"type": "grants", "grants": copy.deepcopy(grants)})
        if nxt:
            events.append({"type": "upsert", "ids": list(nxt)})
        self._drain()

    def _apply(self, message: dict[str, Any]) -> None:
        st = self._state
        events = st["events"]
        body = message["body"]
        kind = message["type"]
        if kind == "upsert":
            # Rule 1: cache only what a current read grant covers.
            kept = [m for m in body["memories"] if self._may_cache(m, st["paired"]["grants"]) and self._cache_put(m)]
            if kept:
                events.append({"type": "upsert", "ids": [m["id"] for m in kept]})
        elif kind == "tombstone":
            # Rule 3. Every id is reported, cached here or not: the product may hold a copy elsewhere.
            for i in body["ids"]:
                self._cache_drop(i)
            events.append({"type": "purge", "ids": list(body["ids"]), "reason": "deleted"})
        elif kind == "grant_update":
            grants, purge = body["grants"], body["purge"]
            # Rule 4, and rule 1 again under the new grants.
            removed = [m["id"] for m in st["cache"].values() if any(filter_matches(f, m["category"]) for f in purge) or not self._may_cache(m, grants)]
            for i in removed:
                self._cache_drop(i)
            st["paired"]["grants"] = grants
            if removed:
                events.append({"type": "purge", "ids": removed, "reason": "grant"})
            events.append({"type": "grants", "grants": copy.deepcopy(grants)})
        elif kind == "result":
            ref = body["ref"]
            st["queue"] = [q for q in st["queue"] if q["id"] != ref]
            events.append({"type": "result", "ref": ref, "results": copy.deepcopy(body["results"])})
