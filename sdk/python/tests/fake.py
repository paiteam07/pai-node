"""A relay in memory and a node small enough to read, for testing the device without a network.

The node here does only what a test needs: it signs with real keys and builds
real protocol objects, so that everything the device checks is exercised.
"""
import json

from pai_device import crypto
from pai_device.base32 import new_inbox_id
from pai_device.envelope import open_envelope, seal_envelope
from pai_device.message import build_message, timestamp
from pai_device.pairing import fingerprint_of, request_hash
from pai_device.relay import RelayError
from pai_device.signed import sign_object

RELAY_URL = "https://relay.pai.test"


class FakeRelay:
    """Stores envelopes per inbox. `down` makes every call fail as an unreachable relay would."""

    def __init__(self):
        self.inboxes = {}
        self.counter = 0
        self.down = False
        self.drops = {}
        #: Calls that fail although the relay is up: a name such as "deliver" mapped to an HTTP status (0: no answer).
        self.failing = {}

    def _check(self, call=None):
        if self.down:
            raise RelayError(0, "The relay could not be reached.")
        if call in self.failing:
            status = self.failing[call]
            raise RelayError(status, "The relay could not be reached." if status == 0 else f"The relay answered {status}.")

    def create_inbox(self, inbox_id, sign_pk, sign_sk):
        self._check("create_inbox")
        self.inboxes.setdefault(inbox_id, [])

    def delete_inbox(self, inbox_id, sign_sk):
        self._check()
        self.inboxes.pop(inbox_id, None)

    def deliver(self, inbox_id, envelope):
        if inbox_id not in self.inboxes and not self.down:
            raise RelayError(404, "The relay answered 404.")
        self.counter += 1
        if "deliver_lost_answer" in self.failing:
            # The envelope arrives, and the answer to the sender does not.
            self.inboxes[inbox_id].append((f"rm_{self.counter}", envelope))
        self._check("deliver")
        if "deliver_lost_answer" in self.failing:
            raise RelayError(0, "The relay could not be reached.")
        self.inboxes[inbox_id].append((f"rm_{self.counter}", envelope))
        return f"rm_{self.counter}"

    def fetch_messages(self, inbox_id, sign_sk, *, limit=20):
        self._check()
        if inbox_id not in self.inboxes:
            raise RelayError(404, "The relay answered 404.")
        return list(self.inboxes[inbox_id][:limit])

    def ack(self, inbox_id, sign_sk, msg_ids):
        self._check("ack")
        self.inboxes[inbox_id] = [m for m in self.inboxes.get(inbox_id, []) if m[0] not in msg_ids]

    def get_drop(self, lookup_id):
        self._check()
        return self.drops.pop(lookup_id, None)


class FakeNode:
    def __init__(self, relay, now):
        self.relay = relay
        self.now = now
        self.identity_pk, self.identity_sk = crypto.new_signing_key()
        self.cert_seq = 0
        self.new_keys()
        self.down_seq = 0
        self.device = None  # the request of the paired device
        self.device_id = "dev_01JD8JZ4M2P6Q8R0S2T4V6W8X0"

    def new_keys(self):
        """New node keys, a new inbox and the next certificate, as after a move."""
        self.sign_pk, self.sign_sk = crypto.new_signing_key()
        self.enc_pk, self.enc_sk = crypto.new_encryption_key()
        self.inbox = new_inbox_id()
        self.relay.create_inbox(self.inbox, self.sign_pk, self.sign_sk)
        self.cert_seq += 1
        self.down_seq = 0
        self.cert = sign_object({
            "type": "node_cert", "v": "0.1", "user_id": f"usr_{fingerprint_of(self.identity_pk)}", "identity_pk": crypto.b64u(self.identity_pk),
            "node_sign_pk": crypto.b64u(self.sign_pk), "node_enc_pk": crypto.b64u(self.enc_pk), "inbox": self.inbox, "relay": RELAY_URL,
            "seq": self.cert_seq, "issued_at": timestamp(self.now()),
        }, self.identity_sk)
        return self.cert

    def invite(self):
        self.secret = crypto.blake2b(b"secret" + bytes([self.cert_seq]) + self.inbox.encode())
        self.pair_inbox = new_inbox_id()
        self.relay.create_inbox(self.pair_inbox, b"", b"")
        invite = {"type": "pair_invite", "v": "0.1", "relay": RELAY_URL, "inbox": self.pair_inbox, "node_enc_pk": crypto.b64u(self.enc_pk),
                  "fp": fingerprint_of(self.identity_pk), "secret": crypto.b64u(self.secret), "exp": timestamp(self.now() + 600_000)}
        return "pai-pair:" + crypto.b64u(json.dumps(invite).encode())

    def take_request(self):
        (_, envelope), = self.relay.inboxes[self.pair_inbox]
        self.device = json.loads(open_envelope(envelope, self.enc_sk))
        del self.relay.inboxes[self.pair_inbox]
        return self.device

    def to_device(self, obj):
        self.relay.deliver(self.device["inbox"], seal_envelope(json.dumps(obj), crypto.from_b64u(self.device["enc_pk"])))

    def confirm(self, grants, **overrides):
        confirm = {"type": "pair_confirm", "v": "0.1", "device_id": self.device_id, "request": request_hash(self.device), "node_cert": self.cert,
                   "grants": grants, "issued_at": timestamp(self.now()), **overrides}
        self.to_device(sign_object(confirm, self.sign_sk))

    def message(self, type_, body, seq=None, sign_sk=None, to=None):
        if seq is None:
            self.down_seq += 1
            seq = self.down_seq
        return build_message(type=type_, sender="node", to=to or self.device_id, seq=seq, body=body, sign_sk=sign_sk or self.sign_sk, now_ms=self.now())

    def send(self, type_, body, **kwargs):
        message = self.message(type_, body, **kwargs)
        self.to_device(message)
        return message

    def received(self):
        """Uplink messages waiting in the node inbox, decrypted and removed."""
        out = [json.loads(open_envelope(envelope, self.enc_sk)) for _, envelope in self.relay.inboxes.get(self.inbox, [])]
        self.relay.inboxes[self.inbox] = []
        return out


def memory(mem_id, category, content, sensitivity="low", **extra):
    return {"id": mem_id, "category": category, "content": content, "source": {"kind": "user", "name": "User"}, "sensitivity": sensitivity,
            "confirmed": True, "observed_at": "2026-12-01T00:00:00.000Z", "updated_at": "2026-12-01T00:00:00.000Z", **extra}
