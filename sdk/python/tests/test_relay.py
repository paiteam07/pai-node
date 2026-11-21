"""The relay client against servers that misbehave. A relay is not trusted, so none of this may hang or crash a product."""
import socket
import threading
import time
import unittest

from pai_device import crypto
from pai_device.relay import RelayClient, RelayError

URL = "https://relay.pai.test"
INBOX = "ibx_" + "0" * 26


class Server:
    """Answers each connection with whatever `respond(connection, request_bytes)` writes."""

    def __init__(self, respond):
        self.respond = respond
        self.requests = []
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.closed = False
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while not self.closed:
            try:
                connection, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._one, args=(connection,), daemon=True).start()

    def _one(self, connection):
        try:
            connection.settimeout(5)
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = connection.recv(65536)
                if not chunk:
                    break
                data += chunk
            self.requests.append(data)
            self.respond(connection, data)
        except OSError:
            pass
        finally:
            try:
                connection.close()
            except OSError:
                pass

    def close(self):
        self.closed = True
        self.sock.close()


def http(status, body=b"", headers=()):
    lines = [f"HTTP/1.1 {status} X", f"Content-Length: {len(body)}", "Connection: close", *headers]
    return ("\r\n".join(lines) + "\r\n\r\n").encode() + body


class Misbehaviour(unittest.TestCase):
    def client(self, respond, timeout=2.0):
        server = Server(respond)
        self.addCleanup(server.close)
        self.server = server
        return RelayClient(URL, dev_map={URL: f"http://127.0.0.1:{server.port}"}, timeout=timeout, now=lambda: 1_796_000_000_000)

    def key(self):
        return crypto.new_signing_key()[1]

    def failure(self, call):
        with self.assertRaises(RelayError) as caught:
            call()
        return caught.exception

    def test_one_deadline_for_the_whole_answer_however_slowly_it_trickles(self):
        def trickle(connection, _):
            connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n")
            for _ in range(200):
                connection.sendall(b" ")
                time.sleep(0.1)

        client = self.client(trickle, timeout=0.6)
        started = time.monotonic()
        error = self.failure(lambda: client.fetch_messages(INBOX, self.key()))
        self.assertEqual(error.status, 0)
        self.assertLess(time.monotonic() - started, 3.0, "each byte did not start the clock again")

    def test_the_time_spent_connecting_counts_against_the_same_deadline(self):
        def trickle(connection, _):
            connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n")
            for _ in range(100):
                connection.sendall(b" ")
                time.sleep(0.1)

        client = self.client(trickle, timeout=0.5)
        connect = client._connect

        def slow_connect(deadline):
            time.sleep(0.8)  # as when the first address a name resolves to does not answer
            return connect(time.monotonic() + 5)

        client._connect = slow_connect
        started = time.monotonic()
        self.assertEqual(self.failure(lambda: client.fetch_messages(INBOX, self.key())).status, 0)
        self.assertLess(time.monotonic() - started, 2.5)

    def test_answers_nobody_reads_may_be_of_any_size(self):
        client = self.client(lambda connection, _: connection.sendall(http(200, b"x" * 100_000)))
        client.ack(INBOX, self.key(), ["m1"])
        pk, sk = crypto.new_signing_key()
        client = self.client(lambda connection, _: connection.sendall(http(201, b"x" * 100_000)))
        client.create_inbox(INBOX, pk, sk)

    def test_a_server_that_never_answers(self):
        client = self.client(lambda connection, _: time.sleep(5), timeout=0.5)
        started = time.monotonic()
        self.assertEqual(self.failure(lambda: client.get_drop("x" * 43)).status, 0)
        self.assertLess(time.monotonic() - started, 3.0)

    def test_answers_that_are_not_http_or_not_what_was_asked_for(self):
        answers = {
            "not HTTP at all": b"SSH-2.0-OpenSSH\r\n\r\n",
            "a status that is not a number": b"HTTP/1.1 abc OK\r\n\r\n",
            "nothing": b"",
            "not JSON": http(200, b"<html>"),
            "JSON of the wrong shape": http(200, b"[1,2]"),
            "a list that is not one": http(200, b'{"messages":{"a":1}}'),
            "bytes that are not text": http(200, b"\xff\xfe"),
            "nested beyond reading": http(200, b"[" * 50_000 + b"]" * 50_000),
        }
        for why, raw in answers.items():
            client = self.client(lambda connection, _, raw=raw: connection.sendall(raw))
            self.assertEqual(self.failure(lambda: client.fetch_messages(INBOX, self.key())).status, 0, why)

    def test_a_redirect_is_not_followed(self):
        elsewhere = Server(lambda connection, _: connection.sendall(http(200, b'{"messages":[]}')))
        self.addCleanup(elsewhere.close)
        for status in (301, 302, 307, 308):
            client = self.client(lambda connection, _, status=status: connection.sendall(http(status, b"", [f"Location: http://127.0.0.1:{elsewhere.port}/v1/inboxes/{INBOX}/messages"])))
            self.assertEqual(self.failure(lambda: client.fetch_messages(INBOX, self.key())).status, 0, status)
        self.assertEqual(elsewhere.requests, [], "nothing was sent to where the redirect pointed")

    def test_no_more_is_read_than_an_answer_can_hold(self):
        client = self.client(lambda connection, _: connection.sendall(http(200, b"x" * 100_000)))
        self.assertEqual(self.failure(lambda: client.get_drop("x" * 43)).status, 0)
        client = self.client(lambda connection, _: connection.sendall(http(201, b'{"msg_id":"' + b"a" * 5000 + b'"}')))
        self.assertEqual(self.failure(lambda: client.deliver(INBOX, bytes(1072))).status, 0)

    def test_retry_after_is_a_small_whole_number_or_nothing(self):
        cases = {"30": 30, "0": None, "-5": None, "1e9": None, "abc": None, "٣٠": None, "9999999999": None, " 7 ": 7, "": None, "Wed, 21 Oct 2026 07:28:00 GMT": None}
        for sent, expected in cases.items():
            client = self.client(lambda connection, _, sent=sent: connection.sendall(http(429, b"", [f"Retry-After: {sent}"]) if sent else http(429)))
            error = self.failure(lambda: client.fetch_messages(INBOX, self.key()))
            self.assertEqual((error.status, error.retry_after), (429, expected), repr(sent))

    def test_entries_a_relay_made_up_badly_are_dropped_one_by_one(self):
        good = crypto.b64u(bytes(1072))
        body = ('{"messages":[{"msg_id":"m1","cursor":"c1","envelope":"%s"},{"msg_id":"m2","envelope":"%s"},{"msg_id":"bad id","cursor":"c","envelope":"%s"},'
                '{"msg_id":"m4","cursor":"c4","envelope":"not base64!"},7,{"msg_id":5,"cursor":"c","envelope":"%s"}]}' % (good, good, good, good)).encode()
        client = self.client(lambda connection, _: connection.sendall(http(200, body)))
        self.assertEqual(client.fetch_messages(INBOX, self.key()), [("m1", bytes(1072))])

    def test_requests_are_signed_for_the_path_under_the_relay_prefix(self):
        server = Server(lambda connection, _: connection.sendall(http(200, b'{"messages":[]}')))
        self.addCleanup(server.close)
        url = "https://relay.pai.test/pai"
        pk, sk = crypto.new_signing_key()
        client = RelayClient(url, dev_map={url: f"http://127.0.0.1:{server.port}"}, now=lambda: 1_796_000_000_000)
        self.assertEqual(client.fetch_messages(INBOX, sk, limit=5), [])
        head = server.requests[0].decode()
        target = f"/pai/v1/inboxes/{INBOX}/messages?limit=5"
        self.assertTrue(head.startswith(f"GET {target} HTTP/1.1\r\n"))
        from pai_device.relay import relay_signing_bytes
        line = next(l for l in head.split("\r\n") if l.lower().startswith("authorization:"))
        ts, sig = line.split("ts=")[1].split(",sig=")
        self.assertEqual(ts, "1796000000")
        self.assertTrue(crypto.verify(crypto.from_b64u(sig), relay_signing_bytes("GET", target, 1796000000, None), pk))

    def test_environment_proxies_are_not_used(self):
        import os
        proxy = Server(lambda connection, _: connection.sendall(http(200, b'{"messages":[]}')))
        self.addCleanup(proxy.close)
        old = {k: os.environ.get(k) for k in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY")}
        for name in old:
            os.environ[name] = f"http://127.0.0.1:{proxy.port}"
        try:
            client = self.client(lambda connection, _: connection.sendall(http(200, b'{"messages":[]}')))
            self.assertEqual(client.fetch_messages(INBOX, self.key()), [])
        finally:
            for name, value in old.items():
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value
        self.assertEqual(proxy.requests, [])
        self.assertEqual(len(self.server.requests), 1)


if __name__ == "__main__":
    unittest.main()
