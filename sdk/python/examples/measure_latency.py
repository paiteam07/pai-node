"""How long memory takes through the relay, measured on this machine.

Starts the reference relay and a reference node as separate processes (the
built node one level up: `npm run build` in the repository root), pairs one
cloud end point by QR text, and times what a maker's service would do:

    python examples/measure_latency.py [--rounds 30] [--relay-delay-ms 0]

`--relay-delay-ms` adds that much delay to every relay request, to stand in
for a relay on the internet. What is measured:

- `context()`: reading the prompt text from the cache. No network.
- an idle `sync()`: one fetch that finds nothing.
- propose → result: from the call until the node's answer is back. The node
  fetches when the relay's `listen` stream tells it something arrived.
- owner change → device: from a memory added on the node until the device has it.

Nothing here touches a real node: everything runs in a temporary folder.
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from pai_device import MemoryStorage, PaiDevice, parse_dev_map
from pai_device.relay import RelayClient

REPO = Path(__file__).resolve().parents[3]
CLI = REPO / "dist" / "cli.js"
RELAY = REPO / "dist" / "relay" / "cli.js"
RELAY_URL = "https://relay.pai.test"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def summary(name: str, samples: list[float]) -> str:
    ms = sorted(s * 1000 for s in samples)
    p95 = ms[min(len(ms) - 1, int(len(ms) * 0.95))]
    return f"{name:<28} median {statistics.median(ms):8.1f} ms   p95 {p95:8.1f} ms   max {ms[-1]:8.1f} ms   ({len(ms)} runs)"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--rounds", type=int, default=30)
    parser.add_argument("--relay-delay-ms", type=float, default=0.0)
    args = parser.parse_args()
    node = shutil.which("node")
    if not node or not CLI.exists() or not RELAY.exists():
        print("Needs Node.js and the built node: run `npm run build` in the repository root.", file=sys.stderr)
        return 2

    work = tempfile.mkdtemp(prefix="pai-latency-")
    home = os.path.join(work, "home")
    port = free_port()
    dev_map_text = f"{RELAY_URL}=http://127.0.0.1:{port}"
    env = {**os.environ, "PAI_RELAY_DEV_MAP": dev_map_text}
    env.pop("PAI_NODE_HOME", None)
    procs: list[subprocess.Popen] = []

    def cli(*a: str) -> str:
        done = subprocess.run([node, str(CLI), "--home", home, *a], env=env, capture_output=True, text=True, timeout=120)
        if done.returncode != 0:
            raise RuntimeError(f"pai-node {' '.join(a)} failed: {done.stderr}")
        return done.stdout

    try:
        procs.append(subprocess.Popen([node, str(RELAY), "--data", os.path.join(work, "relay.db"), "--port", str(port)], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        for _ in range(150):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
                break
            except OSError:
                time.sleep(0.1)
        cli("init", "--key-store", "file", "--relay", RELAY_URL)
        node_log = open(os.path.join(work, "node.log"), "w")
        procs.append(subprocess.Popen([node, str(CLI), "--home", home, "run"], env=env, stdout=node_log, stderr=node_log))

        delay = args.relay_delay_ms / 1000

        class DelayedRelay(RelayClient):
            """The real client, with a pause before each request to stand in for distance."""

            def _request(self, *a, **k):  # type: ignore[no-untyped-def]
                if delay:
                    time.sleep(delay)
                return super()._request(*a, **k)

        dev_map = parse_dev_map(dev_map_text)
        device = PaiDevice(MemoryStorage(), kind="cloud", device_category="ai_desk_device", maker="Example Maker", model="Latency", name="Latency probe",
                           dev_map=dev_map, relay_factory=lambda url: DelayedRelay(url, dev_map=dev_map))

        def sync_until(wanted, seconds: float = 30.0):
            """Syncs, confirming events, until `wanted(events)` is true. Returns the events seen."""
            seen: list[dict] = []
            deadline = time.monotonic() + seconds
            polls = 0
            while time.monotonic() < deadline:
                result = device.sync()
                if result["problem"]:
                    raise RuntimeError(f"the relay answered {result['problem']}")
                seen.extend(result["events"])
                device.handled(result["token"])
                if wanted(seen):
                    return seen
                # Quick at first, for a fine reading; then slower. The relay allows one address 600 requests a
                # minute, and on this machine the node and this probe share the address.
                polls += 1
                time.sleep(0.02 if polls <= 25 else 0.25)
            raise RuntimeError("timed out waiting for the node")

        # Twenty memories are there before pairing, so they arrive in the first snapshot and cost one
        # acknowledgement: the node takes at most 60 messages a minute from one device.
        for i in range(20):
            cli("memory", "add", "--category", "preference.food", "--content", f"Likes dish number {i}.")
        started = time.perf_counter()
        invited = cli("device", "invite", "--no-wait")
        invitation = re.search(r"pai-pair:[A-Za-z0-9_-]+", invited).group(0)
        invite_id = re.search(r"Invitation (inv_[0-9A-Z]{26})", invited).group(1)
        device.pair([{"category": "preference.*", "actions": ["read", "propose"]}, {"category": "goal.*", "actions": ["read", "propose"]}], invitation=invitation)
        for _ in range(300):
            if invite_id in cli("device", "requests"):
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("the node never saw the pairing request")
        cli("device", "approve", invite_id, "--yes")
        sync_until(lambda ev: any(e["type"] == "paired" for e in ev) and sum(len(e["memories"]) for e in ev if e["type"] == "upsert") >= 20)
        print(f"paired in {time.perf_counter() - started:.1f} s (includes three command-line calls to the node)")


        context, idle, answer, downlink = [], [], [], []
        for _ in range(max(args.rounds * 20, 200)):
            t = time.perf_counter()
            device.context(limit=20)
            context.append(time.perf_counter() - t)
        for _ in range(args.rounds):
            t = time.perf_counter()
            device.sync()
            idle.append(time.perf_counter() - t)
        for i in range(args.rounds):
            # Spaced out, so that this probe and the node together stay well under the relay's limit of 600
            # requests a minute from one address, and under the node's limit of 60 messages a minute from one device.
            time.sleep(5)
            t = time.perf_counter()
            ref = device.propose([{"category": "goal.reading", "content": f"Wants to read book number {i}."}])
            try:
                sync_until(lambda ev: any(e["type"] == "result" and e["ref"] == ref for e in ev))
            except RuntimeError:
                with open(os.path.join(work, "node.log")) as handle:
                    print("the node's own output:\n" + handle.read()[-3000:], file=sys.stderr)
                print("queued here:", [(q["type"], q["seq"], q["delivered"]) for q in device._storage.load()["queue"]], file=sys.stderr)
                raise RuntimeError(f"no answer to proposal {i + 1} of {args.rounds}") from None
            answer.append(time.perf_counter() - t)
        for i in range(min(args.rounds, 10)):
            time.sleep(5)
            cli("memory", "add", "--category", "preference.music", "--content", f"Likes band number {i}.")
            t = time.perf_counter()
            sync_until(lambda ev, i=i: any(e["type"] == "upsert" and any(f"band number {i}." in m["content"] for m in e["memories"]) for e in ev))
            downlink.append(time.perf_counter() - t)

        print(f"relay on this machine, {args.relay_delay_ms:g} ms added to each relay request")
        print(summary("context() from the cache", context))
        print(summary("sync() with nothing new", idle))
        print(summary("propose -> result", answer))
        print(summary("owner change -> device", downlink))
        print("The last line starts after the node's command returned, so it is the time for the change to cross the relay.")
        return 0
    finally:
        for proc in procs:
            proc.terminate()
        for proc in procs:
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
