"""PAI memory inside an asyncio service: the pattern for a maker's gateway.

The SDK is synchronous and holds one user's state. A gateway is asynchronous
and serves many conversations at once. This module is the glue:

- one `PaiDevice` per user, made on first use and kept;
- every call that can touch the network or the disk runs in a thread, so the
  event loop (and with it live audio) never waits for it;
- reads for the prompt come from the cache and never wait;
- one background task syncs every user at least once a day, as the protocol asks;
- events are acted on through one callback, and only then confirmed.

Copy it into a service and adapt the three marked places. It has no
dependencies beyond `pai_device`.
"""
from __future__ import annotations

import asyncio
import logging
import time
from typing import Any, Awaitable, Callable

from pai_device import DeviceError, PaiDevice, RelayError
from pai_device.sqlite_storage import SqliteStorage

log = logging.getLogger("pai")

#: What the product asks for when it pairs. ADAPT: ask only for what the product uses.
REQUEST = [
    {"category": "profile.*", "actions": ["read"]},
    {"category": "preference.*", "actions": ["read", "propose"]},
    {"category": "schedule.*", "actions": ["read", "propose"]},
    {"category": "goal.*", "actions": ["read", "propose"]},
]

#: ADAPT: what the owner sees before approving.
PROFILE = {"kind": "cloud", "device_category": "ai_desk_device", "maker": "Example Maker", "model": "Desk One", "name": "Desk One"}

Purge = Callable[[str, Any], Awaitable[None]]


class ServiceMemory:
    """PAI memory for every user of one service process."""

    def __init__(self, db_path: str, *, on_purge: Purge, dev_map: dict[str, str] | None = None, default_relay: str | None = None, sync_every: float = 6 * 3600) -> None:
        self._db_path = db_path
        self._on_purge = on_purge  # ADAPT: delete these memories from every copy the service keeps
        self._dev_map = dev_map
        self._default_relay = default_relay
        self._sync_every = sync_every
        self._devices: dict[str, PaiDevice] = {}
        self._task: asyncio.Task[None] | None = None

    def _device(self, user_id: str) -> PaiDevice:
        device = self._devices.get(user_id)
        if device is None:
            device = PaiDevice(SqliteStorage(self._db_path, user_id), dev_map=self._dev_map, default_relay=self._default_relay, **PROFILE)
            self._devices[user_id] = device
        return device

    # ---- for the settings screen ------------------------------------------------------

    async def pair(self, user_id: str, *, invitation: str | None = None, code: str | None = None) -> None:
        """Answers what the user scanned or typed. Raises DeviceError with a message to show them."""
        await asyncio.to_thread(self._device(user_id).pair, REQUEST, invitation=invitation, code=code)

    def status(self, user_id: str) -> str:
        return self._device(user_id).status

    async def unpair(self, user_id: str) -> None:
        result = await asyncio.to_thread(self._device(user_id).unpair)
        await self._act(user_id, result)

    # ---- for a conversation --------------------------------------------------------------

    def context(self, user_id: str, limit: int = 20) -> str:
        """Text for the model prompt, from the cache. Never waits. Empty when the user has no PAI or the cache is not current."""
        device = self._device(user_id)
        if device.status != "paired" or not device.cache_current:
            return ""
        return device.context(limit=limit)

    async def refresh(self, user_id: str, timeout: float = 2.0) -> None:
        """Syncs before a conversation, without holding it up for longer than `timeout`."""
        try:
            await asyncio.wait_for(asyncio.shield(self.sync(user_id)), timeout)
        except asyncio.TimeoutError:
            pass  # the sync goes on in the background; this conversation uses what the cache has

    async def propose(self, user_id: str, category: str, content: str, **fields: Any) -> str | None:
        """Proposes one memory. Returns the message id, or None when the user has no PAI."""
        device = self._device(user_id)
        if device.status != "paired":
            return None
        try:
            return await asyncio.to_thread(device.propose, [{"category": category, "content": content, **fields}])
        except DeviceError as err:
            log.warning("pai: proposal refused before sending: %s", err)
            return None

    # ---- keeping current -----------------------------------------------------------------

    async def sync(self, user_id: str) -> None:
        device = self._device(user_id)
        if device.status == "unpaired":
            return
        try:
            result = await asyncio.to_thread(device.sync)
        except (DeviceError, RelayError) as err:
            log.warning("pai: sync failed for one user: %s", err)
            return
        await self._act(user_id, result)

    async def _act(self, user_id: str, result: dict[str, Any]) -> None:
        for event in result["events"]:
            if event["type"] == "purge":
                await self._on_purge(user_id, event["ids"])  # "all", or a list of memory ids
            elif event["type"] == "cache_stale":
                log.info("pai: nothing heard from one user's node for 7 days; their memories are not used until it is heard from")
        # Only now: this is what tells the node that deletions were done here.
        await asyncio.to_thread(self._device(user_id).handled, result["token"])

    def start(self, user_ids: Callable[[], list[str]]) -> None:
        """Starts the task that syncs every paired user, well inside the 24 hours the protocol allows."""

        async def loop() -> None:
            while True:
                started = time.monotonic()
                for user_id in user_ids():
                    await self.sync(user_id)
                await asyncio.sleep(max(self._sync_every - (time.monotonic() - started), 60))

        self._task = asyncio.create_task(loop())

    async def stop(self) -> None:
        if self._task:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
