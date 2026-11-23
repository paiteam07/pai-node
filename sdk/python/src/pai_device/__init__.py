"""PAI device SDK: the Device profile of PAI Protocol 0.1 for Python.

    from pai_device import PaiDevice, FileStorage

    device = PaiDevice(FileStorage("user-123.json"), kind="cloud", device_category="ai_desk_device",
                       maker="Example Maker", model="Desk One", name="Desk One")
    device.pair([{"category": "preference.*", "actions": ["read"]}], invitation="pai-pair:...")
    result = device.sync()          # act on result["events"], then:
    device.handled(result["token"])
    prompt_block = device.context()
"""
from .device import DeviceError, DeviceStorage, MemoryStorage, PaiDevice, StaleStateError
from .relay import RelayError, is_public_relay_host, parse_dev_map
from .schema import NOTICE, PROTOCOL_COMMIT
from .storage import FileStorage
from .sqlite_storage import SqliteStorage

__version__ = "0.1.0"
__all__ = [
    "DeviceError", "DeviceStorage", "FileStorage", "MemoryStorage", "NOTICE", "PROTOCOL_COMMIT", "PaiDevice", "RelayError", "SqliteStorage", "StaleStateError",
    "is_public_relay_host", "parse_dev_map",
]
