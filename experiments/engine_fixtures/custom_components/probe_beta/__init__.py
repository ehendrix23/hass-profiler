"""A disposable HA integration with known OS-backed native allocations."""
import mmap
from homeassistant.core import SupportsResponse

DOMAIN = "probe_beta"
MIB = 1024 * 1024


async def async_setup(hass, config):
    hass.data[DOMAIN] = {}

    async def allocate(call):
        size = int(call.data["mib"]) * MIB
        assert 0 < size <= 64 * MIB
        region = mmap.mmap(-1, size)
        for offset in range(0, size, mmap.PAGESIZE):
            region[offset] = 1
        hass.data[DOMAIN][call.data["key"]] = region
        return {"bytes": size}

    async def release(call):
        region = hass.data[DOMAIN].pop(call.data["key"])
        size = len(region)
        region.close()
        return {"bytes": size}

    hass.services.async_register(DOMAIN, "allocate", allocate, supports_response=SupportsResponse.ONLY)
    hass.services.async_register(DOMAIN, "release", release, supports_response=SupportsResponse.ONLY)
    return True
