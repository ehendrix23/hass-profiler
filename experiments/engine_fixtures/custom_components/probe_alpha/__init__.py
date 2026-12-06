"""A disposable HA integration with known, touched Python allocations."""
from homeassistant.core import SupportsResponse

DOMAIN = "probe_alpha"
MIB = 1024 * 1024


async def async_setup(hass, config):
    hass.data[DOMAIN] = {}

    async def allocate(call):
        size = int(call.data["mib"]) * MIB
        assert 0 < size <= 64 * MIB
        payload = bytearray(size)
        for offset in range(0, size, 4096):
            payload[offset] = 1
        hass.data[DOMAIN][call.data["key"]] = payload
        return {"bytes": size}

    async def release(call):
        payload = hass.data[DOMAIN].pop(call.data["key"])
        return {"bytes": len(payload)}

    async def small_objects(call):
        count = int(call.data["count"])
        assert 0 < count <= 50000
        hass.data[DOMAIN]["small"] = [f"probe-{i:08d}-" + "x" * 64 for i in range(count)]
        return {"count": count}

    async def structured_objects(call):
        count = int(call.data["count"])
        assert 0 < count <= 400000
        hass.data[DOMAIN]["structured"] = [
            {"value": [i, f"probe-{i:08d}"], "text": f"payload-{i:08d}"}
            for i in range(count)
        ]
        return {"count": count}

    hass.services.async_register(DOMAIN, "allocate", allocate, supports_response=SupportsResponse.ONLY)
    hass.services.async_register(DOMAIN, "release", release, supports_response=SupportsResponse.ONLY)
    hass.services.async_register(DOMAIN, "small_objects", small_objects, supports_response=SupportsResponse.ONLY)
    hass.services.async_register(DOMAIN, "structured_objects", structured_objects, supports_response=SupportsResponse.ONLY)
    return True
