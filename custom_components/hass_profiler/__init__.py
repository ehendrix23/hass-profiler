"""HASS Profiler: standalone in-Core diagnostics."""
from __future__ import annotations

import asyncio
import os
from pathlib import Path
from typing import TYPE_CHECKING

from .runtime import Runtime, Settings
from .roots import request_roots

if TYPE_CHECKING:
    from homeassistant.config_entries import ConfigEntry
    from homeassistant.core import HomeAssistant

DOMAIN = "hass_profiler"


def _create_runtime(config_path: str, settings: Settings, root_provider=None, oom_context=None) -> Runtime:
    share = Path("/share")
    directory = share / "Logs" / DOMAIN.replace("_", "-") if share.is_dir() else Path(config_path) / "hass-profiler-diagnostics"
    if oom_context is None:
        return Runtime(directory, settings, root_provider)
    from .oom_startup import OomRecovery
    from .fault_collector import FaultStore
    identity, retrieve = oom_context
    return Runtime(directory, settings, root_provider, oom_recovery=OomRecovery(
        directory,identity,retrieve,fault_store=FaultStore(directory)))


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Set up a single native instance with administrator-only actions."""
    import voluptuous as vol

    from homeassistant.const import EVENT_HOMEASSISTANT_STOP
    from homeassistant.core import SupportsResponse
    from homeassistant.exceptions import ConfigEntryNotReady, HomeAssistantError
    from homeassistant.helpers.service import async_register_admin_service

    if DOMAIN in hass.data:
        raise HomeAssistantError("Only one HASS Profiler instance can run")
    settings = Settings(**{**entry.data, **entry.options})
    try:
        if os.environ.get("SUPERVISOR_SOCKET") or os.environ.get("SUPERVISOR_TOKEN"):
            from homeassistant.components.hassio import get_supervisor_client
            from .oom_startup import collect_identity, make_retriever
            identity = await collect_identity(hass)
            retrieve = make_retriever(get_supervisor_client(hass), hass.loop)
            runtime = await hass.async_add_executor_job(_create_runtime, hass.config.config_dir, settings,
                                                        lambda: request_roots(hass), (identity, retrieve))
        else:
            runtime = await hass.async_add_executor_job(_create_runtime, hass.config.config_dir, settings,
                                                        lambda: request_roots(hass))
    except (OSError, ValueError, RuntimeError) as err:
        raise ConfigEntryNotReady("Native diagnostic storage unavailable") from err
    hass.data[DOMAIN] = runtime
    entry.runtime_data = runtime
    from .operation_observer import OperationObserver
    observer = OperationObserver(hass, runtime.directory)
    hass.data["hass_profiler_operation_observer"] = observer

    async def profile_memory(call):
        future = await hass.async_add_executor_job(
            runtime.request_manual, call.data["seconds"], call.data["include_census"]
        )
        return await asyncio.shield(asyncio.wrap_future(future))

    async def status(call):
        current = await hass.async_add_executor_job(runtime.status)
        current["operation_observer"] = await hass.async_add_executor_job(observer.snapshot)
        return current

    async def operation_control(call):
        return await observer.set_enabled(call.data["enabled"])

    async def resume(event):
        if await hass.async_add_executor_job(observer.marker.is_file):
            await observer.set_enabled(True, save=False)

    async def shutdown(event):
        await observer.set_enabled(False, save=False)
        await hass.async_add_executor_job(runtime.stop, True)

    try:
        async_register_admin_service(
            hass, DOMAIN, "profile_memory", profile_memory,
            schema=vol.Schema({
                vol.Optional("seconds", default=settings.profile_seconds): vol.All(int, vol.Range(min=5, max=60)),
                vol.Optional("include_census", default=False): bool,
            }),
            supports_response=SupportsResponse.ONLY,
        )
        async_register_admin_service(
            hass, DOMAIN, "status", status, supports_response=SupportsResponse.ONLY,
        )
        from homeassistant.const import EVENT_HOMEASSISTANT_STARTED
        async_register_admin_service(
            hass, DOMAIN, "set_operation_observer", operation_control,
            schema=vol.Schema({vol.Required("enabled"): bool}), supports_response=SupportsResponse.ONLY,
        )
        if hass.is_running:
            await resume(None)
        else:
            entry.async_on_unload(hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STARTED, resume))
        entry.async_on_unload(hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STOP, shutdown))
        await hass.async_add_executor_job(runtime.start)
    except BaseException:
        await hass.async_add_executor_job(runtime.stop)
        hass.services.async_remove(DOMAIN, "profile_memory")
        hass.services.async_remove(DOMAIN, "status")
        await observer.set_enabled(False,save=False)
        hass.services.async_remove(DOMAIN, "set_operation_observer")
        hass.data.pop("hass_profiler_operation_observer",None)
        hass.data.pop(DOMAIN, None)
        raise


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Stop monitoring and any owned capture before removing the services."""
    runtime = entry.runtime_data
    observer = hass.data.pop("hass_profiler_operation_observer")
    await observer.set_enabled(False,save=False)
    hass.services.async_remove(DOMAIN,"set_operation_observer")
    await hass.async_add_executor_job(runtime.stop)
    hass.services.async_remove(DOMAIN, "profile_memory")
    hass.services.async_remove(DOMAIN, "status")
    hass.data.pop(DOMAIN, None)
