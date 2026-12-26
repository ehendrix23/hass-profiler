"""HASS Profiler: standalone in-Core diagnostics."""
from __future__ import annotations

import asyncio
import os
import logging
from pathlib import Path
from typing import TYPE_CHECKING

from .runtime import Runtime, Settings
from .roots import request_roots

if TYPE_CHECKING:
    from homeassistant.config_entries import ConfigEntry
    from homeassistant.core import HomeAssistant

DOMAIN = "hass_profiler"
_LOGGER = logging.getLogger(__name__)


def _create_runtime(config_path: str, settings: Settings, root_provider=None, oom_context=None) -> Runtime:
    share = Path("/share")
    directory = share / "Logs" / DOMAIN.replace("_", "-") if share.is_dir() else Path(config_path) / "hass-profiler-diagnostics"
    if oom_context is None:
        return Runtime(directory, settings, root_provider)
    from .oom_startup import OomRecovery
    from .fault_collector import FaultStore
    identity, retrieve = oom_context
    from .stock_attribution import publish
    publish(directory, identity)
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
    runtime.websocket_observer = None
    runtime.websocket_observer_error = None

    async def stop_websocket():
        observer = runtime.websocket_observer
        if observer is not None:
            runtime.websocket_observer = None
            observer.uninstall()
            await hass.async_add_executor_job(observer.sink.close)


    async def profile_memory(call):
        future = await hass.async_add_executor_job(
            runtime.request_manual, call.data["seconds"], call.data["include_census"]
        )
        return await asyncio.shield(asyncio.wrap_future(future))

    async def status(call):
        from .stock_attribution import status_for
        current = await hass.async_add_executor_job(runtime.status)
        current["stock_attribution"] = await hass.async_add_executor_job(status_for, runtime.directory)
        observer = runtime.websocket_observer
        current["websocket_metadata"] = {"enabled": observer is not None, "error": runtime.websocket_observer_error,
                                        "observed_connections":len(observer.connections) if observer else 0,
                                        "dropped_records":observer.sink.dropped if observer else 0,
                                        "write_failures":observer.sink.failed if observer else 0}
        return current

    async def shutdown(event):
        await stop_websocket()
        from .stock_attribution import withdraw
        if runtime.oom_recovery is not None:
            await hass.async_add_executor_job(withdraw, runtime.directory, runtime.oom_recovery.identity)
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
        entry.async_on_unload(hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STOP, shutdown))
        await hass.async_add_executor_job(runtime.start)
        if settings.websocket_metadata:
            from .websocket_observer import Observer
            observer = None
            try:
                observer = Observer(runtime.directory / "websocket-metadata.ndjson")
                observer.install()
            except Exception as err:
                if observer is not None:
                    observer.uninstall()
                    await hass.async_add_executor_job(observer.sink.close)
                runtime.websocket_observer_error = type(err).__name__
                _LOGGER.warning("WebSocket metadata unavailable; ordinary profiler remains active")
            else:
                runtime.websocket_observer = observer
    except BaseException:
        await stop_websocket()
        await hass.async_add_executor_job(runtime.stop)
        hass.services.async_remove(DOMAIN, "profile_memory")
        hass.services.async_remove(DOMAIN, "status")
        hass.data.pop(DOMAIN, None)
        raise


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Stop monitoring and any owned capture before removing the services."""
    runtime = entry.runtime_data
    observer = runtime.websocket_observer
    if observer is not None:
        runtime.websocket_observer = None
        observer.uninstall()
        await hass.async_add_executor_job(observer.sink.close)
    from .stock_attribution import withdraw
    if runtime.oom_recovery is not None:
        await hass.async_add_executor_job(withdraw, runtime.directory, runtime.oom_recovery.identity)
    await hass.async_add_executor_job(runtime.stop)
    hass.services.async_remove(DOMAIN, "profile_memory")
    hass.services.async_remove(DOMAIN, "status")
    hass.data.pop(DOMAIN, None)
