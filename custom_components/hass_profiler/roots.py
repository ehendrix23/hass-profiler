"""Collect bounded, existing integration roots on the HA event loop."""
from __future__ import annotations

import asyncio
from concurrent.futures import Future
import sys
import time
from types import CoroutineType, GeneratorType

from .profiler import class_owner, integration_owner

ROOT_LIMIT = 4096
TASK_LIMIT = 2048
ROOT_SECONDS = 0.10
AWAIT_DEPTH = 16


def collect_roots(hass):
    """Return live roots, not a heap enumeration or a copy of their contents.

    Configuration/data keys provide explicit domain attribution. Integration
    method receivers in pending tasks also expose objects such as WebSocket
    connections whose queues are not stored in hass.data. No locals or object
    values are serialized. The caller must execute this on HA's event loop.
    """
    deadline = time.monotonic() + ROOT_SECONDS
    roots = {}
    seen = set()
    complete = True

    def add(owner, value):
        nonlocal complete
        if value is None:
            return True
        key = (owner, id(value))
        if key in seen:
            return True
        if len(seen) >= ROOT_LIMIT or time.monotonic() >= deadline:
            complete = False
            return False
        seen.add(key)
        roots.setdefault(owner, []).append(value)
        return True

    def domain_owner(domain):
        return "custom:" + domain if "custom_components." + domain in sys.modules else domain

    entries = hass.config_entries.async_entries() if hass.config_entries is not None else []
    domains = {name.split(".", 1)[0] for name in hass.config.components}
    domains.update(entry.domain for entry in entries)
    for entry in entries:
        if not add(domain_owner(entry.domain), getattr(entry, "runtime_data", None)):
            return roots, False
    for key, value in hass.data.items():
        if time.monotonic() >= deadline:
            return roots, False
        if isinstance(key, str):
            domain = str.split(key, ".", 1)[0]
            if domain in domains and not add(domain_owner(domain), value):
                return roots, False

    # asyncio.all_tasks returns task references only, not their contents.
    # Limit coroutine inspection and avoid traversing the HA event loop itself.
    if time.monotonic() >= deadline:
        return roots, False
    tasks = asyncio.all_tasks(hass.loop)
    for index, task in enumerate(tasks):
        if index >= TASK_LIMIT or time.monotonic() >= deadline:
            complete = False
            break
        coro = task.get_coro()
        for _ in range(AWAIT_DEPTH):
            if time.monotonic() >= deadline:
                return roots, False
            if type(coro) is CoroutineType:
                code, frame, awaited = coro.cr_code, coro.cr_frame, coro.cr_await
            elif type(coro) is GeneratorType:
                code, frame, awaited = coro.gi_code, coro.gi_frame, coro.gi_yieldfrom
            else:
                break
            owner = integration_owner(code.co_filename)
            if owner is not None and frame is not None:
                receiver = frame.f_locals.get("self")
                if receiver is not None and class_owner(type.__getattribute__(type(receiver), "__module__")) == owner:
                    if not add(owner, receiver):
                        return roots, False
            coro = awaited
        else:
            complete = False
    # HA's EntityPlatform registry is indexed by integration/platform name.
    # The entities may have a coordinator or cache not present in hass.data or
    # config-entry runtime_data. Take only entity references, not platform/HA
    # registry internals, and give data, entry and coroutine roots priority.
    for domain, platforms in hass.data.get("entity_platform", {}).items():
        if not isinstance(domain, str):
            continue
        for platform in platforms:
            for entity in platform.entities.values():
                if not add(domain_owner(domain), entity):
                    return roots, False
    return roots, complete


def request_roots(hass):
    """Ask the loop for a bounded root snapshot without blocking the loop."""
    future = Future()

    def collect():
        if not future.set_running_or_notify_cancel():
            return
        try:
            future.set_result(collect_roots(hass))
        except Exception as exc:
            future.set_exception(exc)

    try:
        hass.loop.call_soon_threadsafe(collect)
        return future.result(timeout=1.0)
    except Exception:
        future.cancel()
        return None
