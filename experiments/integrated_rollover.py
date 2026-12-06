"""Actual config-entry/service/worker rollover test on disposable Mac HA Core.

No production config, network devices, or persistent HA installation is used.
Only the Linux procfs metrics boundary is substituted on macOS. The real
allocation engines, Core component loader, services and disk evidence execute.
"""
from __future__ import annotations

import asyncio
from dataclasses import asdict
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

import psutil

MIB = 1024 * 1024
SOURCE = Path(__file__).resolve().parents[1] / "custom_components" / "hass_profiler"
FIXTURES = Path(__file__).resolve().parent / "engine_fixtures" / "custom_components"
DOMAIN = "hass_profiler"


async def child(directory):
    from homeassistant import loader
    from homeassistant.bootstrap import async_load_base_functionality
    from homeassistant.config_entries import ConfigEntries, ConfigEntryState
    from homeassistant.core import HomeAssistant
    from homeassistant.data_entry_flow import FlowResultType
    from homeassistant.setup import async_setup_component

    config = directory / "config"
    components = config / "custom_components"
    shutil.copytree(FIXTURES, components, ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copytree(SOURCE, components / DOMAIN, ignore=shutil.ignore_patterns("__pycache__"))
    sys.path.insert(0, str(config))
    hass = HomeAssistant(str(config))
    loader.async_setup(hass)
    hass.config_entries = ConfigEntries(hass, {})
    assert await async_load_base_functionality(hass)
    for domain in ("probe_alpha", "probe_beta"):
        assert await async_setup_component(hass, domain, {})
    assert await async_setup_component(hass, "input_boolean", {"input_boolean": {"probe_switch": {"name": "Probe switch", "initial": False}}})
    await hass.async_start()
    from custom_components.hass_profiler import profiler
    from custom_components.hass_profiler.detector import Sample
    from custom_components.hass_profiler.runtime import Settings, Runtime, AUTO_SECONDS
    from custom_components.hass_profiler.telemetry import LinuxSampler
    assert Path(profiler.__file__).resolve().is_relative_to(components.resolve())
    assert AUTO_SECONDS == 60

    proc = psutil.Process()
    def headroom():
        # RSS and host available RAM are actual Mac measurements. Swap is a
        # Linux-only admission fixture; macOS uses dynamic swap allocation.
        return {"available_kib": psutil.virtual_memory().available // 1024,
                "swap_free_kib": 1400 * 1024, "rss_kib": proc.memory_info().rss // 1024,
                "process_swap_kib": 0, "anonymous_kib": None, "file_kib": None}

    def sample():
        value = headroom()
        return Sample(time.time(), value["rss_kib"]/1024, available=value["available_kib"]/1024,
                      swap=500, swap_free=1400, process_rss=value["rss_kib"]/1024, process_swap=0)

    async def service(domain, name, data=None):
        return await hass.services.async_call(domain, name, data or {}, blocking=True, return_response=True)

    async def status():
        return await service(DOMAIN, "status")

    async def wait_for_raw(predicate, timeout=10):
        deadline = time.monotonic()+timeout
        while time.monotonic()<deadline:
            value = await status()
            if predicate(value):
                return value["profile_last"]["raw_file"]
            await asyncio.sleep(.05)
        raise AssertionError("recording marker did not appear")

    def report_for(raw):
        for path in (directory/"diagnostics").glob("core-profile-*.json"):
            data=json.loads(path.read_text())
            if data.get("raw_file")==raw:
                return data
        raise AssertionError("recording report not persisted")

    def allocated(report, domain):
        return next((x["bytes"] for x in report["allocation"]["integrations"] if x["integration"]=="custom:"+domain),0)

    finished = asyncio.Event()
    delays = []
    async def pulse():
        while not finished.is_set():
            start=time.monotonic()
            await asyncio.sleep(.01)
            delays.append(max(0,time.monotonic()-start-.01))

    heartbeat=asyncio.create_task(pulse())
    entry=None
    try:
        with patch("custom_components.hass_profiler._create_runtime", side_effect=lambda _, settings, roots: Runtime(directory/"diagnostics",settings,roots)), \
             patch.object(profiler,"memory_headroom",side_effect=headroom), \
             patch.object(LinuxSampler,"read",side_effect=sample):
            settings=Settings(profile_seconds=5,rapid_mib=20,rapid_5min_mib=50,rising_high_mib=500,absolute_mib=500)
            flow=await hass.config_entries.flow.async_init(DOMAIN, context={"source":"user"})
            result=await hass.config_entries.flow.async_configure(flow["flow_id"],asdict(settings))
            assert result["type"]==FlowResultType.CREATE_ENTRY
            entry=result["result"]
            assert entry.state==ConfigEntryState.LOADED
            runtime=entry.runtime_data
            first=await wait_for_raw(lambda s: bool(s["profile_last"].get("raw_file")))
            assert (await service("probe_alpha","allocate",{"key":"first","mib":32}))["bytes"]==32*MIB
            assert (await service("probe_beta","allocate",{"key":"first","mib":20}))["bytes"]==20*MIB
            start=time.monotonic(); cpu=time.process_time(); calls=0; second=None
            while time.monotonic()-start<80:
                await hass.services.async_call("input_boolean","toggle",{"entity_id":"input_boolean.probe_switch"},blocking=True)
                hass.states.async_set(f"sensor.probe_{calls%200}",str(calls),{"sample":calls,"payload":"x"*64})
                calls+=1
                if calls%10==0:
                    state=await status()
                    raw=state["profile_last"].get("raw_file")
                    if raw and raw!=first:
                        second=raw
                        break
                await asyncio.sleep(.05)
            assert second is not None, "production-duration automatic rollover did not start"
            first_report=report_for(first)
            assert first_report["status"]=="complete" and first_report["stop_reason"]=="duration"
            assert first_report["census"] is None and first_report["automatic"]
            assert first_report["elapsed_seconds"]>=60
            assert allocated(first_report,"probe_alpha")>=32*MIB
            assert allocated(first_report,"probe_beta")>=20*MIB
            second_marker=json.loads((directory/"diagnostics"/"memray"/second).with_suffix(".json").read_text())
            assert second_marker["recording_started_at"]>=first_report["finished_at"]
            gap=second_marker["recording_started_at"]-first_report["finished_at"]
            auto_cpu=time.process_time()-cpu
            await service("probe_alpha","allocate",{"key":"second","mib":16})
            manual_task=asyncio.create_task(service(DOMAIN,"profile_memory",{"seconds":5,"include_census":False}))
            manual_raw=await wait_for_raw(lambda s: s["profile_last"].get("mode")=="manual" and bool(s["profile_last"].get("raw_file")))
            assert manual_raw not in {first,second}
            await service("probe_beta","allocate",{"key":"manual","mib":8})
            manual=await manual_task
            assert manual["status"]=="complete" and not manual["automatic"]
            assert allocated(manual,"probe_beta")>=8*MIB
            assert (await service(DOMAIN,"profile_memory",{"seconds":5}))["status"]=="cooldown"
            assert await hass.config_entries.async_unload(entry.entry_id)
            assert runtime.stopped.is_set() and not runtime.monitor.is_alive()
            assert not hass.services.has_service(DOMAIN,"profile_memory")
            return {"status":"complete","first_duration_seconds":first_report["elapsed_seconds"],
                    "first_retained_alpha_bytes":allocated(first_report,"probe_alpha"),
                    "first_retained_beta_bytes":allocated(first_report,"probe_beta"),
                    "first_incident":first_report["incident"],"rollover_gap_seconds":gap,
                    "service_calls":calls,"state_updates":calls,"auto_cpu_seconds":auto_cpu,
                    "first_file_bytes":first_report["raw_bytes"],"manual_retained_beta_bytes":allocated(manual,"probe_beta"),
                    "max_heartbeat_ms":1000*max(delays,default=0),"manual_preemption_and_unload":True}
    finally:
        finished.set()
        await heartbeat
        if entry is not None and entry.state==ConfigEntryState.LOADED:
            await hass.config_entries.async_unload(entry.entry_id)
        await hass.async_stop(force=True)


def supervise():
    with tempfile.TemporaryDirectory(prefix="hass-profiler-integrated-") as tmp:
        directory=Path(tmp)
        out=directory/"output.log"
        started=time.monotonic(); peak=0
        with out.open("w") as log:
            proc=subprocess.Popen([sys.executable,__file__,"--child",str(directory)],stdout=log,stderr=log)
            try:
                watched=psutil.Process(proc.pid)
                while proc.poll() is None:
                    try:
                        peak=max(peak,watched.memory_info().rss)
                    except psutil.NoSuchProcess:
                        break
                    raw=sum(p.stat().st_size for p in (directory/"diagnostics"/"memray").glob("capture-*.bin"))
                    if peak>800*MIB or raw>320*MIB or time.monotonic()-started>110:
                        proc.kill(); proc.wait(timeout=5)
                        raise RuntimeError("disposable process exceeded test budget")
                    time.sleep(.1)
                code=proc.wait(timeout=5)
            finally:
                if proc.poll() is None:
                    proc.kill(); proc.wait(timeout=5)
        if code:
            raise RuntimeError(out.read_text()[-6000:])
        result=json.loads((directory/"result.json").read_text())
        result["peak_rss_bytes"]=peak
        result["wall_seconds"]=time.monotonic()-started
        print(json.dumps(result,sort_keys=True))


if __name__=="__main__":
    if len(sys.argv)==3 and sys.argv[1]=="--child":
        directory=Path(sys.argv[2])
        (directory/"result.json").write_text(json.dumps(asyncio.run(child(directory))))
    else:
        supervise()
