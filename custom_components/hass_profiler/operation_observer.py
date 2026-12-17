"""Optional History REST observer candidate for Core 2026.12.2 only."""
import asyncio
from contextvars import ContextVar
import itertools
import os
from pathlib import Path
import resource
import threading
import time

from .history_client import HistoryClient

class OperationObserver:
    def __init__(self, hass, diagnostics):
        self.hass=hass
        self.marker=Path(diagnostics)/"history-observer-enabled"
        self.directory=Path(diagnostics)
        self.client=None
        self.producer=None
        self.removals=[]
        self.armed=False
        self.sequence=itertools.count(1)
        self.operation=ContextVar("hass_profiler_history_operation",default=None)
        self.worker=threading.local()
        self.gate=asyncio.Lock()

    async def set_enabled(self, enabled, *, save=True):
        async with self.gate:
            if enabled and not self.client:
                try:
                    await self.hass.async_add_executor_job(self._launch)
                    self._install()
                    if save:
                        await self.hass.async_add_executor_job(self.marker.touch, 0o600)
                    self.armed=True
                except (OSError,ValueError,RuntimeError,AttributeError,ImportError):
                    await self._stop()
                    return {"enabled":False,"status":"unavailable"}
            if not enabled:
                await self._stop()
                if save:
                    await self.hass.async_add_executor_job(lambda:self.marker.unlink(missing_ok=True))
            return await self.hass.async_add_executor_job(self.snapshot)

    def _launch(self):
        from homeassistant.const import __version__
        if __version__!="2026.12.2":
            raise RuntimeError("unsupported Core version")
        self.client=HistoryClient(self.directory)
        self.producer=self.client.start()

    async def _stop(self):
        self.armed=False
        producer,self.producer=self.producer,None
        client,self.client=self.client,None
        for owner,name,current,previous in reversed(self.removals):
            if vars(owner).get(name) is current:
                if previous is None: delattr(owner,name)
                else:setattr(owner,name,previous)
        self.removals.clear()
        def close():
            if producer:
                producer.close()
            if client:
                client.release()
        await self.hass.async_add_executor_job(close)

    def snapshot(self):
        import json
        client=self.client
        result={}
        if client:
            try:
                with (client.root/"summary.json").open("rb") as f:
                    result=json.loads(f.read(4096))
            except (OSError,ValueError):
                pass
        return {**result,"enabled":self.armed,"available":bool(self.armed and client and client.available()),
                "session":client.session if client else None,"observer_pid":client.observer_pid if client else None}

    def _emit(self, kind, op, phase=None):
        # If disabled/re-enabled with work in flight, an older producer is
        # not retargeted to the new session. New reader checks gaps.
        label,producer=op
        if self.producer is not producer:return
        producer.emit([os.getpid(),time.monotonic_ns(),kind,label,threading.get_native_id(),
                       phase,resource.getrusage(resource.RUSAGE_THREAD).ru_minflt])

    def _replace(self,owner,name,value):
        self.removals.append((owner,name,value,vars(owner).get(name)))
        setattr(owner,name,value)

    def _install(self):
        from homeassistant.components.history import HistoryPeriodView
        from homeassistant.components.recorder import history
        from homeassistant.components.recorder.core import Recorder
        routes=[r for r in self.hass.http.app.router.routes() if r.method=="GET"
                and r.resource.canonical.startswith("/api/history/period")]
        if not routes:raise RuntimeError("History REST routes unavailable")
        submit=Recorder.async_add_executor_job
        collect=history._entity_states_to_dict
        render=HistoryPeriodView.json

        def run(op,target,args):
            self.worker.op=op
            try:
                self._emit("begin",op,"entry")
                return target(*args)
            finally:
                try:self._emit("finish",op)
                finally:del self.worker.op

        def submit_job(recorder,target,*args):
            op=self.operation.get()
            if op is not None and getattr(target,"__name__",None)=="_sorted_significant_states_json":
                return submit(recorder,run,op,target,args)
            return submit(recorder,target,*args)

        def materialize(*args,**kwargs):
            if (op:=getattr(self.worker,"op",None)) is not None:
                self._emit("phase",op,"rows_and_states")
            return collect(*args,**kwargs)

        def serialize(*args,**kwargs):
            if (op:=getattr(self.worker,"op",None)) is not None:
                self._emit("phase",op,"json")
            return render(*args,**kwargs)

        def wrap(prior):
            async def handler(request):
                producer=self.producer
                if producer is None:return await prior(request)
                op=(f"history:rest:{next(self.sequence)}",producer)
                token=self.operation.set(op)
                try:
                    self._emit("request",op)
                    return await prior(request)
                except asyncio.CancelledError:
                    self._emit("cancelled",op)
                    raise
                finally:self.operation.reset(token)
            return handler
        self._replace(Recorder,"async_add_executor_job",submit_job)
        self._replace(history,"_entity_states_to_dict",materialize)
        self._replace(HistoryPeriodView,"json",staticmethod(serialize))
        for route in routes:self._replace(route,"_handler",wrap(route.handler))
