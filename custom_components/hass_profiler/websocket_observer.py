"""Bounded experimental WebSocket metadata observer; no payload logging."""
from collections import deque, OrderedDict, Counter
from functools import wraps
from pathlib import Path
import heapq
import json
import os
import re
import time
from queue import Queue, Full
from threading import Thread

MIB = 1024 * 1024
THRESHOLDS = (MIB, 8 * MIB, 32 * MIB, 64 * MIB)
HEADER_ID = re.compile(rb'^\{"id":([0-9]{1,15}),"type":"(event|result)"')
TAIL_ID = re.compile(rb',"id":([0-9]{1,15})\}$')
DIFF_ENTITY = re.compile(rb'^\{"type":"event","event":\{"(?:a|c)":\{"([a-z0-9_]{1,64}\.[a-z0-9_]{1,128})":')
REMOVE_ENTITY = re.compile(rb'^\{"type":"event","event":\{"r":\["([a-z0-9_]{1,64}\.[a-z0-9_]{1,128})"')
INITIAL_ENTITY = re.compile(rb'^"([a-z0-9_]{1,64}\.[a-z0-9_]{1,128})":')
STATE_ENTITY = re.compile(rb'^\{"entity_id":"([a-z0-9_]{1,64}\.[a-z0-9_]{1,128})"')
COMMAND = re.compile(r'^[a-zA-Z0-9_./-]{1,100}$')


def identify(data, commands):
    # Inspect only exact, structurally anchored metadata in bounded prefixes/suffixes.
    match = HEADER_ID.match(data, 0, min(len(data), 64))
    mid = int(match.group(1)) if match else None
    kind = match.group(2).decode() if match else 'unknown'
    entity = None
    if data.startswith(b'{"type":"event","event":'):
        kind = 'event'
        tail = TAIL_ID.search(data, max(0, len(data)-32))
        if tail:
            mid = int(tail.group(1))
        e = DIFF_ENTITY.match(data, 0, min(len(data), 256)) or REMOVE_ENTITY.match(data, 0, min(len(data), 256))
        if e and commands.get(mid) == 'subscribe_entities':
            entity = e.group(1).decode()
    return (commands.get(mid, 'unknown'), kind, entity)


class BoundedSink:
    def __init__(self, path, limit=512 * 1024):
        self.path = Path(path)
        self.limit = limit
        self.failed = 0
        self.dropped = 0
        self.session = f"{os.getpid()}-{time.time_ns()}"
        self.closed = False
        self.pending = Queue(maxsize=64)
        self.worker = Thread(target=self._run, name='ws-metadata-writer', daemon=True)
        self.worker.start()

    def record(self, row):
        # Only compact records enter this bounded queue. The HA event loop does no disk I/O.
        if self.closed:
            return
        try:
            self.pending.put_nowait({'ts_ns':time.time_ns(), 'session':self.session, 'dropped_before':self.dropped, **row})
        except Full:
            self.dropped += 1

    def _run(self):
        size = 0
        try:
            if self.path.exists():
                size = self.path.stat().st_size
        except OSError:
            self.failed += 1
        while (row := self.pending.get()) is not None:
            try:
                encoded = (json.dumps(row, separators=(',', ':'))+'\n').encode()
                if len(encoded) > self.limit:
                    self.dropped += 1
                    continue
                if size + len(encoded) > self.limit:
                    if self.path.exists():
                        os.replace(self.path, self.path.with_suffix('.previous.ndjson'))
                    size = 0
                fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os,'O_NOFOLLOW',0), 0o600)
                with os.fdopen(fd, 'ab', buffering=0) as stream:
                    stream.write(encoded)
                size += len(encoded)
            except Exception:
                self.failed += 1

    def close(self):
        # Called off the HA event loop; a stuck disk must not block shutdown indefinitely.
        if self.closed:
            return
        self.closed = True
        try:
            self.pending.put(None, timeout=1)
        except Full:
            self.failed += 1
        self.worker.join(timeout=2)
        if self.worker.is_alive():
            self.failed += 1


class ObservedQueue(deque):
    def __init__(self, observer, conn):
        super().__init__()
        self.observer = observer
        self.conn = conn
        self.bytes = 0
        self.threshold_index = 0
        self.started_ns = 0
        self.commands = OrderedDict()
        self.subscription_commands = OrderedDict()
        self.last_large = None

    def append(self, data):
        if not self.observer.enabled:
            super().append(data)
            return
        if not self:
            self.started_ns = time.monotonic_ns()
        super().append(data)
        self.bytes += len(data)
        # Report the first crossing in each backlog; no per-message parsing on the quiet path.
        if self.observer.enabled and self.threshold_index < len(THRESHOLDS) and self.bytes >= THRESHOLDS[self.threshold_index]:
            while self.threshold_index < len(THRESHOLDS) and self.bytes >= THRESHOLDS[self.threshold_index]:
                self.threshold_index += 1
            self.snapshot('queue_threshold')

    def popleft(self):
        data = super().popleft()
        if not self.observer.enabled:
            return data
        self.bytes -= len(data)
        if not self:
            self.threshold_index = 0
        return data

    def clear(self):
        if self.observer.enabled and self.bytes >= MIB:
            self.snapshot('batch_drained')
        super().clear()
        self.bytes = 0
        self.threshold_index = 0

    def snapshot(self, event):
        try:
            count, total = len(self), self.bytes
            commands = self.commands | self.subscription_commands
            by_command = Counter()
            by_entity = Counter()
            largest = heapq.nlargest(5, self, key=len)
            for data in self:
                command, kind, entity = identify(data, commands)
                by_command[(command, kind)] += len(data)
                if entity:
                    by_entity[entity] += len(data)
            row = {'event': event, 'connection': self.conn, 'queued_count': count, 'queued_bytes': total,
                   'backlog_age_ms': round((time.monotonic_ns()-self.started_ns)/1e6, 3),
                   'commands': [{'command': k[0], 'kind': k[1], 'bytes': n} for k,n in by_command.most_common(5)],
                   'entities': [{'entity_id': k, 'bytes': n} for k,n in by_entity.most_common(5)],
                   'largest': [{'bytes':len(d), 'command':identify(d,commands)[0], 'kind':identify(d,commands)[1], 'entity_id':identify(d,commands)[2]} for d in largest]}
            self.observer.sink.record(row)
            self.last_large = {'queued_count': count, 'queued_bytes': total}
        except Exception:
            self.observer.sink.failed += 1


class Observer:
    def __init__(self, path):
        self.enabled = False
        self.sink = BoundedSink(path)
        self.connections = {}
        self.seq = 0

    def install(self):
        from homeassistant.components.websocket_api.http import WebSocketHandler
        from homeassistant.components.websocket_api.connection import ActiveConnection
        from homeassistant.core import callback
        from homeassistant.const import __version__
        if __version__ not in {"2026.12.2", "2026.12.3"}:
            raise RuntimeError("WebSocket observer has not been verified with this Core version")
        if self.enabled:
            return
        from homeassistant.components.websocket_api import commands
        self.originals = (WebSocketHandler.__init__, WebSocketHandler._writer, ActiveConnection.async_handle, WebSocketHandler.async_handle, commands._send_handle_entities_init_response, commands._send_handle_get_states_response)
        init, writer, handle, serve, initial, states = self.originals
        observer = self

        @wraps(init)
        def observed_init(instance, *args, **kwargs):
            init(instance, *args, **kwargs)
            if observer.enabled:
                observer.seq += 1
                instance._message_queue = ObservedQueue(observer, observer.seq)
                observer.connections[id(instance)] = instance._message_queue

        @wraps(handle)
        @callback
        def observed_handle(instance, msg):
            if observer.enabled and isinstance(msg, dict):
                q = observer.connections.get(instance.logger.extra.get('connid'))
                mid, command = msg.get('id'), msg.get('type')
                if q is not None and type(mid) is int and mid > instance.last_id and isinstance(command, str) and command in instance.handlers and COMMAND.fullmatch(command):
                    q.commands[mid] = command
                    q.commands.move_to_end(mid)
                    if len(q.commands) > 512:
                        q.commands.popitem(last=False)
                    if command in ('subscribe_entities', 'subscribe_events', 'subscribe_trigger'):
                        q.subscription_commands[mid] = command
                        if len(q.subscription_commands) > 128:
                            q.subscription_commands.popitem(last=False)
                    elif command == 'unsubscribe_events' and type(msg.get('subscription')) is int:
                        q.subscription_commands.pop(msg['subscription'], None)
            return handle(instance, msg)

        @wraps(writer)
        async def observed_writer(instance, connection, send):
            q = instance._message_queue
            async def observed_send(data):
                if observer.enabled and isinstance(q, ObservedQueue) and len(data) >= MIB:
                    observer.sink.record({'event':'frame','connection':q.conn,'frame_bytes':len(data),'coalesced':data.startswith(b'['),'coalesce_enabled':connection.can_coalesce,'last_threshold':q.last_large})
                await send(data)
            await writer(instance, connection, observed_send)

        @wraps(serve)
        async def observed_serve(instance):
            try:
                return await serve(instance)
            finally:
                q = observer.connections.pop(id(instance), None)
                if observer.enabled and q is not None and q.last_large:
                    observer.sink.record({'event':'disconnect','connection':q.conn,'last_threshold':q.last_large})

        def before_aggregate(connection, serialized, command, pattern):
            if not observer.enabled:
                return
            try:
                total = sum(map(len, serialized))
                if total < MIB:
                    return
                q = observer.connections.get(connection.logger.extra.get('connid'))
                if q is None:
                    return
                top = []
                for data in heapq.nlargest(5, serialized, key=len):
                    match = pattern.match(data, 0, min(len(data), 256))
                    top.append({'entity_id':match.group(1).decode() if match else None,'bytes':len(data)})
                observer.sink.record({'event':'before_aggregate','connection':q.conn,'command':command,'entity_count':len(serialized),'serialized_bytes':total,'largest':top})
            except Exception:
                observer.sink.failed += 1

        @wraps(initial)
        def observed_initial(connection, msg_id, serialized):
            before_aggregate(connection, serialized, 'subscribe_entities', INITIAL_ENTITY)
            return initial(connection, msg_id, serialized)

        @wraps(states)
        def observed_states(connection, msg_id, serialized):
            before_aggregate(connection, serialized, 'get_states', STATE_ENTITY)
            return states(connection, msg_id, serialized)

        self.wrappers = (observed_init, observed_writer, observed_handle, observed_serve, observed_initial, observed_states)
        WebSocketHandler.__init__, WebSocketHandler._writer, ActiveConnection.async_handle, WebSocketHandler.async_handle, commands._send_handle_entities_init_response, commands._send_handle_get_states_response = self.wrappers
        self.enabled = True

    def uninstall(self):
        from homeassistant.components.websocket_api.http import WebSocketHandler
        from homeassistant.components.websocket_api.connection import ActiveConnection
        if not self.enabled:
            return
        self.enabled = False
        init, writer, handle, serve, initial, states = self.originals
        from homeassistant.components.websocket_api import commands
        wi, ww, wh, ws, winit, wstates = self.wrappers
        if WebSocketHandler.__init__ is wi:
            WebSocketHandler.__init__ = init
        if WebSocketHandler._writer is ww:
            WebSocketHandler._writer = writer
        if ActiveConnection.async_handle is wh:
            ActiveConnection.async_handle = handle
        if WebSocketHandler.async_handle is ws:
            WebSocketHandler.async_handle = serve
        if commands._send_handle_entities_init_response is winit:
            commands._send_handle_entities_init_response = initial
        if commands._send_handle_get_states_response is wstates:
            commands._send_handle_get_states_response = states
        self.connections.clear()
