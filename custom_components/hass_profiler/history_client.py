"""Control requests are bounded and off the HA event-loop and HTTP paths."""
import array
import json
import os
import secrets
import stat
from pathlib import Path
import socket

from .oom_evidence import local_identity
from .op_transport import Producer

class HistoryClient:
    def __init__(self, directory):
        self.directory = Path(directory)/"fault-custody"
        self.session = local_identity().session_id
        self.token = secrets.token_hex(32)
        self.root = self.directory/f"history-{self.session}"
        self.observer_pid = None

    def call(self, action, descriptors=()):
        path=self.directory/"custody.sock"
        info=path.lstat()
        if not stat.S_ISSOCK(info.st_mode) or stat.S_IMODE(info.st_mode)!=0o600 or info.st_uid!=os.geteuid():
            raise ValueError("unsafe History custody socket")
        data = json.dumps({"action":action,"session":self.session,"token":self.token}).encode()
        with socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET) as s:
            s.settimeout(.25)
            s.connect(str(path))
            fds = [(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array("i",descriptors))] if descriptors else []
            if s.sendmsg([data],fds) != len(data):
                raise OSError("short history registration")
            reply = json.loads(s.recv(512))
        if reply.get("ok") is not True or reply.get("session") != self.session:
            raise OSError("History custodian unavailable")
        return reply["observer_pid"]

    def start(self):
        proc = os.open("/proc/self",os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
        try:
            namespace = os.open("ns/pid", os.O_RDONLY|os.O_CLOEXEC, dir_fd=proc)
            try:
                self.observer_pid = self.call("history_register",(proc,namespace))
            finally:
                os.close(namespace)
        finally:
            os.close(proc)
        try:
            producer = Producer(self.root)
            if producer.ledger is None:
                producer.close()
                raise OSError("coverage ledger unavailable")
            return producer
        except BaseException:
            self.release()
            raise

    def available(self):
        try:
            return self.observer_pid is not None and self.call("history_ping")==self.observer_pid
        except (OSError, ValueError, KeyError, AttributeError):
            return False

    def release(self):
        try:
            self.call("history_release")
        except (OSError, ValueError, KeyError, AttributeError):
            pass
