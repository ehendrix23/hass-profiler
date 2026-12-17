"""Independent bounded crash-map custody for HASS Profiler.
No BPF syscalls, target-memory access, network, or Docker API.
"""
import array
from history_custody import HistoryCustody
import hmac
import fcntl
import signal
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import sys

MAX_SESSIONS=3
MAX_MESSAGE=2048
MAP_SCHEMAS=((22,0,448,1024),(2,4,24,1))
SOCKET_NAME="custody.sock"


def map_ids(fds):
    if len(fds)!=2:
        raise ValueError("two map descriptors required")
    ids=[]
    for fd,expected in zip(fds,MAP_SCHEMAS):
        if os.readlink(f"/proc/self/fd/{fd}")!="anon_inode:bpf-map":
            raise ValueError("descriptor is not a BPF map")
        raw=Path(f"/proc/self/fdinfo/{fd}").read_text()
        fields=dict(line.split(":",1) for line in raw.splitlines() if ":" in line)
        values=tuple(int(fields[key]) for key in ("map_type","key_size","value_size","max_entries"))
        if values!=expected or int(fields["map_flags"],0)!=0:
            raise ValueError("unexpected BPF map schema")
        ids.append(int(fields["map_id"]))
    if len(set(ids))!=2:
        raise ValueError("duplicate BPF map")
    return ids


def send(sock,value,fds=()):
    payload=json.dumps(value,separators=(",",":"),allow_nan=False).encode()
    if len(payload)>MAX_MESSAGE:
        raise ValueError("custody request exceeds cap")
    ancillary=[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array("i",fds))] if fds else []
    if sock.sendmsg([payload],ancillary)!=len(payload):
        raise OSError("short custody packet")


def receive(sock):
    data,controls,flags,_=sock.recvmsg(MAX_MESSAGE,socket.CMSG_SPACE(2*array.array("i").itemsize),
                                      socket.MSG_CMSG_CLOEXEC)
    fds=[]
    try:
        for level,kind,raw in controls:
            if level!=socket.SOL_SOCKET or kind!=socket.SCM_RIGHTS:
                raise ValueError("unsupported ancillary data")
            values=array.array("i"); values.frombytes(raw[:len(raw)-len(raw)%values.itemsize]);fds.extend(values)
        if flags&(socket.MSG_TRUNC|socket.MSG_CTRUNC) or len(fds)>2 or not data:
            raise ValueError("truncated custody packet")
        value=json.loads(data)
        if not isinstance(value,dict):
            raise ValueError("invalid custody packet")
        return value,fds
    except BaseException:
        for fd in fds:os.close(fd)
        raise


def credentials(value):
    session=value.get("session")
    token=value.get("token")
    if (not isinstance(session,str) or not re.fullmatch(r"[0-9a-f]{32}",session)
            or not isinstance(token,str) or not re.fullmatch(r"[0-9a-f]{64}",token)):
        raise ValueError("invalid custody identity")
    return session,token


def handle(connection,held,history):
    fds=[]
    try:
        # Only the lab's same-UID processes may use the private socket.
        peer,uid,_=struct.unpack("=iii",connection.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
        if uid!=os.geteuid():
            raise PermissionError("peer UID mismatch")
        value,fds=receive(connection)
        session,token=credentials(value)
        action=value.get("action")
        if action in {"history_register","history_ping","history_release"}:
            send(connection,history.handle(action,session,token,fds,peer))
            return
        existing=held.get(session)
        if action=="register":
            ids=map_ids(fds)
            if value.get("map_ids")!=ids:
                raise ValueError("map identity mismatch")
            if existing:
                if not hmac.compare_digest(existing[0],token) or existing[2]!=ids:
                    raise PermissionError("conflicting session registration")
            else:
                if len(held)>=MAX_SESSIONS:
                    raise RuntimeError("custody capacity reached; no silent evidence eviction")
                held[session]=(token,fds,ids);fds=[]
            send(connection,{"ok":True,"map_ids":ids})
        elif action in ("get","release"):
            if action=="get" and not fds and existing is None:
                send(connection,{"ok":False,"error":"not_found"})
                return
            if action=="release" and not fds and existing is None:
                # A custodian restart loses its descriptors. Releasing an
                # already absent session is idempotent, not a new mutation.
                send(connection,{"ok":True})
                return
            if fds or not existing or not hmac.compare_digest(existing[0],token):
                raise PermissionError("unknown custody session")
            if action=="get":
                send(connection,{"ok":True,"map_ids":existing[2]},existing[1])
            else:
                for fd in existing[1]:os.close(fd)
                del held[session]
                send(connection,{"ok":True})
        else:
            raise ValueError("unsupported custody operation")
    except (OSError,ValueError,KeyError,RuntimeError,TypeError):
        try:send(connection,{"ok":False})
        except OSError:pass
    finally:
        for fd in fds:os.close(fd)


def serve(directory):
    os.umask(0o077)
    directory.mkdir(mode=0o700,parents=True,exist_ok=True)
    if directory.is_symlink() or not directory.is_dir() or directory.stat().st_uid!=os.geteuid():
        raise RuntimeError("unsafe custody directory")
    os.chmod(directory,0o700)
    lock=os.open(directory/"owner.lock",os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        path=directory/SOCKET_NAME
        if path.exists() or path.is_symlink():
            info=path.lstat()
            if not stat.S_ISSOCK(info.st_mode) or info.st_uid!=os.geteuid():
                raise RuntimeError("unsafe stale socket")
            path.unlink()
        held={}
        history=HistoryCustody(directory)
        with socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET) as server:
            server.bind(str(path));os.chmod(path,0o600);server.listen(4);server.settimeout(15)
            try:
                while True:
                    try:
                        connection,_=server.accept()
                    except TimeoutError:
                        history.sweep()
                        continue
                    with connection:
                        connection.settimeout(1)
                        handle(connection,held,history)
            finally:
                history.stop()
                for _,fds,_ in held.values():
                    for fd in fds:os.close(fd)
                path.unlink(missing_ok=True)
    finally:
        os.close(lock)


def main():
    signal.signal(signal.SIGTERM,lambda *_:sys.exit(0))
    signal.signal(signal.SIGINT,lambda *_:sys.exit(0))
    serve(Path("/share/Logs/hass-profiler/fault-custody"))


if __name__=="__main__":
    main()
