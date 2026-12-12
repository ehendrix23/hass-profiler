"""Unprivileged, isolated FD-custody experiment; NOT an HA add-on.

Keep two bounded kernel maps alive independently of the profiled container.
The custodian never opens a perf event, loads a BPF program, or reads target
memory. It accepts only the exact two map schemas, through an owner-only local
Unix socket, and never evicts unacknowledged evidence. No host mounts.
"""
import array
import hmac
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import sys

MAX_SESSIONS=2
MAX_MESSAGE=2048
MAP_SCHEMAS=((22,0,408,1024),(2,4,24,1))
SOCKET_NAME="custody.sock"


def check_lab(directory):
    if (not Path("/.dockerenv").is_file()
            or Path("/proc/self/cgroup").read_text().strip()!="0::/"
            or int(Path("/sys/fs/cgroup/memory.max").read_text())>768*1024**2
            or directory!=Path("/custody") or directory.is_symlink()
            or not directory.is_dir()):
        raise RuntimeError("requires isolated, memory-limited Docker lab and /custody volume")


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


def handle(connection,held):
    fds=[]
    try:
        # Only the lab's same-UID processes may use the private socket.
        _,uid,_=struct.unpack("=iii",connection.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
        if uid!=os.geteuid():
            raise PermissionError("peer UID mismatch")
        value,fds=receive(connection)
        session,token=credentials(value)
        action=value.get("action")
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
    check_lab(directory)
    os.umask(0o077)
    path=directory/SOCKET_NAME
    if path.exists() or path.is_symlink():
        raise RuntimeError("custody socket already exists")
    held={}
    with socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET) as server:
        server.bind(str(path));os.chmod(path,0o600);server.listen(4)
        try:
            while True:
                connection,_=server.accept()
                with connection:
                    connection.settimeout(2)
                    handle(connection,held)
        finally:
            for _,fds,_ in held.values():
                for fd in fds:os.close(fd)
            path.unlink(missing_ok=True)


def request(directory,action,session,token,*,fds=(),expected_ids=None):
    check_lab(directory)
    path=directory/SOCKET_NAME
    info=path.lstat()
    if not stat.S_ISSOCK(info.st_mode) or stat.S_IMODE(info.st_mode)!=0o600 or info.st_uid!=os.geteuid():
        raise ValueError("unsafe custody socket")
    with socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET) as client:
        client.settimeout(3);client.connect(str(path))
        value={"action":action,"session":session,"token":token}
        if action=="register":value["map_ids"]=map_ids(fds)
        send(client,value,fds)
        reply,received=receive(client)
        try:
            if reply.get("ok") is not True:
                raise RuntimeError("custody request rejected")
            if action=="get":
                if map_ids(received)!=expected_ids or reply.get("map_ids")!=expected_ids:
                    raise ValueError("returned map identity mismatch")
                result=received;received=[]
                return result
            if received:
                raise ValueError("unexpected returned descriptors")
            if action=="register" and reply.get("map_ids")!=value["map_ids"]:
                raise ValueError("registration not acknowledged")
            return reply
        finally:
            for fd in received:os.close(fd)


if __name__=="__main__":
    if sys.argv[1:]!=["--serve"]:raise SystemExit("lab-only --serve required")
    serve(Path("/custody"))
