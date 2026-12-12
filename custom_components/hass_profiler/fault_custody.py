"""Private Unix socket client for bounded crash-map custody (protocol v1)."""
from __future__ import annotations
import array
import json
import os
from pathlib import Path
import re
import socket
import stat

MAX_SESSIONS=3
MAX_MESSAGE=2048
MAP_SCHEMAS=((22,0,448,1024),(2,4,24,1))
SOCKET_NAME="custody.sock"


class CustodyMissing(RuntimeError):
    """The custodian positively reports that this session is absent."""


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


def request(directory,action,session,token,*,fds=(),expected_ids=None):
    path=directory/SOCKET_NAME
    info=path.lstat()
    if not stat.S_ISSOCK(info.st_mode) or stat.S_IMODE(info.st_mode)!=0o600 or info.st_uid!=os.geteuid():
        raise ValueError("unsafe custody socket")
    with socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET) as client:
        client.settimeout(1);client.connect(str(path))
        value={"action":action,"session":session,"token":token}
        if action=="register":value["map_ids"]=map_ids(fds)
        send(client,value,fds)
        reply,received=receive(client)
        try:
            if reply.get("ok") is not True:
                if action=="get" and reply.get("error")=="not_found" and not received:
                    raise CustodyMissing("custody session absent")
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
