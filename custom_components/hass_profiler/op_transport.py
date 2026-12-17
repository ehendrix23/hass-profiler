"""Fixed-size Core-loss ledger, no retry or blocking socket publication."""
import json
import mmap
import os
import socket
import struct
import threading
from pathlib import Path

WORD=struct.Struct("@Q")
WORDS=3
SIZE=WORD.size*WORDS
LEDGER="op-coverage"
MAX_PACKET=512

class Producer:
    def __init__(self, root):
        self.root=root
        self.directory_fd=None
        self.lock=threading.Lock()
        self.ledger=None
        self.sock=None
        self.seq=0
        self.drops=0
        try:
            # New private ledger belongs to this Core launch; never truncate
            # a file an older process could still have mapped.
            self.directory_fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY)
            self.path=f"/proc/self/fd/{self.directory_fd}/op.sock"
            fd=os.open(root/LEDGER,os.O_RDWR|os.O_CREAT|os.O_EXCL,0o600)
            try:
                os.ftruncate(fd,SIZE)
                self.ledger=mmap.mmap(fd,SIZE)
            finally:os.close(fd)
        except OSError:
            # No reliable ledger, so never publish unaccountable evidence.
            self.ledger=None

    def emit(self, record):
        # Only fixed memory writes and one nonblocking datagram, no retries,
        # file writes, or queue waits once initialized.
        with self.lock:
            if self.ledger is None:
                return
            self.seq+=1
            WORD.pack_into(self.ledger,0,self.seq)
            try:
                if self.sock is None:
                    self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM|socket.SOCK_NONBLOCK)
                payload=json.dumps([*record,self.seq],separators=(",",":")).encode()
                if len(payload)>MAX_PACKET:
                    raise OSError(90,"oversized operation record")
                self.sock.sendto(payload,self.path)
            except OSError as exc:
                self.drops+=1
                WORD.pack_into(self.ledger,WORD.size,self.drops)
                WORD.pack_into(self.ledger,2*WORD.size,exc.errno or 0)

    def close(self):
        with self.lock:
            if self.ledger is not None:
                self.ledger.close()
                self.ledger=None
            if self.sock is not None:
                self.sock.close()
                self.sock=None
            if self.directory_fd is not None:
                os.close(self.directory_fd)
                self.directory_fd=None

def ledger_read(root):
    try:
        with (root/LEDGER).open("rb") as stream:
            data=stream.read(SIZE+1)
        if len(data)!=SIZE:return None
        return {"attempted":WORD.unpack_from(data,0)[0],
                "dropped":WORD.unpack_from(data,WORD.size)[0],
                "last_errno":WORD.unpack_from(data,2*WORD.size)[0]}
    except OSError:return None
