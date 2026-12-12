"""Resolve sampled ELF build IDs against bounded executable mapping inventory."""
import os
from pathlib import Path
import re
import stat
import struct


def elf_build_id(path,device,inode):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        info=os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or (os.major(info.st_dev),os.minor(info.st_dev),info.st_ino)!=(*device,inode):return None
        h=os.pread(fd,64,0)
        if len(h)!=64 or h[:6]!=b"\x7fELF\x02\x01":return None
        offset,=struct.unpack_from("<Q",h,32)
        size,count=struct.unpack_from("<HH",h,54)
        if size!=56 or not 0<count<=128 or offset+size*count>info.st_size:return None
        ph=os.pread(fd,size*count,offset)
        if len(ph)!=size*count:return None
        for i in range(count):
            kind,_,pos,_,_,length,_,_=struct.unpack_from("<IIQQQQQQ",ph,i*size)
            if kind!=4 or not 0<length<=16384 or pos+length>info.st_size:continue
            notes=os.pread(fd,length,pos);cursor=0
            while cursor+12<=len(notes):
                namesz,descsz,typ=struct.unpack_from("<III",notes,cursor);cursor+=12
                desc=cursor+(namesz+3)//4*4;end=desc+(descsz+3)//4*4
                if end>len(notes):break
                if typ==3 and notes[cursor:cursor+namesz]==b"GNU\0" and descsz==20:
                    return notes[desc:desc+20].hex()
                cursor=end
        return None
    finally:os.close(fd)


def mapped_catalog():
    """Read only a bounded number of mapped executable files, never user data."""
    result={};seen=set()
    with Path("/proc/self/maps").open() as file:
        for i,line in enumerate(file):
            if i>=8192 or len(seen)>=512:break
            parts=line.rstrip("\n").split(None,5)
            if len(parts)!=6 or "x" not in parts[1] or not parts[5].startswith(("/lib/","/usr/lib/","/usr/local/lib/","/usr/local/bin/","/usr/bin/","/config/custom_components/")):continue
            path=parts[5]
            name=Path(path).name
            if not re.fullmatch(r"[A-Za-z0-9_.+-]{1,100}",name) or path in seen:continue
            seen.add(path)
            try:
                device=tuple(int(v,16) for v in parts[3].split(":"));inode=int(parts[4])
                if len(device)!=2 or not inode:continue
                build=elf_build_id(path,device,inode)
            except (OSError,ValueError,struct.error):continue
            if build is not None:result.setdefault(build,name)
    return result
