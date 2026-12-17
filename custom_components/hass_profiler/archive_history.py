"""Additive OOM manifest metadata, read only after affirmative kernel proof."""
import json
import os
import re
import time

def history_evidence(directory,event):
    unknown={"driver":"unknown","coverage_complete":False}
    session=event.get("session_id")
    if not isinstance(session,str) or not re.fullmatch(r"[0-9a-f]{32}",session):
        return unknown
    root=directory/"fault-custody"/f"history-{session}"
    path=root/"summary.json"
    if root.is_symlink() or not root.is_dir():
        return unknown
    deadline=time.monotonic()+.35
    while True:
        try:
            fd=os.open(path,os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
            try:
                data=json.loads(os.read(fd,2049))
            finally:
                os.close(fd)
            if isinstance(data,dict) and data.get("terminal") is True:
                break
        except (OSError, ValueError):
            pass
        if time.monotonic()>=deadline:
            return unknown
        time.sleep(.01)
    end=data.get("end_at")
    if (data.get("session")!=session or data.get("pid")!=event["local_pid"]
        or type(end) not in (int,float) or not -.1 <= end-event["timestamp"] <= 3
        or data.get("coverage_complete") is not True):
        return unknown
    if data.get("driver")!="History REST request":
        return {"driver":"unknown","coverage_complete":True}
    if (data.get("phase") not in {"rows_and_states","json"} or type(data.get("growth_bytes")) is not int
        or data["growth_bytes"]<32*1024**2 or not isinstance(data.get("operation"),str)
        or not re.fullmatch(r"history:rest:[0-9]{1,16}",data["operation"])
        or type(data.get("worker_faults")) is not int or type(data.get("process_faults")) is not int
        or not 8192 <= data["worker_faults"] or not .85*data["process_faults"]<=data["worker_faults"]<=1.1*data["process_faults"]):
        return unknown
    keys=("driver","coverage_complete","session","pid","phase","operation","growth_bytes","worker_faults","process_faults")
    return {k:data[k] for k in keys}
