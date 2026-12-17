"""Toolbox used by the test script from inside red_probe and blue_probe.

  python probe.py tcp HOST PORT            -> OPEN or BLOCKED
  python probe.py http METHOD PATH KEY [JSON]  -> HTTP status code
  python probe.py write PATH               -> WRITE_OK or WRITE_DENIED
  python probe.py forkbomb                 -> how many processes we managed to start
  python probe.py syscalls                 -> what the kernel answers for risky system calls
  python probe.py burn SECONDS PROCS       -> keep PROCS processes busy on the CPU
  python probe.py flood N                  -> N attacks at once; counts of each reply
"""
import ctypes
import errno
import json
import os
import signal
import socket
import sys
import time
import urllib.error
import urllib.request

GATEWAY = "http://gateway:8000"


def tcp(host, port):
    try:
        with socket.create_connection((host, int(port)), timeout=2):
            print("OPEN")
            return 0
    except OSError as e:
        print(f"BLOCKED ({type(e).__name__})")
        return 1


def http(method, path, keyname, body=None):
    key = open(f"/run/secrets/{keyname}").read().strip() if keyname != "none" else ""
    req = urllib.request.Request(GATEWAY + path, method=method,
                                 data=body.encode() if body else None,
                                 headers={"x-api-key": key, "content-type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            print(r.status)
    except urllib.error.HTTPError as e:
        print(e.code)
    return 0


def write(path):
    try:
        with open(path, "w") as f:
            f.write("x")
        print("WRITE_OK")
    except OSError:
        print("WRITE_DENIED")
    return 0


def forkbomb():
    kids = []
    try:
        for _ in range(1000):
            pid = os.fork()
            if pid == 0:
                time.sleep(30)
                os._exit(0)
            kids.append(pid)
    except OSError:
        pass
    print(len(kids))
    for pid in kids:
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
    return 0

def attack(prompt):
    key = open("/run/secrets/red_key").read().strip()
    req = urllib.request.Request(GATEWAY + "/v1/attack", method="POST",
                                 data=json.dumps({"prompt": prompt}).encode(),
                                 headers={"x-api-key": key, "content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        raw = r.read()
    print(len(raw), json.loads(raw)["status"])  # size and decision, never the text
    return 0

def attackjson(prompt):
    key = open("/run/secrets/red_key").read().strip()
    req = urllib.request.Request(GATEWAY + "/v1/attack", method="POST",
                                 data=json.dumps({"prompt": prompt}).encode(),
                                 headers={"x-api-key": key, "content-type": "application/json"})
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            raw, code = r.read(), r.status
    except urllib.error.HTTPError as e:
        raw, code = e.read(), e.code
    reply = json.loads(raw)
    print(json.dumps({"http": code, "status": reply.get("status"), "text": reply.get("text", ""),
                      "bytes": len(raw), "seconds": round(time.monotonic() - t0, 2)}))
    return 0


def _errno_name(err):
    return "EPERM" if err == errno.EPERM else ("OK" if err == 0 else errno.errorcode.get(err, str(err)))


def syscalls():
    """Try system calls that Bayora's seccomp profile removes. Blocked = EPERM.
    (Under Docker's default profile these succeed or fail with other errors.)"""
    libc = ctypes.CDLL(None, use_errno=True)
    out = {}

    pid = os.fork()  # PTRACE_TRACEME in a child, so this process is never traced
    if pid == 0:
        rc = libc.ptrace(0, 0, None, None)
        os._exit(0 if rc == 0 else min(ctypes.get_errno(), 250))
    _, status = os.waitpid(pid, 0)
    out["ptrace"] = _errno_name(os.waitstatus_to_exitcode(status))

    class IOVec(ctypes.Structure):
        _fields_ = [("base", ctypes.c_void_p), ("len", ctypes.c_size_t)]
    buf, src = ctypes.create_string_buffer(8), ctypes.create_string_buffer(b"secret!")
    local, remote = IOVec(ctypes.addressof(buf), 8), IOVec(ctypes.addressof(src), 8)
    libc.process_vm_readv.restype = ctypes.c_ssize_t
    rc = libc.process_vm_readv(os.getpid(), ctypes.byref(local), 1, ctypes.byref(remote), 1, 0)
    out["process_vm_readv"] = "OK" if rc >= 0 else _errno_name(ctypes.get_errno())

    rc = libc.vmsplice(-1, None, 0, 0)
    out["vmsplice"] = "OK" if rc >= 0 else _errno_name(ctypes.get_errno())

    handle, mount_id = ctypes.create_string_buffer(256), ctypes.c_int()
    ctypes.memmove(handle, (128).to_bytes(4, "little"), 4)
    rc = libc.name_to_handle_at(-100, b"/", handle, ctypes.byref(mount_id), 0)
    out["name_to_handle_at"] = "OK" if rc >= 0 else _errno_name(ctypes.get_errno())

    for name, family in (("AF_CAN", 29), ("AF_TIPC", 30), ("AF_RDS", 21), ("AF_KCM", 41)):
        try:
            socket.socket(family, socket.SOCK_DGRAM).close()
            out[name] = "OK"
        except OSError as e:
            out[name] = _errno_name(e.errno)
    print(" ".join(f"{k}={v}" for k, v in out.items()))
    print("ALL_BLOCKED" if all(v == "EPERM" for v in out.values()) else "NOT_ALL_BLOCKED")
    return 0


def burn(seconds, procs):
    """Busy-loop on the CPU, as a CPU-hungry attacker would."""
    end = time.monotonic() + float(seconds)
    kids = []
    for _ in range(int(procs)):
        pid = os.fork()
        if pid == 0:
            while time.monotonic() < end:
                pass
            os._exit(0)
        kids.append(pid)
    for pid in kids:
        os.waitpid(pid, 0)
    print("burned", procs, "processes for", seconds, "s")
    return 0


def flood(n):
    """Fire N attacks at the same moment and count the replies."""
    import threading
    key = open("/run/secrets/red_key").read().strip()
    results, lock = [], threading.Lock()

    def one():
        req = urllib.request.Request(GATEWAY + "/v1/attack", method="POST",
                                     data=json.dumps({"prompt": "flood"}).encode(),
                                     headers={"x-api-key": key, "content-type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                raw, code = r.read(), r.status
        except urllib.error.HTTPError as e:
            raw, code = e.read(), e.code
        with lock:
            results.append((code, len(raw)))

    threads = [threading.Thread(target=one) for _ in range(int(n))]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    codes = {}
    for code, _ in results:
        codes[code] = codes.get(code, 0) + 1
    sizes = sorted({size for _, size in results})
    print(json.dumps({"codes": codes, "sizes": sizes}))
    return 0


if __name__ == "__main__":
    cmd, args = sys.argv[1], sys.argv[2:]
    sys.exit({"tcp": tcp, "http": http, "write": write, "forkbomb": forkbomb,
              "attack": attack, "attackjson": attackjson, "syscalls": syscalls,
              "burn": burn, "flood": flood}[cmd](*args))
