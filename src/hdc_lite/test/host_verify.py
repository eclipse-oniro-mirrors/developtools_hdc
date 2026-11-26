#!/usr/bin/env python3
# Copyright (c) 2026 Huawei Device Co., Ltd.
# Licensed under the Apache License, Version 2.0 (the "License");
"""Full verification suite for the hdc_lite AT channel (host build, no hardware).

Emulates the COM link with a pseudo-terminal pair:
  - master side = PC serial tool (sends commands, reads replies)
  - slave side  = opened by at_core as its "COM port"

Covers: connectivity, all command syntax forms, the full command set,
unknown/malformed input, whitespace tolerance, burst sequencing,
oversized lines, binary garbage and invalid-port error handling.

Usage: python3 host_verify.py [path-to-at_core]
Exit code 0 when every case passed, 1 otherwise.
"""

import os
import pty
import select
import signal
import subprocess
import sys
import time

DEFAULT_BIN = "/tmp/at_core"
BAUD = "115200"
REPLY_TIMEOUT = 2.0


class ComPair:
    """PTY pair driving at_core as the device side."""

    def __init__(self, binary):
        self.master_fd, self.slave_fd = pty.openpty()
        self.slave_path = os.ttyname(self.slave_fd)
        self.proc = subprocess.Popen(
            [binary, "-d", self.slave_path, "-b", BAUD],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        time.sleep(0.5)
        if self.proc.poll() is not None:
            out = self.proc.stdout.read().decode(errors="replace")
            raise RuntimeError("at_core exited early:\n%s" % out)

    def send_raw(self, data):
        os.write(self.master_fd, data)

    def read_reply(self, timeout=REPLY_TIMEOUT):
        """Read one reply frame: until it ends with OK/ERROR or goes quiet."""
        buf = b""
        deadline = time.time() + timeout
        while time.time() < deadline:
            r, _, _ = select.select([self.master_fd], [], [], 0.2)
            if not r:
                if buf:
                    break
                continue
            try:
                chunk = os.read(self.master_fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            buf += chunk
            text = buf.decode("utf-8", errors="replace").strip()
            if text.endswith("OK") or text.endswith("ERROR"):
                break
        return buf.decode("utf-8", errors="replace").strip()

    def send_cmd(self, line):
        self.send_raw((line + "\r\n").encode())
        return self.read_reply()

    def close(self):
        self.proc.send_signal(signal.SIGTERM)
        try:
            self.proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        os.close(self.master_fd)
        os.close(self.slave_fd)


CASES = []


def case(cid, name):
    def deco(fn):
        CASES.append((cid, name, fn))
        return fn
    return deco


@case("V01", "connectivity: AT -> OK")
def v01(com):
    return com.send_cmd("AT") == "OK"


@case("V02", "execute form: AT VERSION -> data + OK")
def v02(com):
    reply = com.send_cmd("AT VERSION")
    return (reply.startswith("+VERSION: hdc_lite=1.1.0") and
            "+VERSION: build=" in reply and reply.endswith("OK"))


@case("V03", "query form: AT SETLOGPAUSE? -> paused=0 + OK")
def v03(com):
    return com.send_cmd("AT SETLOGPAUSE?") == \
        "+SETLOGPAUSE: paused=0 (usage: AT SETLOGPAUSE=1|0)\r\nOK"


@case("V04", "set form: AT SETLOGPAUSE=1 -> paused=1, then =0 restores")
def v04(com):
    on = com.send_cmd("AT SETLOGPAUSE=1")
    state = com.send_cmd("AT SETLOGPAUSE?")
    off = com.send_cmd("AT SETLOGPAUSE=0")
    final = com.send_cmd("AT SETLOGPAUSE?")
    return ("paused=1" in on and "paused=1" in state and
            "paused=0" in off and "paused=0" in final)


@case("V05", "command set: MEMINFO/CPUINFO/TASKALLOC/HELP all reply data + OK")
def v05(com):
    checks = {
        "AT MEMINFO": lambda r: r.startswith("+MEMINFO: total=") and r.endswith("OK"),
        "AT CPUINFO": lambda r: r.startswith("+CPUINFO: usage=") and r.endswith("OK"),
        "AT TASKALLOC": lambda r: "+TASKALLOC: id=0 name=" in r and r.endswith("OK"),
        "AT HELP": lambda r: r.count("+HELP: AT ") == 12 and r.endswith("OK"),
    }
    for cmd, check in checks.items():
        reply = com.send_cmd(cmd)
        if not check(reply):
            print("      %s -> %r" % (cmd, reply))
            return False
    return True


@case("V06", "unknown command: AT XXX -> ERROR")
def v06(com):
    return com.send_cmd("AT XXX") == "ERROR"


@case("V07", "non-AT input: HELLO -> ERROR")
def v07(com):
    return com.send_cmd("HELLO") == "ERROR"


@case("V08", "empty line: no reply, channel stays alive")
def v08(com):
    com.send_raw(b"\r\n")
    silent = com.read_reply(timeout=0.6)
    after = com.send_cmd("AT")
    return silent == "" and after == "OK"


@case("V09", "whitespace tolerance: '  AT MEMINFO  ' trimmed and answered")
def v09(com):
    return com.send_cmd("  AT MEMINFO  ").startswith("+MEMINFO: total=")


@case("V10", "sequential interaction: 5 commands one-by-one, replies in order")
def v10(com):
    expected = [
        ("AT", lambda r: r == "OK"),
        ("AT VERSION", lambda r: r.startswith("+VERSION:")),
        ("AT CPUINFO", lambda r: r.startswith("+CPUINFO:")),
        ("AT TASKALLOC", lambda r: r.startswith("+TASKALLOC:")),
        ("AT MEMINFO", lambda r: r.startswith("+MEMINFO:")),
    ]
    for cmd, check in expected:
        reply = com.send_cmd(cmd)
        if not check(reply):
            print("      %s -> %r" % (cmd, reply))
            return False
    return True


@case("V11", "oversized line (300 chars): discarded with ERROR, channel alive")
def v11(com):
    reply = com.send_cmd("AT " + "X" * 300)
    return reply == "ERROR" and com.send_cmd("AT") == "OK"


@case("V12", "case-insensitive: 'at meminfo' and 'AT+MEMINFO' both answer")
def v12(com):
    lower = com.send_cmd("at meminfo")
    plus = com.send_cmd("AT+MEMINFO")
    return (lower.startswith("+MEMINFO: total=") and
            plus.startswith("+MEMINFO: total="))


@case("V13", "binary garbage: 0x00/0xFF bytes tolerated, channel alive")
def v13(com):
    com.send_raw(b"\x00\xff\x00\xfe\r\n")
    com.read_reply(timeout=0.6)
    return com.send_cmd("AT") == "OK"


@case("V14", "invalid port: -d /dev/nonexistent fails cleanly with exit 1")
def v14(com):
    p = subprocess.run([sys.argv[1] if len(sys.argv) > 1 else DEFAULT_BIN,
                        "-d", "/dev/nonexistent", "-b", BAUD],
                       capture_output=True, timeout=5)
    out = (p.stdout + p.stderr).decode(errors="replace")
    return p.returncode == 1 and "init failed" in out


@case("V15", "hidumper: '?', -dm, -dc, -dt all reply sections + OK")
def v15(com):
    checks = {
        "AT HIDUMPER?": lambda r: ("+HIDUMPER: cpu usage" in r and
                                   "+HIDUMPER: mem usage" in r and
                                   "+HIDUMPER: task info" in r),
        "AT HIDUMPER=-dm": lambda r: "+HIDUMPER: mem maxFree=" in r,
        "AT HIDUMPER=-dc": lambda r: "+HIDUMPER: cpu id=0 usage=" in r,
        "AT HIDUMPER=-dt": lambda r: "+HIDUMPER: task id=0 name=" in r,
        "AT HIDUMPER=-dx": lambda r: r == \
            "+HIDUMPER: usage=AT HIDUMPER[?|=-dc|-dm|-dt]\r\nERROR",
    }
    for cmd, check in checks.items():
        reply = com.send_cmd(cmd)
        if not check(reply):
            print("      %s -> %r" % (cmd, reply))
            return False
    return True


@case("V16", "vendor commands: AT PING echoes, AT DEVINFO answers")
def v16(com):
    ping = com.send_cmd("AT PING=hello world")
    devinfo = com.send_cmd("AT DEVINFO")
    hello = com.send_cmd("AT HELLO=oh")
    hello_q = com.send_cmd("AT HELLO?")
    return (ping == "+PING: hello world\r\nOK" and
            devinfo.startswith("+DEVINFO: ") and devinfo.endswith("OK") and
            hello == "+HELLO: hello oh\r\nOK" and
            "+HELLO: called=" in hello_q and hello_q.endswith("OK"))


@case("V17", "time: AT TIME reports uptime with formatted clock")
def v17(com):
    reply = com.send_cmd("AT TIME")
    return (reply.startswith("+TIME: uptime=") and " ms (" in reply and
            reply.endswith("OK"))


@case("V18", "plus form: AT+VERSION equivalent to AT VERSION")
def v18(com):
    return com.send_cmd("AT+VERSION").startswith("+VERSION: hdc_lite=1.1.0")


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_BIN
    print("[verify] binary: %s" % binary)
    com = ComPair(binary)
    print("[verify] virtual COM pair ready, device side = %s, pid=%d\n"
          % (com.slave_path, com.proc.pid))
    passed, failed = [], []
    try:
        for cid, name, fn in CASES:
            try:
                ok = fn(com)
            except Exception as exc:  # noqa: BLE001
                ok = False
                name += " (exception: %s)" % exc
            print("[%s] %s ... %s" % (cid, name, "PASS" if ok else "FAIL"))
            (passed if ok else failed).append(cid)
    finally:
        com.close()
    print("\n[verify] passed %d/%d %s"
          % (len(passed), len(CASES), "(%s)" % ", ".join(failed) if failed else ""))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
