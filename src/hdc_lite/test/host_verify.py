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

Expectations match the current implementation (README "响应格式约定"):
builtin commands answer in their native formats (no "+NAME:" prefix);
vendor commands keep the "+NAME: " prefix; HIDUMPER delegates to
hidumper_lite (host build: the at_port_posix.c stub echoes the
delegation) and the withdrawn "?" spelling answers usage + ERROR.

Usage: python3 host_verify.py [path-to-at_core]
Exit code 0 when every case passed, 1 otherwise.
"""

import os
import pty
import re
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


@case("V02", "execute form: AT VERSION -> version lines + OK")
def v02(com):
    reply = com.send_cmd("AT VERSION")
    return (reply.startswith("SDK Version: ") and
            "hdc_lite Version: 1.1.0" in reply and
            "Build Time: " in reply and reply.endswith("OK"))


@case("V03", "query form: AT SETLOGPAUSE? -> log paused=0 + OK")
def v03(com):
    reply = com.send_cmd("AT SETLOGPAUSE?")
    return "log paused=0" in reply and reply.endswith("OK")


@case("V04", "set form: AT SETLOGPAUSE=1 -> paused=1, then =0 restores")
def v04(com):
    on = com.send_cmd("AT SETLOGPAUSE=1")
    state = com.send_cmd("AT SETLOGPAUSE?")
    off = com.send_cmd("AT SETLOGPAUSE=0")
    final = com.send_cmd("AT SETLOGPAUSE?")
    return ("log paused=1" in on and "log paused=1" in state and
            "log paused=0" in off and "log paused=0" in final)


@case("V05", "command set: MEMINFO/CPUINFO/TASKALLOC/HELP all reply data + OK")
def v05(com):
    checks = {
        "AT MEMINFO": lambda r: r.startswith("Unit: Byte") and r.endswith("OK"),
        "AT CPUINFO": lambda r: r.startswith("Total CPU usage: ") and r.endswith("OK"),
        "AT TASKALLOC": lambda r: ("TID  Status  Prio" in r and
                                   "at_cmd" in r and r.endswith("OK")),
        "AT HELP": lambda r: (r.startswith("usage:") and
                              r.count("AT^") >= 11 and
                              "AT^HDC_LITE" in r and "AT^RAMSTAT" in r and
                              r.endswith("OK")),
        # 11 builtin entries in the coexistence build (HELP, VERSION,
        # MEMINFO, CPUINFO, TASKALLOC, SETLOGPAUSE, TIME, REBOOT,
        # HIDUMPER, RAMSTAT, HDC_LITE); no vendor entry is compiled in.
        # Asserting the essential entries instead of an exact count keeps
        # the case green across vendor builds.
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
    return com.send_cmd("  AT MEMINFO  ").startswith("Unit: Byte")


@case("V10", "sequential interaction: 5 commands one-by-one, replies in order")
def v10(com):
    expected = [
        ("AT", lambda r: r == "OK"),
        ("AT VERSION", lambda r: r.startswith("SDK Version: ")),
        ("AT CPUINFO", lambda r: r.startswith("Total CPU usage: ")),
        ("AT TASKALLOC", lambda r: r.startswith("TID  Status")),
        ("AT MEMINFO", lambda r: r.startswith("Unit: Byte")),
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
    return (lower.startswith("Unit: Byte") and
            plus.startswith("Unit: Byte"))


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


@case("V15", "hidumper: '='/-dm/-dc/-dt delegate, -df and '?' answer ERROR")
def v15(com):
    checks = {
        # Host build: OH_Hidumper_StartCmd is the at_port_posix.c stub that
        # echoes the delegation; the device side prints hidumper_lite's
        # native "***** xxx info *****" sections instead.
        "AT HIDUMPER=": lambda r: ("StartCmd stub" in r and
                                   "arg[0]=hidumper" in r and r.endswith("OK")),
        "AT HIDUMPER=-dm": lambda r: "arg[1]=-dm" in r and r.endswith("OK"),
        "AT HIDUMPER=-dc": lambda r: "arg[1]=-dc" in r and r.endswith("OK"),
        "AT HIDUMPER=-dt": lambda r: "arg[1]=-dt" in r and r.endswith("OK"),
        # -df is rejected locally (no fault-log source on this platform).
        "AT HIDUMPER=-df": lambda r: r == \
            "fault log dump: no data source on this platform\r\nERROR",
        # The "?" spelling is withdrawn: usage hint + ERROR.
        "AT HIDUMPER?": lambda r: r == \
            "usage: AT+HIDUMPER= (dump all) or AT+HIDUMPER=-dc|-dm|-dt|-h\r\nERROR",
    }
    for cmd, check in checks.items():
        reply = com.send_cmd(cmd)
        if not check(reply):
            print("      %s -> %r" % (cmd, reply))
            return False
    return True


@case("V16", "vendor commands: AT HELLO greets, AT DEVINFO answers")
def v16(com):
    # No vendor source is compiled in by default; probe first and
    # skip cleanly when the binary carries no vendor commands.
    hello_q = com.send_cmd("AT HELLO?")
    if "+HELLO: called=" not in hello_q:
        print("      vendor commands not compiled in, skipped")
        return True
    devinfo = com.send_cmd("AT DEVINFO")
    hello = com.send_cmd("AT HELLO=oh")
    return (devinfo.startswith("+DEVINFO: ") and devinfo.endswith("OK") and
            hello == "+HELLO: hello oh\r\nOK" and
            "+HELLO: called=" in hello_q and hello_q.endswith("OK"))


@case("V17", "time: AT TIME reports calendar time YYYY-MM-DD HH:MM:SS")
def v17(com):
    reply = com.send_cmd("AT TIME")
    return (re.match(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}", reply) is not None and
            reply.endswith("OK"))


@case("V18", "plus form: AT+VERSION equivalent to AT VERSION")
def v18(com):
    return com.send_cmd("AT+VERSION").startswith("SDK Version: ")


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
