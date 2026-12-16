#!/usr/bin/env python3
# Copyright (c) 2026 Huawei Device Co., Ltd.
# Licensed under the Apache License, Version 2.0 (the "License");
"""Device-side automated test runner for the hdc_lite AT commands.

Sends the case list over a real COM port (or a pty for host simulation),
checks every reply frame and prints a PASS/FAIL summary.

Usage:
    python3 device_test.py -p /dev/ttyUSB0 [-b 115200]
    python3 device_test.py -p COM3 -b 115200

Dependencies: pyserial only. Exit code 0 when every case passed.
Order note: AT REBOOT runs last on purpose (it restarts the device).
"""

import argparse
import re
import sys
import time

try:
    import serial
except ImportError:
    print("[error] pyserial is required: pip3 install pyserial")
    sys.exit(2)

FRAME_TIMEOUT = 3.0  # per-reply timeout, HIDUMPER frames are the largest
REBOOT_RESYNC_SEC = 20.0


class AtSession:
    """Minimal AT client: send one line, read until OK/ERROR."""

    def __init__(self, port, baud):
        self.ser = serial.Serial(port, baud, timeout=0.3)
        self.ser.reset_input_buffer()

    def send(self, cmd, timeout=FRAME_TIMEOUT):
        self.ser.reset_input_buffer()
        self.ser.write((cmd + "\r\n").encode())
        buf = b""
        deadline = time.time() + timeout
        while time.time() < deadline:
            chunk = self.ser.read(256)
            if chunk:
                buf += chunk
                text = buf.decode(errors="replace").strip()
                if text.endswith("OK") or text.endswith("ERROR"):
                    return text
        return buf.decode(errors="replace").strip()

    def reopen(self, port, baud):
        self.ser.close()
        deadline = time.time() + REBOOT_RESYNC_SEC
        while time.time() < deadline:
            time.sleep(1.0)
            try:
                self.ser = serial.Serial(port, baud, timeout=0.3)
                self.ser.reset_input_buffer()
                if self.send("AT", timeout=1.0) == "OK":
                    return True
            except (serial.SerialException, OSError):
                continue
        return False


def field(reply, pattern):
    """First capture group of pattern in reply, or None."""
    m = re.search(pattern, reply)
    return m.group(1) if m else None


def case_connectivity(s):
    return s.send("AT") == "OK"


def case_lower_case(s):
    return s.send("at") == "OK"


def case_plus_form(s):
    return s.send("AT+VERSION").startswith("SDK Version: ")


def case_help(s):
    r = s.send("AT HELP")
    # 10 entries by default; 12 more lines when the vendor command file
    # is compiled in (HELLO/DEVINFO).
    return ("usage:" in r and "AT^HELP" in r and "AT^RAMSTAT" in r
            and r.endswith("OK"))


def case_version(s):
    r = s.send("AT VERSION")
    return "SDK Version: " in r and "Build Time: " in r and r.endswith("OK")


def case_meminfo(s):
    r = s.send("AT MEMINFO")
    return (field(r, r"total=(\d+),used=(\d+),free=(\d+)") is not None
            and "Unit: KB" in r and "Unit: MB" in r and r.endswith("OK"))


def case_cpuinfo(s):
    r = s.send("AT CPUINFO")
    return (field(r, r"Total CPU usage: (\d+\.\d+)%") is not None
            and "TID  TaskName          Usage" in r and r.endswith("OK"))


def case_taskalloc(s):
    r = s.send("AT TASKALLOC")
    return ("TID  Status  Prio" in r and "at_cmd" in r and r.endswith("OK"))


def case_time(s):
    r = s.send("AT TIME")
    # Calendar time preferred (no-RTC boards count up from 1970); the
    # uptime line is the fallback format.
    return ((re.search(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}", r) is not None
             or "uptime=" in r) and r.endswith("OK"))


def case_logpause_cycle(s):
    if "log paused=1" not in s.send("AT SETLOGPAUSE=1"):
        return False
    if "log paused=1" not in s.send("AT SETLOGPAUSE?"):
        return False
    return "log paused=0" in s.send("AT SETLOGPAUSE=0")


def case_logpause_invalid(s):
    r = s.send("AT SETLOGPAUSE=2")
    return "usage:" in r and r.endswith("ERROR")


def case_devinfo(s):
    if not vendor_enabled(s):
        print("        vendor commands not compiled in, skipped")
        return True
    return s.send("AT DEVINFO").startswith("+DEVINFO: ")


def vendor_enabled(s):
    """Vendor commands compile in only with hdc_lite_feature_vendor=true.

    Probe with AT HELLO?: an unknown-command ERROR means the vendor file
    is not compiled in and the vendor cases below are skipped.
    """
    return field(s.send("AT HELLO?"), r"\+HELLO: called=(\d+)") is not None


def case_hello(s):
    if not vendor_enabled(s):
        print("        vendor commands not compiled in, skipped")
        return True
    if s.send("AT HELLO=oh") != "+HELLO: hello oh\r\nOK":
        return False
    return field(s.send("AT HELLO?"), r"\+HELLO: called=(\d+)") is not None


def case_hidumper_all(s):
    r = s.send("AT HIDUMPER=")
    if not ("***** cpu info *****" in r and "***** mem info *****" in r
            and "***** task info *****" in r and r.endswith("OK")):
        return False
    # Withdrawn "?" spelling answers the usage hint + ERROR; an unknown
    # option is answered by hidumper_lite's Usage + ERROR.
    q = s.send("AT HIDUMPER?")
    if not ("usage: AT+HIDUMPER=" in q and q.endswith("ERROR")):
        return False
    x = s.send("AT HIDUMPER=-dx")
    return "Usage:" in x and x.endswith("ERROR")


def case_unknown(s):
    return s.send("AT XXX") == "ERROR"


def case_not_at(s):
    return s.send("HELLO") == "ERROR"


def case_oversize(s):
    return s.send("AT " + "X" * 300) == "ERROR" and s.send("AT") == "OK"


def case_consistency(s):
    """Single commands vs HIDUMPER details share the same kernel sources."""
    r_cpu = s.send("AT CPUINFO")
    r_mem = s.send("AT MEMINFO")
    r_task = s.send("AT TASKALLOC")
    r_dc = s.send("AT HIDUMPER=-dc")
    r_dm = s.send("AT HIDUMPER=-dm")
    r_dt = s.send("AT HIDUMPER=-dt")
    checks = [
        # MEMINFO total == -dm "pool size" (same LOS pool size counter).
        (field(r_mem, r"total=(\d+)")
         == field(r_dm, r"pool size\s+(\d+)"), "MEMINFO total == -dm pool size"),
        # The AT task shows up in both our task table and hidumper's.
        ("at_cmd" in r_task and "at_cmd" in r_dt, "task table contains at_cmd"),
        # CPU summary present on both sides (formats differ by design).
        (field(r_cpu, r"Total CPU usage: (\d+\.\d+)%") is not None
         and "system cpu usage since boot" in r_dc, "CPU summary on both sides"),
    ]
    failed = [name for ok, name in checks if not ok]
    if failed:
        print("        mismatch: %s" % ", ".join(failed))
        return False
    return True


def case_reboot(s, port, baud):
    if not s.send("AT REBOOT", timeout=5.0).endswith("OK"):
        return False
    return s.reopen(port, baud)


CASES = [
    ("T01", "connectivity AT -> OK", case_connectivity),
    ("T02", "lower-case 'at' -> OK", case_lower_case),
    ("T03", "plus form AT+VERSION", case_plus_form),
    ("T04", "AT HELP lists commands", case_help),
    ("T05", "AT VERSION reports build", case_version),
    ("T06", "AT MEMINFO totals", case_meminfo),
    ("T07", "AT CPUINFO usage", case_cpuinfo),
    ("T08", "AT TASKALLOC list", case_taskalloc),
    ("T09", "AT TIME uptime", case_time),
    ("T10", "SETLOGPAUSE set/query/restore", case_logpause_cycle),
    ("T11", "SETLOGPAUSE invalid param -> ERROR", case_logpause_invalid),
    ("T12", "vendor AT DEVINFO (needs feature_vendor)", case_devinfo),
    ("T14", "vendor AT HELLO + call count (needs feature_vendor)", case_hello),
    ("T15", "HIDUMPER= three sections", case_hidumper_all),
    ("T16", "unknown cmd -> ERROR", case_unknown),
    ("T17", "non-AT input -> ERROR", case_not_at),
    ("T18", "oversized line -> ERROR, alive", case_oversize),
    ("T19", "single cmd == HIDUMPER detail", case_consistency),
    ("T20", "REBOOT + auto resync (last)", case_reboot),
]


def run_cases(s, port, baud):
    passed, failed = [], []
    for cid, name, fn in CASES:
        try:
            ok = fn(s, port, baud) if fn is case_reboot else fn(s)
        except Exception as exc:  # noqa: BLE001
            ok = False
            name += " (exception: %s)" % exc
        print("[%s] %-38s ... %s" % (cid, name, "PASS" if ok else "FAIL"))
        (passed if ok else failed).append(cid)
    return passed, failed


def main():
    parser = argparse.ArgumentParser(description="hdc_lite AT device test runner")
    parser.add_argument("-p", "--port", required=True, help="COM port, e.g. COM3 or /dev/ttyUSB0")
    parser.add_argument("-b", "--baud", type=int, default=115200)
    args = parser.parse_args()

    try:
        s = AtSession(args.port, args.baud)
    except serial.SerialException as exc:
        print("[error] open %s failed: %s" % (args.port, exc))
        return 1
    if s.send("AT") != "OK":
        print("[error] link check failed (no AT -> OK), check port/baud/firmware")
        return 1

    print("[test] %s @ %d baud, %d cases\n" % (args.port, args.baud, len(CASES)))
    passed, failed = run_cases(s, args.port, args.baud)
    print("\n[test] passed %d/%d %s"
          % (len(passed), len(CASES), "(%s)" % ", ".join(failed) if failed else ""))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
