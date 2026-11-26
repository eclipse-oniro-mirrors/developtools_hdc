#!/usr/bin/env python3
# Copyright (c) 2026 Huawei Device Co., Ltd.
# Licensed under the Apache License, Version 2.0 (the "License");
"""Host-side smoke test for hdc_lite AT channel without real hardware.

Creates a pseudo-terminal pair to emulate a COM link:
  - master side acts as the PC serial tool (sends AT commands, reads replies)
  - slave side is opened by the at_core host binary as its "COM port"

Usage: python3 host_pty_test.py [path-to-at_core]
Exit code 0 when every command got a reply, 1 otherwise.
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
COMMANDS = ["AT", "AT VERSION", "AT MEMINFO", "AT CPUINFO", "AT TASKALLOC",
            "AT TIME", "AT HIDUMPER?", "AT PING=ok", "AT+HELP", "AT+XXX"]
REPLY_TIMEOUT = 2.0


def read_reply(master_fd, timeout=REPLY_TIMEOUT):
    """Read until the channel goes quiet for 0.2s or timeout expires."""
    buf = b""
    deadline = time.time() + timeout
    while time.time() < deadline:
        r, _, _ = select.select([master_fd], [], [], 0.2)
        if not r:
            if buf:
                break  # channel quiet, reply complete
            continue
        try:
            chunk = os.read(master_fd, 4096)
        except OSError:
            break
        if not chunk:
            break
        buf += chunk
    return buf.decode("utf-8", errors="replace").strip()


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_BIN
    master_fd, slave_fd = pty.openpty()
    slave_path = os.ttyname(slave_fd)
    print("[test] virtual COM pair ready, device side = %s" % slave_path)

    proc = subprocess.Popen(
        [binary, "-d", slave_path, "-b", BAUD],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    time.sleep(0.5)  # let at_core open the port and enter the channel loop
    if proc.poll() is not None:
        out = proc.stdout.read().decode(errors="replace")
        print("[test] at_core exited early:\n%s" % out)
        return 1
    print("[test] at_core running, pid=%d" % proc.pid)

    results = {}
    try:
        for cmd in COMMANDS:
            os.write(master_fd, (cmd + "\r\n").encode())
            reply = read_reply(master_fd)
            results[cmd] = reply
            print("\n>>> %s" % cmd)
            print(reply if reply else "[test] NO REPLY")
    finally:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill()
        os.close(master_fd)
        os.close(slave_fd)

    ok = all(results.get(c) for c in COMMANDS)
    print("\n[test] %s" % ("ALL COMMANDS REPLIED" if ok else "SOME COMMANDS GOT NO REPLY"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
