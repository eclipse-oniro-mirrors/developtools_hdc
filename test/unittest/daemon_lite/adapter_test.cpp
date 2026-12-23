/*
 * Copyright (C) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OR ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
// Tier 0 first batch: adapter/small — the lite-only 7-interface adapter layer, no L2 UT exists.
// Covers: App command assembly (pure strings), Memory quota gate (including the
// failure-leaves-original-intact contract), Property file backend (param.cfg parse/write-back,
// fixed path controlled via LiteUT::PropFileGuard), Shell PTY spawning (full fork/ptmx/exec
// chain), and Uart/Usb service-factory lifecycles (no device node/ffs on the host; the failure
// paths must not crash or hang).
#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <cstdint>
#include <securec.h>
#include <cstring>
#include <fstream>
#include <iterator>
#include <poll.h>
#include <sys/wait.h>
#include <unistd.h>

#include "daemon.h"
#include "hdc_app.h"
#include "hdc_memory.h"
#include "hdc_property.h"
#include "hdc_shell.h"
#include "hdc_uart.h"
#include "hdc_usb.h"
#include "lite_prop_helper.h"

using namespace testing::ext;
using namespace testing;

namespace Hdc {
// ---------------- App: bm command assembly ----------------

class HdcLiteAdapterAppTest : public testing::Test {
public:
    static void SetUpTestCase(void) {}
    static void TearDownTestCase(void) {}
    void SetUp() {}
    void TearDown() {}
};

// install basic mode: -p is appended automatically when options are empty (hdc install x.hap --> bm install -p x.hap)
HWTEST_F(HdcLiteAdapterAppTest, AppInstallCmd_BasicMode, TestSize.Level1)
{
    EXPECT_EQ(Adapter::AppInstallCmd("", "x.hap"), std::string("bm install  -p x.hap"));
}

// install basic mode: plain options without -p/-s are passed through up front
HWTEST_F(HdcLiteAdapterAppTest, AppInstallCmd_PlainOptionKeepsBasicMode, TestSize.Level1)
{
    EXPECT_EQ(Adapter::AppInstallCmd("-r", "x.hap"), std::string("bm install -r -p x.hap"));
}

// install advanced mode: no extra -p when the caller already passes -p/-s
HWTEST_F(HdcLiteAdapterAppTest, AppInstallCmd_AdvancedMode, TestSize.Level1)
{
    EXPECT_EQ(Adapter::AppInstallCmd("-p x.hap -r", "y.hap"), std::string("bm install -p x.hap -r y.hap"));
    EXPECT_EQ(Adapter::AppInstallCmd("-s path", "x.hap"), std::string("bm install -s path x.hap"));
}

// uninstall basic mode: -n is appended automatically
HWTEST_F(HdcLiteAdapterAppTest, AppUninstallCmd_BasicMode, TestSize.Level1)
{
    EXPECT_EQ(Adapter::AppUninstallCmd("", "com.xx.xx"), std::string("bm uninstall  -n com.xx.xx"));
    EXPECT_EQ(Adapter::AppUninstallCmd("-s", "com.xx.xx"), std::string("bm uninstall -s -n com.xx.xx"));
}

// uninstall advanced mode: passed through unchanged when the caller already passes -n
HWTEST_F(HdcLiteAdapterAppTest, AppUninstallCmd_AdancedMode, TestSize.Level1)
{
    EXPECT_EQ(Adapter::AppUninstallCmd("-n com.xx.xx", ""), std::string("bm uninstall -n com.xx.xx "));
}

// ---------------- Memory: quota gate ----------------

class HdcLiteAdapterMemTest : public testing::Test {
public:
    static void SetUpTestCase(void) {}
    static void TearDownTestCase(void) {}
    void SetUp() {}
    void TearDown() {}
};

// G.MEM.01 gate: 0 and over-cap (64MB sanity cap) are always rejected
HWTEST_F(HdcLiteAdapterMemTest, MemAlloc_ZeroAndOversizeRejected, TestSize.Level1)
{
    EXPECT_EQ(Adapter::MemAlloc(0), nullptr);
    EXPECT_EQ(Adapter::MemAlloc(64ULL * 1024 * 1024 + 1), nullptr);
}

// A regular allocation is writable, readable and freeable (also proves no overrun under ASAN)
HWTEST_F(HdcLiteAdapterMemTest, MemAlloc_Roundtrip, TestSize.Level1)
{
    uint8_t *p = static_cast<uint8_t *>(Adapter::MemAlloc(1024));
    ASSERT_NE(p, nullptr);
    errno_t rc = memset_s(p, 1024, 0xA5, 1024);
    EXPECT_EQ(rc, EOK);
    EXPECT_EQ(p[0], 0xA5);
    EXPECT_EQ(p[1023], 0xA5);
    Adapter::MemFree(p);
}

// calloc: zero-element rejected, multiplication overflow rejected, normal path zeroed
HWTEST_F(HdcLiteAdapterMemTest, MemCalloc_GuardsAndZeroed, TestSize.Level1)
{
    EXPECT_EQ(Adapter::MemCalloc(0, 16), nullptr);
    EXPECT_EQ(Adapter::MemCalloc(16, 0), nullptr);
    // count * size can only come from a corrupted length computation: the multiplication
    // overflow must be intercepted before allocation
    EXPECT_EQ(Adapter::MemCalloc(SIZE_MAX / 2, SIZE_MAX / 2), nullptr);
    uint8_t *p = static_cast<uint8_t *>(Adapter::MemCalloc(16, 16));
    ASSERT_NE(p, nullptr);
    for (size_t i = 0; i < 16 * 16; ++i) {
        EXPECT_EQ(p[i], 0) << "offset " << i;
    }
    Adapter::MemFree(p);
}

// realloc(p, 0) semantics: frees and reports failure (returns nullptr)
HWTEST_F(HdcLiteAdapterMemTest, MemRealloc_ZeroSizeFreesAndFails, TestSize.Level1)
{
    void *p = Adapter::MemAlloc(64);
    ASSERT_NE(p, nullptr);
    EXPECT_EQ(Adapter::MemRealloc(p, 0), nullptr);
}

// Grow preserves content, shrink truncates (the core contract a grow-copy realloc emulation must keep)
HWTEST_F(HdcLiteAdapterMemTest, MemRealloc_GrowPreservesShrinkTruncates, TestSize.Level1)
{
    char *p = static_cast<char *>(Adapter::MemAlloc(100));
    ASSERT_NE(p, nullptr);
    errno_t rc = memset_s(p, 100, 'A', 100);
    EXPECT_EQ(rc, EOK);
    char *q = static_cast<char *>(Adapter::MemRealloc(p, 200));
    ASSERT_NE(q, nullptr);
    for (int i = 0; i < 100; ++i) {
        EXPECT_EQ(q[i], 'A') << "grow lost byte " << i;
    }
    char *r = static_cast<char *>(Adapter::MemRealloc(q, 50));
    ASSERT_NE(r, nullptr);
    for (int i = 0; i < 50; ++i) {
        EXPECT_EQ(r[i], 'A') << "shrink lost byte " << i;
    }
    Adapter::MemFree(r);
}

// Failure leaves the original intact: after an over-cap realloc fails, the original block stays
// valid and unchanged (same as realloc)
HWTEST_F(HdcLiteAdapterMemTest, MemRealloc_FailureLeavesOriginalIntact, TestSize.Level1)
{
    char *p = static_cast<char *>(Adapter::MemAlloc(32));
    ASSERT_NE(p, nullptr);
    errno_t rc = memset_s(p, 32, 'B', 32);
    EXPECT_EQ(rc, EOK);
    EXPECT_EQ(Adapter::MemRealloc(p, 64ULL * 1024 * 1024 + 1), nullptr);
    for (int i = 0; i < 32; ++i) {
        EXPECT_EQ(p[i], 'B') << "failed realloc touched byte " << i;
    }
    Adapter::MemFree(p);
}

// (nullptr, n) is equivalent to malloc
HWTEST_F(HdcLiteAdapterMemTest, MemRealloc_NullPtrActsAsMalloc, TestSize.Level1)
{
    char *p = static_cast<char *>(Adapter::MemRealloc(nullptr, 64));
    ASSERT_NE(p, nullptr);
    p[0] = 'x';
    EXPECT_EQ(p[0], 'x');
    Adapter::MemFree(p);
}

// ---------------- Property: param.cfg file backend ----------------

class HdcLiteAdapterPropTest : public testing::Test {
public:
    static void SetUpTestCase(void) {}
    static void TearDownTestCase(void) {}
    void SetUp() {}
    void TearDown() {}
    LiteUT::PropFileGuard guard;
};

// Missing file: fail-safe contract (P0 #69) — returns false, yet out still gets the built-in
// default; security-sensitive callers (GetAuthByPassValue) must treat "missing" as "auth needed"
HWTEST_F(HdcLiteAdapterPropTest, PropertyGet_MissingKey_ReturnsFalse_FillsDefault, TestSize.Level1)
{
    ASSERT_TRUE(guard.Remove());
    std::string out = "@@sentinel@@";
    EXPECT_FALSE(Adapter::PropertyGet("persist.hdc.mode", out, "usb"));
    EXPECT_EQ(out, std::string("usb"));
    EXPECT_FALSE(Adapter::PropertyGet("persist.hdc.mode", out, nullptr));
    EXPECT_EQ(out, std::string(""));
}

// Parse contract: tight key=value format (spaces around '=' never match; the parser only trims
// the whole line and the value), exact key match never hits a longer key, '#' comments ignored
HWTEST_F(HdcLiteAdapterPropTest, PropertyGet_ParsesFileContent, TestSize.Level1)
{
    if (!guard.Writable()) {
        GTEST_SKIP() << "/etc/hdc_lite not writable on this host";
    }
    ASSERT_TRUE(guard.Write("# comment line\n"
                            "persist.hdc.mode=uart \n"
                            "persist.hdc.mode2=usb\n"
                            "\n"
                            "# persist.hdc.mode=all\n"
                            "spaced.key = x\n"));
    std::string out;
    EXPECT_TRUE(Adapter::PropertyGet("persist.hdc.mode", out, "dft"));
    EXPECT_EQ(out, std::string("uart")); // trailing whitespace trimmed from the value
    EXPECT_TRUE(Adapter::PropertyGet("persist.hdc.mode2", out, "dft"));
    EXPECT_EQ(out, std::string("usb")); // no prefix crosstalk: mode does not eat mode2's line
    EXPECT_FALSE(Adapter::PropertyGet("absent.key", out, "dft"));
    EXPECT_EQ(out, std::string("dft")); // the same key inside a comment never hits; missing goes fail-safe
    EXPECT_FALSE(Adapter::PropertyGet("spaced.key", out, "dft"));
    EXPECT_EQ(out, std::string("dft")); // space left of '=' means an illegal format, default is used
}

// Write-back contract: overwrites the target key and keeps the other lines and comments
// (the ops scenario of changing the mode with a one-line echo)
HWTEST_F(HdcLiteAdapterPropTest, PropertySet_OverwriteKeepsOthers, TestSize.Level1)
{
    if (!guard.Writable()) {
        GTEST_SKIP() << "/etc/hdc_lite not writable on this host";
    }
    ASSERT_TRUE(guard.Write("# board config\npersist.hdc.mode=usb\nother.key=v1\n"));
    EXPECT_TRUE(Adapter::PropertySet("persist.hdc.mode", "all"));
    std::string out;
    EXPECT_TRUE(Adapter::PropertyGet("persist.hdc.mode", out, ""));
    EXPECT_EQ(out, std::string("all"));
    EXPECT_TRUE(Adapter::PropertyGet("other.key", out, ""));
    EXPECT_EQ(out, std::string("v1"));
    // Comment lines survive the write-back
    std::ifstream f(LiteUT::PROP_FILE);
    std::string content((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    EXPECT_NE(content.find("# board config"), std::string::npos);
    // The old value line is dropped (no duplicate keys)
    EXPECT_EQ(content.find("persist.hdc.mode=usb"), std::string::npos);
}

// PropertyGetUint: the file backend always returns the default (reserved interface, to be
// implemented once the parameter service is wired in)
HWTEST_F(HdcLiteAdapterPropTest, PropertyGetUint_AlwaysDefault, TestSize.Level1)
{
    if (guard.Writable()) {
        ASSERT_TRUE(guard.Write("persist.hdc.uv.threads=8\n"));
    }
    EXPECT_EQ(Adapter::PropertyGetUint("persist.hdc.uv.threads", 4), 4U);
}

// DeviceReboot allowlist: oversize and unauthorized targets must be rejected (no write side effects)
HWTEST_F(HdcLiteAdapterPropTest, DeviceReboot_RejectsOversizeAndUnknown, TestSize.Level1)
{
    EXPECT_FALSE(Adapter::DeviceReboot("0123456789abcd")); // 13 > 12
    EXPECT_FALSE(Adapter::DeviceReboot("evil_target"));
    if (guard.Writable()) {
        ASSERT_TRUE(guard.Remove());
        EXPECT_FALSE(Adapter::DeviceReboot("evil_target"));
        EXPECT_FALSE(LiteUT::PropFileGuard::Exists()); // rejected paths write no file
    }
}

// DeviceReboot authorized path: empty command -> "reboot", a target -> "reboot,<cmd>" (persisted via powerctrl)
HWTEST_F(HdcLiteAdapterPropTest, DeviceReboot_WritesPowerctrlReason, TestSize.Level1)
{
    if (!guard.Writable()) {
        GTEST_SKIP() << "/etc/hdc_lite not writable on this host";
    }
    ASSERT_TRUE(guard.Remove());
    EXPECT_TRUE(Adapter::DeviceReboot(""));
    std::string out;
    EXPECT_TRUE(Adapter::PropertyGet("ohos.startup.powerctrl", out, ""));
    EXPECT_EQ(out, std::string("reboot"));
    EXPECT_TRUE(Adapter::DeviceReboot("recovery"));
    EXPECT_TRUE(Adapter::PropertyGet("ohos.startup.powerctrl", out, ""));
    EXPECT_EQ(out, std::string("reboot,recovery"));
}

// ---------------- Shell: PTY spawning ----------------

class HdcLiteAdapterShellTest : public testing::Test {
public:
    static void SetUpTestCase(void) {}
    static void TearDownTestCase(void) {}
    void SetUp() {}
    void TearDown() {}

protected:
    // Longest blocking wait for the first chunk (PTY output may arrive slowly)
    static constexpr int readHeadWaitMs = 3000;
    // Short trailing wait after the first chunk: fragments have arrived, a brief quiet gap is enough
    static constexpr int readTailWaitMs = 100;

    // Reads the master fd with a timeout so a broken peer cannot hang the whole suite
    static std::string ReadAll(int fd, int timeoutMs)
    {
        std::string out;
        char buf[512];
        struct pollfd pfd { fd, POLLIN, 0 };
        while (poll(&pfd, 1, timeoutMs) == 1 && (pfd.revents & POLLIN)) {
            ssize_t n = read(fd, buf, sizeof(buf));
            if (n <= 0) {
                break;
            }
            out.append(buf, n);
            timeoutMs = readTailWaitMs;
        }
        return out;
    }
    // Reaps the child and returns its exit code (zombies would poison later waitpid calls)
    static int Reap(pid_t pid)
    {
        int status = -1;
        EXPECT_EQ(waitpid(pid, &status, 0), pid);
        return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    }
};

// Argument guards: null cmd/outPid returns -1 directly
HWTEST_F(HdcLiteAdapterShellTest, ShellSpawnPty_NullArgsRejected, TestSize.Level1)
{
    int pid = 0;
    EXPECT_EQ(Adapter::ShellSpawnPty(nullptr, "sh", nullptr, nullptr, &pid), -1);
    EXPECT_EQ(Adapter::ShellSpawnPty("/bin/sh", "sh", nullptr, nullptr, nullptr), -1);
}

// Note: hdc_shell.h comments claim arg0/arg1 are argv[0]/argv[1], but ChildForkDo's
// execl(cmd, cmd, arg0, arg1, nullptr) puts them at argv[1]/argv[2] (shell.cpp passing "-"
// as a placeholder relies on this) — the header comment diverges from the implementation;
// the cases below pin the real semantics.

// Full chain: ptmx alloc -> fork -> exec /bin/sh -c, output returns via the PTY master, child exits normally
HWTEST_F(HdcLiteAdapterShellTest, ShellSpawnPty_SpawnEchoAndReap, TestSize.Level1)
{
    int pid = 0;
    int master = Adapter::ShellSpawnPty("/bin/sh", "-c", "echo lite_ut_marker_9f3a", nullptr, &pid);
    ASSERT_GE(master, 0);
    EXPECT_GT(pid, 1);
    EXPECT_NE(ReadAll(master, readHeadWaitMs).find("lite_ut_marker_9f3a"), std::string::npos);
    close(master);
    EXPECT_EQ(Reap(pid), 0);
}

// PTY bidirectional semantics: master write -> cat stdin -> cat echo -> master read
// (arg0 is nullptr: the execl varargs list ends at null, cat gets an argument-free argv and
// purely echoes stdin)
HWTEST_F(HdcLiteAdapterShellTest, ShellSpawnPty_PtyRoundtrip, TestSize.Level1)
{
    int pid = 0;
    int master = Adapter::ShellSpawnPty("/bin/cat", nullptr, nullptr, nullptr, &pid);
    ASSERT_GE(master, 0);
    ASSERT_EQ(write(master, "ping\n", 5), 5);
    EXPECT_NE(ReadAll(master, readHeadWaitMs).find("ping"), std::string::npos);
    close(master); // cat exits on EOF
    Reap(pid);
}

// workDir contract: the child chdir(workDir)s before exec
HWTEST_F(HdcLiteAdapterShellTest, ShellSpawnPty_WorkDirHonored, TestSize.Level1)
{
    int pid = 0;
    int master = Adapter::ShellSpawnPty("/bin/sh", "-c", "pwd", "/tmp", &pid);
    ASSERT_GE(master, 0);
    EXPECT_NE(ReadAll(master, readHeadWaitMs).find("/tmp"), std::string::npos);
    close(master);
    EXPECT_EQ(Reap(pid), 0);
}

// exec-failure path: fork succeeded so the master fd is still returned; the child prints the
// "execl failed" log to the PTY (stdout already dup2'd to the pts) then _exit(0) — the read
// does not hang and the exit code is 0
HWTEST_F(HdcLiteAdapterShellTest, ShellSpawnPty_BadExeStillReturnsFd, TestSize.Level1)
{
    int pid = 0;
    int master = Adapter::ShellSpawnPty("/nonexistent/hdcd_ut_xyz", nullptr, nullptr, nullptr, &pid);
    ASSERT_GE(master, 0);
    (void)ReadAll(master, readHeadWaitMs); // may contain failure log lines; only proves no hang
    close(master);
    EXPECT_EQ(Reap(pid), 0);
}

// ---------------- Uart/Usb: service-factory lifecycles (no devices on host) ----------------

class HdcLiteAdapterServTest : public testing::Test {
public:
    static void SetUpTestCase(void) {}
    static void TearDownTestCase(void) {}
    void SetUp() {}
    void TearDown() {}
};

// UART null guards: null owner -> nullptr; the other interfaces tolerate nullptr
HWTEST_F(HdcLiteAdapterServTest, UartServ_NullGuards, TestSize.Level1)
{
    EXPECT_EQ(Adapter::UartServCreate(nullptr), nullptr);
    EXPECT_NO_FATAL_FAILURE(Adapter::UartServDestroy(nullptr));
    EXPECT_FALSE(Adapter::UartServInitial(nullptr));
    EXPECT_NO_FATAL_FAILURE(Adapter::UartServStop(nullptr));
    EXPECT_NO_FATAL_FAILURE(Adapter::UartServOnNewHandshakeOK(nullptr, 1));
}

// UART full lifecycle (no /dev/ttyAMA* on host: Initial's internal open fails and exits early,
// the outer contract is unchanged)
HWTEST_F(HdcLiteAdapterServTest, UartServ_LifecycleHostNoDevice, TestSize.Level1)
{
    HdcDaemon daemon(false, 2);
    Adapter::UartServHandle serv = Adapter::UartServCreate(&daemon);
    ASSERT_NE(serv, nullptr);
    // Contract note: UartServInitial always returns true for a non-null handle (the inner
    // Initial's -1 is not propagated, unlike hdc_uart.h's "false on failure") — pinning the
    // current behaviour; callers must not rely on the return value for error detection
    EXPECT_TRUE(Adapter::UartServInitial(serv));
    EXPECT_NO_FATAL_FAILURE(Adapter::UartServStop(serv));
    EXPECT_NO_FATAL_FAILURE(Adapter::UartServDestroy(serv));
}

// USB null guards (note: UsbServCreate does not check owner, asymmetric with the UART factory — observation)
HWTEST_F(HdcLiteAdapterServTest, UsbServ_NullGuards, TestSize.Level1)
{
    Adapter::UsbServHandle serv = Adapter::UsbServCreate(nullptr);
    EXPECT_NO_FATAL_FAILURE(Adapter::UsbServDestroy(serv));
    EXPECT_FALSE(Adapter::UsbServInitial(nullptr));
    EXPECT_NO_FATAL_FAILURE(Adapter::UsbServStop(nullptr));
    EXPECT_NO_FATAL_FAILURE(Adapter::UsbServOnNewHandshakeOK(nullptr, 1));
    EXPECT_NO_FATAL_FAILURE(Adapter::UsbServOnSessionFreeFinally(nullptr, nullptr));
}

// USB full lifecycle (no ffs on host: Initial's internal access(ep0) fails and exits early,
// no resource leak, no hang)
HWTEST_F(HdcLiteAdapterServTest, UsbServ_LifecycleHostNoFFS, TestSize.Level1)
{
    HdcDaemon daemon(false, 2);
    Adapter::UsbServHandle serv = Adapter::UsbServCreate(&daemon);
    ASSERT_NE(serv, nullptr);
    EXPECT_TRUE(Adapter::UsbServInitial(serv)); // same as UART: always-true contract, see above
    EXPECT_NO_FATAL_FAILURE(Adapter::UsbServStop(serv));
    EXPECT_NO_FATAL_FAILURE(Adapter::UsbServDestroy(serv));
}
} // namespace Hdc
