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
// Tier 0 first batch: main.cpp divergent behaviour — daemon_lite-only startup semantics
// relative to L2 (all channels start without config, ForkChildCheck property reads, the
// privilege-drop path). main.cpp guards int main() with #ifndef UNIT_TEST (same precedent as
// L2 test/BUILD.gn's UNIT_TEST); helpers are not declared in headers, so they are extern'd here.
#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

#include "lite_prop_helper.h"

using namespace testing::ext;
using namespace testing;

namespace Hdc {
// main.cpp internal helpers (not declared in headers, resolved at link time)
std::string DaemonUsage();
bool GetDaemonCommandlineOptions(int argc, const char *argv[]);
void CheckTcpAndUSBSwitch();
void DisableTcpAndUSB();
bool NeedDropRootPrivileges();
bool ForkChildCheck(int argc, const char *argv[]);
gid_t *AllocAndFillGids(const vector<const char *> &groupsNames);

namespace {
// Environment switch for probe re-exec: normal batch runs never enter; only the forked child carries it
constexpr const char *PROBE_ENV = "LITE_UT_MAIN_PROBE";

// Probe exit-code contract: observed by the parent via waitpid/WEXITSTATUS (RunProbe's return)
constexpr int PROBE_EXIT_EXEC_FAIL = 97;  // execl itself failed, the probe case never ran
constexpr int PROBE_EXIT_PARSED = 7;      // -i parsed normally, the function returned (fixed contract)
constexpr int PROBE_EXIT_PARSE_ERR = 8;   // the function returned but parsing failed (another regression shape)

// fork + execl(/proc/self/exe): the child is a fresh single-threaded image running only the
// filter-matched hidden probe cases. The function under test must not be called directly in a
// forked child — the product path's exit(0) would flush stdio locks copied from the
// multi-threaded parent and waitpid would hang forever (observed in practice).
// Return: 0 = child exited cleanly via exit(0) (expected), 1 = case failed (function returned),
// -1 = probe failed to start
int RunProbe(const char *caseName)
{
    pid_t pid = fork();
    if (pid < 0) {
        return -1;
    }
    if (pid == 0) {
        setenv(PROBE_ENV, "1", 1); // the child's environment copy, only tells probe cases they are "in place"
        // fd-level silence (bypassing stdio to avoid any lock semantics)
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        std::string filter = std::string("--gtest_filter=") + caseName;
        execl("/proc/self/exe", "hdcd_lite_ut", filter.c_str(), nullptr);
        _exit(PROBE_EXIT_EXEC_FAIL); // execl failed
    }
    int status = -1;
    if (waitpid(pid, &status, 0) != pid) {
        return -1;
    }
    if (WIFSIGNALED(status)) {
        return -1;
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}
} // namespace

// Hidden probe suite: the only safe observation point for in-process exit() (re-exec entry, see RunProbe)
class HdcLiteMainProbeTest : public testing::Test {
public:
    static void SetUpTestCase(void) {}
    static void TearDownTestCase(void) {}
    void SetUp() {}
    void TearDown() {}
};

// Unknown option: the product exit(0)s in the default branch — the function returning is a regression
HWTEST_F(HdcLiteMainProbeTest, ProbeUnknownOptionExitsInside, TestSize.Level0)
{
    if (getenv(PROBE_ENV) == nullptr) {
        GTEST_SKIP() << "probe case: only runs in the re-exec'd child";
    }
    const char *argv[] = { "hdcd", "-x" };
    (void)GetDaemonCommandlineOptions(2, argv);
    FAIL() << "GetDaemonCommandlineOptions returned for an unsupported option";
}

// -i is in the getopt string (patch fix): passing -i must take the 'i' branch and return
// normally instead of exit(0). Exit-code semantics live in the PROBE_EXIT_* constants;
// 0 = the old defect path (an internal exit(0), never reaching the explicit _exit) —
// distinguished by the outer RunProbe assertion.
HWTEST_F(HdcLiteMainProbeTest, ProbeUartFlagParsed_NoExitInside, TestSize.Level0)
{
#ifdef HDC_SUPPORT_UART
    if (getenv(PROBE_ENV) == nullptr) {
        GTEST_SKIP() << "probe case: only runs in the re-exec'd child";
    }
    const char *argv[] = { "hdcd", "-i" };
    if (!GetDaemonCommandlineOptions(2, argv)) {
        _exit(PROBE_EXIT_PARSE_ERR); // returned but parsing failed: broken contract (another regression shape)
    }
    _exit(PROBE_EXIT_PARSED); // the function returned: -i was parsed normally
#endif
}

class HdcLiteMainTest : public testing::Test {
public:
    static void SetUpTestCase(void)
    {
        // Under UNIT_TEST, daemon_unity/daemon_app drop result files into UT_TMP_PATH
        // rwxr-xr-x: the UT result dir only needs owner-write
        ::mkdir("/tmp/hdc-ut", S_IRWXU | S_IRGRP | S_IXGRP | S_IROTH | S_IXOTH);
    }
    static void TearDownTestCase(void) {}
    void SetUp() {}
    void TearDown() {}
    // NeedDropRootPrivileges/ForkChildCheck read param.cfg via the adapter: clear the slate so
    // leftover config cannot steer cases into unexpected branches (the guard restores on dtor)
    LiteUT::PropFileGuard guard;
};

// ---------------- DaemonUsage ----------------

// Basic content: non-empty, contains usage keywords and common options
HWTEST_F(HdcLiteMainTest, DaemonUsage_ContainsUniversalOptions, TestSize.Level1)
{
    std::string s = DaemonUsage();
    EXPECT_FALSE(s.empty());
    EXPECT_NE(s.find("HDCD"), std::string::npos);
    EXPECT_NE(s.find("-h"), std::string::npos);
    EXPECT_NE(s.find("-v"), std::string::npos);
}

// UT target feature matrix fully on (TCP+UART): the usage string must advertise the switches
HWTEST_F(HdcLiteMainTest, DaemonUsage_AdvertisesCompiledChannels, TestSize.Level1)
{
    std::string s = DaemonUsage();
#ifdef HDC_SUPPORT_TCP
    EXPECT_NE(s.find("-t"), std::string::npos) << "TCP compiled in but not advertised";
#endif
#ifdef HDC_SUPPORT_UART
    EXPECT_NE(s.find("-i"), std::string::npos) << "UART compiled in but not advertised";
#endif
}

// ---------------- GetDaemonCommandlineOptions ----------------

// Program name only: empty parse must not crash
HWTEST_F(HdcLiteMainTest, GetDaemonCommandlineOptions_NoArgs, TestSize.Level1)
{
    const char *argv[] = { "hdcd" };
    EXPECT_NO_FATAL_FAILURE((void)GetDaemonCommandlineOptions(1, argv));
}

// -u/-t switches and combinations (getopt global state, reset optind first)
HWTEST_F(HdcLiteMainTest, GetDaemonCommandlineOptions_ChannelFlags, TestSize.Level1)
{
    ::optind = 1;
    const char *argvU[] = { "hdcd", "-u" };
    EXPECT_NO_FATAL_FAILURE((void)GetDaemonCommandlineOptions(2, argvU));
    ::optind = 1;
    const char *argvUt[] = { "hdcd", "-u", "-t" };
    EXPECT_NO_FATAL_FAILURE((void)GetDaemonCommandlineOptions(3, argvUt));
}

// -l valid and invalid values (same L2 quirk: the invalid path's return -1 still reads as true in a bool function)
HWTEST_F(HdcLiteMainTest, GetDaemonCommandlineOptions_LogLevel, TestSize.Level1)
{
    ::optind = 1;
    const char *argvOk[] = { "hdcd", "-l", "3" };
    EXPECT_TRUE(GetDaemonCommandlineOptions(3, argvOk));
    ::optind = 1;
    const char *argvBad[] = { "hdcd", "-l", "99" };
    EXPECT_TRUE(GetDaemonCommandlineOptions(3, argvBad)); // -1 -> bool true, pinning current behaviour
}

// Unknown option exit(0)s in-process: observed via the re-exec probe (exit(0)=0 / function returned=1, see RunProbe)
HWTEST_F(HdcLiteMainTest, GetDaemonCommandlineOptions_UnknownOptionExits, TestSize.Level1)
{
    ASSERT_EQ(RunProbe("HdcLiteMainProbeTest.ProbeUnknownOptionExitsInside"), 0) <<
        "unknown option must exit(0) inside the call";
}

// Fixed contract: the -i advertised in the usage string is in the getopt string; passing -i
// parses and returns normally (before the patch it exit(0)'d — the probe once pinned that gap).
// Exit-code semantics live in the PROBE_EXIT_* constants.
HWTEST_F(HdcLiteMainTest, GetDaemonCommandlineOptions_UartFlagParsed_NoExit, TestSize.Level1)
{
#ifdef HDC_SUPPORT_UART
    ASSERT_EQ(RunProbe("HdcLiteMainProbeTest.ProbeUartFlagParsed_NoExitInside"),
        PROBE_EXIT_PARSED) <<
        "-i must be parsed (function returns 7-path), not exit(0) as an unknown option";
#endif
}

// ---------------- ForkChildCheck / switch helpers ----------------

// No -forkchild/-b argument: pure property-read path, must not crash (default branch =
// lite divergence: every compiled channel starts)
HWTEST_F(HdcLiteMainTest, ForkChildCheck_NoForkArg, TestSize.Level1)
{
    ASSERT_TRUE(guard.Remove());
    const char *argv[] = { "hdcd", "-v" };
    EXPECT_NO_FATAL_FAILURE((void)ForkChildCheck(2, argv));
}

// -b / -forkchild argument branches (only set the background flag, no execl triggered)
HWTEST_F(HdcLiteMainTest, ForkChildCheck_DaemonFlags, TestSize.Level1)
{
    ASSERT_TRUE(guard.Remove());
    const char *argvB[] = { "hdcd", "-b" };
    EXPECT_NO_FATAL_FAILURE((void)ForkChildCheck(2, argvB));
    const char *argvF[] = { "hdcd", "-forkchild" };
    EXPECT_NO_FATAL_FAILURE((void)ForkChildCheck(2, argvF));
}

// Every persist.hdc.mode value takes its branch without crashing (uart/usb/tcp/all + an unknown value)
HWTEST_F(HdcLiteMainTest, ForkChildCheck_AllModeValues, TestSize.Level1)
{
    const char *argv[] = { "hdcd" };
    EXPECT_NO_FATAL_FAILURE((void)ForkChildCheck(1, argv));
    if (!guard.Writable()) {
        GTEST_SKIP() << "/etc/hdc_lite not writable on this host";
    }
    for (const char *mode : { "all", "uart", "usb", "tcp", "strange-value" }) {
        ASSERT_TRUE(guard.Write(std::string("persist.hdc.mode=") + mode + "\n"));
        EXPECT_NO_FATAL_FAILURE((void)ForkChildCheck(1, argv)) << "mode=" << mode;
    }
}

// CheckTcpAndUSBSwitch / DisableTcpAndUSB: property reads and switch reset (L2 case family of the same names)
HWTEST_F(HdcLiteMainTest, SwitchHelpers_NoCrash, TestSize.Level1)
{
    ASSERT_TRUE(guard.Remove());
    EXPECT_NO_FATAL_FAILURE(CheckTcpAndUSBSwitch());
    EXPECT_NO_FATAL_FAILURE(DisableTcpAndUSB());
    EXPECT_NO_FATAL_FAILURE(DisableTcpAndUSB());
    EXPECT_NO_FATAL_FAILURE(CheckTcpAndUSBSwitch());
}

// ---------------- AllocAndFillGids ----------------

// Known groups resolve to gids, unknown groups fall to (gid_t)-1 without aborting
HWTEST_F(HdcLiteMainTest, AllocAndFillGids_KnownAndUnknownGroups, TestSize.Level1)
{
    std::vector<const char *> names = { "root", "no_such_group_lite_ut" };
    gid_t *gids = AllocAndFillGids(names);
    ASSERT_NE(gids, nullptr);
    struct group *root = getgrnam("root");
    ASSERT_NE(root, nullptr);
    EXPECT_EQ(gids[0], root->gr_gid);
    EXPECT_EQ(gids[1], static_cast<gid_t>(-1));
    free(gids);
}

// ---------------- NeedDropRootPrivileges (privilege-drop path, property driven) ----------------

// Parameter subsystem absent (lite divergence): no const.debuggable -> keep the privileges the service launcher granted
HWTEST_F(HdcLiteMainTest, NeedDropRootPrivileges_NoParamsKeepsPrivileges, TestSize.Level1)
{
    ASSERT_TRUE(guard.Remove());
    uid_t before = getuid();
    EXPECT_TRUE(NeedDropRootPrivileges());
    EXPECT_EQ(getuid(), before); // no setuid happened
}

// debuggable=1 without persist.hdc.root: default keep-root branch
HWTEST_F(HdcLiteMainTest, NeedDropRootPrivileges_DebugNoRootModeKeeps, TestSize.Level1)
{
    if (!guard.Writable()) {
        GTEST_SKIP() << "/etc/hdc_lite not writable on this host";
    }
    ASSERT_TRUE(guard.Write("const.debuggable=1\n"));
    EXPECT_TRUE(NeedDropRootPrivileges());
}

// debuggable=1 with persist.hdc.root=1: explicit root branch (setuid(0) is idempotent under root)
HWTEST_F(HdcLiteMainTest, NeedDropRootPrivileges_DebugRootModeExplicitRoot, TestSize.Level1)
{
    if (!guard.Writable()) {
        GTEST_SKIP() << "/etc/hdc_lite not writable on this host";
    }
    ASSERT_TRUE(guard.Write("const.debuggable=1\npersist.hdc.root=1\n"));
    EXPECT_TRUE(NeedDropRootPrivileges());
}

// debuggable=0: requires dropping to the shell user. Without a shell user on the host,
// getpwnam fails and false is returned (the negative path is testable); with one present the
// test process identity would really change, so the case skips to protect itself.
HWTEST_F(HdcLiteMainTest, NeedDropRootPrivileges_DebugOffDropsOrFails, TestSize.Level1)
{
    if (getpwnam("shell") != nullptr) {
        GTEST_SKIP() << "host has a 'shell' user: dropping would hijack the test process";
    }
    if (!guard.Writable()) {
        GTEST_SKIP() << "/etc/hdc_lite not writable on this host";
    }
    ASSERT_TRUE(guard.Write("const.debuggable=0\n"));
    EXPECT_FALSE(NeedDropRootPrivileges());
}
} // namespace Hdc
