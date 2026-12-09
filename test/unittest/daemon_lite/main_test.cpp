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
// Tier 0 first batch: main.cpp 偏差行为 —— daemon_lite 相对 L2 的独有启动语义
// （无配置时全通道启动、ForkChildCheck 属性读取、降权路径）。main.cpp 用
// #ifndef UNIT_TEST 守护 int main()（与 L2 test/BUILD.gn 的 UNIT_TEST 先例一致），
// helper 未在头文件声明，此处 extern 引入。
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
// main.cpp 内部 helper（无头文件声明，链接期引入）
std::string DaemonUsage();
bool GetDaemonCommandlineOptions(int argc, const char *argv[]);
void CheckTcpAndUSBSwitch();
void DisableTcpAndUSB();
bool NeedDropRootPrivileges();
bool ForkChildCheck(int argc, const char *argv[]);
gid_t *AllocAndFillGids(const vector<const char *> &groupsNames);

namespace {
// 探针 re-exec 的环境开关：正常批量跑不进入，仅 fork 出的子进程携带
constexpr const char *PROBE_ENV = "LITE_UT_MAIN_PROBE";

// 探针退出码契约：父进程经 waitpid/WEXITSTATUS 观测（RunProbe 返回值）
constexpr int PROBE_EXIT_EXEC_FAIL = 97;  // execl 本身失败，探针用例没跑起来
constexpr int PROBE_EXIT_PARSED = 7;      // -i 被正常解析，函数已返回（修复后契约）
constexpr int PROBE_EXIT_PARSE_ERR = 8;   // 函数返回但解析失败（另一种回归形态）

// fork + execl(/proc/self/exe)：子进程是全新单线程镜像，只跑 filter 命中的
// 隐藏探针用例。不能在 fork 出的子进程里直接调用被测函数——产品路径的
// exit(0) 会冲刷从多线程父进程复制来的 stdio 锁，waitpid 永久悬挂（实测）。
// 返回值：0 = 子进程经 exit(0) 干净退出（预期），1 = 用例失败（函数返回了），
// -1 = 启动探针失败
int RunProbe(const char *caseName)
{
    pid_t pid = fork();
    if (pid < 0) {
        return -1;
    }
    if (pid == 0) {
        setenv(PROBE_ENV, "1", 1); // 子进程环境副本，仅告知探针用例“已就位”
        // fd 级静默（不经 stdio，避免任何锁语义）
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        std::string filter = std::string("--gtest_filter=") + caseName;
        execl("/proc/self/exe", "hdcd_lite_ut", filter.c_str(), nullptr);
        _exit(PROBE_EXIT_EXEC_FAIL); // execl 失败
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

// 隐藏探针套件：进程内 exit() 类行为的唯一安全观测点（re-exec 进入，见 RunProbe）
class HdcLiteMainProbeTest : public testing::Test {
public:
    static void SetUpTestCase(void) {}
    static void TearDownTestCase(void) {}
    void SetUp() {}
    void TearDown() {}
};

// 未知选项：产品在 default 分支 exit(0) —— 函数返回即回归
HWTEST_F(HdcLiteMainProbeTest, ProbeUnknownOptionExitsInside, TestSize.Level0)
{
    if (getenv(PROBE_ENV) == nullptr) {
        GTEST_SKIP() << "probe case: only runs in the re-exec'd child";
    }
    const char *argv[] = { "hdcd", "-x" };
    (void)GetDaemonCommandlineOptions(2, argv);
    FAIL() << "GetDaemonCommandlineOptions returned for an unsupported option";
}

// -i 已进 getopt 串（patch 修复）：传 -i 必须走 'i' 分支正常返回，不再 exit(0)。
// 退出码语义见 PROBE_EXIT_* 常量；0 = 旧缺陷路径（调用内部 exit(0)，根本到不了
// 显式 _exit）——由外层 RunProbe 断言区分。
HWTEST_F(HdcLiteMainProbeTest, ProbeUartFlagParsed_NoExitInside, TestSize.Level0)
{
#ifdef HDC_SUPPORT_UART
    if (getenv(PROBE_ENV) == nullptr) {
        GTEST_SKIP() << "probe case: only runs in the re-exec'd child";
    }
    const char *argv[] = { "hdcd", "-i" };
    if (!GetDaemonCommandlineOptions(2, argv)) {
        _exit(PROBE_EXIT_PARSE_ERR); // 返回了但解析失败：契约破坏（另一种回归形态）
    }
    _exit(PROBE_EXIT_PARSED); // 函数已返回：-i 被正常解析
#endif
}

class HdcLiteMainTest : public testing::Test {
public:
    static void SetUpTestCase(void)
    {
        // UNIT_TEST 下 daemon_unity/daemon_app 会向 UT_TMP_PATH 落结果文件
        // rwxr-xr-x：UT 结果目录只需 owner 可写
        ::mkdir("/tmp/hdc-ut", S_IRWXU | S_IRGRP | S_IXGRP | S_IROTH | S_IXOTH);
    }
    static void TearDownTestCase(void) {}
    void SetUp() {}
    void TearDown() {}
    // NeedDropRootPrivileges/ForkChildCheck 经 adapter 读 param.cfg：清场，避免
    // 残留配置把用例引导到未预期分支（守卫析构恢复原文件）
    LiteUT::PropFileGuard guard;
};

// ---------------- DaemonUsage ----------------

// 基本内容：非空、含用法关键字与通用选项
HWTEST_F(HdcLiteMainTest, DaemonUsage_ContainsUniversalOptions, TestSize.Level1)
{
    std::string s = DaemonUsage();
    EXPECT_FALSE(s.empty());
    EXPECT_NE(s.find("HDCD"), std::string::npos);
    EXPECT_NE(s.find("-h"), std::string::npos);
    EXPECT_NE(s.find("-v"), std::string::npos);
}

// UT 目标特性矩阵全开（TCP+UART）：用法串必须广告对应开关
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

// 仅程序名：空解析不崩溃
HWTEST_F(HdcLiteMainTest, GetDaemonCommandlineOptions_NoArgs, TestSize.Level1)
{
    const char *argv[] = { "hdcd" };
    EXPECT_NO_FATAL_FAILURE((void)GetDaemonCommandlineOptions(1, argv));
}

// -u/-t 开关与组合（getopt 全局态，先复位 optind）
HWTEST_F(HdcLiteMainTest, GetDaemonCommandlineOptions_ChannelFlags, TestSize.Level1)
{
    ::optind = 1;
    const char *argvU[] = { "hdcd", "-u" };
    EXPECT_NO_FATAL_FAILURE((void)GetDaemonCommandlineOptions(2, argvU));
    ::optind = 1;
    const char *argvUt[] = { "hdcd", "-u", "-t" };
    EXPECT_NO_FATAL_FAILURE((void)GetDaemonCommandlineOptions(3, argvUt));
}

// -l 合法值 / 非法值（L2 同款 quirk：非法路径 return -1 落在 bool 函数里仍为 true）
HWTEST_F(HdcLiteMainTest, GetDaemonCommandlineOptions_LogLevel, TestSize.Level1)
{
    ::optind = 1;
    const char *argvOk[] = { "hdcd", "-l", "3" };
    EXPECT_TRUE(GetDaemonCommandlineOptions(3, argvOk));
    ::optind = 1;
    const char *argvBad[] = { "hdcd", "-l", "99" };
    EXPECT_TRUE(GetDaemonCommandlineOptions(3, argvBad)); // -1 -> bool true，钉住现状
}

// 未知选项进程内 exit(0)：经 re-exec 探针观测（exit(0)=0 / 函数返回=1，见 RunProbe）
HWTEST_F(HdcLiteMainTest, GetDaemonCommandlineOptions_UnknownOptionExits, TestSize.Level1)
{
    ASSERT_EQ(RunProbe("HdcLiteMainProbeTest.ProbeUnknownOptionExitsInside"), 0) <<
        "unknown option must exit(0) inside the call";
}

// 修复后契约：用法串广告的 -i 已进 getopt 串，传 -i 正常解析并返回（patch 修复
// 前是 exit(0)，探针曾钉住该缺口）。退出码语义见 PROBE_EXIT_* 常量。
HWTEST_F(HdcLiteMainTest, GetDaemonCommandlineOptions_UartFlagParsed_NoExit, TestSize.Level1)
{
#ifdef HDC_SUPPORT_UART
    ASSERT_EQ(RunProbe("HdcLiteMainProbeTest.ProbeUartFlagParsed_NoExitInside"),
        PROBE_EXIT_PARSED) <<
        "-i must be parsed (function returns 7-path), not exit(0) as an unknown option";
#endif
}

// ---------------- ForkChildCheck / 开关函数 ----------------

// 无 -forkchild/-b 参数：纯属性读取路径，不崩溃（默认分支 = lite 偏差：全编译通道启动）
HWTEST_F(HdcLiteMainTest, ForkChildCheck_NoForkArg, TestSize.Level1)
{
    ASSERT_TRUE(guard.Remove());
    const char *argv[] = { "hdcd", "-v" };
    EXPECT_NO_FATAL_FAILURE((void)ForkChildCheck(2, argv));
}

// -b / -forkchild 参数分支（仅置后台标志，不触发 execl）
HWTEST_F(HdcLiteMainTest, ForkChildCheck_DaemonFlags, TestSize.Level1)
{
    ASSERT_TRUE(guard.Remove());
    const char *argvB[] = { "hdcd", "-b" };
    EXPECT_NO_FATAL_FAILURE((void)ForkChildCheck(2, argvB));
    const char *argvF[] = { "hdcd", "-forkchild" };
    EXPECT_NO_FATAL_FAILURE((void)ForkChildCheck(2, argvF));
}

// persist.hdc.mode 各取值走对应分支不崩溃（uart/usb/tcp/all + 未知值）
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

// CheckTcpAndUSBSwitch / DisableTcpAndUSB：属性读取与开关重置（L2 同名用例族）
HWTEST_F(HdcLiteMainTest, SwitchHelpers_NoCrash, TestSize.Level1)
{
    ASSERT_TRUE(guard.Remove());
    EXPECT_NO_FATAL_FAILURE(CheckTcpAndUSBSwitch());
    EXPECT_NO_FATAL_FAILURE(DisableTcpAndUSB());
    EXPECT_NO_FATAL_FAILURE(DisableTcpAndUSB());
    EXPECT_NO_FATAL_FAILURE(CheckTcpAndUSBSwitch());
}

// ---------------- AllocAndFillGids ----------------

// 已知组解析 gid、未知组落 (gid_t)-1 不中断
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

// ---------------- NeedDropRootPrivileges（降权路径，属性驱动） ----------------

// 参数子系统缺席（lite 偏差）：无 const.debuggable -> 保持服务启动器给的权限
HWTEST_F(HdcLiteMainTest, NeedDropRootPrivileges_NoParamsKeepsPrivileges, TestSize.Level1)
{
    ASSERT_TRUE(guard.Remove());
    uid_t before = getuid();
    EXPECT_TRUE(NeedDropRootPrivileges());
    EXPECT_EQ(getuid(), before); // 未发生任何 setuid
}

// debuggable=1 且无 persist.hdc.root：默认保 root 分支
HWTEST_F(HdcLiteMainTest, NeedDropRootPrivileges_DebugNoRootModeKeeps, TestSize.Level1)
{
    if (!guard.Writable()) {
        GTEST_SKIP() << "/etc/hdc_lite not writable on this host";
    }
    ASSERT_TRUE(guard.Write("const.debuggable=1\n"));
    EXPECT_TRUE(NeedDropRootPrivileges());
}

// debuggable=1 且 persist.hdc.root=1：显式 root 分支（root 下 setuid(0) 为幂等）
HWTEST_F(HdcLiteMainTest, NeedDropRootPrivileges_DebugRootModeExplicitRoot, TestSize.Level1)
{
    if (!guard.Writable()) {
        GTEST_SKIP() << "/etc/hdc_lite not writable on this host";
    }
    ASSERT_TRUE(guard.Write("const.debuggable=1\npersist.hdc.root=1\n"));
    EXPECT_TRUE(NeedDropRootPrivileges());
}

// debuggable=0：要求降权到 shell 用户。宿主无 shell 用户时 getpwnam 失败返回
// false（负路径可测）；存在 shell 用户时会真实改测试进程身份，跳过防自伤。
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
