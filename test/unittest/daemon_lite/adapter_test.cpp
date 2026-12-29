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
// Tier 0 first batch: adapter/small —— lite 独有的 7 接口适配层，L2 无对应 UT。
// 覆盖：App 命令拼装（纯字符串）、Memory 配额闸门（含失败不动原件契约）、
// Property 文件后端（param.cfg 解析/回写，经 LiteUT::PropFileGuard 控制固定路径）、
// Shell PTY 生成（fork/ptmx/exec 全链路）、Uart/Usb 服务工厂生命周期
// （主机无设备节点/ffs，验证失败路径不崩溃不悬挂）。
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
// ---------------- App：bm 命令拼装 ----------------

class HdcLiteAdapterAppTest : public testing::Test {
public:
    static void SetUpTestCase(void) {}
    static void TearDownTestCase(void) {}
    void SetUp() {}
    void TearDown() {}
};

// install 基本模式：选项为空时自动补 -p（hdc install x.hap --> bm install -p x.hap）
HWTEST_F(HdcLiteAdapterAppTest, AppInstallCmd_BasicMode, TestSize.Level1)
{
    EXPECT_EQ(Adapter::AppInstallCmd("", "x.hap"), std::string("bm install  -p x.hap"));
}

// install 基本模式：无 -p/-s 的普通选项原样前置
HWTEST_F(HdcLiteAdapterAppTest, AppInstallCmd_PlainOptionKeepsBasicMode, TestSize.Level1)
{
    EXPECT_EQ(Adapter::AppInstallCmd("-r", "x.hap"), std::string("bm install -r -p x.hap"));
}

// install 高级模式：调用方自带 -p/-s 时不再补 -p
HWTEST_F(HdcLiteAdapterAppTest, AppInstallCmd_AdvancedMode, TestSize.Level1)
{
    EXPECT_EQ(Adapter::AppInstallCmd("-p x.hap -r", "y.hap"), std::string("bm install -p x.hap -r y.hap"));
    EXPECT_EQ(Adapter::AppInstallCmd("-s path", "x.hap"), std::string("bm install -s path x.hap"));
}

// uninstall 基本模式：自动补 -n
HWTEST_F(HdcLiteAdapterAppTest, AppUninstallCmd_BasicMode, TestSize.Level1)
{
    EXPECT_EQ(Adapter::AppUninstallCmd("", "com.xx.xx"), std::string("bm uninstall  -n com.xx.xx"));
    EXPECT_EQ(Adapter::AppUninstallCmd("-s", "com.xx.xx"), std::string("bm uninstall -s -n com.xx.xx"));
}

// uninstall 高级模式：调用方自带 -n 时原样透传
HWTEST_F(HdcLiteAdapterAppTest, AppUninstallCmd_AdancedMode, TestSize.Level1)
{
    EXPECT_EQ(Adapter::AppUninstallCmd("-n com.xx.xx", ""), std::string("bm uninstall -n com.xx.xx "));
}

// ---------------- Memory：配额闸门 ----------------

class HdcLiteAdapterMemTest : public testing::Test {
public:
    static void SetUpTestCase(void) {}
    static void TearDownTestCase(void) {}
    void SetUp() {}
    void TearDown() {}
};

// G.MEM.01 闸门：0 与超上限（64MB sanity cap）一律拒绝
HWTEST_F(HdcLiteAdapterMemTest, MemAlloc_ZeroAndOversizeRejected, TestSize.Level1)
{
    EXPECT_EQ(Adapter::MemAlloc(0), nullptr);
    EXPECT_EQ(Adapter::MemAlloc(64ULL * 1024 * 1024 + 1), nullptr);
}

// 常规分配可写可读可释放（ASAN 下同时验证无越界）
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

// calloc：0 元素拒绝、乘法溢出拒绝、正常路径清零
HWTEST_F(HdcLiteAdapterMemTest, MemCalloc_GuardsAndZeroed, TestSize.Level1)
{
    EXPECT_EQ(Adapter::MemCalloc(0, 16), nullptr);
    EXPECT_EQ(Adapter::MemCalloc(16, 0), nullptr);
    // count * size 只能来自损坏的长度计算：乘法上溢必须在分配前拦截
    EXPECT_EQ(Adapter::MemCalloc(SIZE_MAX / 2, SIZE_MAX / 2), nullptr);
    uint8_t *p = static_cast<uint8_t *>(Adapter::MemCalloc(16, 16));
    ASSERT_NE(p, nullptr);
    for (size_t i = 0; i < 16 * 16; ++i) {
        EXPECT_EQ(p[i], 0) << "offset " << i;
    }
    Adapter::MemFree(p);
}

// realloc(p, 0) 语义：释放并报告失败（返回 nullptr）
HWTEST_F(HdcLiteAdapterMemTest, MemRealloc_ZeroSizeFreesAndFails, TestSize.Level1)
{
    void *p = Adapter::MemAlloc(64);
    ASSERT_NE(p, nullptr);
    EXPECT_EQ(Adapter::MemRealloc(p, 0), nullptr);
}

// 扩容保内容、缩容截断（grow-copy 模拟 realloc 的核心契约）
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

// 失败不动原件：超上限的 realloc 失败后原块仍有效、内容不变（与 realloc 一致）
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

// (nullptr, n) 等价 malloc
HWTEST_F(HdcLiteAdapterMemTest, MemRealloc_NullPtrActsAsMalloc, TestSize.Level1)
{
    char *p = static_cast<char *>(Adapter::MemRealloc(nullptr, 64));
    ASSERT_NE(p, nullptr);
    p[0] = 'x';
    EXPECT_EQ(p[0], 'x');
    Adapter::MemFree(p);
}

// ---------------- Property：param.cfg 文件后端 ----------------

class HdcLiteAdapterPropTest : public testing::Test {
public:
    static void SetUpTestCase(void) {}
    static void TearDownTestCase(void) {}
    void SetUp() {}
    void TearDown() {}
    LiteUT::PropFileGuard guard;
};

// 文件缺失：fail-safe 契约（P0 #69）——返回 false，但 out 仍填充预定义默认值；
// 安全敏感调用方（GetAuthByPassValue）必须把"missing"当作"需要认证"
HWTEST_F(HdcLiteAdapterPropTest, PropertyGet_MissingKey_ReturnsFalse_FillsDefault, TestSize.Level1)
{
    ASSERT_TRUE(guard.Remove());
    std::string out = "@@sentinel@@";
    EXPECT_FALSE(Adapter::PropertyGet("persist.hdc.mode", out, "usb"));
    EXPECT_EQ(out, std::string("usb"));
    EXPECT_FALSE(Adapter::PropertyGet("persist.hdc.mode", out, nullptr));
    EXPECT_EQ(out, std::string(""));
}

// 解析契约：key=value 紧贴格式（'=' 两侧空格即不匹配，解析器只 Trim 整行与
// value）、精确前缀匹配不误伤更长 key、'#' 注释行忽略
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
    EXPECT_EQ(out, std::string("uart")); // value 尾部空白被裁剪
    EXPECT_TRUE(Adapter::PropertyGet("persist.hdc.mode2", out, "dft"));
    EXPECT_EQ(out, std::string("usb")); // 无前缀串扰：mode 不吃 mode2 的行
    EXPECT_FALSE(Adapter::PropertyGet("absent.key", out, "dft"));
    EXPECT_EQ(out, std::string("dft")); // 注释里的同名行不命中，缺失走 fail-safe
    EXPECT_FALSE(Adapter::PropertyGet("spaced.key", out, "dft"));
    EXPECT_EQ(out, std::string("dft")); // '=' 左侧有空格 = 格式非法，走默认值
}

// 回写契约：覆写目标 key、保留其余行与注释（运维 echo 一行改模式的场景）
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
    // 注释行不被回写吃掉
    std::ifstream f(LiteUT::PROP_FILE);
    std::string content((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    EXPECT_NE(content.find("# board config"), std::string::npos);
    // 旧值行被丢弃（同 key 不重复）
    EXPECT_EQ(content.find("persist.hdc.mode=usb"), std::string::npos);
}

// PropertyGetUint：文件后端恒返回默认值（预留接口，参数服务接入后实现）
HWTEST_F(HdcLiteAdapterPropTest, PropertyGetUint_AlwaysDefault, TestSize.Level1)
{
    if (guard.Writable()) {
        ASSERT_TRUE(guard.Write("persist.hdc.uv.threads=8\n"));
    }
    EXPECT_EQ(Adapter::PropertyGetUint("persist.hdc.uv.threads", 4), 4U);
}

// DeviceReboot 允许名单：超长与未授权目标必须拒绝（不落任何写盘副作用）
HWTEST_F(HdcLiteAdapterPropTest, DeviceReboot_RejectsOversizeAndUnknown, TestSize.Level1)
{
    EXPECT_FALSE(Adapter::DeviceReboot("0123456789abcd")); // 13 > 12
    EXPECT_FALSE(Adapter::DeviceReboot("evil_target"));
    if (guard.Writable()) {
        ASSERT_TRUE(guard.Remove());
        EXPECT_FALSE(Adapter::DeviceReboot("evil_target"));
        EXPECT_FALSE(LiteUT::PropFileGuard::Exists()); // 拒绝路径不写文件
    }
}

// DeviceReboot 授权路径：空命令 -> "reboot"，指定目标 -> "reboot,<cmd>"（经 powerctrl 落盘）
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

// ---------------- Shell：PTY 生成 ----------------

class HdcLiteAdapterShellTest : public testing::Test {
public:
    static void SetUpTestCase(void) {}
    static void TearDownTestCase(void) {}
    void SetUp() {}
    void TearDown() {}

protected:
    // 首块最长阻塞等待（PTY 输出可能较慢才到位）
    static constexpr int readHeadWaitMs = 3000;
    // 首块之后短等待收尾：输出分片到达，只需短暂余量判静默
    static constexpr int readTailWaitMs = 100;

    // 带超时读 master fd，避免对端异常时悬挂整个套件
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
    // 收尸子进程，返回退出码（防止僵尸累积污染后续用例的 waitpid）
    static int Reap(pid_t pid)
    {
        int status = -1;
        EXPECT_EQ(waitpid(pid, &status, 0), pid);
        return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    }
};

// 入参守卫：cmd/outPid 为空直接 -1
HWTEST_F(HdcLiteAdapterShellTest, ShellSpawnPty_NullArgsRejected, TestSize.Level1)
{
    int pid = 0;
    EXPECT_EQ(Adapter::ShellSpawnPty(nullptr, "sh", nullptr, nullptr, &pid), -1);
    EXPECT_EQ(Adapter::ShellSpawnPty("/bin/sh", "sh", nullptr, nullptr, nullptr), -1);
}

// 注意：hdc_shell.h 注释称 arg0/arg1 是 argv[0]/argv[1]，但 ChildForkDo 的
// execl(cmd, cmd, arg0, arg1, nullptr) 使其落在 argv[1]/argv[2]（业务层
// shell.cpp 传 "-" 占位即此语义）——头文件注释与实现有偏差，用例按真实语义钉住。

// 全链路：ptmx 分配 -> fork -> exec /bin/sh -c，输出经 PTY 回到 master，子进程正常退出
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

// PTY 双向语义：master 写 -> cat 的 stdin -> cat 回显 -> master 读
// （arg0 传 nullptr：execl 变参列表遇 null 截断，cat 得到无参 argv，纯回显 stdin）
HWTEST_F(HdcLiteAdapterShellTest, ShellSpawnPty_PtyRoundtrip, TestSize.Level1)
{
    int pid = 0;
    int master = Adapter::ShellSpawnPty("/bin/cat", nullptr, nullptr, nullptr, &pid);
    ASSERT_GE(master, 0);
    ASSERT_EQ(write(master, "ping\n", 5), 5);
    EXPECT_NE(ReadAll(master, readHeadWaitMs).find("ping"), std::string::npos);
    close(master); // cat 读到 EOF 退出
    Reap(pid);
}

// workDir 契约：子进程先 chdir(workDir) 再 exec
HWTEST_F(HdcLiteAdapterShellTest, ShellSpawnPty_WorkDirHonored, TestSize.Level1)
{
    int pid = 0;
    int master = Adapter::ShellSpawnPty("/bin/sh", "-c", "pwd", "/tmp", &pid);
    ASSERT_GE(master, 0);
    EXPECT_NE(ReadAll(master, readHeadWaitMs).find("/tmp"), std::string::npos);
    close(master);
    EXPECT_EQ(Reap(pid), 0);
}

// exec 失败路径：fork 成功仍返回 master fd；子进程把 "execl failed" 日志打到
// PTY（stdout 已 dup2 到 pts）后 _exit(0)，读不悬挂、退出码 0
HWTEST_F(HdcLiteAdapterShellTest, ShellSpawnPty_BadExeStillReturnsFd, TestSize.Level1)
{
    int pid = 0;
    int master = Adapter::ShellSpawnPty("/nonexistent/hdcd_ut_xyz", nullptr, nullptr, nullptr, &pid);
    ASSERT_GE(master, 0);
    (void)ReadAll(master, readHeadWaitMs); // 可能含失败日志行，只需证明不悬挂
    close(master);
    EXPECT_EQ(Reap(pid), 0);
}

// ---------------- Uart/Usb：服务工厂生命周期（主机无设备） ----------------

class HdcLiteAdapterServTest : public testing::Test {
public:
    static void SetUpTestCase(void) {}
    static void TearDownTestCase(void) {}
    void SetUp() {}
    void TearDown() {}
};

// UART 空指针守卫：owner 空 -> nullptr；其余接口对 nullptr 安全
HWTEST_F(HdcLiteAdapterServTest, UartServ_NullGuards, TestSize.Level1)
{
    EXPECT_EQ(Adapter::UartServCreate(nullptr), nullptr);
    EXPECT_NO_FATAL_FAILURE(Adapter::UartServDestroy(nullptr));
    EXPECT_FALSE(Adapter::UartServInitial(nullptr));
    EXPECT_NO_FATAL_FAILURE(Adapter::UartServStop(nullptr));
    EXPECT_NO_FATAL_FAILURE(Adapter::UartServOnNewHandshakeOK(nullptr, 1));
}

// UART 完整生命周期（主机无 /dev/ttyAMA*：Initial 内部打开失败早退，外壳契约不变）
HWTEST_F(HdcLiteAdapterServTest, UartServ_LifecycleHostNoDevice, TestSize.Level1)
{
    HdcDaemon daemon(false, 2);
    Adapter::UartServHandle serv = Adapter::UartServCreate(&daemon);
    ASSERT_NE(serv, nullptr);
    // 契约注意：UartServInitial 对非空句柄恒返回 true（内部 Initial 的 -1 不上抛，
    // 与 hdc_uart.h 注释 "false on failure" 不一致——钉住现状，调用方不应依赖返回值判错）
    EXPECT_TRUE(Adapter::UartServInitial(serv));
    EXPECT_NO_FATAL_FAILURE(Adapter::UartServStop(serv));
    EXPECT_NO_FATAL_FAILURE(Adapter::UartServDestroy(serv));
}

// USB 空指针守卫（注意：UsbServCreate 不检查 owner，与 UART 工厂不对称 —— 观察项）
HWTEST_F(HdcLiteAdapterServTest, UsbServ_NullGuards, TestSize.Level1)
{
    Adapter::UsbServHandle serv = Adapter::UsbServCreate(nullptr);
    EXPECT_NO_FATAL_FAILURE(Adapter::UsbServDestroy(serv));
    EXPECT_FALSE(Adapter::UsbServInitial(nullptr));
    EXPECT_NO_FATAL_FAILURE(Adapter::UsbServStop(nullptr));
    EXPECT_NO_FATAL_FAILURE(Adapter::UsbServOnNewHandshakeOK(nullptr, 1));
    EXPECT_NO_FATAL_FAILURE(Adapter::UsbServOnSessionFreeFinally(nullptr, nullptr));
}

// USB 完整生命周期（主机无 ffs：Initial 内部 access(ep0) 失败早退，无资源泄漏、无悬挂）
HWTEST_F(HdcLiteAdapterServTest, UsbServ_LifecycleHostNoFFS, TestSize.Level1)
{
    HdcDaemon daemon(false, 2);
    Adapter::UsbServHandle serv = Adapter::UsbServCreate(&daemon);
    ASSERT_NE(serv, nullptr);
    EXPECT_TRUE(Adapter::UsbServInitial(serv)); // 同 UART：恒 true 契约，见上
    EXPECT_NO_FATAL_FAILURE(Adapter::UsbServStop(serv));
    EXPECT_NO_FATAL_FAILURE(Adapter::UsbServDestroy(serv));
}
} // namespace Hdc
