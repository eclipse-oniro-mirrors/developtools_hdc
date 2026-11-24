/*
 * Copyright (C) 2021 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <grp.h>
#include <pwd.h>
#include <unistd.h>
#include <sys/types.h>
#include "daemon_common.h"
#if defined(SURPPORT_SELINUX)
#include "selinux/selinux.h"
#endif
using namespace Hdc;

#ifdef HDC_SUPPORT_TCP
#define TCP_GETOPT_OPT "t"
#else
#define TCP_GETOPT_OPT ""
#endif

#ifdef HDC_SUPPORT_UART
// 'i' must stay in the optstring: without it getopt returns '?' for -i and the
// default branch exits the daemon instead of enabling the UART channel.
#define UART_GETOPT_OPT "i"
#else
#define UART_GETOPT_OPT ""
#endif

static bool g_enableUsb = false;
#ifdef HDC_SUPPORT_UART
static bool g_enableUart = false;
#endif
#ifdef HDC_SUPPORT_TCP
static bool g_enableTcp = false;
#endif
static bool g_backgroundRun = false;
namespace Hdc {
bool RestartDaemon(bool forkchild)
{
    char path[256] = "";
    size_t nPathSize = 256;
    HdcExepath(path, &nPathSize);
    int ret = execl(path, "hdcd", forkchild ? "-forkchild" : nullptr, nullptr);
    if (ret == -1) {
        WRITE_LOG(LOG_FATAL, "execl failed, %s", strerror(errno));
        _exit(0);
    }
    return true;
}

void CheckTcpAndUSBSwitch(void)
{
    string modeValue;
#ifdef HDC_SUPPORT_TCP
    if (Adapter::PropertyGet("persist.hdc.mode.tcp", modeValue)) {
        g_enableTcp = (modeValue == "enable");
        WRITE_LOG(LOG_INFO, "Property %s TCP", modeValue.c_str());
    }
    modeValue.clear();
#endif
    if (Adapter::PropertyGet("persist.hdc.mode.usb", modeValue)) {
        g_enableUsb = (modeValue == "enable");
        WRITE_LOG(LOG_INFO, "Property %s USB", modeValue.c_str());
    }
    return;
}

void DisableTcpAndUSB(void)
{
#ifdef HDC_SUPPORT_TCP
    g_enableTcp = false;
#endif
    g_enableUsb = false;
    WRITE_LOG(LOG_INFO, "Disable USB and TCP");
}

bool ForkChildCheck(int argc, const char *argv[])
{
    // hdcd        #service start foreground
    // hdcd -b     #service start backgroundRun
    // hdcd -fork  #fork
    Base::PrintMessage("Background mode, persist.hdc.mode");
    /*
     * First, check persist.hdc.mode.tcp or persist.hdc.mode.usb to enable usb/tcp channel
     * Second, check persist.hdc.mode to enable corresponding channels
    */
    CheckTcpAndUSBSwitch();
    string workMode;
    Adapter::PropertyGet("persist.hdc.mode", workMode);
    workMode = Base::Trim(workMode);
    WRITE_LOG(LOG_INFO, "persist.hdc.mode is %s", workMode.c_str());
    if (workMode == "all") {
        WRITE_LOG(LOG_DEBUG, "Property enable USB and TCP");
        g_enableUsb = true;
#ifdef HDC_SUPPORT_TCP
        g_enableTcp = true;
#endif
#ifdef HDC_SUPPORT_UART
        g_enableUart = true;
#endif
#ifdef HDC_SUPPORT_UART
    } else if (workMode == CMDSTR_TMODE_UART) {
        WRITE_LOG(LOG_DEBUG, "Property enable UART");
        g_enableUart = true;
        DisableTcpAndUSB();
#endif
    } else if (workMode == CMDSTR_TMODE_USB) {
        WRITE_LOG(LOG_DEBUG, "Property enable USB");
        g_enableUsb = true;
#ifdef HDC_SUPPORT_TCP
    } else if (workMode == CMDSTR_TMODE_TCP) {
        WRITE_LOG(LOG_DEBUG, "Property enable TCP");
        g_enableTcp = true;
#endif
    } else {
        // daemon_lite deviation from L2 (round 10): with no mode configuration,
        // every channel compiled into the binary starts. L2 defaults to USB-only
        // and relies on the parameter service / Settings UI to switch modes; L1
        // ships neither, so a compiled-in channel must just work. Operators can
        // still override via the adapter property store (e.g. uart / usb / all).
        WRITE_LOG(LOG_DEBUG, "Default mode: all compiled channels");
        g_enableUsb = true;
#ifdef HDC_SUPPORT_TCP
        g_enableTcp = true;
#endif
#ifdef HDC_SUPPORT_UART
        g_enableUart = true;
#endif
    }
    if (argc == CMD_ARG1_COUNT) {
        if (!strcmp(argv[1], "-forkchild")) {
            g_backgroundRun = false;  // forkchild,Forced foreground
        } else if (!strcmp(argv[1], "-b")) {
            g_backgroundRun = true;
        }
    }
    return true;
}

static size_t CheckUvThreadConfig()
{
    return Adapter::PropertyGetUint("persist.hdc.uv.threads", SIZE_THREAD_POOL);
}

int BackgroundRun()
{
    pid_t pc = fork();  // create process as daemon process
    if (pc < 0) {
        return -1;
    } else if (pc == 0) {
        int i;
        const int MAX_NUM = 64;
        for (i = 0; i < MAX_NUM; ++i) {
            int fd = i;
            Base::CloseFd(fd);
        }
        RestartDaemon(true);
    } else {  // >0 orig process
    }
    return 0;
}

string DaemonUsage()
{
    string ret = "";
    ret = "\n                         Harmony device connector daemon(HDCD) Usage: hdcd [options]...\n\n"
          "\n"
          "general options:\n"
          " -h                            - Print help\n"
          " -v                            - Print hdcd version\n"
          " -l 0-5                        - Print runtime log\n"
          "\n"
          "daemon mode options:\n"
          " -b/-forkchild                 - Daemon run in background/fork mode\n"
#ifdef HDC_SUPPORT_UART
          " -i                            - Enable UART mode\n"
#endif
          " -u                            - Enable USB mode\n"
#ifdef HDC_SUPPORT_TCP
          " -t                            - Enable TCP mode\n"
#endif
          ;
    return ret;
}

bool GetDaemonCommandlineOptions(int argc, const char *argv[])
{
    int ch;
    // hdcd -l4 ...
    WRITE_LOG(LOG_DEBUG, "Foreground cli-mode");
    // Both settings are running with parameters
    while ((ch = getopt(argc, const_cast<char *const *>(argv),
                        "u" TCP_GETOPT_OPT UART_GETOPT_OPT "l:")) != -1) {
        switch (ch) {
            case 'l': {
                int logLevel = atoi(optarg);
                if (logLevel < 0 || logLevel > LOG_LAST) {
                    WRITE_LOG(LOG_DEBUG, "Loglevel error!\n");
                    return -1;
                }
                Base::SetLogLevel(logLevel);
                break;
            }
            case 'u': {
                Base::PrintMessage("Option USB enabled");
                g_enableUsb = true;
                break;
            }
#ifdef HDC_SUPPORT_TCP
            case 't': {
                Base::PrintMessage("Option TCP enabled");
                g_enableTcp = true;
                break;
            }
#endif
#ifdef HDC_SUPPORT_UART
            case 'i': { // enable uart
                Base::PrintMessage("Parament Enable UART");
                g_enableUart = true;
                break;
            }
#endif
            default:
                Base::PrintMessage("Option:%c non-supported!", ch);
                exit(0);
                break;
        }
    }
    return true;
}

gid_t *AllocAndFillGids(const vector<const char *> &groupsNames)
{
    gid_t *gids = static_cast<gid_t *>(calloc(groupsNames.size(), sizeof(gid_t)));
    if (gids == nullptr) {
        WRITE_LOG(LOG_FATAL, "calloc fail");
        return nullptr;
    }
    for (size_t i = 0; i < groupsNames.size(); i++) {
        struct group *group = getgrnam(groupsNames[i]);
        if (group == nullptr) {
            WRITE_LOG(LOG_WARN, "getgrnam %s fail, %s", groupsNames[i], strerror(errno));
            gids[i] = static_cast<gid_t>(-1);
            continue;
        }
        gids[i] = group->gr_gid;
    }
    return gids;
}

bool SetUserPrivileges(const char *userName, struct passwd *user, gid_t *gids, size_t groupCount)
{
    int ret = setgroups(groupCount, gids);
    if (ret) {
        WRITE_LOG(LOG_FATAL, "setgroups %s fail, %s", userName, strerror(errno));
        return false;
    }
    ret = setgid(user->pw_gid);
    if (ret) {
        WRITE_LOG(LOG_FATAL, "setgid %s fail, %s", userName, strerror(errno));
        return false;
    }
    ret = setuid(user->pw_uid);
    if (ret) {
        WRITE_LOG(LOG_FATAL, "setuid %s fail, %s", userName, strerror(errno));
        return false;
    }
    return true;
}

bool DropRootPrivileges()
{
    const char *userName = "shell";
    vector<const char *> groupsNames = { "shell", "log", "readproc", "file_manager" };

    struct passwd *user = getpwnam(userName);
    if (user == nullptr) {
        WRITE_LOG(LOG_FATAL, "getpwuid %s fail, %s", userName, strerror(errno));
        return false;
    }

    gid_t *gids = AllocAndFillGids(groupsNames);
    if (gids == nullptr) {
        return false;
    }

    bool ret = SetUserPrivileges(userName, user, gids, groupsNames.size());
    free(gids);
#if defined(SURPPORT_SELINUX)
    if (ret && setcon("u:r:hdcd:s0") != 0) {
        WRITE_LOG(LOG_FATAL, "setcon fail, errno %s", strerror(errno));
    }
#endif
    return ret;
}

bool NeedDropRootPrivileges()
{
    string rootMode;
    string debugMode;
    Adapter::PropertyGet("const.debuggable", debugMode);
    Adapter::PropertyGet("persist.hdc.root", rootMode);
    if (debugMode == "1") {
        if (rootMode == "1") {
            int rc = setuid(0);
            if (rc != 0) {
                char buffer[BUF_SIZE_DEFAULT] = { 0 };
                strerror_r(errno, buffer, BUF_SIZE_DEFAULT);
                WRITE_LOG(LOG_FATAL, "setuid(0) fail %s", buffer);
            }
            WRITE_LOG(LOG_DEBUG, "Root run rc:%d", rc);
        } else if (rootMode == "0") {
            if (getuid() == 0) {
                return DropRootPrivileges();
            }
        }
        // default keep root
    } else if (debugMode == "0") {
        return DropRootPrivileges();
    }
    // daemon_lite: parameter subsystem unavailable ("const.debuggable" unreadable),
    // keep the privileges given by the service launcher (init script decides uid).
    return true;
}
} // namespace Hdc

#ifndef UNIT_TEST
// daemon running with default behavior. options also can be given to custom its behavior including b/t/u/l etc.
int main(int argc, const char *argv[])
{
#ifdef CONFIG_USE_JEMALLOC_DFX_INIF
    mallopt(M_DELAYED_FREE, M_DELAYED_FREE_DISABLE);
    mallopt(M_SET_THREAD_CACHE, M_THREAD_CACHE_DISABLE);
#endif
    // daemon_lite: HDC_LITE_TRIM — developer-mode param check removed with the
    // parameter subsystem (libbegetutil) dependency; L1 products control hdcd
    // availability via the service launcher instead.
    // check property
    if (argc == CMD_ARG1_COUNT && !strcmp(argv[1], "-h")) {
        string usage = DaemonUsage();
        fprintf(stderr, "%s", usage.c_str());
        return 0;
    }
    if (argc == CMD_ARG1_COUNT && !strcmp(argv[1], "-v")) {
        string ver = Hdc::Base::GetVersion();
        fprintf(stderr, "%s\n", ver.c_str());
        return 0;
    }
    if (argc == 1 || (argc == CMD_ARG1_COUNT && (!strcmp(argv[1], "-forkchild") || !strcmp(argv[1], "-b")))) {
        ForkChildCheck(argc, argv);
    } else {
        GetDaemonCommandlineOptions(argc, argv);
    }
    if (!g_enableUsb
#ifdef HDC_SUPPORT_TCP
        && !g_enableTcp
#endif
#ifdef HDC_SUPPORT_UART
        && !g_enableUart
#endif
    ) {
        Base::PrintMessageAndWriteLog("USB, TCP and Uart are all disabled, cannot run continue");
        return -1;
    }
    if (g_backgroundRun) {
        return BackgroundRun();
    }
    string debugMode;
    Adapter::PropertyGet("const.debuggable", debugMode);
    if (debugMode == "1") {
        if (!NeedDropRootPrivileges()) {
            Base::PrintMessageAndWriteLog("DropRootPrivileges fail, EXITING...");
            return -1;
        }
        WRITE_LOG(LOG_INFO, "HdcDaemon run as root mode.");
    } else {
        WRITE_LOG(LOG_INFO, "HdcDaemon run as user mode.");
    }

    Base::InitProcess();
    WRITE_LOG(LOG_DEBUG, "HdcDaemon main run");
    HdcDaemon daemon(false, CheckUvThreadConfig());

#ifdef HDC_SUPPORT_UART
#ifdef HDC_SUPPORT_TCP
    daemon.InitMod(g_enableTcp, g_enableUsb, g_enableUart);
#else
    daemon.InitMod(false, g_enableUsb, g_enableUart);
#endif
#else
#ifdef HDC_SUPPORT_TCP
    daemon.InitMod(g_enableTcp, g_enableUsb);
#else
    daemon.InitMod(false, g_enableUsb);
#endif
#endif
    daemon.ClearKnownHosts();
    daemon.WorkerPendding();
    bool wantRestart = daemon.WantRestart();
    WRITE_LOG(LOG_DEBUG, "Daemon finish wantRestart %d", wantRestart);
    // There is no daemon, we can only restart myself.
    // USB 为主传输通道时,主循环返回(会话断开/USB 消失)必须自重启:
    // init(once=0)对干净退出不重拉,直接 _exit 会让 USB 永久瘫痪。
    // execl 的新进程 descSent 复位,配合 ConnectEPPoint 的容忍逻辑可在
    // 残留 ffs 实例上直接恢复(见 adapter/small/hdc_usb_small.cpp)。
    if (wantRestart || g_enableUsb) {
        // just root can self restart, low privilege will be exit and start by service(root)
        WRITE_LOG(LOG_INFO, "Daemon restart");
        RestartDaemon(false);
    }
#ifdef HDC_SUPPORT_UART
    // when no usb insert , device will hung here , we don't know why.
    // Test the command "smode -r" in uart mode, then execute shell
    // hdcd will not really exit until usb plug in
    // so we use abort here
    _exit(0);
#endif
    return 0;
}
#endif
