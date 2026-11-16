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
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
// Linux (small system) implementation of the shell adapter.
// Spawn machinery is ported from shell.cpp (CreateSubProcessPTY / ThreadFork /
// ShellFork / ChildForkDo / SetSelinuxLabel) so the business HdcShell session
// only consumes the master fd.
#include "hdc_shell.h"

#include <mutex>

#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <pthread.h>
#include <unistd.h>
#include "fcntl.h"
#include "new"
#include "base.h"
#include "securec.h"
#include "hdc_property.h"
#if defined(SURPPORT_SELINUX)
#include "selinux/selinux.h"
#endif

namespace Hdc {
namespace Adapter {
namespace {
struct ShellParams {
    const char *cmdParam = nullptr;
    const char *arg0Param = nullptr;
    const char *arg1Param = nullptr;
    int ptmParam = 0;
    char devParam[BUF_SIZE_SMALL] = "";
    string workDirParam;
};

// Serializes pty allocation between concurrent shell spawns (moved from
// HdcShell::mutexPty together with the spawn machinery).
std::mutex g_mutexPty;

// G.CNS.02: ShellSpawnPty error codes, negative by contract (hdc_shell.h:
// returns the master fd on success). -2 = pty/pts setup failed, -3 = fork or
// spawn-thread failed (ShellFork reports -3 through SpawnThread).
constexpr int ERR_SHELL_PTY_SETUP = -2;
constexpr int ERR_SHELL_SPAWN_FAILED = -3;

int ChildForkDo(int pts, const ShellParams &params)
{
    dup2(pts, STDIN_FILENO);
    dup2(pts, STDOUT_FILENO);
    dup2(pts, STDERR_FILENO);
    Base::CloseFd(pts);
    string text = "/proc/self/oom_score_adj";
    int fd = 0;
    if ((fd = open(text.c_str(), O_WRONLY)) >= 0) {
#ifdef HDC_HILOG
        fdsan_exchange_owner_tag(fd, 0, fdsan_create_owner_tag(FDSAN_OWNER_TYPE_FILE, FDSAN_TAG));
#endif
        write(fd, "0", 1);
        Base::CloseFd(fd);
    }

    char *env = nullptr;
    const char *workDir = params.workDirParam.empty() ? nullptr : params.workDirParam.c_str();
    if (workDir != nullptr && strlen(workDir) > 0 && chdir(workDir) == 0) {
        WRITE_LOG(LOG_DEBUG, "chdir to %s", workDir);
    } else if (((env = getenv("HOME")) && chdir(env) < 0) || chdir("/")) {
        if (workDir != nullptr && strlen(workDir) > 0) {
            WRITE_LOG(LOG_FATAL, "chdir bundlePath %s failed, %s", workDir, strerror(errno));
        }
    }
    int ret = execl(params.cmdParam, params.cmdParam, params.arg0Param, params.arg1Param, nullptr);
    if (ret < 0) {
        WRITE_LOG(LOG_DEBUG, "execl failed, %s", strerror(errno));
        _exit(0);
    }
    return 0;
}

void SetSelinuxLabel()
{
#if defined(SURPPORT_SELINUX)
    char *con = nullptr;
    if (getcon(&con) != 0) {
        WRITE_LOG(LOG_FATAL, "getcon error:%d", errno);
        return;
    }
    if ((con != nullptr) && (strcmp(con, "u:r:hdcd:s0") != 0) && (strcmp(con, "u:r:updater:s0") != 0)) {
        WRITE_LOG(LOG_FATAL, "strcmp con:%s", con);
        freecon(con);
        return;
    }
    string debugMode = "";
    Adapter::PropertyGet("const.debuggable", debugMode);
    if (debugMode != "1") {
        if (setcon("u:r:sh:s0") != 0) {
            WRITE_LOG(LOG_FATAL, "debuggable setcon u:r:sh:s0 failed %d", errno);
        }
    } else {
        string rootMode = "";
        string flashdMode = "";
        Adapter::PropertyGet("persist.hdc.root", rootMode);
        Adapter::PropertyGet("updater.flashd.configfs", flashdMode);
        if ((debugMode == "1" && rootMode == "1") || (debugMode == "1" && flashdMode == "1")) {
            if (setcon("u:r:su:s0") != 0) {
                WRITE_LOG(LOG_FATAL, "setcon u:r:su:s0 failed %d", errno);
            }
        } else {
            if (setcon("u:r:sh:s0") != 0) {
                WRITE_LOG(LOG_FATAL, "setcon u:r:sh:s0 failed %d", errno);
            }
        }
    }
    freecon(con);
#endif
}

void *ShellFork(void *arg)
{
    int ret = pthread_setname_np(pthread_self(), "hdcd_shellfork");
    if (ret != 0) {
        WRITE_LOG(LOG_DEBUG, "set Thread name failed.");
    }
    ShellParams params = *reinterpret_cast<ShellParams *>(arg);
    int ptmParam = params.ptmParam;
    char *devParam = params.devParam;
    pid_t pid = 0;
    pid = fork();
    if (pid < 0) {
        constexpr int bufSize = 1024;
        char buf[bufSize] = { 0 };
        strerror_r(errno, buf, bufSize);
        WRITE_LOG(LOG_FATAL, "Fork shell failed:%s", buf);
        return reinterpret_cast<void *>(ERR_SHELL_SPAWN_FAILED);
    }
    if (pid == 0) {
        WRITE_LOG(LOG_DEBUG, "ShellFork close ptmParam:%d", ptmParam);
        Base::DeInitProcess();
        g_mutexPty.unlock();
        setsid();
        SetSelinuxLabel();
        Base::CloseFd(ptmParam);
        int pts = 0;
        if ((pts = open(params.devParam, O_RDWR | O_CLOEXEC)) < 0) {
            return reinterpret_cast<void *>(-1);
        }
#ifdef HDC_HILOG
        fdsan_exchange_owner_tag(pts, 0, fdsan_create_owner_tag(FDSAN_OWNER_TYPE_FILE, FDSAN_TAG));
#endif
        ChildForkDo(pts, params);
        // proc finish
    } else {
        return reinterpret_cast<void *>(pid);
    }
    return reinterpret_cast<void *>(0);
}

int SpawnThread(const ShellParams &params)
{
    auto heapParams = new(std::nothrow) ShellParams(params);
    if (heapParams == nullptr) {
        WRITE_LOG(LOG_DEBUG, "shell params alloc failed ptm:%d", params.ptmParam);
        return -1;
    }
    pthread_t threadId;
    void *shellRes;
    int ret = pthread_create(&threadId, nullptr, ShellFork, heapParams);
    if (ret != 0) {
        constexpr int bufSize = 1024;
        char buf[bufSize] = { 0 };
        strerror_r(errno, buf, bufSize);
        WRITE_LOG(LOG_DEBUG, "fork Thread create failed:%s", buf);
        delete heapParams;
        return -1;
    }
    pthread_join(threadId, &shellRes);
    delete heapParams;
    return static_cast<int>(reinterpret_cast<size_t>(shellRes));
}
}  // namespace

static int OpenPtmSlave(char *devname, size_t devSize)
{
    int ptm = open("/dev/ptmx", O_RDWR | O_CLOEXEC);
    if (ptm < 0) {
        constexpr int bufSize = 1024;
        char buf[bufSize] = { 0 };
        strerror_r(errno, buf, bufSize);
        WRITE_LOG(LOG_DEBUG, "Cannot open ptmx, error:%s", buf);
        return -1;
    }
#ifdef HDC_HILOG
    fdsan_exchange_owner_tag(ptm, 0, fdsan_create_owner_tag(FDSAN_OWNER_TYPE_FILE, FDSAN_TAG));
#endif
    if (grantpt(ptm) || unlockpt(ptm)) {
        constexpr int bufSize = 1024;
        char buf[bufSize] = { 0 };
        strerror_r(errno, buf, bufSize);
        WRITE_LOG(LOG_DEBUG, "Cannot open2 ptmx, error:%s", buf);
        Base::CloseFd(ptm);
        return ERR_SHELL_PTY_SETUP;
    }
    if (ptsname_r(ptm, devname, devSize) != 0) {
        constexpr int bufSize = 1024;
        char buf[bufSize] = { 0 };
        strerror_r(errno, buf, bufSize);
        WRITE_LOG(LOG_DEBUG, "Trouble with ptmx, error:%s", buf);
        Base::CloseFd(ptm);
        return ERR_SHELL_PTY_SETUP;
    }
    return ptm;
}

int ShellSpawnPty(const char *cmd, const char *arg0, const char *arg1,
                  const char *workDir, int *outPid)
{
    if (cmd == nullptr || outPid == nullptr) {
        return -1;
    }
    g_mutexPty.lock();
    char devname[BUF_SIZE_SMALL] = "";
    int ptm = OpenPtmSlave(devname, sizeof(devname));
    if (ptm < 0) {
        g_mutexPty.unlock();
        return ptm;
    }
    ShellParams params;
    params.cmdParam = cmd;
    params.arg0Param = arg0;
    params.arg1Param = arg1;
    params.ptmParam = ptm;
    if (strcpy_s(params.devParam, sizeof(params.devParam), devname) != 0) {
        WRITE_LOG(LOG_FATAL, "copy pts name failed");
        Base::CloseFd(ptm);
        g_mutexPty.unlock();
        return ERR_SHELL_PTY_SETUP;
    }
    params.workDirParam = (workDir == nullptr) ? "" : workDir;
    int rc = SpawnThread(params);
    if (rc < 0) {
        WRITE_LOG(LOG_WARN, "get pid failed rc:%d", rc);
        Base::CloseFd(ptm);
        g_mutexPty.unlock();
        return ERR_SHELL_SPAWN_FAILED;
    }
    *outPid = rc;
    g_mutexPty.unlock();
    return ptm;
}
}  // namespace Adapter
}  // namespace Hdc
