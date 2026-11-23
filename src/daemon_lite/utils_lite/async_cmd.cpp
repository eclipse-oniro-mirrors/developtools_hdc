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
#include "async_cmd.h"
#include "base.h"
#include "hdc_property.h"
#if defined(SURPPORT_SELINUX)
#include "selinux/selinux.h"
#endif

namespace Hdc {
// daemon_lite: property reads go through the OS adapter (adapter/include/hdc_property.h)
static bool GetDevItem(const char *key, string &out)
{
    return Adapter::PropertyGet(key, out);
}

static bool IsRoot()
{
    string debugMode = "";
    string rootMode = "";
    GetDevItem("const.debuggable", debugMode);
    GetDevItem("persist.hdc.root", rootMode);
    return debugMode == "1" && rootMode == "1";
}

// Do not add thread-specific init op in the following methods as it's running in child thread.
AsyncCmd::AsyncCmd()
{
}

AsyncCmd::~AsyncCmd()
{
    if (Base::CloseFd(fd) != 0) {
        WRITE_LOG(LOG_INFO, "AsyncCmd Release, close fd:%d", fd);
    }
    if (childShell != nullptr) {
        delete childShell;
        childShell = nullptr;
    }
};

bool AsyncCmd::ReadyForRelease()
{
    if (childShell != nullptr && !childShell->ReadyForRelease()) {
        WRITE_LOG(LOG_WARN, "childShell not ready for release pid:%d", pid);
        return false;
    }
    uint32_t count = refCount.load();
    if (count != 0) {
        WRITE_LOG(LOG_WARN, "refCount:%u not ready for release", count);
        return false;
    }
    if (childShell != nullptr) {
        delete childShell;
        childShell = nullptr;
    }
    return true;
}

void AsyncCmd::DoRelease()
{
    if (childShell != nullptr) {
        childShell->StopWorkOnThread(false, nullptr);
    }
    int rc = 0;
    if (pid > 0) {
        rc = HdcKill(pid, SIGTERM);
    }
    WRITE_LOG(LOG_INFO, "DoRelease rc:%d pid:%d", rc, pid);
}

bool AsyncCmd::Initial(HdcLoop *loopIn, const CmdResultCallback callback, uint32_t optionsIn)
{
    loop = loopIn;
    resultCallback = callback;
    options = optionsIn;
    return true;
}

bool AsyncCmd::FinishShellProc(const void *context, const bool result, const string exitMsg)
{
    AsyncCmd *thisClass = static_cast<AsyncCmd *>(const_cast<void *>(context));
    WRITE_LOG(LOG_DEBUG, "FinishShellProc finish pipeRead fd:%d pid:%d count:%u",
              thisClass->fd, thisClass->pid, thisClass->refCount.load());
    thisClass->resultCallback(true, result, thisClass->cmdResult + exitMsg);
    --thisClass->refCount;
    return true;
};

bool AsyncCmd::ChildReadCallback(const void *context, uint8_t *buf, const int size)
{
    AsyncCmd *thisClass = static_cast<AsyncCmd *>(const_cast<void *>(context));
    if (thisClass->options & OPTION_COMMAND_ONETIME) {
        string s(reinterpret_cast<char *>(buf), size);
        thisClass->cmdResult += s;
        return true;
    }
    string s(reinterpret_cast<char *>(buf), size);
    return thisClass->resultCallback(false, 0, s);
};

static void SetSelinuxLabel(bool isRoot)
{
#if defined(SURPPORT_SELINUX)
    char *con = nullptr;
    if (getcon(&con) != 0) {
        WRITE_LOG(LOG_WARN, "SetSelinuxLabel isRoot:%d", isRoot);
        return;
    }
    if ((con != nullptr) && (strcmp(con, "u:r:hdcd:s0") != 0) && (strcmp(con, "u:r:updater:s0") != 0)) {
        WRITE_LOG(LOG_WARN, "SetSelinuxLabel con:%s isRoot:%d", con, isRoot);
        freecon(con);
        return;
    }
    if (isRoot) {
        setcon("u:r:su:s0");
    } else {
        setcon("u:r:sh:s0");
    }
    freecon(con);
#endif
}

int AsyncCmd::ThreadFork(const string &command, const string &optionPath, int &cpid)
{
    bool isRoot = IsRoot();
    constexpr uint8_t pipeRead = 0;
    constexpr uint8_t pipeWrite = 1;
    pid_t childPid;
    int fds[2];
    if (pipe(fds) != 0) {
        WRITE_LOG(LOG_FATAL, "Popen pipe failed errno:%d", errno);
        return ERR_GENERIC;
    }
#ifdef HDC_HILOG
    fdsan_exchange_owner_tag(fds[pipeRead], 0, fdsan_create_owner_tag(FDSAN_OWNER_TYPE_FILE, FDSAN_TAG));
    fdsan_exchange_owner_tag(fds[pipeWrite], 0, fdsan_create_owner_tag(FDSAN_OWNER_TYPE_FILE, FDSAN_TAG));
#endif
    WRITE_LOG(LOG_DEBUG, "Popen pipe fds[pipeRead]:%d fds[pipeWrite]:%d, mode %d",
        fds[pipeRead], fds[pipeWrite], isRoot);

    if ((childPid = fork()) == -1) {
        WRITE_LOG(LOG_FATAL, "Popen fork failed errno:%d", errno);
        Base::CloseFd(fds[pipeRead]);
        Base::CloseFd(fds[pipeWrite]);
        return ERR_GENERIC;
    }
    if (childPid == 0) {
        Base::DeInitProcess();
        // avoid cpu 100% when watch -n 2 ls command
        dup2(fds[pipeRead], STDIN_FILENO);
        dup2(fds[pipeWrite], STDOUT_FILENO);
        dup2(fds[pipeWrite], STDERR_FILENO);
        Base::CloseFd(fds[pipeRead]);
        Base::CloseFd(fds[pipeWrite]);

        setsid();
        setpgid(childPid, childPid);
        SetSelinuxLabel(isRoot);
        ChildProcessExecute(command, optionPath);
    } else {
        Base::CloseFd(fds[pipeWrite]);
        fcntl(fds[pipeRead], F_SETFD, FD_CLOEXEC);
    }
    cpid = childPid;
    return fds[pipeRead];
}

void AsyncCmd::ChildProcessExecute(const string &command, const string &optionPath)
{
    string shellPath = Base::GetShellPath();
    if (shellPath.empty()) {
        WRITE_LOG(LOG_FATAL, "not found shell path");
        // We ARE the forked child: returning kept it alive as a shadow daemon
        // (inherited fds, same connection). The normal path never comes back
        // from execl either — die right here.
        _exit(0);
    }
    int execlRet = 0;
    if (!optionPath.empty() && chdir(optionPath.c_str()) != 0) {
        string cmdEcho = "echo \"[E003006] Internal error: AsyncCmd chdir failed:" + optionPath + "\"";
        execlRet = execl(shellPath.c_str(), shellPath.c_str(), "-c", cmdEcho.c_str(), NULL);
    } else {
        execlRet = execl(shellPath.c_str(), shellPath.c_str(), "-c", command.c_str(), NULL);
    }
    if (execlRet < 0) {
        WRITE_LOG(LOG_FATAL, "start shell failed %d: %s", execlRet, strerror(errno));
        _exit(0);
    }
}

bool AsyncCmd::ExecuteCommand(const string &command, string executePath)
{
    string cmd = command;
    cmd = Base::ShellCmdTrim(cmd);
    if ((fd = ThreadFork(cmd, executePath, pid)) < 0) {
#ifdef IS_RELEASE_VERSION
        WRITE_LOG(LOG_FATAL, "ExecuteCommand failed cmd:%s fd:%d", Hdc::MaskString(cmd).c_str(), fd);
        return false;
    }
    WRITE_LOG(LOG_DEBUG, "ExecuteCommand cmd:%s fd:%d pid:%d", Hdc::MaskString(cmd).c_str(), fd, pid);
#else
        WRITE_LOG(LOG_FATAL, "ExecuteCommand failed cmd:%s fd:%d", cmd.c_str(), fd);
        return false;
    }
    WRITE_LOG(LOG_DEBUG, "ExecuteCommand cmd:%s fd:%d pid:%d", cmd.c_str(), fd, pid);
#endif
    ++refCount;
    childShell = new(std::nothrow) HdcFileDescriptor(loop, fd, this, ChildReadCallback, FinishShellProc, false);
    if (childShell == nullptr) {
        WRITE_LOG(LOG_FATAL, "ExecuteCommand new childShell failed");
        --refCount;
        return false;
    }
    if (!childShell->StartWorkOnThread()) {
        WRITE_LOG(LOG_FATAL, "ExecuteCommand StartWorkOnThread failed");
        // Roll back like the alloc-failure branch above: FinishShellProc never
        // runs for a command that never started, so a leaked ++refCount pins
        // refCount at 1 forever -> ReadyForRelease() stays false -> the task
        // can never be freed and the host command hangs.
        --refCount;
        delete childShell;
        childShell = nullptr;        
        return false;
    }
    return true;
}
}  // namespace Hdc
