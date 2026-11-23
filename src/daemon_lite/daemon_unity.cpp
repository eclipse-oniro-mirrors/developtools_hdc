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
#include "daemon_unity.h"
#include <cstdlib>
#include <sys/mount.h>
#include <sys/wait.h>
#include "daemon_base.h"

namespace Hdc {
HdcDaemonUnity::HdcDaemonUnity(HTaskInfo hTaskInfo)
    : HdcTaskBase(hTaskInfo)
{
    currentDataCommand = CMD_KERNEL_ECHO_RAW;  // Default output to shelldata
}

HdcDaemonUnity::~HdcDaemonUnity()
{
    WRITE_LOG(LOG_INFO, "~HdcDaemonUnity cid:%u sid:%s", taskInfo->channelId,
        Hdc::MaskSessionIdToString(taskInfo->sessionId).c_str());
}

void HdcDaemonUnity::StopTask()
{
    asyncCommand.DoRelease();
}

bool HdcDaemonUnity::ReadyForRelease()
{
    if (!HdcTaskBase::ReadyForRelease() || !asyncCommand.ReadyForRelease()) {
        WRITE_LOG(LOG_DEBUG, "not ready for release channelId:%u", taskInfo->channelId);
        return false;
    }
    return true;
}

bool HdcDaemonUnity::AsyncCmdOut(bool finish, const string result)
{
#ifdef UNIT_TEST
    Base::WriteBinFile((UT_TMP_PATH + "/execute.result").c_str(), (uint8_t *)result.c_str(), result.size(),
                       countUt++ == 0);
#endif
    bool ret = false;
    bool wantFinish = false;
    do {
        if (finish) {
            wantFinish = true;
            ret = true;
            --refCount;
            break;
        }
        if (!SendToAnother(currentDataCommand, reinterpret_cast<uint8_t *>(const_cast<char *>(result.c_str())),
            result.size())) {
            break;
        }
        ret = true;
    } while (false);
    if (wantFinish) {
        TaskFinish();
    }
    return ret;
}

int HdcDaemonUnity::ExecuteOptionShell(const string &shellCommand, const string &bundleName)
{
    string mountPath = "";
    if (!HdcDaemonBase::CheckBundlePath(bundleName, mountPath)) {
        LogMsg(MSG_FAIL, "[E003001] Invalid bundle name: %s", bundleName.c_str());
        return -1;
    }
    return ExecuteShell(shellCommand, mountPath);
}

int HdcDaemonUnity::ExecuteShell(const string &shellCommand, string optionPath)
{
    do {
        AsyncCmd::CmdResultCallback funcResultOutput;
        funcResultOutput = [this](bool finish, int64_t /* exitStatus */, const string result) -> bool {
            return this->AsyncCmdOut(finish, result);
        };
        if (!asyncCommand.Initial(loopTask, funcResultOutput)) {
            break;
        }
        if (!asyncCommand.ExecuteCommand(shellCommand, optionPath)) {
            // Command never started: FinishShellProc never runs, so ++refCount
            // would pin the task forever (host side hangs waiting for output).
            // Fall through to TaskFinish so the task ends immediately.            
            WRITE_LOG(LOG_WARN, "ExecuteCommand failed, shell command not started");
            break;
        }
        ++refCount;
        return RET_SUCCESS;
    } while (false);

    TaskFinish();
    WRITE_LOG(LOG_DEBUG, "Shell failed finish");
    return -1;
}

int HdcDaemonUnity::ExecuteShellExtend(const uint8_t *payload, const int payloadSize)
{
    string bundleName = "";
    string command = "";
    string errMsg = "";
    TlvBuf tlvbuf(const_cast<uint8_t *>(payload), payloadSize, Base::REGISTERD_TAG_SET);
    tlvbuf.Display();
    if (tlvbuf.ContainInvalidTag()) {
        LogMsg(MSG_FAIL, "[E003004] Device does not support this shell option");
        return -1;
    } else {
        if (!tlvbuf.FindTlv(TAG_SHELL_BUNDLE, bundleName)) {
            WRITE_LOG(LOG_FATAL, "ExecuteShellExtend bundleName is empty");
            LogMsg(MSG_FAIL, "[E003004] Device does not support this shell option");
            return -1;
        }
        if (!tlvbuf.FindTlv(TAG_SHELL_CMD, command)) {
            WRITE_LOG(LOG_FATAL, "ExecuteShellExtend command is empty");
            LogMsg(MSG_FAIL, "[E003004] Device does not support this shell option");
            return -1;
        }
    }
    WRITE_LOG(LOG_DEBUG, "ExecuteShellExtend command: %s, bundleName: %s",
              Hdc::MaskString(command).c_str(), bundleName.c_str());
    return ExecuteOptionShell(command, bundleName);
}

bool HdcDaemonUnity::FindMountDeviceByPath(const char *toQuery, char *dev)
{
    int ret = false;
    int len = BUF_SIZE_DEFAULT2;
    char buf[BUF_SIZE_DEFAULT2];

    FILE *fp = fopen("/proc/mounts", "r");
    if (fp == nullptr) {
        WRITE_LOG(LOG_FATAL, "fopen /proc/mounts error:%d", errno);
        return false;
    }

    while (fgets(buf, len, fp) != nullptr) {
        char dir[BUF_SIZE_SMALL] = "";
        int freq;
        int passnno;
        int res = 0;
        // clang-format off
        res = sscanf_s(buf, "%255s %255s %*s %*s %d %d\n", dev, BUF_SIZE_SMALL - 1,
                       dir, BUF_SIZE_SMALL - 1, &freq, &passnno);
        // clang-format on
        dev[BUF_SIZE_SMALL - 1] = '\0';
        dir[BUF_SIZE_SMALL - 1] = '\0';
        if (res == 4 && (strcmp(toQuery, dir) == 0)) {  // 4 : The correct number of parameters
            WRITE_LOG(LOG_DEBUG, "FindMountDeviceByPath dev:%s dir:%s", dev, dir);
            ret = true;
            break;
        }
    }
    int rc = fclose(fp);
    if (rc != 0) {
        WRITE_LOG(LOG_WARN, "fclose rc:%d error:%d", rc, errno);
    }
    if (!ret) {
        WRITE_LOG(LOG_FATAL, "FindMountDeviceByPath not found %s", toQuery);
    }
    return ret;
}

bool HdcDaemonUnity::RemountPartition(const char *dir)
{
    int fd;
    int off = 0;
    char dev[BUF_SIZE_SMALL] = "";

    if (!FindMountDeviceByPath(dir, dev) || strlen(dev) < 4) {  // 4 : file count
        WRITE_LOG(LOG_FATAL, "FindMountDeviceByPath failed %s", dir);
        return false;
    }

    if ((fd = open(dev, O_RDONLY | O_CLOEXEC)) < 0) {
        WRITE_LOG(LOG_FATAL, "Open device:%s failed，error:%d", dev, errno);
        return false;
    }
    ioctl(fd, BLKROSET, &off);
    Base::CloseFd(fd);

    if (mount(dev, dir, "none", MS_REMOUNT, nullptr) < 0) {
        WRITE_LOG(LOG_FATAL, "Mount device failed dev:%s dir:%s error:%d", dev, dir, errno);
        return false;
    }
    return true;
}

bool HdcDaemonUnity::CallRemount()
{
    int pipefd[2];
    pid_t pid;
    int exitStatus = -1;

    if (pipe(pipefd) == -1) {
        WRITE_LOG(LOG_FATAL, "Failed to create pipe: %s", strerror(errno));
        return false;
    }
#ifdef HDC_HILOG
    fdsan_exchange_owner_tag(pipefd[0], 0, fdsan_create_owner_tag(FDSAN_OWNER_TYPE_FILE, FDSAN_TAG));
    fdsan_exchange_owner_tag(pipefd[1], 0, fdsan_create_owner_tag(FDSAN_OWNER_TYPE_FILE, FDSAN_TAG));
#endif
    pid = fork();
    if (pid < 0) {
        Base::CloseFd(pipefd[0]);
        Base::CloseFd(pipefd[1]);
        WRITE_LOG(LOG_FATAL, "Failed to fork: %s", strerror(errno));
        return false;
    }
    if (pid == 0) {
        Base::CloseFd(pipefd[0]);
        signal(SIGCHLD, SIG_DFL);
        exitStatus = system("remount");
        write(pipefd[1], &exitStatus, sizeof(int));
        Base::CloseFd(pipefd[1]);
        _exit(0);
    } else {
        Base::CloseFd(pipefd[1]);
        ssize_t bytesRead = read(pipefd[0], &exitStatus, sizeof(int));
        Base::CloseFd(pipefd[0]);
        waitpid(pid, nullptr, 0);
        if (bytesRead != sizeof(int)) {
            WRITE_LOG(LOG_FATAL, "Failed to read exit status from pipe");
            return false;
        }
        if (exitStatus == -1) {
            WRITE_LOG(LOG_FATAL, "Failed to execute /bin/remount: %s", strerror(errno));
            return false;
        } else if (WIFEXITED(exitStatus) && WEXITSTATUS(exitStatus) != 0) {
            WRITE_LOG(LOG_FATAL, "Remount failed with exit code: %d", WEXITSTATUS(exitStatus));
            return false;
        }
    }

    return true;
}

bool HdcDaemonUnity::RemountDevice()
{
    string debugMode;
    Adapter::PropertyGet("const.debuggable", debugMode);
    if (debugMode != "1") {
        LogMsg(MSG_FAIL, "[E007100] Operate need running under debug mode");
        return false;
    }

    if (getuid() != 0) {
        LogMsg(MSG_FAIL, "Operate need running as root");
        return false;
    }
    struct stat info;
    if (!lstat("/vendor", &info) && (info.st_mode & S_IFMT) == S_IFDIR) {
        if (!RemountPartition("/vendor")) {
            WRITE_LOG(LOG_FATAL, "Mount failed /vendor (via mount)");
        }
    }
    if (!lstat("/system", &info) && (info.st_mode & S_IFMT) == S_IFDIR) {
        if (!RemountPartition("/")) {
            WRITE_LOG(LOG_FATAL, "Mount failed /system (via mount)");
        }
    }

    if (CallRemount()) {
        LogMsg(MSG_OK, "Mount finish");
        return true;
    } else {
        LogMsg(MSG_FAIL, "Mount failed");
        return false;
    }
}

bool HdcDaemonUnity::RebootDevice(const string &cmd)
{
    sync();
    return Adapter::DeviceReboot(cmd);
}

bool HdcDaemonUnity::SetDeviceRunMode(const char *cmd)
{
    WRITE_LOG(LOG_INFO, "Set run mode:%s", cmd);
    string tmp(cmd);
    char *ptr = tmp.data();
    char *token = nullptr;

    // hdc tmode usb, do nothing
    if (strcmp(CMDSTR_TMODE_USB.c_str(), cmd) == 0) {
        LogMsg(MSG_FAIL, "[E001000]For USB debugging, please set it on the device's Settings UI");
        return true;
    }
    // not usb and not tcp
    if (strncmp("port", cmd, strlen("port")) != 0) {
        LogMsg(MSG_FAIL, "[E001001]Unknown command");
        return false;
    }

    // bypass port
    token = strtok_r(ptr, " ", &ptr);
    // get next token
    token = strtok_r(ptr, " ", &ptr);
    // hdc tmode port
    if (token == nullptr) {
        LogMsg(MSG_OK, "Set device run mode successful.");
        Adapter::PropertySet("persist.hdc.mode", "tcp");
        Adapter::PropertySet("persist.hdc.mode.tcp", "enable");
    } else {
        /*
        * hdc tmode port xxxxxx
        * hdc tmode port close
        */
        if (strcmp(token, "close") == 0) {
            Adapter::PropertySet("persist.hdc.port", "0");
            Adapter::PropertySet("persist.hdc.mode.tcp", "disable");
        } else {
            string tmp(token);
            if (tmp.find_first_not_of("0123456789") != string::npos) {
                LogMsg(MSG_FAIL, "[E001100]Invalid port");
                return false;
            }
            LogMsg(MSG_OK, "Set device run mode successful.");
            Adapter::PropertySet("persist.hdc.mode", "tcp");
            Adapter::PropertySet("persist.hdc.port", token);
            Adapter::PropertySet("persist.hdc.mode.tcp", "enable");
        }
    }
    return true;
}

bool HdcDaemonUnity::CommandDispatch(const uint16_t command, uint8_t *payload, const int payloadSize)
{
    bool ret = true;
    HdcDaemon *daemon = (HdcDaemon *)taskInfo->ownerSessionClass;
    // Both are not executed, do not need to be detected 'childReady'
    string strPayload = string(reinterpret_cast<char *>(payload), payloadSize);
    string sessionIdMaskStr = Hdc::MaskSessionIdToString(taskInfo->sessionId);
    WRITE_LOG(LOG_INFO, "Unity CommandDispatch command:%d cid:%u sid:%s", command, taskInfo->channelId,
        sessionIdMaskStr.c_str());
    switch (command) {
        case CMD_UNITY_EXECUTE: {
            ExecuteShell(const_cast<char *>(strPayload.c_str()));
            break;
        }
        case CMD_UNITY_EXECUTE_EX: {
            if (ExecuteShellExtend(payload, payloadSize) != 0) {
                ret = false;
            }
            break;
        }
        case CMD_UNITY_REMOUNT: {
            ret = false;
            RemountDevice();
            break;
        }
        case CMD_UNITY_REBOOT: {
            ret = false;
            RebootDevice(strPayload);
            break;
        }
        case CMD_UNITY_RUNMODE: {
            ret = false;
            SetDeviceRunMode(strPayload.c_str());
            break;
        }
        case CMD_UNITY_ROOTRUN: {
            ret = false;
            string debugMode;
            // hdcd restart in old pid
            bool restart = true;
            Adapter::PropertyGet("const.debuggable", debugMode);
            if (debugMode != "1") {
                LogMsg(MSG_FAIL, "Cannot set root run mode in undebuggable version.");
                return false;
            }
            if (payloadSize != 0 && !strcmp(strPayload.c_str(), "r")) {
                Adapter::PropertySet("persist.hdc.root", "0");
            } else {
                // hdcd restart in new pid
                restart = false;
                Adapter::PropertySet("persist.hdc.root", "1");
            }
            daemon->PostStopInstanceMessage(restart);
            break;
        }
        case CMD_UNITY_BUGREPORT_INIT: {
            currentDataCommand = CMD_UNITY_BUGREPORT_DATA;
            ExecuteShell("hidumper");
            break;
        }
        default:
            break;
    }
    WRITE_LOG(LOG_INFO, "Unity CommandDispatch command:%d finish cid:%u sid:%s", command, taskInfo->channelId,
        sessionIdMaskStr.c_str());
    return ret;
};
}  // namespace Hdc
