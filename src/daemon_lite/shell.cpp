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
#include "shell.h"
#include "daemon_common.h"
#include <sys/wait.h>
#include <csignal>
#include <string>
#include "new"
#include "base.h"
#include "file_descriptor.h"
#include "hdc_shell.h"
#include "daemon_base.h"

namespace Hdc {
HdcShell::HdcShell(HTaskInfo hTaskInfo)
    : HdcTaskBase(hTaskInfo)
{
    childShell = nullptr;
    fdPTY = 0;
}

HdcShell::~HdcShell()
{
    WRITE_LOG(LOG_DEBUG, "~HdcShell channelId:%u", taskInfo->channelId);
};

bool HdcShell::ReadyForRelease()
{
    if (!HdcTaskBase::ReadyForRelease()) {
        WRITE_LOG(LOG_WARN, "not ready for release channelId:%u", taskInfo->channelId);
        return false;
    }
    if (!childReady) {
        WRITE_LOG(LOG_WARN, "childReady false channelId:%u", taskInfo->channelId);
        return true;
    }
    if (!childShell->ReadyForRelease()) {
        WRITE_LOG(LOG_WARN, "childShell not ready for release channelId:%u", taskInfo->channelId);
        return false;
    }
    delete childShell;
    childShell = nullptr;
    WRITE_LOG(LOG_DEBUG, "ReadyForRelease close fdPTY:%d", fdPTY);
    Base::CloseFd(fdPTY);
    return true;
}

void HdcShell::StopTask()
{
    singalStop = true;
    WRITE_LOG(LOG_DEBUG, "StopTask pidShell:%d childReady:%d", pidShell, childReady);
    if (!childReady) {
        return;
    }
    if (childShell) {
        childShell->StopWorkOnThread(false, nullptr);
    }

    if (pidShell > 1) {
        kill(pidShell, SIGKILL);
        int status;
        waitpid(pidShell, &status, 0);
        WRITE_LOG(LOG_DEBUG, "StopTask, kill pidshell:%d", pidShell);
    }
};

bool HdcShell::SpecialSignal(uint8_t ch)
{
    const uint8_t TXT_SIGNAL_ETX = 0x3;
    bool ret = true;
    switch (ch) {
        case TXT_SIGNAL_ETX: {  // Ctrl+C
            if (fdPTY <= 0) {
                break;
            }
            pid_t tpgid = tcgetpgrp(fdPTY);
            if (tpgid > 1) {
                kill(tpgid, SIGINT);
            }
            break;
        }
        default:
            ret = false;
            break;
    }
    return ret;
}

bool HdcShell::CommandDispatch(const uint16_t command, uint8_t *payload, const int payloadSize)
{
    switch (command) {
        case CMD_SHELL_INIT: {
            if (childReady) {
                WRITE_LOG(LOG_WARN, "Shell already initialized channelId:%u", taskInfo->channelId);
                return false;
            }
            if (!InitShell(payload, payloadSize)) {
                return false;
            }
            if (StartShell() < 0) {
                LogMsg(MSG_FAIL, "Shell initialize failed");
                return false;
            }
            break;
        }
        case CMD_SHELL_DATA:
            if (!childReady) {
                WRITE_LOG(LOG_DEBUG, "Shell not running");
                return false;
            }
            if (payload == nullptr || payloadSize <= 0) {
                WRITE_LOG(LOG_WARN, "CMD_SHELL_DATA invalid payload or size:%d", payloadSize);
                return false;
            }
            if (payloadSize == 1 && SpecialSignal(payload[0])) {
            } else {
                int ret = childShell->Write(payload, payloadSize);
                if (ret < 0) {
                    return false;
                }
            }
            break;
        default:
            break;
    }
    return true;
}

bool HdcShell::FinishShellProc(const void *context, const bool /* result */, const string /* exitMsg */)
{
    WRITE_LOG(LOG_DEBUG, "FinishShellProc finish");
    HdcShell *thisClass = reinterpret_cast<HdcShell *>(const_cast<void *>(context));
    thisClass->TaskFinish();
    --thisClass->refCount;
    return true;
};

bool HdcShell::ChildReadCallback(const void *context, uint8_t *buf, const int size)
{
    HdcShell *thisClass = reinterpret_cast<HdcShell *>(const_cast<void *>(context));
    return thisClass->SendToAnother(CMD_KERNEL_ECHO_RAW, reinterpret_cast<uint8_t *>(buf), size);
};

bool HdcShell::InitShell(uint8_t *payload, const int payloadSize)
{
    if (payload == nullptr || payloadSize <= 0) {
        WRITE_LOG(LOG_DEBUG, "InitShell: empty payload, clearing optionPath");
        optionPath.clear();
        return true;
    }
    TlvBuf tlvBuf(const_cast<uint8_t *>(payload), static_cast<uint32_t>(payloadSize), Base::REGISTERD_TAG_SET);
    std::string bundleName = "";
    if (tlvBuf.FindTlv(TAG_SHELL_BUNDLE, bundleName)) {
        std::string mountPath;
        if (!HdcDaemonBase::CheckBundlePath(bundleName, mountPath)) {
            LogMsg(MSG_FAIL, "[E003001] Invalid bundle name: %s", bundleName.c_str());
            return false;
        }
        optionPath = mountPath;
    } else {
        optionPath.clear();
    }
    return true;
}

int HdcShell::StartShell()
{
    int ret = 0;
    do {
        std::string shellPath = Base::GetShellPath();
        if (shellPath.empty()) {
            WRITE_LOG(LOG_FATAL, "StartShell not found shell path");
            ret = ERR_GENERIC;
            break;
        }
        // pty allocation, fork/exec and SELinux relabel live in the OS adapter
        int childPid = 0;
        fdPTY = Adapter::ShellSpawnPty(shellPath.c_str(), "-", nullptr,
                                       optionPath.empty() ? nullptr : optionPath.c_str(), &childPid);
        if (fdPTY < 0) {
            ret = ERR_PROCESS_SUB_FAIL;
            break;
        }
        pidShell = childPid;
        childShell = new(std::nothrow) HdcFileDescriptor(loopTask, fdPTY, this, ChildReadCallback,
                                                         FinishShellProc, true);
        if (childShell == nullptr) {
            WRITE_LOG(LOG_FATAL, "StartShell new childShell failed");
            ret = ERR_GENERIC;
            break;
        }
        if (!childShell->StartWorkOnThread()) {
            WRITE_LOG(LOG_FATAL, "StartShell childShell->StartWorkOnThread false");
            ret = ERR_API_FAIL;
            break;
        }
        childReady = true;
        ++refCount;
    } while (false);
    WRITE_LOG(LOG_DEBUG, "StartShell pid:%d channelId:%u ret:%d", pidShell, taskInfo->channelId, ret);
    if (ret != RET_SUCCESS) {
        // Full rollback: ReadyForRelease() bails out early while !childReady,
        // so nothing else would free these — every failed spawn used to leak
        // the ptmx master fd (and the childShell object when the failure was
        // StartWorkOnThread), exhausting the fd table on repeated failures.        
        if (pidShell > 0) {
            kill(pidShell, SIGKILL);
            pidShell = 0;
        }
        if (childShell != nullptr && !childReady) {
            delete childShell;  // worker threads never started, plain delete is safe
            childShell = nullptr;
        }
        if (fdPTY > 0) {
            Base::CloseFd(fdPTY);
            fdPTY = 0;            
        }
    }
    return ret;
}
}  // namespace Hdc
