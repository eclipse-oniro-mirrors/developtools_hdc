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

#ifdef HDC_SUPPORT_UART

#include "daemon_uart.h"
#include "hdc_uart.h"

#include <thread>
#include <fcntl.h>
#include <fstream>
#include <iterator>

#include <sys/file.h>
#include <sys/mount.h>

// daemon_lite board wiring: product build args hdc_lite_uart_node /
// hdc_lite_uart_baudrate (BUILD.gn defines, hdc_lite.gni defaults); fallbacks
// keep the L2 defaults. hispark_taurus: ttyAMA0 is kernel console + getty,
// default node is ttyAMA1 and 115200 is the safe bring-up rate (the board DT
// binds only apb_pclk, dmesg reports base_baud=0 — see round-7/8 reports).
#ifndef HDC_LITE_UART_NODE
#define HDC_LITE_UART_NODE UART_HDC_NODE
#endif
#ifndef HDC_LITE_UART_BAUDRATE
#define HDC_LITE_UART_BAUDRATE DEFAULT_BAUD_RATE_VALUE
#endif

namespace {
// daemon_lite: HDC_LITE_TRIM — c_utils (file_ex/string_ex) is not an L1 product
// part, so the console-node probe reads the sysfs file with std::ifstream and
// trims with Base::Trim (replaces OHOS::LoadStringFromFile/TrimStr).
bool LoadFileContent(const std::string &path, std::string &content)
{
    std::ifstream file(path, std::ios::in);
    if (!file.is_open()) {
        return false;
    }
    content.assign(std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>());
    return !content.empty();
}
}  // namespace

namespace Hdc {
HdcDaemonUART::HdcDaemonUART(HdcDaemon &daemonSessionIn, ExternInterface &externInterface)
    : HdcUARTBase(daemonSessionIn, externInterface), daemon(daemonSessionIn)
{
    checkSerialPort.data = nullptr;
}

int HdcDaemonUART::Initial(const std::string &devPathIn)
{
    int ret = 0;
    devPath = devPathIn;
    WRITE_LOG(LOG_DEBUG, "HdcDaemonUART init");
    if (access(devPath.c_str(), F_OK) != 0) {
        WRITE_LOG(LOG_DEBUG, "uartMod Disable, path is %s and errno is %d.", Hdc::MaskString(devPath).c_str(), errno);
        return -1;
    }
#ifndef HDC_UT
    std::string consoleActive;
    if (LoadFileContent(CONSOLE_ACTIVE_NODE, consoleActive)) {
        Base::Trim(consoleActive, "\n");
        WRITE_LOG(LOG_DEBUG, "consoleActive (%d):%s", consoleActive.length(),
                  consoleActive.c_str());
        if (!consoleActive.empty() and devPathIn.find(consoleActive.c_str()) != std::string::npos) {
            WRITE_LOG(LOG_FATAL,
                      "kernel use this dev(%s) as console , we can't open it as hdc uart dev",
                      Hdc::MaskString(devPathIn).c_str());
            return -1;
        }
    }
#endif
    constexpr int bufSize = 1024;
    char buf[bufSize] = { 0 };
    const uint16_t uartScanInterval = 1500;
    ret = HdcTimerInit(&daemon.loopMain, &checkSerialPort);
    if (ret != 0) {
        HdcErrNameR(ret, buf, bufSize);
        WRITE_LOG(LOG_FATAL, "HdcTimerInit failed %s", buf);
    } else {
        checkSerialPort.data = this;
        ret = HdcTimerStart(&checkSerialPort, UvWatchTimer, 0, uartScanInterval);
        if (ret != 0) {
            HdcErrNameR(ret, buf, bufSize);
            WRITE_LOG(LOG_FATAL, "HdcTimerStart failed %s", buf);
        } else {
            return 0;
        }
    }
    return -1;
}

int HdcDaemonUART::PrepareBufForRead()
{
    constexpr int bufCoefficient = 1;
    int readMax = MAX_UART_SIZE_IOBUF * bufCoefficient;
    dataReadBuf.clear();
    dataReadBuf.reserve(readMax);
    return RET_SUCCESS;
}

void HdcDaemonUART::WatcherTimerCallBack()
{
    // try reanbel the uart device (reopen)
    if (isAlive) {
        return;
    }
    do {
        if (uartHandle >= 0) {
            if (CloseUartDevice() != RET_SUCCESS) {
                break;
            }
        }
        if ((OpenUartDevice() != RET_SUCCESS)) {
            WRITE_LOG(LOG_DEBUG, "OpenUartdevice fail ! ");
            break;
        }
        if ((PrepareBufForRead() != RET_SUCCESS)) {
            WRITE_LOG(LOG_DEBUG, "PrepareBufForRead fail ! ");
            break;
        }
        // read and write thread need this flag
        isAlive = true;
        if ((LoopUARTRead() != RET_SUCCESS)) {
            WRITE_LOG(LOG_DEBUG, "LoopUARTRead fail ! ");
            break;
        }
        if ((LoopUARTWrite() != RET_SUCCESS)) {
            WRITE_LOG(LOG_DEBUG, "LoopUARTWrite fail ! ");
            break;
        }
        return;
    } while (false);
    WRITE_LOG(LOG_FATAL, "WatcherTimerCallBack found some issue");
    isAlive = false;
}

int HdcDaemonUART::CloseUartDevice()
{
    int ret = Base::CloseFd(uartHandle);
    if (ret < 0) {
        WRITE_LOG(LOG_FATAL, "CloseUartDevice failed ret: %d", ret);
    }
    isAlive = false;
    return ret;
}

int HdcDaemonUART::OpenUartDevice()
{
    int ret = ERR_GENERIC;
    while (true) {
        if ((uartHandle = open(devPath.c_str(), O_RDWR | O_NOCTTY | O_NDELAY)) < 0) {
            WRITE_LOG(LOG_WARN, "%s: cannot open uartHandle: errno=%d", Hdc::MaskString(devPath).c_str(), errno);
            break;
        }
        HdcSleep(UART_IO_WAIT_TIME_100);
        // cannot open with O_CLOEXEC, must fcntl
        fcntl(uartHandle, F_SETFD, FD_CLOEXEC);
        int flag = fcntl(uartHandle, F_GETFL);
        flag &= ~O_NONBLOCK;
        fcntl(uartHandle, F_SETFL, flag);
        WRITE_LOG(LOG_DEBUG, "Set SetSerial ");
        if (SetSerial(uartHandle, HDC_LITE_UART_BAUDRATE, UART_BIT2, 'N', 1) != RET_SUCCESS) {
            break;
        }
        ret = RET_SUCCESS;
        break;
    }
    if (ret != RET_SUCCESS) {
        WRITE_LOG(LOG_DEBUG, "OpenUartdevice SerialHandle:%d fail.", uartHandle);
    }
    return ret;
}

void HdcDaemonUART::ResetOldSession(uint32_t sessionId)
{
    if (sessionId == 0) {
        sessionId = currentSessionId;
    }
    HSession hSession = daemon.AdminSession(OP_QUERY, sessionId, nullptr);
    if (hSession == nullptr) {
        return;
    }
    if (hSession->hUART != nullptr) {
        hSession->hUART->resetIO = true;
    }
    // The Host side is restarted, but the USB cable is still connected
    WRITE_LOG(LOG_WARN, "Hostside softreset to restart daemon, old sessionId:%s",
        Hdc::MaskSessionIdToString(sessionId).c_str());
    OnTransferError(hSession);
}

HSession HdcDaemonUART::GetSession(const uint32_t sessionId, bool create = false)
{
    HSession hSession = daemon.AdminSession(OP_QUERY, sessionId, nullptr);
    if (hSession == nullptr and create) {
        hSession = PrepareNewSession(sessionId);
    }
    return hSession;
}

void HdcDaemonUART::OnTransferError(const HSession session)
{
    // review maybe we can do something more ?
    if (session != nullptr) {
        WRITE_LOG(LOG_FATAL, "%s %s", __FUNCTION__, session->ToDebugString().c_str());
        daemon.FreeSession(session->sessionId);
        ClearUARTOutMap(session->sessionId);
    }
}

void HdcDaemonUART::OnTransferErrorRaw(const HSession session)
{
    if (session != nullptr) {
        WRITE_LOG(LOG_FATAL, "%s %s", __FUNCTION__, session->ToDebugString().c_str());
        daemon.FreeSession(session->sessionId);
        ClearUARTOutMapRaw(session->sessionId);
    }
}

void HdcDaemonUART::OnNewHandshakeOK(const uint32_t sessionId)
{
    currentSessionId = sessionId;
}

HSession HdcDaemonUART::PrepareNewSession(uint32_t sessionId)
{
    WRITE_LOG(LOG_FATAL, "%s sessionId:%s", __FUNCTION__,
        Hdc::MaskSessionIdToString(sessionId).c_str());
    HSession hSession = daemon.MallocSession(false, CONN_SERIAL, this, sessionId);
    if (!hSession) {
        WRITE_LOG(LOG_FATAL, "new session malloc failed for sessionId:%s",
            Hdc::MaskSessionIdToString(sessionId).c_str());
        return nullptr;
    }
    if (currentSessionId != 0) {
        // reset old session
        // The Host side is restarted, but the cable is still connected
        WRITE_LOG(LOG_WARN, "New session coming, restart old sessionId:%s",
            Hdc::MaskSessionIdToString(currentSessionId).c_str());
        daemon.PushAsyncMessage(currentSessionId, ASYNC_FREE_SESSION, nullptr, 0);
    }
    externInterface.StartWorkThread(&daemon.loopMain, daemon.SessionWorkThread,
                                    Base::FinishWorkThread, hSession);
    auto funcNewSessionUp = [](HdcTimer *handle) -> void {
        HSession hSession = reinterpret_cast<HSession>(handle->data);
        HdcDaemon &daemonSession = *reinterpret_cast<HdcDaemon *>(hSession->classInstance);
        if (hSession->childLoop.activeHandles == 0) {
            WRITE_LOG(LOG_DEBUG, "No activeHandles.");
            return;
        }
        if (!hSession->isDead) {
            auto ctrl = daemonSession.BuildCtrlString(SP_START_SESSION, 0, nullptr, 0);
            Base::SendToPollFd(hSession->ctrlFd[STREAM_MAIN], ctrl.data(), ctrl.size());
            WRITE_LOG(LOG_DEBUG, "Main thread uartio migrate finish");
        }
        Base::TryCloseHandle(reinterpret_cast<HdcHandle *>(handle), Base::CloseTimerCallback);
    };
    externInterface.TimerUvTask(&daemon.loopMain, hSession, funcNewSessionUp);
    return hSession;
}

// review Merge this with Host side
void HdcDaemonUART::DeamonReadThread()
{
    HdcUART deamonUart;
    deamonUart.devUartHandle = uartHandle;
    dataReadBuf.clear();
    // after we got the head or something , we will expected some size
    size_t expectedSize = 0;
    // use < not <= because if it full , should not read again
    while (isAlive && dataReadBuf.size() < MAX_READ_BUFFER) {
        ssize_t bytesRead = ReadUartDev(dataReadBuf, expectedSize, deamonUart);
        if (bytesRead == 0) {
            WRITE_LOG(LOG_DEBUG, "%s read %zd, clean the data try read again.", __FUNCTION__,
                      bytesRead);
            // drop current cache
            expectedSize = 0;
            dataReadBuf.clear();
            continue;
        } else if (bytesRead < 0) {
            WRITE_LOG(LOG_DEBUG, "%s read abnormal, stop uart module.", __FUNCTION__);
            Stop();
            break;
        }
        WRITE_LOG(LOG_DEBUG, "DeamonReadThread bytesRead:%d, totalReadBytes.size():%d.", bytesRead,
                  dataReadBuf.size());

        if (dataReadBuf.size() < sizeof(UartHead)) {
            continue; // no enough ,read again
        }
        expectedSize = PackageProcess(dataReadBuf);
    }
    if (isAlive) {
        WRITE_LOG(LOG_WARN, "totalReadSize is full %zu/%zu, DeamonReadThread exit..",
                  dataReadBuf.size(), expectedSize);
    } else {
        WRITE_LOG(LOG_WARN, "dev is not alive, DeamonReadThread exit..");
    }
    // why not free session here
    isAlive = false;
    return;
}

void HdcDaemonUART::DeamonWriteThread()
{
    while (isAlive) {
        WRITE_LOG(LOG_DEBUG, "DeamonWriteThread wait sendLock.");
        transfer.Wait();
        SendPkgInUARTOutMap();
    }
    WRITE_LOG(LOG_WARN, "dev is not alive, DeamonWriteThread exit..");
    return;
}

int HdcDaemonUART::LoopUARTRead()
{
    try {
        std::thread deamonReadThread([this]() { this->DeamonReadThread(); });
        deamonReadThread.detach();
        return 0;
    } catch (...) {
        WRITE_LOG(LOG_WARN, "create thread DeamonReadThread failed");
    }
    return -1;
}

int HdcDaemonUART::LoopUARTWrite()
{
    try {
        std::thread deamonWriteThread([this]() { this->DeamonWriteThread(); });
        deamonWriteThread.detach();
        return 0;
    } catch (...) {
        WRITE_LOG(LOG_WARN, "create thread DeamonWriteThread failed");
    }
    return -1;
}

bool HdcDaemonUART::IsSendReady(HSession hSession)
{
    if (!hSession || !hSession->hUART) {
        WRITE_LOG(LOG_WARN, "IsSendReady: invalid hSession or hUART");
        return false;
    }
    if (isAlive and !hSession->isDead and uartHandle >= 0 and !hSession->hUART->resetIO) {
        return true;
    } else {
        if (!isAlive) {
            WRITE_LOG(LOG_WARN, "!isAlive");
        } else if (hSession->isDead) {
            WRITE_LOG(LOG_WARN, "session isDead");
        } else if (uartHandle < 0) {
            WRITE_LOG(LOG_WARN, "uartHandle is not valid");
        } else if (hSession->hUART->resetIO) {
            WRITE_LOG(LOG_WARN, "session have resetIO");
        }
        return false;
    }
};

HdcDaemonUART::~HdcDaemonUART()
{
    Stop();
}

void HdcDaemonUART::Stop()
{
    WRITE_LOG(LOG_DEBUG, "%s run!", __FUNCTION__);
    if (!stopped) {
        stopped = true;
        std::lock_guard<std::mutex> lock(workThreadProcessingData);

        // maybe some data response not back to host
        // like smode need response.
        ResponseUartTrans(currentSessionId, 0, PKG_OPTION_FREE);
        EnsureAllPkgsSent();
        isAlive = false;
        if (checkSerialPort.data != nullptr) {
            externInterface.TryCloseHandle((HdcHandle *)&checkSerialPort);
            checkSerialPort.data = nullptr;
        }
        CloseUartDevice();
        WRITE_LOG(LOG_DEBUG, "%s free main session finish", __FUNCTION__);
    }
}
} // namespace Hdc

namespace Hdc {
namespace Adapter {
// ---- hdc_uart.h implementation (Linux tty backend) ----
UartServHandle UartServCreate(void *owner)
{
    if (owner == nullptr) {
        return nullptr;
    }
    HdcDaemon *daemon = reinterpret_cast<HdcDaemon *>(owner);
    return new(std::nothrow) HdcDaemonUART(*daemon);
}

void UartServDestroy(UartServHandle serv)
{
    if (serv != nullptr) {
        delete reinterpret_cast<HdcDaemonUART *>(serv);
    }
}

bool UartServInitial(UartServHandle serv)
{
    if (serv == nullptr) {
        return false;
    }
    // Honor the hdc_uart.h contract ("false on failure"): Initial() reports
    // node-missing / console-conflict / timer failures as nonzero. A missing
    // node simply means the UART module is not wired on this board.
    return reinterpret_cast<HdcDaemonUART *>(serv)->Initial(HDC_LITE_UART_NODE) == 0;
}

void UartServStop(UartServHandle serv)
{
    if (serv != nullptr) {
        reinterpret_cast<HdcDaemonUART *>(serv)->Stop();
    }
}

void UartServOnNewHandshakeOK(UartServHandle serv, uint32_t sessionId)
{
    if (serv != nullptr) {
        reinterpret_cast<HdcDaemonUART *>(serv)->OnNewHandshakeOK(sessionId);
    }
}
}  // namespace Adapter
}  // namespace Hdc

#endif // HDC_SUPPORT_UART

