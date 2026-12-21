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
#include "daemon_usb.h"
#include "hdc_usb.h"
#include <cerrno>
#include <dirent.h>
#include <cstddef>
#include <poll.h>
#include "arpa/inet.h"
#include "fcntl.h"
#include "linux/usb/functionfs.h"
#include "new"
#include "hdc_property.h"
#include "unistd.h"
#include "daemon.h"
#include "usb_ffs.h"

namespace Hdc {
static constexpr int CONFIG_COUNT2 = 2;
static constexpr int CONFIG_COUNT3 = 3;
static constexpr int CONFIG_COUNT5 = 5;

struct UvData {
    HdcDaemonUSB *daemonUsb;
    const uint8_t *buf;
};

HdcDaemonUSB::HdcDaemonUSB(const bool serverOrDaemonIn, void *ptrMainBase)
    : HdcUSBBase(serverOrDaemonIn, ptrMainBase)
{
    usbHandle.bulkOut = -1;
    usbHandle.isBulkOutClosing = false;
    usbHandle.bulkIn = -1;
    usbHandle.isBulkInClosing = false;
    checkEP.data = nullptr;
}

HdcDaemonUSB::~HdcDaemonUSB()
{
    // Closed in the IO loop, no longer closing CLOSE ENDPOINT
    Base::CloseFd(controlEp);
    if (ctxRecv.buf) {
        delete[] ctxRecv.buf;
    }
    HdcFsReqCleanup(&ctxRecv.req);
}

void HdcDaemonUSB::Stop()
{
    modRunning = false;
    DropPausedPacket();
    if (checkEP.data != nullptr) {
        Base::TryCloseHandle(reinterpret_cast<HdcHandle *>(&checkEP));
    }
    CloseEndpoint(&usbHandle);
    WRITE_LOG(LOG_DEBUG, "HdcDaemonUSB Stop free main session finish");
}

string HdcDaemonUSB::GetDevPath(const std::string &path)
{
    DIR *dir = ::opendir(path.c_str());
    if (dir == nullptr) {
        WRITE_LOG(LOG_WARN, "%s: cannot open devpath: errno: %d", path.c_str(), errno);
        return "";
    }

    string res = USB_FFS_BASE;
    string node;
    int count = 0;
    struct dirent *entry = nullptr;
    while ((entry = ::readdir(dir))) {
        if (*entry->d_name == '.') {
            continue;
        }
        node = entry->d_name;
        ++count;
    }
    if (count > 1) {
        res += "hdc";
    } else {
        res += node;
    }
    ::closedir(dir);
    return res;
}

int HdcDaemonUSB::GetMaxPacketSize()
{
    // no ioctl support, todo dynamic get
    return MAX_PACKET_SIZE_HISPEED;
}

int HdcDaemonUSB::Initial()
{
    WRITE_LOG(LOG_INFO, "HdcDaemonUSB init");
    basePath = GetDevPath(USB_FFS_BASE);
    if (access((basePath + "/ep0").c_str(), F_OK) != 0) {
        WRITE_LOG(LOG_FATAL,"Only support usb-ffs, make sure kernel3.8+ and usb-ffs enabled, "
                  "usbmode disabled: errno: %d, basePath: %s ", errno, basePath.c_str());
        return ERR_API_FAIL;
    }
    ctxRecv.thisClass = this;
    ctxRecv.bufSizeMax = Base::GetUsbffsBulkSize();
    // G.MEM.01: validate allocation size before new
    if (ctxRecv.bufSizeMax <= 0 || static_cast<uint32_t>(ctxRecv.bufSizeMax) > MAX_USBFFS_BULK) {
        WRITE_LOG(LOG_FATAL, "Init invalid usb bulk size:%d", ctxRecv.bufSizeMax);
        return ERR_BUF_ALLOC;
    }
    ctxRecv.buf = new uint8_t[ctxRecv.bufSizeMax]();
    if (!ctxRecv.buf) {
        WRITE_LOG(LOG_FATAL, "Init alloc memory failed");
        return ERR_BUF_ALLOC;
    }

    HdcDaemon *daemon = static_cast<HdcDaemon *>(clsMainBase);
    HdcTimerInit(&daemon->loopMain, &checkEP);
    checkEP.data = this;
    HdcTimerStart(&checkEP, WatchEPTimer, 0, TIME_BASE);
    return 0;
}

// make gnuc++ happy. Clang support direct assignment value to structure, buf g++ weakness
void HdcDaemonUSB::FillUsbV2Head(UsbFunctionfsDescV2 &descUsbFfs)
{
    descUsbFfs.head.magic = LONG_LE(FUNCTIONFS_DESCRIPTORS_MAGIC_V2);
    descUsbFfs.head.length = LONG_LE(sizeof(descUsbFfs));
    descUsbFfs.head.flags =
        FUNCTIONFS_HAS_FS_DESC | FUNCTIONFS_HAS_HS_DESC | FUNCTIONFS_HAS_SS_DESC | FUNCTIONFS_HAS_MS_OS_DESC;
    descUsbFfs.config1Count = CONFIG_COUNT3;
    descUsbFfs.config2Count = CONFIG_COUNT3;
    descUsbFfs.config3Count = CONFIG_COUNT5;
    descUsbFfs.configWosCount = CONFIG_COUNT2;
    descUsbFfs.config1Desc = config1;
    descUsbFfs.config2Desc = config2;
    descUsbFfs.config3Desc = config3;
    descUsbFfs.wosHead = g_wosHead;
    descUsbFfs.wosDesc = g_wosDesc;
    descUsbFfs.osPropHead = g_osPropHead;
    descUsbFfs.osPropValues = g_osPropValues;
}

bool HdcDaemonUSB::InitControlEp(const struct UsbFunctionfsDescV2 &descUsbFfs)
{
    if (controlEp > 0) {
        return true;
    }
    WRITE_LOG(LOG_INFO, "Begin send to control(EP0) for usb descriptor init");
    string ep0Path = basePath + "/ep0";
    if ((controlEp = open(ep0Path.c_str(), O_RDWR)) < 0) {
        WRITE_LOG(LOG_WARN, "%s: cannot open control endpoint: errno=%d", ep0Path.c_str(), errno);
        return false;
    }
    if (!descSent) {
        if (write(controlEp, &descUsbFfs, sizeof(descUsbFfs)) < 0) {
            WRITE_LOG(LOG_WARN, "%s: write ffs configs failed: errno=%d", ep0Path.c_str(), errno);
            if (errno == EINVAL || errno == EBUSY) {
                descSent = true;
            } else {
                return false;
            }
        } else if (write(controlEp, &USB_FFS_VALUE, sizeof(USB_FFS_VALUE)) < 0) {
            WRITE_LOG(LOG_WARN, "%s: write USB_FFS_VALUE failed: errno=%d", ep0Path.c_str(), errno);
            return false;
        }
    }
    descSent = true;
    // active usbrc, Send USB initialization signal
    Adapter::PropertySet("sys.usb.ffs.ready.hdc", "0");
    Adapter::PropertySet("sys.usb.ffs.ready", "1");
    Adapter::PropertySet("sys.usb.ffs.ready.hdc", "1");
    WRITE_LOG(LOG_DEBUG, "ConnectEPPoint ctrl init finish, set usb-ffs ready");
    return true;
}

// DAEMON end USB module USB-FFS EP port connection
int HdcDaemonUSB::ConnectEPPoint(HUSB hUSB)
{
    int ret = ERR_GENERIC;
    struct UsbFunctionfsDescV2 descUsbFfs = {};
    FillUsbV2Head(descUsbFfs);
    do {
        if (!InitControlEp(descUsbFfs)) {
            break;
        }
        string outPath = basePath + "/ep1";
        if ((hUSB->bulkOut = open(outPath.c_str(), O_RDWR)) < 0) {
            WRITE_LOG(LOG_WARN, "%s: cannot open bulk-out ep: errno=%d", outPath.c_str(), errno);
            break;
        }
        string inPath = basePath + "/ep2";
        // Non-blocking bulk-in: functionfs write() blocks forever when the host
        // stops consuming; the bounded poll loop in SendUSBIOSync handles waits.
        if ((hUSB->bulkIn = open(inPath.c_str(), O_RDWR | O_NONBLOCK)) < 0) {
            WRITE_LOG(LOG_WARN, "%s: cannot open bulk-in ep: errno=%d", inPath.c_str(), errno);
            break;
        }
        // cannot open with O_CLOEXEC, must fcntl
        fcntl(controlEp, F_SETFD, FD_CLOEXEC);
        fcntl(hUSB->bulkOut, F_SETFD, FD_CLOEXEC);
        fcntl(hUSB->bulkIn, F_SETFD, FD_CLOEXEC);
        hUSB->wMaxPacketSizeSend = GetMaxPacketSize();

        WRITE_LOG(LOG_INFO, "New bulk in\\out open bulkout:%d bulkin:%d", hUSB->bulkOut, hUSB->bulkIn);
        ret = RET_SUCCESS;
    } while (false);
    if (ret != RET_SUCCESS) {
        CloseEndpoint(hUSB, true);
    }
    return ret;
}

void HdcDaemonUSB::CloseEndpoint(HUSB hUSB, bool closeCtrlEp)
{
    if (!hUSB->isBulkInClosing) {
        Base::CloseFd(hUSB->bulkIn);
    }
    if (!hUSB->isBulkOutClosing) {
        Base::CloseFd(hUSB->bulkOut);
    }

    if (controlEp > 0 && closeCtrlEp) {
        Base::CloseFd(controlEp);
        controlEp = 0;
    }
    isAlive = false;
    WRITE_LOG(LOG_FATAL, "DaemonUSB close endpoint");
}

void HdcDaemonUSB::ResetOldSession(uint32_t sessionId, bool isSoftReset)
{
    HdcDaemon *daemon = reinterpret_cast<HdcDaemon *>(clsMainBase);
    if (sessionId == 0) {
        sessionId = currentSessionId;
    }
    HSession hSession = daemon->AdminSession(OP_QUERY, sessionId, nullptr);
    if (hSession == nullptr) {
        WRITE_LOG(LOG_FATAL, "ResetOldSession hSession nullptr sessionId:%s",
            Hdc::MaskSessionIdToString(sessionId).c_str());
        return;
    }
    // The Host side is restarted, but the USB cable is still connected
    hSession->isSoftReset = isSoftReset;
    WRITE_LOG(LOG_WARN, "Hostside softreset to restart daemon, old sessionId:%s isSoftReset:%d",
        Hdc::MaskSessionIdToString(sessionId).c_str(), isSoftReset);
    daemon->FreeSession(sessionId);
}

// Prevent other USB data misfortunes to send the program crash
int HdcDaemonUSB::AvailablePacket(uint8_t *ioBuf, int ioBytes, uint32_t *sessionId)
{
    int ret = RET_SUCCESS;
    // linear decision sequence, not a real loop (G.OTH.01)
    do {
        if (!IsUsbPacketHeader(ioBuf, ioBytes)) {
            break;
        }
        // usb header
        USBHead *usbPayloadHeader = reinterpret_cast<struct USBHead *>(ioBuf);
        uint32_t inSessionId = ntohl(usbPayloadHeader->sessionId);
        if ((usbPayloadHeader->option & USB_OPTION_RESET)) {
            WRITE_LOG(LOG_INFO, "USB_OPTION_RESET inSessionId:%s, currentSessionId:%s",
                Hdc::MaskSessionIdToString(inSessionId).c_str(),
                Hdc::MaskSessionIdToString(currentSessionId).c_str());
            ResetOldSession(inSessionId, true);
            ret = ERR_IO_SOFT_RESET;
            break;
        }
        *sessionId = inSessionId;
    } while (false);
    return ret;
}

// Work in subcrete, Work thread is ready
bool HdcDaemonUSB::ReadyForWorkThread(HSession hSession)
{
    return HdcUSBBase::ReadyForWorkThread(hSession);
};

int HdcDaemonUSB::CloseBulkEp(bool bulkInOut, int bulkFd, HdcLoop *loop)
{
    struct CtxCloseBulkEp {
        HdcFsRequest req;
        HdcDaemonUSB *thisClass;
        bool bulkInOut;
    };
    CtxCloseBulkEp *ctx = new(std::nothrow) CtxCloseBulkEp();
    if (ctx == nullptr) {
        WRITE_LOG(LOG_FATAL, "CloseBulkEp new ctx failed");
        return -1;
    }
    HdcFsRequest *req = &ctx->req;
    req->data = ctx;
    ctx->bulkInOut = bulkInOut;
    ctx->thisClass = this;
    isAlive = false;
    bulkInOut ? ctx->thisClass->usbHandle.isBulkInClosing = true : ctx->thisClass->usbHandle.isBulkOutClosing = true;
    WRITE_LOG(LOG_INFO, "CloseBulkEp bulkFd:%d", bulkFd);
    HdcFsClose(loop, req, bulkFd, [](HdcFsRequest *req) {
        auto ctx = static_cast<CtxCloseBulkEp *>(req->data);
        WRITE_LOG(LOG_INFO, "Try to abort blukin write callback %s", ctx->bulkInOut ? "bulkin" : "bulkout");
        if (ctx->bulkInOut) {
            ctx->thisClass->usbHandle.bulkIn = -1;
            ctx->thisClass->usbHandle.isBulkInClosing = false;
        } else {
            ctx->thisClass->usbHandle.bulkOut = -1;
            ctx->thisClass->usbHandle.isBulkOutClosing = false;
        }
        HdcFsReqCleanup(req);
        delete ctx;
    });
    return 0;
}

namespace {
// Bounded wait until the non-blocking bulk-in endpoint accepts more bytes.
// Returns true when writable; false on timeout, endpoint error or signal.
bool WaitBulkInWritable(int fd, int timeoutMs)
{
    struct pollfd pfd = {};
    pfd.fd = fd;
    pfd.events = POLLOUT;
    int pollRet = poll(&pfd, 1, timeoutMs);
    return pollRet == 1 && (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) == 0;
}
}  // namespace

int HdcDaemonUSB::SendUSBIOSync(HSession hSession, HUSB hMainUSB, const uint8_t *data, const int length)
{
    int bulkIn = hMainUSB->bulkIn;
    int childRet = 0;
    int ret = ERR_IO_FAIL;
    int offset = 0;
    constexpr int kPollMsPerSec = 1000;
    StartTraceScope("HdcDaemonUSB::SendUSBIOSync");
    while (modRunning && isAlive && !hSession->isDead) {
        if (!WaitBulkInWritable(bulkIn, USB_SEND_TIMEOUT * kPollMsPerSec)) {
            WRITE_LOG(LOG_FATAL, "BulkinWrite poll timeout or ep error after %ds, offset:%u bulkIn:%d",
                USB_SEND_TIMEOUT, offset, bulkIn);
            break;
        }
        childRet = write(bulkIn, const_cast<uint8_t *>(data) + offset, length - offset);
        if (childRet <= 0) {
            int err = errno;
            if (err == EINTR || err == EAGAIN) {
                continue;
            }
            isAlive = false;
            break;
        }
        offset += childRet;
        if (offset >= length) {
            break;
        }
    }
    if (offset == length) {
        ret = length;
    } else {
        WRITE_LOG(LOG_FATAL, "BulkinWrite write failed, nsize:%d really:%d modRunning:%d isAlive:%d SessionDead:%d",
                  length, offset, modRunning, isAlive, hSession->isDead.load());
    }
    return ret;
}

int HdcDaemonUSB::SendUSBRaw(HSession hSession, uint8_t *data, const int length)
{
    StartTraceScope("HdcDaemonUSB::SendUSBRaw");
    HdcDaemon *daemon = static_cast<HdcDaemon *>(hSession->classInstance);
    uint32_t sessionId = hSession->sessionId;
    std::unique_lock<std::mutex> lock(mutexUsbFfs);
    if (Base::IsSessionDeleted(sessionId)) {
        WRITE_LOG(LOG_DEBUG, "SendUSBRaw session %s is deleted",
            Hdc::MaskSessionIdToString(sessionId).c_str());
        return ERR_SESSION_DEAD;
    }
    ++hSession->ref;
    int ret = SendUSBIOSync(hSession, &usbHandle, data, length);
    --hSession->ref;
    if (ret < 0) {
        WRITE_LOG(LOG_FATAL, "SendUSBRaw SendUSBIOSync failed, try to freesession sid:%s",
            Hdc::MaskSessionIdToString(sessionId).c_str());
        daemon->FreeSession(hSession->sessionId);
    }
    return ret;
}

// cross thread call
void HdcDaemonUSB::OnNewHandshakeOK(const uint32_t sessionId)
{
    currentSessionId = sessionId;  // sync with server, and set server's real Id
}

// MainThreadCall, when seession was freed
void HdcDaemonUSB::OnSessionFreeFinally(const HSession hSession)
{
    std::string sessionIdMaskStr = Hdc::MaskSessionIdToString(hSession->sessionId);
    WRITE_LOG(LOG_DEBUG, "OnSessionFreeFinally sid:%s currentsid:%s", sessionIdMaskStr.c_str(),
        Hdc::MaskSessionIdToString(currentSessionId).c_str());
    if (hSession->isSoftReset) {
        WRITE_LOG(LOG_INFO, "OnSessionFreeFinally sid:%s softreset", sessionIdMaskStr.c_str());
        return;
    }
    if (currentSessionId == hSession->sessionId) {
        WRITE_LOG(LOG_DEBUG, "OnSessionFreeFinally set isAlive false");
        isAlive = false;
        // HdcCancel ctxRecv.req == HDC_IO_EBUSY, not effect immediately. It must be close by logic
    }
}

static void FuncNewSessionUp(HdcTimer *handle)
{
    HSessionInfo hSessionInfo = reinterpret_cast<HSessionInfo>(handle->data);
    if (hSessionInfo == nullptr) {
        Base::TryCloseHandle(reinterpret_cast<HdcHandle *>(handle), Base::CloseTimerCallback);
        WRITE_LOG(LOG_FATAL, "hSessionInfo is null");
        return;
    }
    HdcDaemon *daemon = reinterpret_cast<HdcDaemon *>(hSessionInfo->classInstance);
    if (Base::IsSessionDeleted(hSessionInfo->sessionId)) {
        WRITE_LOG(LOG_INFO, "funcNewSessionUp session is deleted");
        delete hSessionInfo;
        handle->data = nullptr;
        Base::TryCloseHandle(reinterpret_cast<HdcHandle *>(handle), Base::CloseTimerCallback);
        return;
    }
    HSession hChildSession = hSessionInfo->hSession;
    if (hChildSession->childLoop.activeHandles == 0) {
        return;
    }
    if (!hChildSession->isDead) {
        auto ctrl = daemon->BuildCtrlString(SP_START_SESSION, 0, nullptr, 0);
        Base::SendToPollFd(hChildSession->ctrlFd[STREAM_MAIN], ctrl.data(), ctrl.size());
        WRITE_LOG(LOG_DEBUG, "Main thread usbio migrate finish");
    }
    delete hSessionInfo;
    handle->data = nullptr;
    Base::TryCloseHandle(reinterpret_cast<HdcHandle *>(handle), Base::CloseTimerCallback);
}

HSession HdcDaemonUSB::PrepareNewSession(uint32_t sessionId)
{
    HdcDaemon *daemon = reinterpret_cast<HdcDaemon *>(clsMainBase);
    StartTraceScope("HdcDaemonUSB::PrepareNewSession");
    HSession hChildSession = daemon->MallocSession(false, CONN_USB, this, sessionId);
    if (!hChildSession) {
        WRITE_LOG(LOG_FATAL, "malloc session failed sessionId:%s",
            Hdc::MaskSessionIdToString(sessionId).c_str());
        return nullptr;
    }
    currentSessionId = sessionId;
    if (Base::StartWorkThread(&daemon->loopMain, daemon->SessionWorkThread, Base::FinishWorkThread,
        hChildSession) != 0) {
        WRITE_LOG(LOG_FATAL, "PrepareNewSession StartWorkThread failed sessionId:%s",
            Hdc::MaskSessionIdToString(sessionId).c_str());
        daemon->FreeSession(hChildSession->sessionId);
        currentSessionId = 0;
        return nullptr;
    }
    constexpr int threadUpMaxLoops = 20000;
    int loops = 0;
    while (hChildSession->childLoop.activeHandles == 0) {
        WRITE_LOG(LOG_DEBUG, "wait for thread up");
        usleep(UV_DEFAULT_INTERVAL);
        if (++loops >= threadUpMaxLoops) {
            WRITE_LOG(LOG_FATAL, "session work thread not up after %d loops sessionId:%s", loops,
                Hdc::MaskSessionIdToString(sessionId).c_str());
            daemon->FreeSession(hChildSession->sessionId);
            currentSessionId = 0;
            return nullptr;
        }
    }

    HSessionInfo hSessionInfo = new(std::nothrow) HdcSessionInfo();
    if (hSessionInfo == nullptr) {
        WRITE_LOG(LOG_FATAL, "PrepareNewSession new hSessionInfo failed");
        return nullptr;
    }
    hSessionInfo->sessionId = hChildSession->sessionId;
    hSessionInfo->classInstance = hChildSession->classInstance;
    hSessionInfo->classModule = hChildSession->classModule;
    hSessionInfo->hSession = hChildSession;
    Base::TimerUvTask(&daemon->loopMain, hSessionInfo, FuncNewSessionUp);
    return hChildSession;
}

void HdcDaemonUSB::UvWriteCallback(HdcWriteRequest *req, int status)
{
    StartTraceScope("HdcDaemonUSB::UvWriteCallback");
    if (status < 0) {
        constexpr int bufSize = 1024;
        char buf[bufSize] = { 0 };
        HdcStrerrorR(status, buf, bufSize);
        WRITE_LOG(LOG_WARN, "SendCallback failed,status:%d %s", status, buf);
    }
    UvData *uvData = reinterpret_cast<UvData *>(req->data);
    if (uvData) {
#ifndef CONFIG_USE_JEMALLOC_DFX_INIF
        uvData->daemonUsb->cirbuf.Free(uvData->buf);
#else
        delete[] uvData->buf;
#endif
        delete uvData;
    }
    delete req;
}

void HdcDaemonUSB::FreeUsbStreamBuf(const uint8_t *buf)
{
#ifndef CONFIG_USE_JEMALLOC_DFX_INIF
    cirbuf.Free(buf);
#else
    delete[] buf;
#endif
}

int HdcDaemonUSB::UsbToStream(HdcStream *stream, const uint8_t *buf, const int size)
{
    StartTraceScope("HdcDaemonUSB::UsbToStream");
    HdcWriteRequest *reqWrite = new HdcWriteRequest();
    if (!reqWrite) {
        WRITE_LOG(LOG_WARN, "UsbToStream new write_t failed size:%d", size);
        FreeUsbStreamBuf(buf);
        return ERR_BUF_ALLOC;
    }
    UvData *uvData = new(std::nothrow) UvData();
    if (uvData == nullptr) {
        WRITE_LOG(LOG_FATAL, "UsbToStream new uvData failed size:%d", size);
        delete reqWrite;
        FreeUsbStreamBuf(buf);
        return ERR_BUF_ALLOC;
    }
    return SubmitUsbStreamWrite(stream, buf, size, reqWrite, uvData);
}

int HdcDaemonUSB::SubmitUsbStreamWrite(HdcStream *stream, const uint8_t *buf, const int size,
                                       HdcWriteRequest *reqWrite, UvData *uvData)
{
    uvData->daemonUsb = this;
    uvData->buf = buf;
    reqWrite->data = reinterpret_cast<void *>(uvData);
    HdcBuffer bfr;
    bfr.base = reinterpret_cast<char *>(const_cast<uint8_t *>(buf));
    bfr.len = size;
    if (!HdcIsWritable(stream)) {
        WRITE_LOG(LOG_WARN, "UsbToStream HdcIsWritable false size:%d", size);
        delete reqWrite;
        FreeUsbStreamBuf(buf);
        delete uvData;
        return ERR_GENERIC;
    }
    int ret = HdcWrite(reqWrite, stream, &bfr, 1, UvWriteCallback);
    if (ret == -ENOBUFS) {
        delete reqWrite;
        delete uvData;
        return ParkDispatchPacket(buf, size);
    }
    if (ret < 0) {
        WRITE_LOG(LOG_WARN, "UsbToStream HdcWrite false ret:%d", ret);
        delete reqWrite;
        FreeUsbStreamBuf(buf);
        delete uvData;
        return ERR_IO_FAIL;
    }
    return size;
}

// Write queue high-water mark: park this packet (ownership moves here) and
// let the caller pause the read pump; ResumeDispatch() replays it later.
int HdcDaemonUSB::ParkDispatchPacket(const uint8_t *buf, int size)
{
    if (pausedPacket != nullptr) {
        WRITE_LOG(LOG_FATAL, "ParkDispatchPacket: packet already parked");
        FreeUsbStreamBuf(buf);
        return ERR_IO_FAIL;
    }
    pausedPacket = const_cast<uint8_t *>(buf);
    pausedPacketSize = size;
    pausedSinceMs = Base::GetRuntimeMSec();
    dispatchPaused = true;
    return ERR_IO_PAUSED;
}

void HdcDaemonUSB::DropPausedPacket()
{
    if (pausedPacket != nullptr) {
        FreeUsbStreamBuf(pausedPacket);
        pausedPacket = nullptr;
    }
    pausedPacketSize = 0;
    dispatchPaused = false;
}

// Called from the EP watchdog tick while paused: once the child-loop write
// queue drains, replay the parked packet through the normal dispatch path and
// restart the read pump. MAX_FREEZE_TIME bounds a permanently stuck child.
bool HdcDaemonUSB::ResumeDispatch()
{
    if (pausedPacket == nullptr) {
        return true;
    }
    if (Base::GetRuntimeMSec() - pausedSinceMs > MAX_FREEZE_TIME) {
        WRITE_LOG(LOG_FATAL, "dispatch pause over %dms, drop packet", MAX_FREEZE_TIME);
        DropPausedPacket();
        isAlive = false;
        return false;
    }
    HdcDaemon *daemon = reinterpret_cast<HdcDaemon *>(clsMainBase);
    bool needReplay = true;
    HSession hChildSession = daemon->AdminSession(OP_QUERY, currentSessionId, nullptr);
    if (hChildSession == nullptr || hChildSession->isDead) {
        // session died while paused: drop the packet, re-arm for a new session
        DropPausedPacket();
        needReplay = false;
    } else {
        HdcStream *stream = reinterpret_cast<HdcStream *>(&hChildSession->dataPipe[STREAM_MAIN]);
        if (HdcStreamGetWriteQueueSize(stream) > 0) {
            return true;  // queue still draining, stay paused
        }
    }
    if (needReplay) {
        uint8_t *pkt = pausedPacket;
        int pktSize = pausedPacketSize;
        pausedPacket = nullptr;
        dispatchPaused = false;
        int childRet = DispatchToWorkThread(currentSessionId, pkt, pktSize);
        if (childRet == ERR_IO_PAUSED) {
            return true;  // re-parked inside, ownership already moved
        }
        if (childRet < 0) {
            isAlive = false;
            return false;
        }
    }
    if (LoopUSBRead(&usbHandle, usbHandle.wMaxPacketSizeSend) < 0) {
        isAlive = false;
        return false;
    }
    return true;
}

int HdcDaemonUSB::UsbToHdcProtocol(HdcStream *stream, uint8_t *appendData, int dataSize)
{
    StartTraceScope("HdcDaemonUSB::UsbToHdcProtocol");
    // G.MEM.01: validate allocation size before new
    if (dataSize <= 0 || static_cast<uint32_t>(dataSize) > MAX_USBFFS_BULK) {
        WRITE_LOG(LOG_WARN, "UsbToHdcProtocol invalid dataSize:%d", dataSize);
        return -1;
    }
#ifndef CONFIG_USE_JEMALLOC_DFX_INIF
    uint8_t *data = cirbuf.Malloc();
#else
    uint8_t *data = new (std::nothrow) uint8_t[dataSize];
#endif
    if (data == nullptr) {
        WRITE_LOG(LOG_WARN, "UsbToHdcProtocol data nullptr");
        return -1;
    }
    if (memcpy_s(data, dataSize, appendData, dataSize)) {
        WRITE_LOG(LOG_WARN, "UsbToHdcProtocol memory copy failed dataSize:%d", dataSize);
#ifndef CONFIG_USE_JEMALLOC_DFX_INIF
        cirbuf.Free(data);
#else
        delete[] data;
#endif
        return ERR_BUF_COPY;
    }
    return UsbToStream(stream, data, dataSize);
}

int HdcDaemonUSB::DispatchToWorkThread(uint32_t sessionId, uint8_t *readBuf, int readBytes)
{
    StartTraceScope("HdcDaemonUSB::DispatchToWorkThread");
    HSession hChildSession = nullptr;
    HdcDaemon *daemon = reinterpret_cast<HdcDaemon *>(clsMainBase);
    int childRet = RET_SUCCESS;
    if (sessionId == 0) {
        // hdc packet data
        sessionId = currentSessionId;
    }
    if (currentSessionId != 0 && sessionId != currentSessionId) {
        WRITE_LOG(LOG_WARN, "New session coming, restart old sessionId:%s",
            Hdc::MaskSessionIdToString(currentSessionId).c_str());
        ResetOldSession(currentSessionId);
        currentSessionId = 0;
    }
    hChildSession = daemon->AdminSession(OP_QUERY, sessionId, nullptr);
    if (!hChildSession) {
        hChildSession = PrepareNewSession(sessionId);
        if (!hChildSession) {
            WRITE_LOG(LOG_WARN, "prep new session err for sessionId:%s",
                Hdc::MaskSessionIdToString(sessionId).c_str());
            return ERR_SESSION_NOFOUND;
        }
    }

    if (hChildSession->childCleared.load() || hChildSession->isDead) {
        WRITE_LOG(LOG_WARN, "session dead clr:%d - %d", static_cast<int>(hChildSession->childCleared.load()),
            static_cast<int>(hChildSession->isDead.load()));
        return ERR_SESSION_DEAD;
    }
    HdcStream *stream = reinterpret_cast<HdcStream *>(&hChildSession->dataPipe[STREAM_MAIN]);
    childRet = SendToHdcStream(hChildSession, stream, readBuf, readBytes);
    if (childRet == ERR_IO_PAUSED) {
        return ERR_IO_PAUSED;
    }
    if (childRet < 0) {
        WRITE_LOG(LOG_WARN, "DispatchToWorkThread SendToHdcStream err ret:%d", childRet);
        return ERR_IO_FAIL;
    }
    return childRet;
}

bool HdcDaemonUSB::JumpAntiquePacket(const uint8_t &buf, ssize_t bytes) const
{
    constexpr size_t antiqueFlagSize = 4;
    constexpr size_t antiqueFullSize = 24;
    // anti CNXN 0x4e584e43
    uint8_t flag[] = { 0x43, 0x4e, 0x58, 0x4e };
    if (bytes == antiqueFullSize && !memcmp(&buf, flag, antiqueFlagSize)) {
        return true;
    }
    return false;
}

bool HdcDaemonUSB::HandleUsbReadError(HdcDaemonUSB *thisClass, ssize_t bytesIOBytes)
{
    if (bytesIOBytes == -EINTR) {
        WRITE_LOG(LOG_ALL, "OnUSBRead signal EINTR");
        return true;
    }
    HdcDaemon *daemon = reinterpret_cast<HdcDaemon *>(thisClass->clsMainBase);
    daemon->AdminUsbSession();
    constexpr int bufSize = 1024;
    char buf[bufSize] = { 0 };
    HdcStrerrorR(bytesIOBytes, buf, bufSize);
    WRITE_LOG(LOG_WARN, "USBIO ret:%d failed:%s", bytesIOBytes, buf);
    return false;
}

HdcDaemonUSB::UsbPayloadState HdcDaemonUSB::HandleUsbPayload(HdcDaemonUSB *thisClass, uint8_t *bufPtr,
                                                             ssize_t bytesIOBytes, uint32_t &sessionId,
                                                             int &childRet)
{
    if (thisClass->JumpAntiquePacket(*bufPtr, bytesIOBytes)) {
        WRITE_LOG(LOG_DEBUG, "JumpAntiquePacket auto jump");
        return USB_PAYLOAD_BREAK_OK;
    }
    // guess is head of packet
    int ret = thisClass->AvailablePacket(bufPtr, bytesIOBytes, &sessionId);
    if (ret != RET_SUCCESS && ret != ERR_IO_SOFT_RESET) {
        return USB_PAYLOAD_BREAK_FAIL;
    }
    if (ret == RET_SUCCESS) {
        // AvailablePacket case
        childRet = thisClass->DispatchToWorkThread(sessionId, bufPtr, bytesIOBytes);
        if (childRet == ERR_IO_PAUSED) {
            return USB_PAYLOAD_PAUSED;
        }
        if (childRet < 0) {
            return USB_PAYLOAD_BREAK_FAIL;
        }
        return USB_PAYLOAD_PROCEED;
    }
    // reset packet
    childRet = 0;  // need max size
    return USB_PAYLOAD_PROCEED;
}

// Consume one received chunk and re-arm the EP read; returns false when the
// USB channel must be torn down (the caller clears isAlive).
bool HdcDaemonUSB::ProcessUsbRead(HdcDaemonUSB *thisClass, HUSB hUSB, uint8_t *bufPtr,
    ssize_t bytesIOBytes)
{
    uint32_t sessionId = 0;
    int childRet = 0;
    bool ret = false;
    do {
        if (!thisClass->isAlive) {
            break;
        }
        if (bytesIOBytes < 0) {
            if (!HandleUsbReadError(thisClass, bytesIOBytes)) {
                ret = false;
                break;
            }
        } else if (bytesIOBytes == 0) {  // zero packet
            WRITE_LOG(LOG_ALL, "Zero packet received");
        } else {
            UsbPayloadState state = HandleUsbPayload(thisClass, bufPtr, bytesIOBytes, sessionId, childRet);
            if (state == USB_PAYLOAD_BREAK_OK) {
                ret = true;
                break;
            }
            if (state == USB_PAYLOAD_PAUSED) {
                // packet parked: skip the read re-arm, the EP watchdog resumes
                thisClass->ctxRecv.atPollQueue = false;
                ret = true;
                break;
            }
            if (state == USB_PAYLOAD_BREAK_FAIL) {
                break;
            }
        }
        int nextReadSize = childRet == 0 ? hUSB->wMaxPacketSizeSend : std::min(childRet, Base::GetUsbffsBulkSize());
        thisClass->saveNextReadSize = nextReadSize;
        if (thisClass->LoopUSBRead(hUSB, nextReadSize) < 0) {
            break;
        }
        ret = true;
    } while (false);
    return ret;
}

// Only physically swap EP ports will be reset
void HdcDaemonUSB::OnUSBRead(HdcFsRequest *req)
{  // Only read at the main thread
    StartTraceScope("HdcDaemonUSB::OnUSBRead");

    auto ctxIo = reinterpret_cast<CtxUvFileCommonIo *>(req->data);
    auto hUSB = reinterpret_cast<HUSB>(ctxIo->data);
    auto thisClass = reinterpret_cast<HdcDaemonUSB *>(ctxIo->thisClass);
    CALLSTAT_GUARD((reinterpret_cast<HdcDaemon *>(thisClass->clsMainBase))->loopMainStatus,
                   req->loop, "HdcDaemonUSB::OnUSBRead");
    uint8_t *bufPtr = ctxIo->buf;
    ssize_t bytesIOBytes = req->result;
    if (bytesIOBytes > hUSB->wMaxPacketSizeSend && bytesIOBytes != thisClass->saveNextReadSize) {
        WRITE_LOG(LOG_WARN, "Not full packet, wanted:%d really:%d", thisClass->saveNextReadSize, bytesIOBytes);
    }
    if (!ProcessUsbRead(thisClass, hUSB, bufPtr, bytesIOBytes)) {
        WRITE_LOG(LOG_INFO, "OnUSBRead ret false, set isAlive = false");
        thisClass->isAlive = false;
        thisClass->ctxRecv.atPollQueue = false;
    }
}

int HdcDaemonUSB::LoopUSBRead(HUSB hUSB, int readMaxWanted)
{
    StartTraceScope("HdcDaemonUSB::LoopUSBRead");
    int ret = ERR_GENERIC;
    HdcDaemon *daemon = reinterpret_cast<HdcDaemon *>(clsMainBase);
    HdcBuffer iov;
    ctxRecv.data = hUSB;
    ctxRecv.bufSize = readMaxWanted;
    ctxRecv.req = {};
    HdcFsRequest *req = &ctxRecv.req;
    req->data = &ctxRecv;
    iov = HdcBufInit(reinterpret_cast<char *>(ctxRecv.buf), ctxRecv.bufSize);
    ret = HdcFsRead(&daemon->loopMain, req, hUSB->bulkOut, &iov, 1, -1, OnUSBRead);
    if (ret < 0) {
        WRITE_LOG(LOG_FATAL, "HdcFsRead ret:%d < 0", ret);
        return ERR_API_FAIL;
    }
    ctxRecv.atPollQueue = true;
    return RET_SUCCESS;
}

bool HdcDaemonUSB::IsUSBBulkClosing(const HUSB hUSB)
{
    if (hUSB == nullptr) {
        WRITE_LOG(LOG_WARN, "hUSB is null");
        return false;
    }
    return hUSB->isBulkOutClosing || hUSB->isBulkInClosing;
}

// Because USB can connect to only one host, daemonUSB is only one Session by default
void HdcDaemonUSB::WatchEPTimer(HdcTimer *handle)
{
    HdcDaemonUSB *thisClass = static_cast<HdcDaemonUSB *>(handle->data);
    HUSB hUSB = &thisClass->usbHandle;
    HdcDaemon *daemon = reinterpret_cast<HdcDaemon *>(thisClass->clsMainBase);
    CALLSTAT_GUARD(daemon->loopMainStatus, handle->loop, "HdcDaemonUSB::WatchEPTimer");
    if (thisClass->dispatchPaused) {
        // backpressure resume takes priority over the dead-pump watchdog
        thisClass->ResumeDispatch();
        return;
    }
    if (thisClass->isAlive || thisClass->ctxRecv.atPollQueue) {
        return;
    }
    bool resetEp = false;
    do {
        if (hUSB->bulkIn > 0 && !hUSB->isBulkInClosing) {
            WRITE_LOG(LOG_DEBUG, "Watchdog close bulkin");
            thisClass->CloseBulkEp(true, thisClass->usbHandle.bulkIn, &daemon->loopMain);
            resetEp = true;
        }
        if (hUSB->bulkOut > 0 && !hUSB->isBulkOutClosing) {
            WRITE_LOG(LOG_DEBUG, "Watchdog close bulkout");
            thisClass->CloseBulkEp(false, thisClass->usbHandle.bulkOut, &daemon->loopMain);
            resetEp = true;
        }
        if (thisClass->controlEp > 0) {
            Base::CloseFd(thisClass->controlEp);
            resetEp = true;
        }
    } while (false);

    if (IsUSBBulkClosing(hUSB) || resetEp || thisClass->usbHandle.bulkIn > 0 || thisClass->usbHandle.bulkOut > 0) {
        return;
    }
    // until all bulkport reset
    if (thisClass->ConnectEPPoint(hUSB) != RET_SUCCESS) {
        WRITE_LOG(LOG_WARN, "WatchEPTimer ConnectEPPoint failed");
        return;
    }
    // connect OK
    thisClass->isAlive = true;
    DispAllLoopStatus("new ep create:");
    thisClass->LoopUSBRead(hUSB, hUSB->wMaxPacketSizeSend);
}
}  // namespace Hdc

namespace Hdc {
namespace Adapter {
// ---- hdc_usb.h implementation (Linux FunctionFS backend) ----
UsbServHandle UsbServCreate(void *owner)
{
    return new(std::nothrow) HdcDaemonUSB(false, owner);
}

void UsbServDestroy(UsbServHandle serv)
{
    if (serv != nullptr) {
        delete reinterpret_cast<HdcDaemonUSB *>(serv);
    }
}

bool UsbServInitial(UsbServHandle serv)
{
    if (serv == nullptr) {
        return false;
    }
    return reinterpret_cast<HdcDaemonUSB *>(serv)->Initial() == 0;
}

void UsbServStop(UsbServHandle serv)
{
    if (serv != nullptr) {
        reinterpret_cast<HdcDaemonUSB *>(serv)->Stop();
    }
}

void UsbServOnNewHandshakeOK(UsbServHandle serv, uint32_t sessionId)
{
    if (serv != nullptr) {
        reinterpret_cast<HdcDaemonUSB *>(serv)->OnNewHandshakeOK(sessionId);
    }
}

void UsbServOnSessionFreeFinally(UsbServHandle serv, void *hSession)
{
    if (serv != nullptr) {
        reinterpret_cast<HdcDaemonUSB *>(serv)->OnSessionFreeFinally(reinterpret_cast<HSession>(hSession));
    }
}
}  // namespace Adapter
}  // namespace Hdc
