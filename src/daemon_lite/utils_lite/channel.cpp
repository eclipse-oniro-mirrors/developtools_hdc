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
#include "channel.h"
namespace Hdc {
HdcChannelBase::HdcChannelBase(const bool serverOrClient, const string &addrString, HdcLoop *loopMainIn)
    : loopMainStatus(loopMainIn, "ChannelBaseMainLoop")
{
    SetChannelTCPString(addrString);
    isServerOrClient = serverOrClient;
    loopMain = loopMainIn;
    loopMainStatus.StartReportTimer();
    threadChanneMain = HdcThreadSelf();

    constexpr int bufSize = 1024;
    char buf[bufSize] = { 0 };
    int ret = HdcRwlockInit(&mainAsync);
    if (ret != 0) {
        HdcStrerrorR(ret, buf, bufSize);
        WRITE_LOG(LOG_FATAL, "Failed to initialize mainAsync rwlock: %s", buf);
        return;
    }

    asyncMainLoop.data = nullptr;
    ret = HdcAsyncInit(loopMain, &asyncMainLoop, MainAsyncCallback);
    if (ret != 0) {
        HdcStrerrorR(ret, buf, bufSize);
        WRITE_LOG(LOG_FATAL, "Failed to initialize asyncMainLoop: %s", buf);
        HdcRwlockDestroy(&mainAsync);
        return;
    }

    ret = HdcRwlockInit(&lockMapChannel);
    if (ret != 0) {
        HdcStrerrorR(ret, buf, bufSize);
        WRITE_LOG(LOG_FATAL, "Failed to initialize lockMapChannel rwlock: %s", buf);
        if (!HdcIsClosing(reinterpret_cast<HdcHandle *>(&asyncMainLoop))) {
            HdcClose(reinterpret_cast<HdcHandle *>(&asyncMainLoop), nullptr);
        }
        HdcRwlockDestroy(&mainAsync);
        return;
    }

    queuedPackages.store(0);
}

HdcChannelBase::~HdcChannelBase()
{
    ClearChannels();
    // clear
    if (!HdcIsClosing(reinterpret_cast<HdcHandle *>(&asyncMainLoop))) {
        HdcClose(reinterpret_cast<HdcHandle *>(&asyncMainLoop), nullptr);
    }

    HdcRwlockDestroy(&mainAsync);
    HdcRwlockDestroy(&lockMapChannel);
}

vector<uint8_t> HdcChannelBase::GetChannelHandshake(string &connectKey) const
{
    vector<uint8_t> ret;
    struct ChannelHandShake handshake = {};
    if (strcpy_s(handshake.banner, sizeof(handshake.banner), HANDSHAKE_MESSAGE.c_str()) != EOK) {
        return ret;
    }
    if (strcpy_s(handshake.connectKey, sizeof(handshake.connectKey), connectKey.c_str()) != EOK) {
        return ret;
    }
    ret.insert(ret.begin(), reinterpret_cast<uint8_t *>(&handshake),
               reinterpret_cast<uint8_t *>(&handshake) + sizeof(ChannelHandShake));
    return ret;
}

bool HdcChannelBase::SetChannelTCPString(const string &addrString)
{
    bool ret = false;
    while (true) {
        if (addrString.find(":") == string::npos) {
            break;
        }
        std::size_t found = addrString.find_last_of(":");
        if (found == string::npos) {
            break;
        }

        string host = addrString.substr(0, found);
        string port = addrString.substr(found + 1);

        channelPort = std::atoi(port.c_str());
        sockaddr_in addrv4;
        sockaddr_in6 addrv6;
        if (!channelPort) {
            break;
        }

        if (HdcIp6Addr(host.c_str(), channelPort, &addrv6) != 0 &&
            HdcIp4Addr(host.c_str(), channelPort, &addrv4) != 0) {
            break;
        }
        channelHost = host;
        channelHostPort = addrString;
        ret = true;
        break;
    }
    if (!ret) {
        channelPort = 0;
        channelHost = STRING_EMPTY;
        channelHostPort = STRING_EMPTY;
    }
    return ret;
}

void HdcChannelBase::ClearChannels()
{
    for (auto v : mapChannel) {
        HChannel hChannel = v.second;
        if (!hChannel->isDead) {
            FreeChannel(hChannel->channelId);
        }
    }
}

void HdcChannelBase::WorkerPendding()
{
    WRITE_LOG(LOG_DEBUG, "Begin host channel pendding");
    HdcRun(loopMain, HDC_IO_RUN_DEFAULT);
    HdcLoopClose(loopMain);
}

// Packet loop of ReadStream (extracted: G.FUD.05 function-size rule).
uint32_t HdcChannelBase::ReadStreamPackets(HdcChannelBase *thisClass, HChannel hChannel,
                                           uint32_t channelId, bool *needExit)
{
    uint32_t indexBuf = 0;
    while (hChannel->availTailIndex > DWORD_SERIALIZE_SIZE) {
        uint32_t size = ntohl(*reinterpret_cast<uint32_t *>(hChannel->ioBuf + indexBuf));  // big endian
        if (size == 0 || size > HDC_BUF_MAX_BYTES) {
            WRITE_LOG(LOG_FATAL, "ReadStream size:%u channelId:%u", size, channelId);
            *needExit = true;
            break;
        }
        if (static_cast<uint32_t>(hChannel->availTailIndex - DWORD_SERIALIZE_SIZE) < size) {
            break;
        }
        int childRet = thisClass->ReadChannel(hChannel, reinterpret_cast<uint8_t *>(hChannel->ioBuf) +
                                                       DWORD_SERIALIZE_SIZE + indexBuf, size);
        if (childRet < 0) {
            WRITE_LOG(LOG_WARN, "ReadStream childRet:%d channelId:%u keepAlive:%d",
                childRet, channelId, hChannel->keepAlive);
            if (!hChannel->keepAlive) {
                *needExit = true;
                break;
            }
        }
        // update io
        hChannel->availTailIndex -= DWORD_SERIALIZE_SIZE;
        hChannel->availTailIndex -= static_cast<int>(size);
        indexBuf += DWORD_SERIALIZE_SIZE + size;
    }
    return indexBuf;
}

void HdcChannelBase::ReadStream(HdcStream *tcp, ssize_t nread, const HdcBuffer *buf)
{
    StartTraceScope("HdcChannelBase::ReadStream");
    uint32_t indexBuf = 0;
    bool needExit = false;
    HChannel hChannel = static_cast<HChannel>(tcp->data);
    HdcChannelBase *thisClass = static_cast<HdcChannelBase *>(hChannel->clsChannel);
    uint32_t channelId = hChannel->channelId;
    CALLSTAT_GUARD(*(hChannel->loopStatus), tcp->loop, "HdcChannelBase::ReadStream");

    if (nread == (-ENOBUFS)) {
        WRITE_LOG(LOG_FATAL, "ReadStream nobufs channelId:%u", channelId);
        return;
    } else if (nread == 0) {
        // maybe just after accept, second client req
        WRITE_LOG(LOG_DEBUG, "ReadStream idle read channelId:%u", channelId);
        return;
    } else if (nread < 0) {
        Base::TryCloseHandle(reinterpret_cast<HdcHandle *>(tcp));
        constexpr int bufSize = 1024;
        char buffer[bufSize] = { 0 };
        HdcErrNameR(nread, buffer, bufSize);
        WRITE_LOG(LOG_DEBUG, "ReadStream channelId:%u failed:%s", channelId, buffer);

        needExit = true;
        goto Finish;
    } else {
        hChannel->availTailIndex += nread;
    }
    indexBuf = ReadStreamPackets(thisClass, hChannel, channelId, &needExit);
    if (indexBuf > 0 && hChannel->availTailIndex > 0) {
        if (memmove_s(hChannel->ioBuf, hChannel->bufSize, hChannel->ioBuf + indexBuf, hChannel->availTailIndex)) {
            needExit = true;
            goto Finish;
        }
    }

Finish:
    if (needExit) {
        thisClass->FreeChannel(hChannel->channelId);
        WRITE_LOG(LOG_DEBUG, "Read Stream needExit, FreeChannel finish channelId:%u", channelId);
    } else {
    }
}

void HdcChannelBase::FileCmdWriteCallback(HdcWriteRequest *req, int status)
{
    WriteCallback(req, status);
}

void HdcChannelBase::WriteCallback(HdcWriteRequest *req, int status)
{
    HChannel hChannel = static_cast<HChannel>(req->handle->data);
    --hChannel->ref;
    HdcChannelBase *thisClass = static_cast<HdcChannelBase *>(hChannel->clsChannel);
    CALLSTAT_GUARD(*(hChannel->loopStatus), req->handle->loop, "HdcChannelBase::WriteCallback");
    if (status < 0) {
        hChannel->writeFailedTimes++;
        Base::TryCloseHandle(reinterpret_cast<HdcHandle *>(req->handle));
        if (!hChannel->isDead && !hChannel->ref) {
            thisClass->FreeChannel(hChannel->channelId);
        }
    }
    delete[] static_cast<uint8_t *>(req->data);
    delete req;
}

void HdcChannelBase::AsyncMainLoopTask(HdcIdle *handle)
{
    AsyncParam *param = static_cast<AsyncParam *>(handle->data);
    HdcChannelBase *thisClass = static_cast<HdcChannelBase *>(param->thisClass);
    CALLSTAT_GUARD(thisClass->loopMainStatus, handle->loop, "HdcChannelBase::AsyncMainLoopTask");
    switch (param->method) {
        case ASYNC_FREE_CHANNEL: {
            // alloc/release should pair in main thread.
            thisClass->FreeChannel(param->sid);
            break;
        }
        default:
            break;
    }
    if (param->data) {
        delete[] static_cast<uint8_t *>(param->data);
    }
    delete param;
    HdcClose(reinterpret_cast<HdcHandle *>(handle), Base::CloseIdleCallback);
}

// multiple HdcAsyncSend() calls may be merged by libuv，so not each call will yield callback as expected.
// eg: if HdcAsyncSend() 5 times before callback calling，it will be called only once.
// if HdcAsyncSend() is called again after callback calling, it will be called again.
void HdcChannelBase::MainAsyncCallback(HdcAsync *handle)
{
    HdcChannelBase *thisClass = static_cast<HdcChannelBase *>(handle->data);
    CALLSTAT_GUARD(thisClass->loopMainStatus, handle->loop, "HdcChannelBase::MainAsyncCallback");
    if (HdcIsClosing(reinterpret_cast<HdcHandle *>(thisClass->loopMain))) {
        WRITE_LOG(LOG_WARN, "MainAsyncCallback HdcIsClosing loopMain");
        return;
    }
    list<void *>::iterator i;
    list<void *> &lst = thisClass->lstMainThreadOP;
    HdcRwlockWrlock(&thisClass->mainAsync);
    for (i = lst.begin(); i != lst.end();) {
        AsyncParam *param = static_cast<AsyncParam *>(*i);
        if (!param) {
            i = lst.erase(i);
            // We hold mainAsync write-locked: returning without unlocking
            // deadlocks every later PushAsyncMessage. (The session.cpp twin
            // of this function has no such early return.)
            HdcRwlockWrunlock(&thisClass->mainAsync);
            return;
        }
        if (!Base::IdleUvTask(thisClass->loopMain, param, AsyncMainLoopTask)) {
            if (param->data) {
                delete[] static_cast<uint8_t *>(param->data);
            }
            delete param;
        }
        i = lst.erase(i);
    }
    HdcRwlockWrunlock(&thisClass->mainAsync);
}

void HdcChannelBase::PushAsyncMessage(const uint32_t channelId, const uint8_t method, const void *data,
                                      const int dataSize)
{
    if (HdcIsClosing(reinterpret_cast<HdcHandle *>(&asyncMainLoop))) {
        WRITE_LOG(LOG_WARN, "PushAsyncMessage HdcIsClosing asyncMainLoop");
        return;
    }
    auto param = new AsyncParam();
    if (!param) {
        return;
    }
    param->sid = channelId;  // Borrow SID storage
    param->thisClass = this;
    param->method = method;
    if (dataSize > 0) {
        // G.MEM.01: validate allocation size before new
        if (dataSize > static_cast<int>(HDC_BUF_MAX_BYTES)) {
            WRITE_LOG(LOG_FATAL, "PushAsyncMessage invalid dataSize:%d", dataSize);
            delete param;
            return;
        }
        param->dataSize = dataSize;
        param->data = new (std::nothrow) uint8_t[param->dataSize]();
        if (!param->data) {
            delete param;
            return;
        }
        if (memcpy_s(static_cast<uint8_t *>(param->data), param->dataSize, data, dataSize)) {
            delete[] static_cast<uint8_t *>(param->data);
            delete param;
            return;
        }
    }
    asyncMainLoop.data = this;
    HdcRwlockWrlock(&mainAsync);
    lstMainThreadOP.push_back(param);
    HdcRwlockWrunlock(&mainAsync);
    HdcAsyncSend(&asyncMainLoop);
}

// add commandflag ahead real buf data
void HdcChannelBase::SendChannelWithCmd(HChannel hChannel, const uint16_t commandFlag, uint8_t *bufPtr, const int size)
{
    StartTraceScope("HdcChannelBase::SendChannelWithCmd");
    if (size < 0) {
        WRITE_LOG(LOG_WARN, "SendChannelWithCmd size %d", size);
        return;
    }
    auto data = new(std::nothrow) uint8_t[size + sizeof(commandFlag)]();
    if (!data) {
        WRITE_LOG(LOG_WARN, "malloc failed");
        return;
    }

    if (memcpy_s(data, size + sizeof(commandFlag), &commandFlag, sizeof(commandFlag))) {
        delete[] data;
        WRITE_LOG(LOG_DEBUG, "memcpy_s failed commandFlag:%u", commandFlag);
        return;
    }

    if (size > 0 && memcpy_s(data + sizeof(commandFlag), size, bufPtr, size)) {
        delete[] data;
        WRITE_LOG(LOG_DEBUG, "memcpy_s bufPtr failed size:%d", size);
        return;
    }

    SendChannel(hChannel, data, size + sizeof(commandFlag), commandFlag);
    delete[] data;
}

void HdcChannelBase::SendWithCmd(const uint32_t channelId, const uint16_t commandFlag, uint8_t *bufPtr, const int size)
{
    StartTraceScope("HdcChannelBase::SendWithCmd");
    HChannel hChannel = reinterpret_cast<HChannel>(AdminChannel(OP_QUERY_REF, channelId, nullptr));
    if (!hChannel) {
        WRITE_LOG(LOG_FATAL, "SendWithCmd hChannel nullptr channelId:%u", channelId);
        return;
    }
    do {
        if (hChannel->isDead) {
            WRITE_LOG(LOG_FATAL, "SendWithCmd isDead channelId:%u", channelId);
            break;
        }
        SendChannelWithCmd(hChannel, commandFlag, bufPtr, size);
    } while (false);
    --hChannel->ref;
}

HdcStream *HdcChannelBase::GetSendStream(HChannel hChannel)
{
    if (hChannel->hWorkThread == HdcThreadSelf()) {
        return reinterpret_cast<HdcStream *>(&hChannel->hWorkTCP);
    }
    return reinterpret_cast<HdcStream *>(&hChannel->hChildWorkTCP);
}

void HdcChannelBase::SendChannel(HChannel hChannel, uint8_t *bufPtr, const int size, const uint16_t commandFlag)
{
    StartTraceScope("HdcChannelBase::SendChannel");
    if (size < 0 || size > INT_MAX - DWORD_SERIALIZE_SIZE) {
        WRITE_LOG(LOG_WARN, "invalid size");
        return;
    }
    int sizeNewBuf = size + DWORD_SERIALIZE_SIZE;
    auto data = new(std::nothrow) uint8_t[sizeNewBuf]();
    if (!data) {
        WRITE_LOG(LOG_WARN, "new data nullptr sizeNewBuf:%d", sizeNewBuf);
        return;
    }
    *reinterpret_cast<uint32_t *>(data) = htonl(size);
    if (memcpy_s(data + DWORD_SERIALIZE_SIZE, sizeNewBuf - DWORD_SERIALIZE_SIZE, bufPtr, size)) {
        delete[] data;
        WRITE_LOG(LOG_DEBUG, "memcpy_s failed size:%d", size);
        return;
    }

    HdcStream *sendStream = GetSendStream(hChannel);
    if (!HdcIsClosing(reinterpret_cast<const HdcHandle *>(sendStream)) && HdcIsWritable(sendStream)) {
        ++hChannel->ref;
        int ret = -1;
        if (commandFlag == CMD_FILE_DATA || commandFlag == CMD_APP_DATA) {
            ret = Base::SendToStreamEx(sendStream, data, sizeNewBuf, nullptr,
                                       reinterpret_cast<void *>(FileCmdWriteCallback), data);
        } else {
            ret = Base::SendToStreamEx(sendStream, data, sizeNewBuf, nullptr,
                                       reinterpret_cast<void *>(WriteCallback), data);
        }
        if (ret < 0) {
            WRITE_LOG(LOG_WARN, "SendChannel SendToStreamEx failed ret:%d sizeNewBuf:%d", ret, sizeNewBuf);
            delete[] data;
            --hChannel->ref;
        }
    } else {
        delete[] data;
    }
}

// works only in current working thread
void HdcChannelBase::Send(const uint32_t channelId, uint8_t *bufPtr, const int size)
{
    StartTraceScope("HdcChannelBase::Send");
    HChannel hChannel = reinterpret_cast<HChannel>(AdminChannel(OP_QUERY_REF, channelId, nullptr));
    if (!hChannel) {
        WRITE_LOG(LOG_FATAL, "Send hChannel nullptr channelId:%u", channelId);
        return;
    }
    do {
        if (hChannel->isDead) {
            WRITE_LOG(LOG_FATAL, "Send isDead channelId:%u", channelId);
            break;
        }
        SendChannel(hChannel, bufPtr, size);
    } while (false);
    --hChannel->ref;
}

void HdcChannelBase::AllocCallback(HdcHandle *handle, size_t sizeWanted, HdcBuffer *buf)
{
    HChannel context = reinterpret_cast<HChannel>(handle->data);
    if (context == nullptr) {
        buf->base = nullptr;
        buf->len = 0;
        return;
    }
    Base::ReallocBuf(&context->ioBuf, &context->bufSize, Base::GetMaxBufSize() * BUF_EXTEND_SIZE);
    
    int availSize = context->bufSize - context->availTailIndex;
    if (availSize <= 0) {
        buf->base = nullptr;
        buf->len = 0;
        return;
    }
    
    size_t wanted = std::min(sizeWanted, static_cast<size_t>(INT_MAX));
    buf->base = reinterpret_cast<char *>(context->ioBuf) + context->availTailIndex;
    buf->len = std::min(availSize, static_cast<int>(wanted));
}

uint32_t HdcChannelBase::GetChannelPseudoUid()
{
    uint32_t uid = 0;
    do {
        uid = Base::GetSecureRandom();
    } while (AdminChannel(OP_QUERY, uid, nullptr) != nullptr);
    return uid;
}

uint32_t HdcChannelBase::MallocChannel(HChannel *hOutChannel)
{
#ifdef CONFIG_USE_JEMALLOC_DFX_INIF
    mallopt(M_DELAYED_FREE, M_DELAYED_FREE_DISABLE);
    mallopt(M_SET_THREAD_CACHE, M_THREAD_CACHE_DISABLE);
#endif
    auto hChannel = new HdcChannel();
    if (!hChannel) {
        WRITE_LOG(LOG_FATAL, "malloc channel failed");
        return 0;
    }
    hChannel->stdinTty.data = nullptr;
    hChannel->stdoutTty.data = nullptr;
    uint32_t channelId = GetChannelPseudoUid();
    if (isServerOrClient) {
        hChannel->serverOrClient = isServerOrClient;
        ++channelId;  // Use different value for serverForClient&client in per process
    }
    int rc = HdcTcpInit(loopMain, &hChannel->hWorkTCP);
    if (rc < 0) {
        WRITE_LOG(LOG_FATAL, "MallocChannel HdcTcpInit failed, rc:%d cid:%u", rc, channelId);
        delete hChannel;
        return 0;
    }

    ++hChannel->uvHandleRef;
    hChannel->hWorkThread = HdcThreadSelf();
    hChannel->hWorkTCP.data = hChannel;
    hChannel->clsChannel = this;
    hChannel->channelId = channelId;
    hChannel->loopStatus = &loopMainStatus;
    (void)memset_s(&hChannel->hChildWorkTCP, sizeof(hChannel->hChildWorkTCP), 0, sizeof(HdcTcp));
    AdminChannel(OP_ADD, channelId, hChannel);
    *hOutChannel = hChannel;
    WRITE_LOG(isServerOrClient ? LOG_INFO : LOG_DEBUG, "Mallocchannel:%u", channelId);
    return channelId;
}

// work when libuv-handle at struct of HdcSession has all callback finished
void HdcChannelBase::FreeChannelFinally(HdcIdle *handle)
{
    HChannel hChannel = static_cast<HChannel>(handle->data);
    HdcChannelBase *thisClass = static_cast<HdcChannelBase *>(hChannel->clsChannel);
    std::string sessionIdMaskStr = Hdc::MaskSessionIdToString(hChannel->targetSessionId);
    if (hChannel->uvHandleRef > 0) {
        if (hChannel->serverOrClient) {
            WRITE_LOG(LOG_INFO, "FreeChannelFinally uvHandleRef:%d channelId:%u sid:%s",
                hChannel->uvHandleRef, hChannel->channelId, sessionIdMaskStr.c_str());
        } else {
            WRITE_LOG(LOG_DEBUG, "FreeChannelFinally uvHandleRef:%d channelId:%u sid:%s",
                hChannel->uvHandleRef, hChannel->channelId, sessionIdMaskStr.c_str());
        }
        return;
    }
    thisClass->NotifyInstanceChannelFree(hChannel);
    thisClass->AdminChannel(OP_REMOVE, hChannel->channelId, nullptr);

    if (!hChannel->serverOrClient) {
        WRITE_LOG(LOG_DEBUG, "!!!FreeChannelFinally channelId:%u sid:%s finish",
            hChannel->channelId, sessionIdMaskStr.c_str());
        HdcStop(thisClass->loopMain);
    } else {
        WRITE_LOG(LOG_INFO, "!!!FreeChannelFinally channelId:%u sid:%s finish",
            hChannel->channelId, sessionIdMaskStr.c_str());
    }
    delete hChannel;
    Base::TryCloseHandle(reinterpret_cast<const HdcHandle *>(handle), Base::CloseIdleCallback);
}

void HdcChannelBase::FreeChannelContinue(HChannel hChannel)
{
    StartTraceScope("HdcChannelBase::FreeChannelContinue");
    auto closeChannelHandle = [](HdcHandle *handle) -> void {
        if (handle->data == nullptr) {
            WRITE_LOG(LOG_DEBUG, "FreeChannelContinue handle->data is nullptr");
            return;
        }
        HChannel channel = reinterpret_cast<HChannel>(handle->data);
        --channel->uvHandleRef;
        Base::TryCloseHandle(handle);
    };
    hChannel->availTailIndex = 0;
    if (hChannel->ioBuf) {
        delete[] hChannel->ioBuf;
        hChannel->ioBuf = nullptr;
    }
    if (!hChannel->serverOrClient) {
        Base::TryCloseHandle(&hChannel->stdinTty, closeChannelHandle);
        Base::TryCloseHandle(&hChannel->stdoutTty, closeChannelHandle);
    }
    if (HdcIsClosing(reinterpret_cast<const HdcHandle *>(&hChannel->hWorkTCP))) {
        --hChannel->uvHandleRef;
    } else {
        Base::TryCloseHandle(reinterpret_cast<HdcHandle *>(&hChannel->hWorkTCP), closeChannelHandle);
    }
    Base::IdleUvTask(loopMain, hChannel, FreeChannelFinally);
}

void HdcChannelBase::FreeChannelOpeate(HdcTimer *handle)
{
    if (handle == nullptr) {
        return;
    }
    StartTraceScope("HdcChannelBase::FreeChannelOpeate");
    HChannel hChannel = static_cast<HChannel>(handle->data);
    HdcChannelBase *thisClass = static_cast<HdcChannelBase *>(hChannel->clsChannel);
    if (hChannel->ref > 0) {
        return;
    }
    thisClass->DispMntnInfo(hChannel);
    std::string sessionIdMaskStr = Hdc::MaskSessionIdToString(hChannel->targetSessionId);
    if (hChannel->hChildWorkTCP.loop) {
        auto ctrl = HdcSessionBase::BuildCtrlString(SP_DEATCH_CHANNEL, hChannel->channelId, nullptr, 0);
        bool ret = thisClass->ChannelSendSessionCtrlMsg(ctrl, hChannel->targetSessionId);
        if (!ret) {
            WRITE_LOG(LOG_WARN, "FreeChannelOpeate deatch failed channelId:%u sid:%s",
                hChannel->channelId, sessionIdMaskStr.c_str());
            hChannel->childCleared = true;
        }
        auto callbackCheckFreeChannelContinue = [](HdcTimer *handle) -> void {
            HChannel hChannel = static_cast<HChannel>(handle->data);
            HdcChannelBase *thisClass = static_cast<HdcChannelBase *>(hChannel->clsChannel);
            if (!hChannel->childCleared) {
                WRITE_LOG(LOG_WARN, "FreeChannelOpeate childCleared:%d channelId:%u sid:%s", hChannel->childCleared,
                    hChannel->channelId, Hdc::MaskSessionIdToString(hChannel->targetSessionId).c_str());
                return;
            }
            Base::TryCloseHandle(reinterpret_cast<HdcHandle *>(handle), Base::CloseTimerCallback);
            thisClass->FreeChannelContinue(hChannel);
        };
        Base::TimerUvTask(thisClass->loopMain, hChannel, callbackCheckFreeChannelContinue);
    } else {
        thisClass->FreeChannelContinue(hChannel);
    }
    Base::TryCloseHandle(reinterpret_cast<HdcHandle *>(handle), Base::CloseTimerCallback);
}

void HdcChannelBase::FreeChannel(const uint32_t channelId)
{
    StartTraceScope("HdcChannelBase::FreeChannel");
    if (threadChanneMain != HdcThreadSelf()) {
        PushAsyncMessage(channelId, ASYNC_FREE_CHANNEL, nullptr, 0);
        WRITE_LOG(LOG_INFO, "FreeChannel not HdcThreadSelf channelid:%u", channelId);
        return;
    }
    HChannel hChannel = AdminChannel(OP_QUERY, channelId, nullptr);
    do {
        if (!hChannel || hChannel->isDead) {
            WRITE_LOG(LOG_WARN, "FreeChannel hChannel nullptr or isDead channelid:%u", channelId);
            break;
        }
        WRITE_LOG(LOG_DEBUG, "Begin to free channel, channelid:%u", channelId);
        if (!Base::TimerUvTask(loopMain, hChannel, FreeChannelOpeate, MINOR_TIMEOUT)) {
            WRITE_LOG(LOG_FATAL, "TimerUvTask failed, channelid:%u", channelId);
            break;
        }
        hChannel->isDead = true;
    } while (false);
}

HChannel HdcChannelBase::AdminChannel(const uint8_t op, const uint32_t channelId, HChannel hInput)
{
    StartTraceScope("HdcChannelBase::AdminChannel");
    HChannel hRet = nullptr;
    switch (op) {
        case OP_PRINT:
            break;
        case OP_ADD:
            HdcRwlockWrlock(&lockMapChannel);
            mapChannel[channelId] = hInput;
            HdcRwlockWrunlock(&lockMapChannel);
            break;
        case OP_REMOVE:
            HdcRwlockWrlock(&lockMapChannel);
            mapChannel.erase(channelId);
            HdcRwlockWrunlock(&lockMapChannel);
            break;
        case OP_QUERY:
            HdcRwlockRdlock(&lockMapChannel);
            if (mapChannel.count(channelId)) {
                hRet = mapChannel[channelId];
            }
            HdcRwlockRdunlock(&lockMapChannel);
            break;
        case OP_QUERY_REF:
            HdcRwlockWrlock(&lockMapChannel);
            if (mapChannel.count(channelId)) {
                hRet = mapChannel[channelId];
                ++hRet->ref;
            }
            HdcRwlockWrunlock(&lockMapChannel);
            break;
        case OP_UPDATE:
            HdcRwlockWrlock(&lockMapChannel);
            // remove old
            mapChannel.erase(channelId);
            mapChannel[hInput->channelId] = hInput;
            HdcRwlockWrunlock(&lockMapChannel);
            break;
        default:
            break;
    }
    return hRet;
}

void HdcChannelBase::EchoToClient(HChannel hChannel, uint8_t *bufPtr, const int size)
{
    StartTraceScope("HdcChannelBase::EchoToClient");
    HdcStream *sendStream = nullptr;
    int sizeNewBuf = size + DWORD_SERIALIZE_SIZE;
    auto data = new(std::nothrow) uint8_t[sizeNewBuf]();
    if (!data) {
        WRITE_LOG(LOG_WARN, "EchoToClient new failed sizeNewBuf:%d", sizeNewBuf);
        return;
    }
    *reinterpret_cast<uint32_t *>(data) = htonl(size);
    if (memcpy_s(data + DWORD_SERIALIZE_SIZE, sizeNewBuf - DWORD_SERIALIZE_SIZE, bufPtr, size)) {
        delete[] data;
        return;
    }
    sendStream = reinterpret_cast<HdcStream *>(&hChannel->hChildWorkTCP);
    if (!HdcIsClosing(reinterpret_cast<const HdcHandle *>(sendStream)) && HdcIsWritable(sendStream)) {
        ++hChannel->ref;
        int ret = Base::SendToStreamEx(sendStream, data, sizeNewBuf, nullptr,
                                       reinterpret_cast<void *>(WriteCallback), data);
        if (ret < 0) {
            WRITE_LOG(LOG_WARN, "EchoToClient SendToStreamEx failed ret:%d channelId:%u", ret, hChannel->channelId);
            delete[] data;
            --hChannel->ref;
        }
    } else {
        WRITE_LOG(LOG_WARN, "EchoToClient, channelId:%u is unwritable.", hChannel->channelId);
        delete[] data;
    }
}

void HdcChannelBase::EchoToAllChannelsViaSessionId(uint32_t targetSessionId, const string &echo)
{
    for (auto v : mapChannel) {
        HChannel hChannel = v.second;
        if (!hChannel->isDead && hChannel->targetSessionId == targetSessionId) {
            WRITE_LOG(LOG_INFO, "%s:%s %s", __FUNCTION__,
                Hdc::MaskSessionIdToString(targetSessionId).c_str(), echo.c_str());
            EchoToClient(hChannel, reinterpret_cast<uint8_t *>(const_cast<char *>(echo.c_str())), echo.size());
        }
    }
}

void HdcChannelBase::DispMntnInfo(HChannel hChannel)
{
    if (!hChannel) {
        WRITE_LOG(LOG_WARN, "prt is null");
        return;
    }
    WRITE_LOG(LOG_DEBUG, "channel info: id:%u isDead:%d ref:%u, writeFailedTimes:%u",
        hChannel->channelId, static_cast<int>(hChannel->isDead.load()),
        uint32_t(hChannel->ref), uint32_t(hChannel->writeFailedTimes));
}
}
