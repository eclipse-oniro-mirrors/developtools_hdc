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

#include "session.h"
#include <new>
#include "connect_validation.h"
#ifndef TEST_HASH
#include "hdc_hash_gen.h"
#endif
#include "serial_struct.h"




namespace Hdc {
HdcSessionBase::HdcSessionBase(bool serverOrDaemonIn, size_t uvThreadSize) : loopMainStatus(&loopMain, "MainLoop")
{
    // print version pid
    WRITE_LOG(LOG_INFO, "Program running. %s Pid:%u", Base::GetVersion().c_str(), getpid());
    // server/daemon common initialization code
    if (uvThreadSize < SIZE_THREAD_POOL_MIN) {
        uvThreadSize = SIZE_THREAD_POOL_MIN;
    } else if (uvThreadSize > SIZE_THREAD_POOL_MAX) {
        uvThreadSize = SIZE_THREAD_POOL_MAX;
    }
    threadPoolCount = uvThreadSize;
    WRITE_LOG(LOG_INFO, "set UV_THREADPOOL_SIZE:%zu", threadPoolCount);
    string uvThreadEnv("UV_THREADPOOL_SIZE");
    string uvThreadVal = std::to_string(threadPoolCount);
    setenv(uvThreadEnv.c_str(), uvThreadVal.c_str(), 1);
    int loopRc = HdcLoopInit(&loopMain);
    WRITE_LOG(LOG_DEBUG, "loopMain init rc:%d", loopRc);
    HdcRwlockInit(&mainAsync);
#ifndef FUZZ_TEST
    loopMainStatus.StartReportTimer();
    HdcAsyncInit(&loopMain, &asyncMainLoop, MainAsyncCallback);
#endif
    HdcRwlockInit(&lockMapSession);
    serverOrDaemon = serverOrDaemonIn;
    ctxUSB = nullptr;
    wantRestart = false;
    threadSessionMain = HdcThreadSelf();
}

HdcSessionBase::~HdcSessionBase()
{
#ifndef FUZZ_TEST
    loopMainStatus.StopReportTimer();
    // After the loop closes, async close callbacks no longer rotate; the async
    // handle must be removed synchronously, else HdcLoopClose returns -EBUSY
    // on non-empty handles and state + wakeup pipe leak (R7-verified)
    HdcHandleUninit(reinterpret_cast<HdcHandle *>(&asyncMainLoop));
#endif
    HdcLoopClose(&loopMain);
    // clear base
    HdcRwlockDestroy(&mainAsync);
    HdcRwlockDestroy(&lockMapSession);
    WRITE_LOG(LOG_WARN, "~HdcSessionBase free sessionRef:%u instance:%s", uint32_t(sessionRef),
              serverOrDaemon ? "server" : "daemon");
}

// remove step2
bool HdcSessionBase::TryRemoveTask(HTaskInfo hTask)
{
    if (hTask->taskFree) {
        WRITE_LOG(LOG_WARN, "TryRemoveTask channelId:%u", hTask->channelId);
        return true;
    }
    bool ret = RemoveInstanceTask(OP_REMOVE, hTask);
    if (ret) {
        hTask->taskFree = true;
    } else {
        // This is used to check that the memory cannot be cleaned up. If the memory cannot be released, break point
        // here to see which task has not been released
        // print task clear
    }
    return ret;
}

void HdcSessionBase::TaskClassDeleteRetry(HdcTimer *handle)
{
    StartTraceScope("HdcSessionBase::BeginRemoveTask taskClassDeleteRetry");
    HTaskInfo hTask = static_cast<HTaskInfo>(handle->data);
    if (hTask == nullptr) {
        WRITE_LOG(LOG_WARN, "TaskClassDeleteRetry hTask is null.");
        Base::TryCloseHandle(reinterpret_cast<HdcHandle *>(handle), Base::CloseTimerCallback);
        return;
    }
    HdcSessionBase *thisClass = static_cast<HdcSessionBase *>(hTask->ownerSessionClass);
    std::string sessionIdMaskStr = Hdc::MaskSessionIdToString(hTask->sessionId);
    if (hTask->isCleared == false) {
        hTask->isCleared = true;
        WRITE_LOG(LOG_WARN, "taskClassDeleteRetry start clear task, taskType:%d cid:%u sid:%s",
            hTask->taskType, hTask->channelId, sessionIdMaskStr.c_str());
        bool ret = thisClass->RemoveInstanceTask(OP_CLEAR, hTask);
        if (!ret) {
            WRITE_LOG(LOG_WARN, "taskClassDeleteRetry RemoveInstanceTask return false taskType:%d cid:%u sid:%s",
                hTask->taskType, hTask->channelId, sessionIdMaskStr.c_str());
        }
    }

    constexpr uint32_t count = 1000;
    if (hTask->closeRetryCount == 0 || hTask->closeRetryCount > count) {
        WRITE_LOG(LOG_DEBUG, "TaskDelay task remove retry count %d/%d, taskType:%d channelId:%u, sessionId:%s",
            hTask->closeRetryCount, GLOBAL_TIMEOUT, hTask->taskType, hTask->channelId, sessionIdMaskStr.c_str());
        hTask->closeRetryCount = 1;
    }
    hTask->closeRetryCount++;
    if (!thisClass->TryRemoveTask(hTask)) {
        WRITE_LOG(LOG_WARN, "TaskDelay TryRemoveTask false channelId:%u", hTask->channelId);
        return;
    }
    WRITE_LOG(LOG_WARN, "TaskDelay task remove finish, channelId:%u", hTask->channelId);
    delete hTask;
    thisClass->taskCount--;
    Base::TryCloseHandle(reinterpret_cast<HdcHandle *>(handle), Base::CloseTimerCallback);
}

// remove step1
void HdcSessionBase::BeginRemoveTask(HTaskInfo hTask)
{
    StartTraceScope("HdcSessionBase::BeginRemoveTask");
    if (hTask == nullptr) {
        WRITE_LOG(LOG_FATAL, "BeginRemoveTask hTask is null");
        return;
    }
    if (hTask->taskStop || hTask->taskFree) {
        WRITE_LOG(LOG_WARN, "BeginRemoveTask channelId:%u taskStop:%d taskFree:%d",
            hTask->channelId, hTask->taskStop, hTask->taskFree);
        return;
    }

    WRITE_LOG(LOG_WARN, "BeginRemoveTask taskType:%d channelId:%u", hTask->taskType, hTask->channelId);
    if (!Base::TimerUvTask(hTask->runLoop, hTask, TaskClassDeleteRetry,
        (GLOBAL_TIMEOUT * TIME_BASE) / UV_DEFAULT_INTERVAL)) {
            WRITE_LOG(LOG_FATAL, "BeginRemoveTask TimerUvTask failed, chennelId:%u", hTask->channelId);
            return;
        }

    hTask->taskStop = true;
}

// Clear all Task or a single Task, the regular situation is stopped first, and the specific class memory is cleaned up
// after the end of the LOOP.
// When ChannelIdinput == 0, at this time, all of the LOOP ends, all runs in the class end, so directly skip STOP,
// physical memory deletion class trimming
void HdcSessionBase::ClearOwnTasks(HSession hSession, const uint32_t channelIDInput)
{
    // First case: normal task cleanup process (STOP Remove)
    // Second: The task is cleaned up, the session ends
    // Third: The task is cleaned up, and the session is directly over the session.
    StartTraceScope("HdcSessionBase::ClearOwnTasks");
    std::lock_guard<std::mutex> lock(hSession->mapTaskMutex);
    map<uint32_t, HTaskInfo>::iterator iter;
    taskCount = hSession->mapTask->size();
    for (iter = hSession->mapTask->begin(); iter != hSession->mapTask->end();) {
        uint32_t channelId = iter->first;
        HTaskInfo hTask = iter->second;
        if (channelIDInput != 0) {  // single
            if (channelIDInput != channelId) {
                ++iter;
                continue;
            }
            BeginRemoveTask(hTask);
            WRITE_LOG(LOG_WARN, "ClearOwnTasks OP_CLEAR finish, sessionId:%s channelIDInput:%u",
                Hdc::MaskSessionIdToString(hSession->sessionId).c_str(), channelIDInput);
            iter = hSession->mapTask->erase(iter);
            break;
        }
        // multi
        BeginRemoveTask(hTask);
        iter = hSession->mapTask->erase(iter);
    }
}

void HdcSessionBase::ClearSessions()
{
    // no need to lock mapSession
    // broadcast free signal
    for (auto v : mapSession) {
        HSession hSession = v.second;
        if (!hSession->isDead) {
            FreeSession(hSession->sessionId);
        }
    }
}

void HdcSessionBase::ReMainLoopForInstanceClear()
{  // reloop
    StartTraceScope("HdcSessionBase::ReMainLoopForInstanceClear");
    auto clearSessionsForFinish = [](HdcIdle *handle) -> void {
        HdcSessionBase *thisClass = static_cast<HdcSessionBase *>(handle->data);
        if (thisClass->sessionRef > 0) {
            return;
        }
        // all task has been free
        HdcClose(reinterpret_cast<HdcHandle *>(handle), Base::CloseIdleCallback);
        HdcStop(&thisClass->loopMain);
    };
    if (Base::IdleUvTask(&loopMain, this, clearSessionsForFinish)) {
        HdcRun(&loopMain, HDC_IO_RUN_DEFAULT);
    } else {
        WRITE_LOG(LOG_FATAL, "remain loop for install clear IdleUvTask failed");
    }
};

#ifdef HDC_SUPPORT_UART
void HdcSessionBase::EnumUARTDeviceRegister(UartKickoutZombie kickOut)
{
    HdcRwlockRdlock(&lockMapSession);
    map<uint32_t, HSession>::iterator i;
    for (i = mapSession.begin(); i != mapSession.end(); ++i) {
        HSession hs = i->second;
        if ((hs->connType != CONN_SERIAL) or (hs->hUART == nullptr)) {
            continue;
        }
        kickOut(hs);
        break;
    }
    HdcRwlockRdunlock(&lockMapSession);
}
#endif

void HdcSessionBase::EnumUSBDeviceRegister(EnumCallback pCallBack)
{
    if (!pCallBack) {
        return;
    }
    std::vector<EnumCallbackResult> freeSessionList;
    HdcRwlockRdlock(&lockMapSession);
    map<uint32_t, HSession>::iterator i;
    for (i = mapSession.begin(); i != mapSession.end(); ++i) {
        HSession session = i->second;
        if (session->connType != CONN_USB) {
            continue;
        }
        if (session->hUSB == nullptr) {
            continue;
        }
        EnumCallbackResult result = pCallBack(session);
        if (result.needFreeSession) {
            freeSessionList.push_back(result);
        }
    }
    HdcRwlockRdunlock(&lockMapSession);
    for (const auto &item : freeSessionList) {
        if (item.classInstance != nullptr) {
            item.classInstance->FreeSession(item.sessionId);
        }
    }
}

// The PC side gives the device information, determines if the USB device is registered
// PDEV and Busid Devid two choices
HSession HdcSessionBase::QueryUSBDeviceRegister(void *pDev, uint8_t busIDIn, uint8_t devIDIn)
{
    return nullptr;
}

void HdcSessionBase::AsyncMainLoopTask(HdcIdle *handle)
{
    AsyncParam *param = static_cast<AsyncParam *>(handle->data);
    HdcSessionBase *thisClass = static_cast<HdcSessionBase *>(param->thisClass);
    CALLSTAT_GUARD(thisClass->loopMainStatus, handle->loop, "HdcSessionBase::AsyncMainLoopTask");
    switch (param->method) {
        case ASYNC_FREE_SESSION:
            // Destruction is unified in the main thread
            thisClass->FreeSession(param->sid);
            break;
        case ASYNC_STOP_MAINLOOP:
            HdcStop(&thisClass->loopMain);
            break;
        default:
            break;
    }
    if (param->data) {
        delete[] static_cast<uint8_t *>(param->data);
    }
    delete param;
    param = nullptr;
    Base::TryCloseHandle(reinterpret_cast<HdcHandle *>(handle), Base::CloseIdleCallback);
}

void HdcSessionBase::MainAsyncCallback(HdcAsync *handle)
{
    HdcSessionBase *thisClass = static_cast<HdcSessionBase *>(handle->data);
    CALLSTAT_GUARD(thisClass->loopMainStatus, handle->loop, "HdcSessionBase::MainAsyncCallback");
    list<void *>::iterator i;
    list<void *> &lst = thisClass->lstMainThreadOP;
    HdcRwlockWrlock(&thisClass->mainAsync);
    for (i = lst.begin(); i != lst.end();) {
        AsyncParam *param = static_cast<AsyncParam *>(*i);
        Base::IdleUvTask(&thisClass->loopMain, param, AsyncMainLoopTask);
        i = lst.erase(i);
    }
    HdcRwlockWrunlock(&thisClass->mainAsync);
}

void HdcSessionBase::PushAsyncMessage(const uint32_t sessionId, const uint8_t method, const void *data,
                                      const int dataSize)
{
    AsyncParam *param = new (std::nothrow) AsyncParam();
    if (!param) {
        return;
    }
    param->sid = sessionId;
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

void HdcSessionBase::WorkerPendding()
{
    StartLoopMonitor();
    HdcRun(&loopMain, HDC_IO_RUN_DEFAULT);
    ClearInstanceResource();
}

int HdcSessionBase::MallocSessionByConnectType(HSession hSession)
{
    int ret = 0;
    switch (hSession->connType) {
        case CONN_TCP: {
            if (HdcTcpInit(&loopMain, &hSession->hWorkTCP) != 0) {
                WRITE_LOG(LOG_FATAL, "HdcTcpInit failed");
                ret = -1;
                break;
            }
            WRITE_LOG(LOG_INFO, "MallocSessionByConnectType init hWorkTCP sid:%s",
                Hdc::MaskSessionIdToString(hSession->sessionId).c_str());
            ++hSession->uvHandleRef;
            hSession->hWorkTCP.data = hSession;
            break;
        }
        case CONN_USB: {
            // Some members need to be placed at the primary thread
            HUSB hUSB = new(std::nothrow) HdcUSB();
            if (!hUSB) {
                ret = -1;
                break;
            }
            hSession->hUSB = hUSB;
            hSession->hUSB->wMaxPacketSizeSend = MAX_PACKET_SIZE_HISPEED;
            break;
        }
#ifdef HDC_SUPPORT_UART
        case CONN_SERIAL: {
            HUART hUART = new HdcUART();
            if (!hUART) {
                ret = -1;
                break;
            }
            hSession->hUART = hUART;
            break;
        }
#endif // HDC_SUPPORT_UART
        default:
            ret = -1;
            break;
    }
    return ret;
}

// Avoid unit test when client\server\daemon on the same host, maybe get the same ID value
uint32_t HdcSessionBase::GetSessionPseudoUid()
{
    uint32_t uid = 0;
    do {
        uid = Base::GetSecureRandom();
    } while (AdminSession(OP_QUERY, uid, nullptr) != nullptr);
    return uid;
}

// Every session pins this many long-lived handles on loopMain once built:
// pollHandle[STREAM_MAIN] + dataPipe[STREAM_MAIN].
constexpr int HANDLES_PER_SESSION_LOOPMAIN = 2;

// when client 0 to automatic generated, when daemon First place 1 followed by
HSession HdcSessionBase::MallocSession(bool serverOrDaemon, const ConnType connType, void *classModule,
                                       uint32_t sessionId)
{
#ifdef CONFIG_USE_JEMALLOC_DFX_INIF
    mallopt(M_DELAYED_FREE, M_DELAYED_FREE_DISABLE);
    mallopt(M_SET_THREAD_CACHE, M_THREAD_CACHE_DISABLE);
#endif
    // Every session registers HANDLES_PER_SESSION_LOOPMAIN long-lived handles on
    // loopMain before authentication. Reject the connection up front when the loop
    // is full, so an unauthenticated peer cannot force a half-built session.
    if (!HdcLoopHasCapacity(&loopMain, HANDLES_PER_SESSION_LOOPMAIN)) {
        WRITE_LOG(LOG_WARN, "MallocSession loopMain handle capacity exhausted, reject new session");
        return nullptr;
    }
    HSession hSession = new(std::nothrow) HdcSession();
    if (!hSession) {
        WRITE_LOG(LOG_FATAL, "MallocSession new hSession failed");
        return nullptr;
    }
    int ret = 0;
    ++sessionRef;
    // ~HdcSession only frees mapTask/listKey, so a session that never becomes usable
    // must release its bare poll handles, the socket pairs, the childLoop created
    // before the last failure branch, and the session ref here. Takes the session by
    // reference and nulls it on return so no caller can keep using a freed pointer.
    auto releasePartialSession = [this](HSession &session) {
        // childLoop may already be initialized from an earlier failure branch
        if (session->childLoop.state != nullptr) {
            session->childLoopStatus.StopReportTimer();
            (void)HdcLoopClose(&session->childLoop);
        }
        if (session->dataPipe[STREAM_MAIN].state != nullptr) {
            (void)HdcHandleUninit(&session->dataPipe[STREAM_MAIN]);
        }
        if (session->pollHandle[STREAM_MAIN] != nullptr) {
            (void)HdcHandleUninit(session->pollHandle[STREAM_MAIN]);
        }
        Base::CloseSocketPair(session->ctrlFd);
        Base::CloseSocketPair(session->dataFd);
        free(session->pollHandle[STREAM_MAIN]);
        free(session->pollHandle[STREAM_WORK]);
        session->pollHandle[STREAM_MAIN] = nullptr;
        session->pollHandle[STREAM_WORK] = nullptr;
        delete session;
        --sessionRef;
        session = nullptr;
    };
    hSession->classInstance = this;
    hSession->connType = connType;
    hSession->classModule = classModule;
    hSession->isDead = false;
    hSession->sessionId = ((sessionId == 0) ? GetSessionPseudoUid() : sessionId);
    hSession->serverOrDaemon = serverOrDaemon;
    hSession->hWorkThread = HdcThreadSelf();
    hSession->mapTask = new(std::nothrow) map<uint32_t, HTaskInfo>();
    if (hSession->mapTask == nullptr) {
        WRITE_LOG(LOG_FATAL, "MallocSession new hSession->mapTask failed");
        releasePartialSession(hSession);
        return nullptr;
    }
    hSession->listKey = new(std::nothrow) list<void *>;
    if (hSession->listKey == nullptr) {
        WRITE_LOG(LOG_FATAL, "MallocSession new hSession->listKey failed");
        releasePartialSession(hSession);
        return nullptr;
    }
    hSession->uvHandleRef = 0;
    // pullup child
    WRITE_LOG(LOG_INFO, "HdcSessionBase NewSession, sessionId:%s, connType:%d.",
              Hdc::MaskSessionIdToString(hSession->sessionId).c_str(), hSession->connType);
    ++hSession->uvHandleRef;
    if (Base::CreateSocketPair(hSession->ctrlFd) < 0) {
        WRITE_LOG(LOG_WARN, "MallocSession create ctrlFd failed, errno:%d", errno);
        releasePartialSession(hSession);
        return nullptr;
    }
    size_t handleSize = sizeof(HdcPoll);
    hSession->pollHandle[STREAM_WORK] = static_cast<HdcPoll *>(malloc(handleSize));
    hSession->pollHandle[STREAM_MAIN] = static_cast<HdcPoll *>(malloc(handleSize));
    HdcPoll *pollHandleMain = hSession->pollHandle[STREAM_MAIN];
    if (pollHandleMain == nullptr || hSession->pollHandle[STREAM_WORK] == nullptr) {
        WRITE_LOG(LOG_FATAL, "MallocSession malloc hSession->pollHandle failed");
        releasePartialSession(hSession);
        return nullptr;
    }
    (void)memset_s(hSession->pollHandle[STREAM_WORK], handleSize, 0, handleSize);
    (void)memset_s(hSession->pollHandle[STREAM_MAIN], handleSize, 0, handleSize);
    int initResult = HdcPollInitSocket(&loopMain, pollHandleMain, hSession->ctrlFd[STREAM_MAIN]);
    if (initResult != 0) {
        // A single rejected session must not take the whole daemon (and every other
        // session, including USB ones) down.
        WRITE_LOG(LOG_WARN, "MallocSession init pollHandleMain->loop failed, ret:%d", initResult);
        releasePartialSession(hSession);
        return nullptr;
    }
    HdcPollStart(pollHandleMain, HDC_IO_READABLE, ReadCtrlFromSession);
    hSession->pollHandle[STREAM_MAIN]->data = hSession;
    hSession->pollHandle[STREAM_WORK]->data = hSession;
    // Activate USB DAEMON's data channel, may not for use
    int tcpInitResult = HdcTcpInit(&loopMain, &hSession->dataPipe[STREAM_MAIN]);
    if (tcpInitResult != 0) {
        WRITE_LOG(LOG_WARN, "MallocSession init dataPipe failed, ret:%d", tcpInitResult);
        releasePartialSession(hSession);
        return nullptr;
    }
    (void)memset_s(&hSession->dataPipe[STREAM_WORK], sizeof(hSession->dataPipe[STREAM_WORK]),
                   0, sizeof(HdcTcp));
    ++hSession->uvHandleRef;
    int createResult = Base::CreateSocketPair(hSession->dataFd);
    if (createResult < 0) {
        WRITE_LOG(LOG_WARN, "MallocSession init dataFd failed, errno:%d", errno);
        releasePartialSession(hSession);
        return nullptr;
    }
    HdcTcpOpen(&hSession->dataPipe[STREAM_MAIN], hSession->dataFd[STREAM_MAIN]);
    hSession->dataPipe[STREAM_MAIN].data = hSession;
    hSession->dataPipe[STREAM_WORK].data = hSession;
    Base::SetTcpOptions(&hSession->dataPipe[STREAM_MAIN]);
    HdcLoopInit(&hSession->childLoop);
    hSession->childLoopStatus.StartReportTimer();
    ret = MallocSessionByConnectType(hSession);
    if (ret) {
        // Same path as the other failure branches: sync handle removal + childLoop cleanup + sessionRef rollback
        WRITE_LOG(LOG_WARN, "MallocSession MallocSessionByConnectType failed, ret:%d", ret);
        releasePartialSession(hSession);
    } else {
        AdminSession(OP_ADD, hSession->sessionId, hSession);
    }
    return hSession;
}

void HdcSessionBase::FreeSessionByConnectType(HSession hSession)
{
    WRITE_LOG(LOG_INFO, "FreeSessionByConnectType %s", hSession->ToDebugString().c_str());

    if (hSession->connType == CONN_USB) {
        OnUSBDisconnectExit();
        // ibusb All context is applied for sub-threaded, so it needs to be destroyed in the subline
        if (!hSession->hUSB) {
            return;
        }
        HUSB hUSB = hSession->hUSB;
        if (!hUSB) {
            return;
        }
        Base::CloseFd(hUSB->bulkIn);
        Base::CloseFd(hUSB->bulkOut);
        delete hSession->hUSB;
        hSession->hUSB = nullptr;
    }
#ifdef HDC_SUPPORT_UART
    if (CONN_SERIAL == hSession->connType) {
        if (!hSession->hUART) {
            return;
        }
        HUART hUART = hSession->hUART;
        if (!hUART) {
            return;
        }
        HdcUARTBase *uartBase = static_cast<HdcUARTBase *>(hSession->classModule);
        // tell uart session will be free
        uartBase->StopSession(hSession);
        delete hSession->hUART;
        hSession->hUART = nullptr;
    }
#endif
}

// work when libuv-handle at struct of HdcSession has all callback finished
void HdcSessionBase::FreeSessionFinally(HdcIdle *handle)
{
    HSession hSession = reinterpret_cast<HSession>(handle->data);
    HdcSessionBase *thisClass = static_cast<HdcSessionBase *>(hSession->classInstance);
    if (hSession->uvHandleRef > 0) {
        WRITE_LOG(LOG_INFO, "FreeSessionFinally uvHandleRef:%d sessionId:%s",
            hSession->uvHandleRef, Hdc::MaskSessionIdToString(hSession->sessionId).c_str());
        return;
    }
    // Notify Server or Daemon, just UI or display commandline
    thisClass->NotifyInstanceSessionFree(hSession, true);
#ifdef HDC_SUPPORT_ENCRYPT_TCP
    if (hSession->classSSL != nullptr) {
        HdcSSLBase *hssl = static_cast<HdcSSLBase *>(hSession->classSSL);
        delete hssl;
        hSession->classSSL = nullptr;
    }
#endif

    // all hsession uv handle has been clear
    thisClass->AdminSession(OP_REMOVE, hSession->sessionId, nullptr);
    WRITE_LOG(LOG_INFO, "!!!FreeSessionFinally sessionId:%s finish",
        Hdc::MaskSessionIdToString(hSession->sessionId).c_str());
    HdcAuth::FreeKey(!hSession->serverOrDaemon, hSession->listKey);
    handle->data = nullptr;
    delete hSession;
    Base::TryCloseHandle(reinterpret_cast<const HdcHandle *>(handle), Base::CloseIdleCallback);
    --thisClass->sessionRef;
}

// work when child-work thread finish
void HdcSessionBase::FreeSessionContinue(HSession hSession)
{
    auto closeSessionTCPHandle = [](HdcHandle *handle) -> void {
        // G.EXP.10: renamed — was `hSession`, shadowing the function parameter.
        HSession closedSession = static_cast<HSession>(handle->data);
        --closedSession->uvHandleRef;
        Base::TryCloseHandle(handle);
        if (handle == reinterpret_cast<HdcHandle *>(closedSession->pollHandle[STREAM_MAIN])) {
            WRITE_LOG(LOG_INFO, "closeSessionTCPHandle CloseSocketPair ctrlFd, sid:%s",
                Hdc::MaskSessionIdToString(closedSession->sessionId).c_str());
            Base::CloseSocketPair(closedSession->ctrlFd);
            free(closedSession->pollHandle[STREAM_MAIN]);
        }
    };
    if (hSession->connType == CONN_TCP) {
        // Turn off TCP to prevent continuing writing
        WRITE_LOG(LOG_INFO, "FreeSessionContinue start close hWorkTCP, sid:%s",
            Hdc::MaskSessionIdToString(hSession->sessionId).c_str());
        Base::TryCloseHandle(reinterpret_cast<HdcHandle *>(&hSession->hWorkTCP), true, closeSessionTCPHandle);
        Base::CloseFd(hSession->dataFd[STREAM_WORK]);
    }
    hSession->availTailIndex = 0;
    if (hSession->ioBuf) {
        delete[] hSession->ioBuf;
        hSession->ioBuf = nullptr;
    }
    Base::TryCloseHandle(reinterpret_cast<HdcHandle *>(hSession->pollHandle[STREAM_MAIN]), true, closeSessionTCPHandle);
    Base::TryCloseHandle(reinterpret_cast<HdcHandle *>(&hSession->dataPipe[STREAM_MAIN]), true, closeSessionTCPHandle);
    FreeSessionByConnectType(hSession);
    // finish
    Base::IdleUvTask(&loopMain, hSession, FreeSessionFinally);
    uint64_t freeTime = Base::GetRuntimeMSec() - freeBegin;
    if (freeTime > static_cast<uint64_t>(MAX_FREEZE_TIME)) {
        WRITE_LOG(LOG_WARN, "FreeSession cost %llu ms, more than %lld",
                  static_cast<unsigned long long>(freeTime), static_cast<long long>(MAX_FREEZE_TIME));
    }
}

void HdcSessionBase::FreeSessionOpeate(HdcTimer *handle)
{
    StartTraceScope("HdcSessionBase::FreeSessionOpeate");
    HSession hSession = static_cast<HSession>(handle->data);
    std::string sessionIdMaskStr = Hdc::MaskSessionIdToString(hSession->sessionId);
    HdcSessionBase *thisClass = static_cast<HdcSessionBase *>(hSession->classInstance);
    if (hSession->ref > 0) {
        WRITE_LOG(LOG_WARN, "FreeSessionOpeate sid:%s ref:%u > 0", sessionIdMaskStr.c_str(), uint32_t(hSession->ref));
        return;
    }
    WRITE_LOG(LOG_INFO, "FreeSessionOpeate sid:%s ref:%u", sessionIdMaskStr.c_str(), uint32_t(hSession->ref));
    // wait workthread to free
    if (hSession->pollHandle[STREAM_WORK]->loop) {
        auto ctrl = BuildCtrlString(SP_STOP_SESSION, 0, nullptr, 0);
        Base::SendToPollFd(hSession->ctrlFd[STREAM_MAIN], ctrl.data(), ctrl.size());
        WRITE_LOG(LOG_INFO, "FreeSessionOpeate, send workthread for free. sessionId:%s", sessionIdMaskStr.c_str());
        auto callbackCheckFreeSessionContinue = [](HdcTimer *handle) -> void {
            HSession hSession = static_cast<HSession>(handle->data);
            HdcSessionBase *thisClass = static_cast<HdcSessionBase *>(hSession->classInstance);
            if (!hSession->childCleared.load()) {
                WRITE_LOG(LOG_INFO, "FreeSessionOpeate childCleared:%d sessionId:%s",
                    static_cast<int>(hSession->childCleared.load()),
                    Hdc::MaskSessionIdToString(hSession->sessionId).c_str());
                return;
            }
            Base::TryCloseHandle(reinterpret_cast<HdcHandle *>(handle), Base::CloseTimerCallback);
            thisClass->FreeSessionContinue(hSession);
        };
        Base::TimerUvTask(&thisClass->loopMain, hSession, callbackCheckFreeSessionContinue);
    } else {
        thisClass->FreeSessionContinue(hSession);
    }
    Base::TryCloseHandle(reinterpret_cast<HdcHandle *>(handle), Base::CloseTimerCallback);
}

void HdcSessionBase::FreeSession(const uint32_t sessionId)
{
    StartTraceScope("HdcSessionBase::FreeSession");
    std::string sessionIdMaskStr = Hdc::MaskSessionIdToString(sessionId);
    DispAllLoopStatus("FreeSession-" + sessionIdMaskStr);
    Base::AddDeletedSessionId(sessionId);
    if (threadSessionMain != HdcThreadSelf()) {
        PushAsyncMessage(sessionId, ASYNC_FREE_SESSION, nullptr, 0);
        return;
    }
    HSession hSession = AdminSession(OP_QUERY, sessionId, nullptr);
    WRITE_LOG(LOG_INFO, "Begin to free session, sessionid:%s", sessionIdMaskStr.c_str());
    freeBegin = Base::GetRuntimeMSec();
    do {
        if (!hSession || hSession->isDead) {
            WRITE_LOG(LOG_WARN, "FreeSession hSession nullptr or isDead sessionId:%s", sessionIdMaskStr.c_str());
            break;
        }
        WRITE_LOG(LOG_INFO, "dataFdSend:%llu, dataFdRecv:%llu",
            uint64_t(hSession->stat.dataSendBytes),
            uint64_t(hSession->stat.dataRecvBytes));
        hSession->isDead = true;
        Base::TimerUvTask(&loopMain, hSession, FreeSessionOpeate);
        NotifyInstanceSessionFree(hSession, false);
        WRITE_LOG(LOG_INFO, "FreeSession sessionId:%s ref:%u", sessionIdMaskStr.c_str(), uint32_t(hSession->ref));
    } while (false);
}

HSession HdcSessionBase::VoteReset(const uint32_t sessionId)
{
    HSession hRet = nullptr;
    bool needReset = true;
    std::string sessionIdMaskStr = Hdc::MaskSessionIdToString(sessionId);
    if (serverOrDaemon) {
        HdcRwlockWrlock(&lockMapSession);
        hRet = mapSession[sessionId];
        hRet->voteReset = true;
        for (auto &kv : mapSession) {
            if (sessionId == kv.first) {
                continue;
            }
            WRITE_LOG(LOG_DEBUG, "session:%s vote reset, session %s is %s", sessionIdMaskStr.c_str(),
                Hdc::MaskSessionIdToString(kv.first).c_str(), kv.second->voteReset ? "YES" : "NO");
            if (!kv.second->voteReset) {
                needReset = false;
            }
        }
        HdcRwlockWrunlock(&lockMapSession);
    }
    if (needReset) {
        WRITE_LOG(LOG_FATAL, "!! session:%s vote reset, passed unanimously !!", sessionIdMaskStr.c_str());
        abort();
    }
    return hRet;
}

HSession HdcSessionBase::AdminSession(const uint8_t op, const uint32_t sessionId, HSession hInput)
{
    StartTraceScope("HdcSessionBase::AdminSession");
    HSession hRet = nullptr;
    switch (op) {
        case OP_ADD:
            HdcRwlockWrlock(&lockMapSession);
            mapSession[sessionId] = hInput;
            HdcRwlockWrunlock(&lockMapSession);
            break;
        case OP_REMOVE:
            HdcRwlockWrlock(&lockMapSession);
            mapSession.erase(sessionId);
            HdcRwlockWrunlock(&lockMapSession);
            break;
        case OP_QUERY:
            HdcRwlockRdlock(&lockMapSession);
            if (mapSession.count(sessionId)) {
                hRet = mapSession[sessionId];
            }
            HdcRwlockRdunlock(&lockMapSession);
            break;
        case OP_PRINT:
            break;
        case OP_QUERY_REF:
            HdcRwlockWrlock(&lockMapSession);
            if (mapSession.count(sessionId)) {
                hRet = mapSession[sessionId];
                ++hRet->ref;
            }
            HdcRwlockWrunlock(&lockMapSession);
            break;
        case OP_UPDATE:
            HdcRwlockWrlock(&lockMapSession);
            // remove old
            mapSession.erase(sessionId);
            mapSession[hInput->sessionId] = hInput;
            HdcRwlockWrunlock(&lockMapSession);
            break;
        case OP_VOTE_RESET:
            if (mapSession.count(sessionId) == 0) {
                break;
            }
            hRet = VoteReset(sessionId);
            break;
        default:
            break;
    }
    return hRet;
}

void HdcSessionBase::AdminUsbSession()
{
    StartTraceScope("HdcSessionBase::AdminUsbSession");
    HSession hSession = nullptr;
    HdcRwlockWrlock(&lockMapSession);
    for (const auto& [_, hRet] : mapSession) {
        if (hRet->connType == CONN_USB) {
            hSession = hRet;
            break;
        }
    }
    HdcRwlockWrunlock(&lockMapSession);

    if (hSession != nullptr) {
        FreeSession(hSession->sessionId);
    }
}

// All in the corresponding sub-thread, no need locks
HTaskInfo HdcSessionBase::AdminTask(const uint8_t op, HSession hSession, const uint32_t channelId, HTaskInfo hInput)
{
    if (op != OP_ADD && op != OP_QUERY) {
        WRITE_LOG(LOG_FATAL, "HdcSessionBase AdminTask error op : %d", op);
    }
    std::lock_guard<std::mutex> lock(hSession->mapTaskMutex);
    HTaskInfo hRet = nullptr;
    map<uint32_t, HTaskInfo> &mapTask = *hSession->mapTask;

    switch (op) {
        case OP_ADD: {
            auto it = mapTask.find(channelId);
            if (it != mapTask.end()) {
                // A duplicate task init on this channel replaces the entry. The
                // old plain `delete it->second` freed only the TaskInformation:
                // the live task object kept dereferencing it (UAF, channelId is
                // peer-controlled) and itself leaked. Route the old task through
                // the regular removal path instead (StopTask now, deferred
                // delete of object+info once pending IO drains) — same as
                // ClearOwnTasks does for the single-channel case.
                if (it->second != nullptr && it->second != hInput) {
                    BeginRemoveTask(it->second);
                }
                it->second = hInput;
            } else {
                mapTask.emplace(channelId, hInput);
            }
            hRet = hInput;

            WRITE_LOG(LOG_INFO, "AdminTask add task type:%u cid:%u sid:%s mapsize:%zu",
                      hInput->taskType, channelId,
                      Hdc::MaskSessionIdToString(hSession->sessionId).c_str(), mapTask.size());

            break;
        }
        case OP_REMOVE:
            mapTask.erase(channelId);
            WRITE_LOG(LOG_INFO, "AdminTask rm cid:%u sid:%s mapsize:%zu",
                      channelId, Hdc::MaskSessionIdToString(hSession->sessionId).c_str(), mapTask.size());
            break;
        case OP_QUERY: {
            auto it = mapTask.find(channelId);
            if (it != mapTask.end()) {
                hRet =  it->second;
            }
            break;
        }
        case OP_VOTE_RESET:
            AdminSession(op, hSession->sessionId, nullptr);
            break;
        default:
            break;
    }
    return hRet;
}

static void PrintDefaultInfo(HSession hSession)
{
    static std::atomic<int> printCount(0);
    if (printCount.load() <= 0) {
        WRITE_LOG(LOG_WARN, "SendByProtocol enter default, type:%u, sid:%s",
            hSession->connType, Hdc::MaskSessionIdToString(hSession->sessionId).c_str());
        printCount.store(100); // 100 means print once for every 100 calls
    }
    printCount.fetch_sub(1);
}

// Writes one protocol frame over the session's live connection; consumes bufPtr.
int HdcSessionBase::SendByConnType(HSession hSession, uint8_t *bufPtr, const int bufLen, bool echo)
{
    int ret = ERR_GENERIC;
    switch (hSession->connType) {
        case CONN_TCP: {
#ifdef HDC_SUPPORT_TCP
            HdcTCPBase *pTCP = static_cast<HdcTCPBase *>(hSession->classModule);
            if (echo && !hSession->serverOrDaemon) {
                ret = pTCP->WriteUvTcpFd(&hSession->hChildWorkTCP, bufPtr, bufLen);
            } else {
                if (hSession->hWorkThread == HdcThreadSelf()) {
                    ret = pTCP->WriteUvTcpFd(&hSession->hWorkTCP, bufPtr, bufLen);
                } else {
                    ret = pTCP->WriteUvTcpFd(&hSession->hChildWorkTCP, bufPtr, bufLen);
                }
            }
#endif
            break;
        }
        case CONN_USB: {
            HdcUSBBase *pUSB = static_cast<HdcUSBBase *>(hSession->classModule);
            ret = pUSB->SendUSBBlock(hSession, bufPtr, bufLen);
            delete[] bufPtr;
            break;
        }
#ifdef HDC_SUPPORT_UART
        case CONN_SERIAL: {
            HdcUARTBase *pUART = static_cast<HdcUARTBase *>(hSession->classModule);
            ret = pUART->SendUARTData(hSession, bufPtr, bufLen);
            delete[] bufPtr;
            break;
        }
#endif
        default:
            PrintDefaultInfo(hSession);
            delete[] bufPtr;
            ret = ERR_GENERIC;
            break;
    }
    return ret;
}

int HdcSessionBase::SendByProtocol(HSession hSession, uint8_t *bufPtr, const int bufLen, bool echo)
{
    StartTraceScope("HdcSessionBase::SendByProtocol");
    if (hSession->isDead) {
        delete[] bufPtr;
        WRITE_LOG(LOG_WARN, "SendByProtocol session dead error");
        return ERR_SESSION_NOFOUND;
    }
    if (hSession->classModule == nullptr) {
        delete[] bufPtr;
        WRITE_LOG(LOG_FATAL, "SendByProtocol classModule is null, sid:%s",
            Hdc::MaskSessionIdToString(hSession->sessionId).c_str());
        return ERR_SESSION_NOFOUND;
    }
    return SendByConnType(hSession, bufPtr, bufLen, echo);
}

int HdcSessionBase::Send(const uint32_t sessionId, const uint32_t channelId, const uint16_t commandFlag,
                         const uint8_t *data, const int dataSize)
{
    StartTraceScope("HdcSessionBase::Send");
    if (dataSize < 0) {
        WRITE_LOG(LOG_WARN, "Send invalid dataSize:%d cid:%u flag:%u", dataSize, channelId, commandFlag);
        return ERR_GENERIC;
    }
    HSession hSession = AdminSession(OP_QUERY_REF, sessionId, nullptr);
    if (!hSession) {
        WRITE_LOG(LOG_WARN, "Send to offline device, drop it, sessionId:%s",
            Hdc::MaskSessionIdToString(sessionId).c_str());
        return ERR_SESSION_NOFOUND;
    }
    PayloadProtect protectBuf;  // noneed convert to big-endian
    protectBuf.channelId = channelId;
    protectBuf.commandFlag = commandFlag;
    protectBuf.checkSum = (ENABLE_IO_CHECKSUM && dataSize > 0) ? Base::CalcCheckSum(data, dataSize) : 0;
    protectBuf.vCode = payloadProtectStaticVcode;
    string s = SerialStruct::SerializeToString(protectBuf);
    // reserve for encrypt here
    // xx-encrypt

    PayloadHead payloadHead = {};  // need convert to big-endian
    payloadHead.flag[0] = PACKET_FLAG.at(0);
    payloadHead.flag[1] = PACKET_FLAG.at(1);
    payloadHead.protocolVer = VER_PROTOCOL;
    payloadHead.headSize = htons(s.size());
    payloadHead.dataSize = htonl(dataSize);
    size_t finalBufSize = sizeof(PayloadHead) + s.size() + dataSize;
#ifdef HDC_SUPPORT_ENCRYPT_TCP
    uint8_t *finayBuf = (hSession->connType == CONN_TCP && hSession->sslHandshake) ?
        new(std::nothrow) uint8_t[HdcSSLBase::GetSSLBufLen(finalBufSize) + 1]() :
        new(std::nothrow) uint8_t[finalBufSize]();
#else
    uint8_t *finayBuf = new(std::nothrow) uint8_t[finalBufSize]();
#endif
    if (finayBuf == nullptr) {
        WRITE_LOG(LOG_WARN, "send allocmem err");
        --hSession->ref;
        return ERR_BUF_ALLOC;
    }
    bool bufRet = false;
    do {
        if (memcpy_s(finayBuf, sizeof(PayloadHead), reinterpret_cast<uint8_t *>(&payloadHead), sizeof(PayloadHead))) {
            WRITE_LOG(LOG_WARN, "send copyhead err for dataSize:%d", dataSize);
            break;
        }
        if (memcpy_s(finayBuf + sizeof(PayloadHead), s.size(),
                     reinterpret_cast<uint8_t *>(const_cast<char *>(s.c_str())), s.size())) {
            WRITE_LOG(LOG_WARN, "send copyProtbuf err for dataSize:%d", dataSize);
            break;
        }
        if (dataSize > 0 && memcpy_s(finayBuf + sizeof(PayloadHead) + s.size(), dataSize, data, dataSize)) {
            WRITE_LOG(LOG_WARN, "send copyDatabuf err for dataSize:%d", dataSize);
            break;
        }
        bufRet = true;
    } while (false);
    if (!bufRet) {
        delete[] finayBuf;
        WRITE_LOG(LOG_WARN, "send copywholedata err for dataSize:%d", dataSize);
        --hSession->ref;
        return ERR_BUF_COPY;
    }
    int ret = -1;
    if (CMD_KERNEL_ECHO == commandFlag) {
        ret = SendByProtocol(hSession, finayBuf, finalBufSize, true);
    } else {
        ret = SendByProtocol(hSession, finayBuf, finalBufSize);
    }
    --hSession->ref;
    return ret;
}

int HdcSessionBase::DecryptPayload(HSession hSession, PayloadHead *payloadHeadBe, uint8_t *encBuf)
{
    StartTraceScope("HdcSessionBase::DecryptPayload");
    PayloadProtect protectBuf = {};
    uint16_t headSize = ntohs(payloadHeadBe->headSize);
    uint32_t dataSize = ntohl(payloadHeadBe->dataSize);
    string encString(reinterpret_cast<char *>(encBuf), headSize);
    if (!SerialStruct::ParseFromString(protectBuf, encString)) {
        WRITE_LOG(LOG_FATAL, "ParseFromString failed");
        return ERR_BUF_CHECK;
    }
    if (protectBuf.vCode != payloadProtectStaticVcode) {
        WRITE_LOG(LOG_FATAL, "Session recv static vcode failed");
        return ERR_BUF_CHECK;
    }
    uint8_t *data = encBuf + headSize;
    if (ENABLE_IO_CHECKSUM && protectBuf.checkSum != 0 && (protectBuf.checkSum != Base::CalcCheckSum(data, dataSize))) {
        WRITE_LOG(LOG_FATAL, "Session recv CalcCheckSum failed");
        return ERR_BUF_CHECK;
    }
    if (!FetchCommand(hSession, protectBuf.channelId, protectBuf.commandFlag, data, dataSize)) {
        WRITE_LOG(LOG_WARN, "FetchCommand failed: channelId %x commandFlag %x",
                  protectBuf.channelId, protectBuf.commandFlag);
        return ERR_GENERIC;
    }
    return RET_SUCCESS;
}

int HdcSessionBase::OnRead(HSession hSession, uint8_t *bufPtr, const int bufLen)
{
    int ret = ERR_GENERIC;
    StartTraceScope("HdcSessionBase::OnRead");
    if (memcmp(bufPtr, PACKET_FLAG.c_str(), PACKET_FLAG.size())) {
        WRITE_LOG(LOG_FATAL, "PACKET_FLAG incorrect %x %x", bufPtr[0], bufPtr[1]);
        return ERR_BUF_CHECK;
    }
    struct PayloadHead *payloadHead = reinterpret_cast<struct PayloadHead *>(bufPtr);
    // to prevent integer overflow caused by the add operation of two input num
    uint64_t payloadHeadSize = static_cast<uint64_t>(ntohl(payloadHead->dataSize)) +
        static_cast<uint64_t>(ntohs(payloadHead->headSize));
    int packetHeadSize = sizeof(struct PayloadHead);
    if (payloadHeadSize == 0 || payloadHeadSize > static_cast<uint64_t>(HDC_BUF_MAX_BYTES)) {
        WRITE_LOG(LOG_FATAL, "Packet size incorrect");
        return ERR_BUF_CHECK;
    }

    // 0 < payloadHeadSize < HDC_BUF_MAX_BYTES
    int tobeReadLen = static_cast<int>(payloadHeadSize);
    if (bufLen - packetHeadSize < tobeReadLen) {
        return 0;
    }
    if (DecryptPayload(hSession, payloadHead, bufPtr + packetHeadSize)) {
        WRITE_LOG(LOG_WARN, "decrypt plhead error");
        return ERR_BUF_CHECK;
    }
    ret = packetHeadSize + tobeReadLen;
    return ret;
}

// Returns <0 error;> 0 receives the number of bytes; 0 untreated
int HdcSessionBase::FetchIOBuf(HSession hSession, uint8_t *ioBuf, int read)
{
    HdcSessionBase *ptrConnect = static_cast<HdcSessionBase *>(hSession->classInstance);
    int indexBuf = 0;
    int childRet = 0;
    StartTraceScope("HdcSessionBase::FetchIOBuf");
    if (read < 0) {
        constexpr int bufSize = 1024;
        char buf[bufSize] = { 0 };
        HdcStrerrorR(read, buf, bufSize);
        WRITE_LOG(LOG_FATAL, "FetchIOBuf read io failed,%s", buf);
        return ERR_IO_FAIL;
    }
    if (hSession->heartbeat.GetSupportHeartbeat() && !hSession->heartbeat.HandleMessageCount()) {
        WRITE_LOG(LOG_FATAL, "Rehandshake is required because no heartbeat message is received for a long time");
        FreeSession(hSession->sessionId);
        return ERR_IO_FAIL;
    }
    hSession->stat.dataRecvBytes += read;
    hSession->availTailIndex += read;
    while (!hSession->isDead && hSession->availTailIndex > static_cast<int>(sizeof(PayloadHead))) {
        childRet = ptrConnect->OnRead(hSession, ioBuf + indexBuf, hSession->availTailIndex);
        if (childRet > 0) {
            hSession->availTailIndex -= childRet;
            indexBuf += childRet;
        } else if (childRet == 0) {
            // Not enough a IO
            break;
        } else {                           // <0
            WRITE_LOG(LOG_FATAL, "FetchIOBuf error childRet:%d sessionId:%s", childRet,
                Hdc::MaskSessionIdToString(hSession->sessionId).c_str());
            hSession->availTailIndex = 0;  // Preventing malicious data packages
            indexBuf = ERR_BUF_SIZE;
            break;
        }
        // It may be multi-time IO to merge in a BUF, need to loop processing
    }
    if (indexBuf > 0 && hSession->availTailIndex > 0) {
        if (memmove_s(hSession->ioBuf, hSession->bufSize, hSession->ioBuf + indexBuf, hSession->availTailIndex)
            != EOK) {
            return ERR_BUF_COPY;
        };
        uint8_t *bufToZero = reinterpret_cast<uint8_t *>(hSession->ioBuf + hSession->availTailIndex);
        (void)memset_s(bufToZero, hSession->bufSize - hSession->availTailIndex,
            0, hSession->bufSize - hSession->availTailIndex);
    }
    return indexBuf;
}

#ifdef HDC_SUPPORT_ENCRYPT_TCP
int HdcSessionBase::FetchIOBuf(HSession hSession, uint8_t *ioBuf, int read, bool isEncrypt)
{
    if (isEncrypt) {
        HdcSSLBase *hssl = static_cast<HdcSSLBase *>(hSession->classSSL);
        int ret = (hssl != nullptr) ? hssl->Decrypt(read,
            hSession->bufSize, hSession->ioBuf, hSession->availTailIndex) : ERR_GENERIC;
        if (ret == ERR_DECRYPT_WANT_READ) {
            return RET_SUCCESS;
        }
        // for the SSL_ERR_WANT_READ branch, do next read.
        if (ret == RET_SUCCESS && FetchIOBuf(hSession, hSession->ioBuf, 0) < 0) {
            WRITE_LOG(LOG_FATAL, "ReadStream FetchIOBuf error nread:%zd, sid:%s", read,
                Hdc::MaskSessionIdToString(hSession->sessionId).c_str());
            ret = ERR_GENERIC;
        }
        return ret;
    } else {
        return FetchIOBuf(hSession, hSession->ioBuf, read);
    }
}
#endif

void HdcSessionBase::AllocCallback(HdcHandle *handle, size_t sizeWanted, HdcBuffer *buf)
{
    HSession context = (HSession)handle->data;
    Base::ReallocBuf(&context->ioBuf, &context->bufSize, HDC_SOCKETPAIR_SIZE);
    buf->base = reinterpret_cast<char *>(context->ioBuf) + context->availTailIndex;
    int size = context->bufSize - context->availTailIndex;
    buf->len = std::min(size, static_cast<int>(sizeWanted));
}

void HdcSessionBase::FinishWriteSessionTCP(HdcWriteRequest *req, int status)
{
    HSession hSession = static_cast<HSession>(req->handle->data);
    --hSession->ref;
    std::string sessionIdMaskStr = Hdc::MaskSessionIdToString(hSession->sessionId);
    HdcSessionBase *thisClass = static_cast<HdcSessionBase *>(hSession->classInstance);
    if (status < 0) {
        WRITE_LOG(LOG_WARN, "FinishWriteSessionTCP status:%d sessionId:%s isDead:%d ref:%u",
            status, sessionIdMaskStr.c_str(), static_cast<int>(hSession->isDead.load()), uint32_t(hSession->ref));
        Base::TryCloseHandle(reinterpret_cast<HdcHandle *>(req->handle));
        if (!hSession->isDead && !hSession->ref) {
            WRITE_LOG(LOG_INFO, "FinishWriteSessionTCP freesession:%s", sessionIdMaskStr.c_str());
            thisClass->FreeSession(hSession->sessionId);
        }
    }
    delete[] static_cast<uint8_t *>(req->data);
    delete req;
}

bool HdcSessionBase::DispatchSessionThreadCommand(const uint8_t *baseBuf, const int bytesIO)
{
    // daemon_lite: HDC_LITE_TRIM — SP_JDWP_NEWFD/SP_ARK_NEWFD dispatch removed with the JDWP module;
    // no session-thread commands remain, so a switch with a single default branch is not needed
    (void)baseBuf;
    (void)bytesIO;
    WRITE_LOG(LOG_WARN, "Not support session command");
    return true;
}

void HdcSessionBase::ReadCtrlFromSession(HdcPoll *poll, int /* status */, int /* events */)
{
    HSession hSession = static_cast<HSession>(poll->data);
    CALLSTAT_GUARD(hSession->childLoopStatus, poll->loop, "HdcSessionBase::ReadCtrlFromSession");
    HdcSessionBase *hSessionBase = static_cast<HdcSessionBase *>(hSession->classInstance);
    const int size = Base::GetMaxBufSizeStable();
    // G.MEM.01: validate allocation size before new
    if (size <= 0 || size > static_cast<int>(HDC_BUF_MAX_BYTES)) {
        WRITE_LOG(LOG_FATAL, "ReadCtrlFromSession invalid buffer size:%d", size);
        return;
    }
    char *buf = reinterpret_cast<char *>(new uint8_t[size]());
    ssize_t nread = Base::ReadFromFd(hSession->ctrlFd[STREAM_MAIN], buf, size);
    while (true) {
        if (nread < 0) {
            constexpr int bufSize = 1024;
            char buffer[bufSize] = { 0 };
            HdcStrerrorR(static_cast<int>(nread), buffer, bufSize);
            WRITE_LOG(LOG_WARN, "ReadCtrlFromSession failed,%s", buffer);
            HdcPollStop(poll);
            break;
        }
        if (nread == 0) {
            WRITE_LOG(LOG_FATAL, "ReadCtrlFromSession read data zero byte");
            break;
        }
        // only one command, no need to split command from stream
        // if add more commands, consider the format command
        hSessionBase->DispatchSessionThreadCommand(reinterpret_cast<uint8_t *>(buf), nread);
        break;
    }
    delete[] buf;
}

void HdcSessionBase::SetFeature(SessionHandShake &handshake, const uint8_t connType)
{
    Base::HdcFeatureSet feature = {
        Base::GetVersion(),
        conTypeDetail[connType >= CONN_UNKNOWN ? CONN_UNKNOWN : connType],
        GetOs(),
    };
    if (Base::GetheartbeatSwitch()) {
        feature.push_back(FEATURE_HEARTBEAT);
    }
#ifdef HDC_SUPPORT_ENCRYPT_TCP
    if (Base::GetEncrpytTCPSwitch()) {
        feature.push_back(FEATURE_ENCRYPT_TCP);
    }
#endif
    // told daemon, we support features
    if (feature.size() == 0) {
        return;
    }
    Base::TlvAppend(handshake.buf, TAG_SUPPORT_FEATURE, Base::FeatureToString(feature));
}

void HdcSessionBase::WorkThreadInitSession(HSession hSession, SessionHandShake &handshake)
{
    handshake.banner = HANDSHAKE_MESSAGE;
    handshake.sessionId = hSession->sessionId;
    handshake.connectKey = hSession->connectKey;
    if (!hSession->isCheck) {
        handshake.version = Base::GetVersion() + HDC_MSG_HASH;
        WRITE_LOG(LOG_INFO, "set version = %s", handshake.version.c_str());
    }
    handshake.authType = AUTH_NONE;
    // told daemon, we support RSA_3072_SHA512 auth
    Base::TlvAppend(handshake.buf, TAG_AUTH_TYPE, std::to_string(AuthVerifyType::RSA_3072_SHA512));
    HdcSessionBase *hSessionBase = static_cast<HdcSessionBase *>(hSession->classInstance);
    hSessionBase->SetFeature(handshake, hSession->connType);
}

bool HdcSessionBase::WorkThreadStartSession(HSession hSession)
{
    bool regOK = false;
    std::string sessionIdMaskStr = Hdc::MaskSessionIdToString(hSession->sessionId);
    if (hSession->connType == CONN_TCP) {
#ifdef HDC_SUPPORT_TCP
        HdcTCPBase *pTCPBase = static_cast<HdcTCPBase *>(hSession->classModule);
        hSession->hChildWorkTCP.data = hSession;
        if (HdcTcpInit(&hSession->childLoop, &hSession->hChildWorkTCP) < 0) {
            WRITE_LOG(LOG_FATAL, "WorkThreadStartSession HdcTcpInit failed sid:%s", sessionIdMaskStr.c_str());
            return false;
        }
        WRITE_LOG(LOG_INFO, "start tcp open fdChildWorkTCP, sid:%s", sessionIdMaskStr.c_str());
        int childRet = HdcTcpOpen(&hSession->hChildWorkTCP, hSession->fdChildWorkTCP);
        if (childRet < 0) {
            constexpr int bufSize = 1024;
            char buf[bufSize] = { 0 };
            HdcStrerrorR(childRet, buf, bufSize);
            WRITE_LOG(LOG_FATAL, "WorkThreadStartSession HdcTcpOpen failed fd:%d str:%s sid:%s",
                hSession->fdChildWorkTCP, buf, sessionIdMaskStr.c_str());
            return false;
        }
        Base::SetTcpOptions(&hSession->hChildWorkTCP);
        HdcReadStart(reinterpret_cast<HdcStream *>(&hSession->hChildWorkTCP), AllocCallback, pTCPBase->ReadStream);
        regOK = true;
#endif
#ifdef HDC_SUPPORT_UART
    } else if (hSession->connType == CONN_SERIAL) { // UART
        HdcUARTBase *pUARTBase = static_cast<HdcUARTBase *>(hSession->classModule);
        WRITE_LOG(LOG_INFO, "UART ReadyForWorkThread sid:%s", sessionIdMaskStr.c_str());
        regOK = pUARTBase->ReadyForWorkThread(hSession);
#endif
    } else {  // USB
        HdcUSBBase *pUSBBase = static_cast<HdcUSBBase *>(hSession->classModule);
        WRITE_LOG(LOG_INFO, "USB ReadyForWorkThread sid:%s", sessionIdMaskStr.c_str());
        regOK = pUSBBase->ReadyForWorkThread(hSession);
    }

    if (regOK && hSession->serverOrDaemon) {
        // session handshake step1
        SessionHandShake handshake = {};
        WorkThreadInitSession(hSession, handshake);
        string hs = SerialStruct::SerializeToString(handshake);
#ifdef HDC_SUPPORT_UART
        WRITE_LOG(LOG_INFO, "WorkThreadStartSession session %s auth %u send handshake hs: %s",
            sessionIdMaskStr.c_str(), handshake.authType, hs.c_str());
#endif
        Send(hSession->sessionId, 0, CMD_KERNEL_HANDSHAKE,
             reinterpret_cast<uint8_t *>(const_cast<char *>(hs.c_str())), hs.size());
    }
    return regOK;
}

vector<uint8_t> HdcSessionBase::BuildCtrlString(InnerCtrlCommand command, uint32_t channelId, uint8_t *data,
                                                int dataSize)
{
    vector<uint8_t> ret;
    while (true) {
        if (dataSize > BUF_SIZE_MICRO) {
            WRITE_LOG(LOG_WARN, "BuildCtrlString dataSize:%d", dataSize);
            break;
        }
        CtrlStruct ctrl = {};
        ctrl.command = command;
        ctrl.channelId = channelId;
        ctrl.dataSize = dataSize;
        if (dataSize > 0 && data != nullptr && memcpy_s(ctrl.data, sizeof(ctrl.data), data, dataSize) != EOK) {
            break;
        }
        uint8_t *buf = reinterpret_cast<uint8_t *>(&ctrl);
        ret.insert(ret.end(), buf, buf + sizeof(CtrlStruct));
        break;
    }
    return ret;
}

bool HdcSessionBase::DispatchMainThreadCommand(HSession hSession, const CtrlStruct *ctrl)
{
    bool ret = true;
    uint32_t channelId = ctrl->channelId;  // if send not set, it is zero
    std::string sessionIdMaskStr = Hdc::MaskSessionIdToString(hSession->sessionId);
    switch (ctrl->command) {
        case SP_START_SESSION: {
            WRITE_LOG(LOG_WARN, "Dispatch MainThreadCommand  START_SESSION sessionId:%s instance:%s",
                sessionIdMaskStr.c_str(), hSession->serverOrDaemon ? "server" : "daemon");
            ret = WorkThreadStartSession(hSession);
            break;
        }
        case SP_STOP_SESSION: {
            WRITE_LOG(LOG_WARN, "Dispatch MainThreadCommand STOP_SESSION sessionId:%s", sessionIdMaskStr.c_str());
            HdcSessionBase *hSessionBase = static_cast<HdcSessionBase *>(hSession->classInstance);
            hSessionBase->StopHeartbeatWork(hSession);
            auto closeSessionChildThreadTCPHandle = [](HdcHandle *handle) -> void {
                // G.EXP.10: renamed — was `hSession`, shadowing the outer variable.
                HSession closedSession = static_cast<HSession>(handle->data);
                Base::TryCloseHandle(handle);
                if (handle == reinterpret_cast<HdcHandle *>(closedSession->pollHandle[STREAM_WORK])) {
                    free(closedSession->pollHandle[STREAM_WORK]);
                }
                if (--closedSession->uvChildRef == 0) {
                    WRITE_LOG(LOG_WARN, "Dispatch MainThreadCommand uv stop childLoop sessionId:%s",
                        Hdc::MaskSessionIdToString(closedSession->sessionId).c_str());
                    HdcStop(&closedSession->childLoop);
                };
            };
            constexpr int uvChildRefOffset = 2;
            hSession->uvChildRef += uvChildRefOffset;
            if (hSession->connType == CONN_TCP && hSession->hChildWorkTCP.loop) {  // maybe not use it
                ++hSession->uvChildRef;
                WRITE_LOG(LOG_INFO, "Dispatch MainThreadCommand try close hChildWorkTCP, sid:%s",
                    sessionIdMaskStr.c_str());
                Base::TryCloseHandle(reinterpret_cast<HdcHandle *>(&hSession->hChildWorkTCP), true,
                                     closeSessionChildThreadTCPHandle);
            }
            Base::TryCloseHandle(reinterpret_cast<HdcHandle *>(hSession->pollHandle[STREAM_WORK]), true,
                                 closeSessionChildThreadTCPHandle);
            Base::TryCloseHandle(reinterpret_cast<HdcHandle *>(&hSession->dataPipe[STREAM_WORK]), true,
                                 closeSessionChildThreadTCPHandle);
            break;
        }
        case SP_ATTACH_CHANNEL: {
            if (!serverOrDaemon) {
                break;  // Only Server has this feature
            }
            AttachChannel(hSession, channelId);
            break;
        }
        case SP_DEATCH_CHANNEL: {
            if (!serverOrDaemon) {
                break;  // Only Server has this feature
            }
            DetachChannel(hSession, channelId);
            break;
        }
        default:
            WRITE_LOG(LOG_WARN, "Not support main command");
            ret = false;
            break;
    }
    return ret;
}

// Several bytes of control instructions, generally do not stick
void HdcSessionBase::ReadCtrlFromMain(HdcPoll *poll, int /* status */, int /* events */)
{
    HSession hSession = static_cast<HSession>(poll->data);
    CALLSTAT_GUARD(hSession->childLoopStatus, poll->loop, "HdcSessionBase::ReadCtrlFromMain");
    HdcSessionBase *hSessionBase = static_cast<HdcSessionBase *>(hSession->classInstance);
    int formatCommandSize = sizeof(CtrlStruct);
    int index = 0;
    const int size = Base::GetMaxBufSizeStable();
    // G.MEM.01: validate allocation size before new
    if (size <= 0 || size > static_cast<int>(HDC_BUF_MAX_BYTES)) {
        WRITE_LOG(LOG_FATAL, "ReadCtrlFromMain invalid buffer size:%d", size);
        return;
    }
    char *buf = reinterpret_cast<char *>(new uint8_t[size]());
    ssize_t nread = Base::ReadFromFd(hSession->ctrlFd[STREAM_WORK], buf, size);
    while (true) {
        if (nread < 0) {
            constexpr int bufSize = 1024;
            char buffer[bufSize] = { 0 };
            HdcStrerrorR(static_cast<int>(nread), buffer, bufSize);
            WRITE_LOG(LOG_WARN, "SessionCtrl failed,%s", buffer);
            break;
        }
        if (nread % formatCommandSize != 0) {
            WRITE_LOG(LOG_FATAL, "ReadCtrlFromMain size failed, nread == %d", nread);
            break;
        }
        CtrlStruct *ctrl = reinterpret_cast<CtrlStruct *>(buf + index);
        if (!hSessionBase->DispatchMainThreadCommand(hSession, ctrl)) {
            WRITE_LOG(LOG_FATAL, "ReadCtrlFromMain failed sessionId:%s channelId:%u command:%u",
                      Hdc::MaskSessionIdToString(hSession->sessionId).c_str(),
                      ctrl->channelId, ctrl->command);
            break;
        }
        index += sizeof(CtrlStruct);
        if (index >= nread) {
            break;
        }
    }
    delete[] buf;
}

void HdcSessionBase::ReChildLoopForSessionClear(HSession hSession)
{
    // Restart loop close task
    ClearOwnTasks(hSession, 0);
    WRITE_LOG(LOG_INFO, "ReChildLoopForSessionClear sessionId:%s",
        Hdc::MaskSessionIdToString(hSession->sessionId).c_str());
    auto clearTaskForSessionFinish = [](HdcTimer *handle) -> void {
        // G.EXP.10: renamed — was `hSession`, shadowing the function parameter.
        HSession clearSession = static_cast<HSession>(handle->data);
        clearSession->clearTaskTimes++;
        HdcSessionBase *thisClass = static_cast<HdcSessionBase *>(clearSession->classInstance);
        if (thisClass->taskCount && (clearSession->clearTaskTimes < 50)) {    //50: 50 * 120ms = 6s
            return;
        }
        if (clearSession->clearTaskTimes >= 50) {   //50: 50 * 120ms = 6s
            WRITE_LOG(LOG_FATAL, "ReChildLoopForSessionClear exited due to timeout of 6s");
        }
        // all task has been free
        HdcClose(reinterpret_cast<HdcHandle *>(handle), Base::CloseTimerCallback);
        HdcStop(&clearSession->childLoop);  // stop ReChildLoopForSessionClear pendding
    };
    Base::TimerUvTask(&hSession->childLoop, hSession, clearTaskForSessionFinish,
                      (GLOBAL_TIMEOUT * TIME_BASE) / UV_DEFAULT_INTERVAL);
    HdcRun(&hSession->childLoop, HDC_IO_RUN_DEFAULT);
    // clear
    Base::TryCloseChildLoop(&hSession->childLoop, "Session childUV");
}

//stop Heartbeat
void HdcSessionBase::StopHeartbeatWork(HSession hSession)
{
    hSession->heartbeat.SetSupportHeartbeat(false);
    if (Base::GetheartbeatSwitch()) {
        WRITE_LOG(LOG_INFO, "session %s stop heartbeatTimer",
            Hdc::MaskSessionIdToString(hSession->sessionId).c_str());
        HdcTimerStop(&hSession->heartbeatTimer);
    }
}

// send heartbeat msg
void HdcSessionBase::SendHeartbeatMsg(HdcTimer *handle)
{
    HSession hSession = static_cast<HSession>(handle->data);
    if (!hSession->heartbeat.GetSupportHeartbeat()) {
        WRITE_LOG(LOG_INFO, "session %s not support heatbeat",
            Hdc::MaskSessionIdToString(hSession->sessionId).c_str());
        if (hSession->handshakeOK) {
            HdcTimerStop(&hSession->heartbeatTimer);
        }
        return;
    }

    if (!hSession->handshakeOK) {
        return;
    }

    std::string str = hSession->heartbeat.ToString();
    WRITE_LOG(LOG_INFO, "send %s for session %s", str.c_str(),
        Hdc::MaskSessionIdToString(hSession->sessionId).c_str());

    HeartbeatMsg heartbeat = {};
    heartbeat.heartbeatCount = hSession->heartbeat.GetHeartbeatCount();
    hSession->heartbeat.AddHeartbeatCount();
    string s = SerialStruct::SerializeToString(heartbeat);
    HdcSessionBase *thisClass = static_cast<HdcSessionBase *>(hSession->classInstance);
    thisClass->Send(hSession->sessionId, 0, CMD_HEARTBEAT_MSG,
        reinterpret_cast<uint8_t *>(const_cast<char *>(s.c_str())), s.size());
}

void HdcSessionBase::StartHeartbeatWork(HSession hSession)
{
    if (!Base::GetheartbeatSwitch()) {
        return;
    }
    WRITE_LOG(LOG_DEBUG, "StartHeartbeatWork");
    hSession->heartbeatTimer.data = hSession;
    HdcTimerInit(&hSession->childLoop, &hSession->heartbeatTimer);
    HdcTimerStart(&hSession->heartbeatTimer, SendHeartbeatMsg, 0, HEARTBEAT_INTERVAL);
}

void HdcSessionBase::SessionWorkThread(HdcWorkRequest *arg)
{
    HSession hSession = static_cast<HSession>(arg->data);
    HdcSessionBase *thisClass = static_cast<HdcSessionBase *>(hSession->classInstance);
    hSession->hWorkChildThread = HdcThreadSelf();

    HdcPoll *pollHandle = hSession->pollHandle[STREAM_WORK];
    pollHandle->data = hSession;
    int initResult = HdcPollInitSocket(&hSession->childLoop, pollHandle, hSession->ctrlFd[STREAM_WORK]);
    if (initResult != 0) {
        WRITE_LOG(LOG_FATAL, "SessionWorkThread init pollHandle->loop failed");
        _exit(0);
    }
    HdcPollStart(pollHandle, HDC_IO_READABLE, ReadCtrlFromMain);
    // start heartbeat rimer
    HdcSessionBase *hSessionBase = static_cast<HdcSessionBase *>(hSession->classInstance);
    hSessionBase->StartHeartbeatWork(hSession);
    std::string sessionIdMaskStr = Hdc::MaskSessionIdToString(hSession->sessionId);
    WRITE_LOG(LOG_INFO, "!!!Workthread run begin, sid:%s instance:%s", sessionIdMaskStr.c_str(),
        thisClass->serverOrDaemon ? "server" : "daemon");
    HdcRun(&hSession->childLoop, HDC_IO_RUN_DEFAULT);  // work pendding
    WRITE_LOG(LOG_INFO, "!!!Workthread run again, sid:%s", sessionIdMaskStr.c_str());
    // main loop has exit
    thisClass->ReChildLoopForSessionClear(hSession);  // work pending again
    hSession->childCleared.store(true, std::memory_order_release);
    WRITE_LOG(LOG_INFO, "!!!Workthread run finish, sid:%s", sessionIdMaskStr.c_str());
}

// clang-format off
void HdcSessionBase::LogMsg(const uint32_t sessionId, const uint32_t channelId,
                            MessageLevel level, const char *msg, ...)
// clang-format on
{
    va_list vaArgs;
    va_start(vaArgs, msg);
    string log = Base::StringFormat(msg, vaArgs);
    va_end(vaArgs);
    vector<uint8_t> buf;
    buf.push_back(level);
    buf.insert(buf.end(), log.c_str(), log.c_str() + log.size());
    ServerCommand(sessionId, channelId, CMD_KERNEL_ECHO, buf.data(), buf.size());
}

bool HdcSessionBase::NeedNewTaskInfo(const uint16_t command, bool &masterTask)
{
    // referer from HdcServerForClient::DoCommandRemote
    bool ret = false;
    bool taskMasterInit = false;
    masterTask = false;
    // daemon_lite: HDC_LITE_TRIM — forward/flashd-upgrade/sideload task init commands removed
    switch (command) {
        case CMD_FILE_INIT:
        case CMD_APP_INIT:
        case CMD_APP_UNINSTALL:
            taskMasterInit = true;
            break;
        default:
            break;
    }
    if (!serverOrDaemon &&
            (command == CMD_SHELL_INIT || command == CMD_UNITY_EXECUTE_EX ||
                (command > CMD_UNITY_COMMAND_HEAD && command < CMD_UNITY_COMMAND_TAIL))) {
        // daemon's single side command
        ret = true;
    } else if (command == CMD_KERNEL_WAKEUP_SLAVETASK) {
        // slave tasks
        ret = true;
    } else if (command == CMD_UNITY_BUGREPORT_INIT) {
        ret = true;
    } else if (taskMasterInit) {
        // task init command
        masterTask = true;
        ret = true;
    }
    return ret;
}

bool HdcSessionBase::AddTaskWithRetry(HSession hSession, TaskInformation* hTaskInfo)
{
    int addTaskRetry = 3; // try 3 time
    while (addTaskRetry > 0) {
        if (AdminTask(OP_ADD, hSession, hTaskInfo->channelId, hTaskInfo)) {
            return true;
        }
        sleep(1);
        --addTaskRetry;
    }
    return false;
}

// Heavy and time-consuming work was putted in the new thread to do, and does
// not occupy the main thread
bool HdcSessionBase::DispatchTaskData(HSession hSession, const uint32_t channelId, const uint16_t command,
                                      uint8_t *payload, int payloadSize)
{
    StartTraceScope("HdcSessionBase::DispatchTaskData");
    bool ret = true;
    HTaskInfo hTaskInfo = nullptr;
    bool masterTask = false;
    std::string sessionIdMaskStr = Hdc::MaskSessionIdToString(hSession->sessionId);
    while (true) {
        // Some basic commands do not have a local task constructor. example: Interactive shell, some uinty commands
        if (NeedNewTaskInfo(command, masterTask)) {
            WRITE_LOG(LOG_INFO, "New HTaskInfo cid:%u sid:%s command:%u", channelId,
                sessionIdMaskStr.c_str(), command);
            hTaskInfo = new(std::nothrow) TaskInformation();
            if (hTaskInfo == nullptr) {
                WRITE_LOG(LOG_FATAL, "DispatchTaskData new hTaskInfo failed");
                break;
            }
            hTaskInfo->channelId = channelId;
            hTaskInfo->sessionId = hSession->sessionId;
            hTaskInfo->runLoop = &hSession->childLoop;
            hTaskInfo->runLoopStatus = &hSession->childLoopStatus;
            hTaskInfo->serverOrDaemon = serverOrDaemon;
            hTaskInfo->masterSlave = masterTask;
            hTaskInfo->closeRetryCount = 0;
            hTaskInfo->channelTask = false;
            hTaskInfo->isCleared = false;

            if (!AddTaskWithRetry(hSession, hTaskInfo)) {
                LogMsg(hTaskInfo->sessionId, hTaskInfo->channelId,
                    MSG_FAIL, "hdc thread pool busy, may cause reset later");
                delete hTaskInfo;
                hTaskInfo = nullptr;
                ret = false;
                break;
            }
        } else {
            hTaskInfo = AdminTask(OP_QUERY, hSession, channelId, nullptr);
        }
        if (!hTaskInfo || hTaskInfo->taskStop || hTaskInfo->taskFree) {
            WRITE_LOG(LOG_WARN, "hTaskInfo null cid:%u sid:%s command:%u", channelId,
                sessionIdMaskStr.c_str(), command);
            break;
        }
        ret = RedirectToTask(hTaskInfo, hSession, channelId, command, payload, payloadSize);
        break;
    }
    return ret;
}

void HdcSessionBase::PostStopInstanceMessage(bool restart)
{
    PushAsyncMessage(0, ASYNC_STOP_MAINLOOP, nullptr, 0);
    WRITE_LOG(LOG_INFO, "StopDaemon has sended restart %d", restart);
    wantRestart = restart;
}

void HdcSessionBase::ParsePeerSupportFeatures(HSession &hSession, std::map<std::string, std::string> &tlvMap)
{
    if (hSession == nullptr) {
        WRITE_LOG(LOG_FATAL, "Invalid paramter, hSession is null");
        return;
    }

    auto it = tlvMap.find(TAG_SUPPORT_FEATURE);
    if (it != tlvMap.end()) {
        std::vector<std::string> features;
        WRITE_LOG(LOG_INFO, "peer support features are %s for session %s",
            it->second.c_str(), Hdc::MaskSessionIdToString(hSession->sessionId).c_str());
        Base::SplitString(it->second, ",", features);
        hSession->heartbeat.SetSupportHeartbeat(Base::IsSupportFeature(features, FEATURE_HEARTBEAT));
#ifdef HDC_SUPPORT_ENCRYPT_TCP
        hSession->supportEncrypt = Base::IsSupportFeature(features, FEATURE_ENCRYPT_TCP);
#endif
        int connectValidationStatus = HdcValidation::GetConnectValidationParam();
        if (connectValidationStatus == VALIDATION_HDC_DAEMON ||
            connectValidationStatus == VALIDATION_HDC_HOST_AND_DAEMON) {
            hSession->supportConnValidation = Base::IsSupportFeature(features, FEATURE_CONN_VALIDATION);
        }
    }
}

std::string HdcSessionBase::GetOs()
{
#ifdef __OHOS__
    return "oh";
#else
    return "";
#endif
}
}  // namespace Hdc
