/*
 * Copyright (C) 2025 Huawei Device Co., Ltd.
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

#include "uv_status.h"
#include <condition_variable>
#include <mutex>
#include <thread>
#include "define.h"
#include "log.h"

using namespace std;

namespace Hdc {
static int64_t TimeSub(const uint64_t end, const uint64_t start)
{
    return end - start;
}
static uint64_t TimeNow(void)
{
    return HdcHrtime() / NS_PER_MS;
}

static std::map<HdcLoop *, LoopStatus *> g_loopStatusMap;
static std::mutex g_mapLoopStatusMutex;
void DispAllLoopStatus(const string &info)
{
    std::unique_lock<std::mutex> lock(g_mapLoopStatusMutex);
    for (auto [loop, stat] : g_loopStatusMap) {
        stat->Display(info);
    }
}
void LoopStatus::ReportTimerProc(HdcTimer *req)
{
    LoopStatus *ls = reinterpret_cast<LoopStatus *>(req->data);
    CALLSTAT_GUARD(*ls, req->loop, "LoopStatus::ReportTimerProc");
}
void LoopStatus::StartReportTimer(void)
{
    HdcTimerInit(mLoop, &mReportTimer);
    mReportTimer.data = this;
    HdcTimerStart(&mReportTimer, ReportTimerProc, 0, 1 * MS_PER_SEC);
}
// 同步停掉并从 loop 摘除上报定时器：HdcClose 是异步路径（loop 下次轮转才摘除），
// 而 loop 关闭前若 handles 非空 HdcLoopClose 会返回 -EBUSY——UT 全量跑批时
// fixture 析构后 loop 不再轮转，定时器/async 句柄滞留导致每用例泄漏一对管道
// （R7 实证：fds 每用例 +2，1024 打满后 HdcLoopInit 的 pipe() 失败 → SEGV）
void LoopStatus::StopReportTimer(void)
{
    HdcTimerStop(&mReportTimer);
    HdcHandleUninit(reinterpret_cast<HdcHandle *>(&mReportTimer));
}
LoopStatus::LoopStatus(HdcLoop *loop, const string &loopName) : mLoop(loop), mLoopName(loopName)
{
    mBusyNow = false;
    mCallBackTime = 0;

    std::unique_lock<std::mutex> lock(g_mapLoopStatusMutex);
    if (g_loopStatusMap.count(mLoop)) {
        return;
    }
    g_loopStatusMap[mLoop] = this;
}
LoopStatus::~LoopStatus()
{
    std::unique_lock<std::mutex> lock(g_mapLoopStatusMutex);
    if (!g_loopStatusMap.count(mLoop)) {
        return;
    }
    g_loopStatusMap.erase(mLoop);
}
void LoopStatus::HandleStart(const HdcLoop *loop, const string &handle)
{
    std::lock_guard<std::mutex> lock(mMutex);
    if (loop == nullptr) {
        WRITE_LOG(LOG_FATAL, "the loop is null for [%s] cannt run [%s]", mHandleName.c_str(), handle.c_str());
        return;
    }
    if (loop != mLoop) {
        WRITE_LOG(LOG_FATAL, "not match loop [%s] for run [%s]", mLoopName.c_str(), handle.c_str());
        return;
    }
    if (mBusyNow) {
        WRITE_LOG(LOG_FATAL, "the loop is busy for [%s] cannt run [%s]", mHandleName.c_str(), handle.c_str());
        return;
    }
    mBusyNow = true;
    mHandleName = handle;
    mCallBackTime = HdcNow(loop);
}
void LoopStatus::HandleEnd(const HdcLoop *loop)
{
    std::lock_guard<std::mutex> lock(mMutex);
    if (loop != mLoop) {
        WRITE_LOG(LOG_FATAL, "not match loop [%s] for end [%s]", mLoopName.c_str(), mHandleName.c_str());
        return;
    }
    if (!mBusyNow) {
        WRITE_LOG(LOG_FATAL, "the loop [%s] is idle now", mLoopName.c_str());
        return;
    }
    mBusyNow = false;
}
bool LoopStatus::Busy(void) const
{
    std::lock_guard<std::mutex> lock(mMutex);
    return mBusyNow;
}
void LoopStatus::DisplayInternal(const string &info, bool all) const
{
    int64_t duration = TimeSub(TimeNow(), mCallBackTime);
    if (mBusyNow) {
        WRITE_LOG(LOG_FATAL, "%s loop[%s] is busy for [%s] start[%llu] duration[%llu]",
                  info.c_str(), mLoopName.c_str(), mHandleName.c_str(),
                  mCallBackTime, duration);
    } else if (all) {
        WRITE_LOG(LOG_INFO, "%s loop[%s] is idle", info.c_str(), mLoopName.c_str());
    }
}

void LoopStatus::Display(const string &info, bool all) const
{
    std::lock_guard<std::mutex> lock(mMutex);
    DisplayInternal(info, all);
}

void LoopStatus::HungCheck(int64_t timeout) const
{
    std::lock_guard<std::mutex> lock(mMutex);
    if (TimeSub(TimeNow(), mCallBackTime) > timeout) {
        DisplayInternal("hung :", false);
    }
}
static void LoopMonitorWorker(void)
{
    WRITE_LOG(LOG_FATAL, "LoopMonitorWorker every %d ms check hung %d us",
              LOOP_MONITOR_PERIOD, LOOP_HUNG_TIMEOUT);
    bool exit = false;
    while (!exit) {
        // every 1 second check one time
        HdcSleep(LOOP_MONITOR_PERIOD);
        std::unique_lock<std::mutex> lock(g_mapLoopStatusMutex);
        if (g_loopStatusMap.empty()) {
            WRITE_LOG(LOG_FATAL, "LoopMonitorWorker the loop status map is empty, stop monitor");
            exit = true;
        }
        for (auto [loop, stat] : g_loopStatusMap) {
            stat->HungCheck(LOOP_HUNG_TIMEOUT);
        }
    }
}
void StartLoopMonitor(void)
{
    static std::once_flag flag;
    std::call_once(flag, []() {
        std::thread t(LoopMonitorWorker);
        t.detach();
    });
}
} /* namespace Hdc  */
