/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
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

#include "SessionAdmin_fuzzer.h"

#include <algorithm>
#include <atomic>
#include <new>

#include "usb.h"
#include <uv.h>

namespace Hdc {
namespace {
constexpr size_t CTRL_SIZE = 16;
constexpr size_t OFFSET_FLAGS = 1;
constexpr size_t OFFSET_REQUESTED_ID = 2;
constexpr size_t OFFSET_INPUT_ID = 6;
constexpr size_t OFFSET_SESSION_INDEX = 10;
constexpr size_t OFFSET_EXISTING_INDEX = 11;
constexpr size_t SESSION_COUNT = 8;
constexpr uint32_t SHIFT_BYTE = 8;
constexpr uint32_t SHIFT_WORD = 16;
constexpr uint32_t SHIFT_DWORD = 24;
constexpr uint8_t FLAG_HAS_EXISTING = 0x01;
constexpr uint8_t FLAG_INPUT_DEAD = 0x02;
constexpr uint8_t FLAG_EXISTING_DEAD = 0x04;
constexpr uint8_t FLAG_SAME_SESSION = 0x08;
constexpr uint32_t SEND_TEST_SESSION_ID = 0x5A17;
constexpr uint32_t DELETE_RETRY_SESSION_ID = 0x6C31;
constexpr uint32_t START_SESSION_ID = 0x7D42;
constexpr uint32_t FREE_USB_SESSION_ID = 0x8E51;
constexpr uint32_t FREE_TCP_SESSION_ID = 0x8E52;
constexpr uint32_t VOTE_TARGET_SESSION_ID = 0x9F61;
constexpr uint32_t VOTE_PEER_SESSION_ID = 0x9F62;
constexpr uint32_t SEND_TEST_CHANNEL_ID = 1;
constexpr uint32_t KERNEL_ECHO_CHANNEL_ID = 2;
constexpr uint32_t DELETE_RETRY_COUNT = 1001;
constexpr uint32_t TASK_CHANNEL_ID = 0x41;
constexpr uint16_t USB_PACKET_SIZE = 7;
constexpr int SEND_BOUNDARY_RANGE = 64;
constexpr int LOOP_ITERATIONS = 8;
constexpr int ADMIN_LOOP_ITERATIONS = 64;

// OP_VOTE_RESET can abort and OP_PRINT reaches the logging path, so neither is
// included. All entries are still valid AdminSession operations.
const uint8_t OPERATIONS[] = {
    OP_ADD, OP_REMOVE, OP_QUERY, OP_QUERY_REF, OP_UPDATE,
};
constexpr size_t OPERATION_COUNT = sizeof(OPERATIONS) / sizeof(OPERATIONS[0]);

class FuzzSessionAdmin : public HdcSessionBase {
public:
    FuzzSessionAdmin() : HdcSessionBase(false, 1)
    {
    }

    void ResetSessionMap()
    {
        uv_rwlock_wrlock(&lockMapSession);
        mapSession.clear();
        uv_rwlock_wrunlock(&lockMapSession);
    }
};

class FuzzUSB : public HdcUSBBase {
public:
    FuzzUSB() : HdcUSBBase(false, nullptr)
    {
    }

    bool ReadyForWorkThread(HSession /* hSession */) override
    {
        return true;
    }

protected:
    int SendUSBRaw(HSession /* hSession */, uint8_t * /* data */, const int length) override
    {
        return length;
    }
};

struct FuzzEnv {
    FuzzSessionAdmin admin;
    HdcSession *sessions = nullptr;
    uv_loop_t loop {};
};

struct FuzzInput {
    uint8_t flags;
    uint32_t requestedId;
    uint32_t inputId;
    uint32_t sessionIndex;
    uint32_t existingIndex;
};

FuzzEnv *g_env = nullptr;
std::atomic<bool> g_lowLevelTestsRan = false;

uint32_t ReadU32(const uint8_t *p)
{
    constexpr int zero = 0;
    constexpr int one = 1;
    constexpr int two = 2;
    constexpr int three = 3;
    return static_cast<uint32_t>(p[zero]) | (static_cast<uint32_t>(p[one]) << SHIFT_BYTE) |
           (static_cast<uint32_t>(p[two]) << SHIFT_WORD) | (static_cast<uint32_t>(p[three]) << SHIFT_DWORD);
}

bool InitEnv()
{
    if (g_env != nullptr) {
        return true;
    }
    Base::SetLogLevel(LOG_OFF);
    FuzzEnv *env = new (std::nothrow) FuzzEnv();
    if (env == nullptr) {
        return false;
    }
    env->sessions = new (std::nothrow) HdcSession[SESSION_COUNT]();
    if (env->sessions == nullptr) {
        delete env;
        return false;
    }
    if (uv_loop_init(&env->loop) != 0) {
        delete[] env->sessions;
        delete env;
        return false;
    }
    if (uv_async_init(&env->admin.loopMain, &env->admin.asyncMainLoop, HdcSessionBase::MainAsyncCallback) != 0) {
        (void)uv_loop_close(&env->loop);
        delete[] env->sessions;
        delete env;
        return false;
    }
    env->admin.asyncMainLoop.data = &env->admin;
    // Deliberately leaked, the environment has to survive across iterations.
    g_env = env;
    return true;
}

void RunLoop()
{
    for (int i = 0; i < LOOP_ITERATIONS; ++i) {
        (void)uv_run(&g_env->loop, UV_RUN_NOWAIT);
    }
}

void RunAdminLoop()
{
    for (int i = 0; i < ADMIN_LOOP_ITERATIONS; ++i) {
        (void)uv_run(&g_env->admin.loopMain, UV_RUN_NOWAIT);
    }
}

void DecodeInput(const uint8_t *data, size_t size, FuzzInput &in)
{
    static const uint8_t emptyInput[1] = { 0 };
    if (data == nullptr) {
        data = emptyInput;
        size = 0;
    }
    uint8_t ctrl[CTRL_SIZE] = {};
    size_t ctrlLen = std::min(size, CTRL_SIZE);
    if (ctrlLen > 0) {
        (void)memcpy_s(ctrl, sizeof(ctrl), data, ctrlLen);
    }
    in.flags = ctrl[OFFSET_FLAGS];
    in.requestedId = ReadU32(ctrl + OFFSET_REQUESTED_ID);
    in.inputId = ReadU32(ctrl + OFFSET_INPUT_ID);
    in.sessionIndex = ctrl[OFFSET_SESSION_INDEX] % SESSION_COUNT;
    in.existingIndex = ctrl[OFFSET_EXISTING_INDEX] % SESSION_COUNT;
    if ((in.flags & FLAG_SAME_SESSION) != 0) {
        in.existingIndex = in.sessionIndex;
    }
}

void ResetSessions()
{
    g_env->admin.ResetSessionMap();
    for (size_t i = 0; i < SESSION_COUNT; ++i) {
        HdcSession &session = g_env->sessions[i];
        session.sessionId = 0;
        session.isDead = false;
        session.ref = 0;
        session.voteReset = false;
        session.classModule = nullptr;
        session.hUSB = nullptr;
    }
}

void TestSendByProtocolFailureCases(HSession session)
{
    session->connType = CONN_USB;
    session->isDead = true;
    (void)g_env->admin.SendByProtocol(session, new (std::nothrow) uint8_t[1], 1);

    session->isDead = false;
    session->classModule = nullptr;
    (void)g_env->admin.SendByProtocol(session, new (std::nothrow) uint8_t[1], 1);

    FuzzUSB usb;
    HdcUSB usbHandle = {};
    usbHandle.wMaxPacketSizeSend = USB_PACKET_SIZE;
    session->classModule = &usb;
    session->hUSB = &usbHandle;
    session->connType = static_cast<ConnType>(CONN_UNKNOWN);
    (void)g_env->admin.SendByProtocol(session, new (std::nothrow) uint8_t[1], 1);
}

void TestSendByProtocolUsbCases(HSession session)
{
    FuzzUSB usb;
    HdcUSB usbHandle = {};
    session->connType = CONN_USB;
    session->classModule = &usb;
    session->hUSB = &usbHandle;

    usbHandle.wMaxPacketSizeSend = 0;
    (void)g_env->admin.SendByProtocol(session, new (std::nothrow) uint8_t[1], 1);

    usbHandle.wMaxPacketSizeSend = USB_PACKET_SIZE;
    (void)g_env->admin.SendByProtocol(session, new (std::nothrow) uint8_t[1], 0);
    (void)g_env->admin.SendByProtocol(session, new (std::nothrow) uint8_t[USB_PACKET_SIZE], USB_PACKET_SIZE);

    session->classModule = nullptr;
    session->hUSB = nullptr;
}

void TestSendCases()
{
    const uint8_t payload[SEND_BOUNDARY_RANGE] = {};
    (void)g_env->admin.Send(SEND_TEST_SESSION_ID, SEND_TEST_CHANNEL_ID, 0, payload, -1);
    (void)g_env->admin.Send(SEND_TEST_SESSION_ID, SEND_TEST_CHANNEL_ID, 0, nullptr, 0);

    HSession session = &g_env->sessions[0];
    session->sessionId = SEND_TEST_SESSION_ID;
    session->serverOrDaemon = false;
    FuzzUSB usb;
    HdcUSB usbHandle = {};
    usbHandle.wMaxPacketSizeSend = USB_PACKET_SIZE;
    session->connType = CONN_USB;
    session->classModule = &usb;
    session->hUSB = &usbHandle;
    (void)g_env->admin.AdminSession(OP_ADD, session->sessionId, session);

    for (int size = 0; size <= SEND_BOUNDARY_RANGE; ++size) {
        (void)g_env->admin.Send(SEND_TEST_SESSION_ID, SEND_TEST_CHANNEL_ID, 0, payload, size);
    }
    (void)g_env->admin.Send(SEND_TEST_SESSION_ID, KERNEL_ECHO_CHANNEL_ID, CMD_KERNEL_ECHO, payload, 1);

    (void)g_env->admin.AdminSession(OP_REMOVE, session->sessionId, nullptr);
    session->classModule = nullptr;
    session->hUSB = nullptr;
}

void RegisterSession(HSession session, uint32_t sessionId)
{
    session->sessionId = sessionId;
    session->isDead = false;
    session->ref = 0;
    session->taskCount = 0;
    (void)g_env->admin.AdminSession(OP_ADD, sessionId, session);
}

void TestTaskClassDeleteRetryNull()
{
    uv_timer_t *timer = new (std::nothrow) uv_timer_t();
    if (timer == nullptr) {
        return;
    }
    if (uv_timer_init(&g_env->loop, timer) != 0) {
        delete timer;
        return;
    }
    timer->data = nullptr;
    FuzzSessionAdmin::TaskClassDeleteRetry(timer);
    RunLoop();
}

void TestTaskClassDeleteRetryTask(bool cleared, uint32_t retryCount, uint8_t taskType)
{
    HSession session = &g_env->sessions[0];
    ResetSessions();
    RegisterSession(session, DELETE_RETRY_SESSION_ID);
    session->taskCount = 1;

    TaskInformation *task = new (std::nothrow) TaskInformation();
    uv_timer_t *timer = new (std::nothrow) uv_timer_t();
    if (task == nullptr || timer == nullptr) {
        delete task;
        delete timer;
        (void)g_env->admin.AdminSession(OP_REMOVE, DELETE_RETRY_SESSION_ID, nullptr);
        return;
    }
    task->ownerSessionClass = &g_env->admin;
    task->sessionId = DELETE_RETRY_SESSION_ID;
    task->channelId = TASK_CHANNEL_ID;
    task->runLoop = &g_env->loop;
    task->taskType = taskType;
    task->isCleared = cleared;
    task->closeRetryCount = retryCount;
    task->taskFree = false;
    task->taskStop = false;

    if (uv_timer_init(&g_env->loop, timer) != 0) {
        delete task;
        delete timer;
        (void)g_env->admin.AdminSession(OP_REMOVE, DELETE_RETRY_SESSION_ID, nullptr);
        return;
    }
    timer->data = task;
    FuzzSessionAdmin::TaskClassDeleteRetry(timer);
    RunLoop();
    (void)g_env->admin.AdminSession(OP_REMOVE, DELETE_RETRY_SESSION_ID, nullptr);
}

void TestTaskClassDeleteRetry()
{
    TestTaskClassDeleteRetryNull();
    TestTaskClassDeleteRetryTask(false, 0, TASK_FILE);
    TestTaskClassDeleteRetryTask(true, DELETE_RETRY_COUNT, TASK_FORWARD);
    ResetSessions();
}

void TestWorkThreadStartSession(bool serverOrDaemon)
{
    HSession session = &g_env->sessions[0];
    FuzzUSB usb;
    HdcUSB usbHandle = {};
    ResetSessions();
    RegisterSession(session, START_SESSION_ID);
    session->serverOrDaemon = serverOrDaemon;
    session->connType = CONN_USB;
    session->classInstance = &g_env->admin;
    session->classModule = &usb;
    session->hUSB = &usbHandle;
    usbHandle.wMaxPacketSizeSend = USB_PACKET_SIZE;

    HdcSessionBase::CtrlStruct ctrl = {};
    ctrl.command = SP_START_SESSION;
    (void)g_env->admin.DispatchMainThreadCommand(session, &ctrl);
    RunLoop();
    (void)g_env->admin.AdminSession(OP_REMOVE, START_SESSION_ID, nullptr);
    session->classModule = nullptr;
    session->hUSB = nullptr;
}

void TestWorkThreadStartSession()
{
    TestWorkThreadStartSession(true);
    TestWorkThreadStartSession(false);
    ResetSessions();
}

void TestAsyncMessages()
{
    const uint8_t payload[] = { 0x01, 0x02, 0x03 };
    g_env->admin.PushAsyncMessage(0, ASYNC_FREE_SESSION, nullptr, 0);
    g_env->admin.PushAsyncMessage(0, static_cast<uint8_t>(OP_QUERY), payload, static_cast<int>(sizeof(payload)));
    g_env->admin.PushAsyncMessage(0, ASYNC_STOP_MAINLOOP, nullptr, 0);
    RunAdminLoop();
}

bool InitSessionLoop(HdcSession &session)
{
    if (uv_loop_init(&session.childLoop) != 0) {
        return false;
    }
    session.classInstance = &g_env->admin;
    session.sessionId = START_SESSION_ID;
    return true;
}

void ClosePoll(uv_loop_t &loop, uv_poll_t &poll)
{
    if (poll.loop != nullptr && !uv_is_closing(reinterpret_cast<uv_handle_t *>(&poll))) {
        uv_close(reinterpret_cast<uv_handle_t *>(&poll), nullptr);
    }
    for (int i = 0; i < LOOP_ITERATIONS; ++i) {
        (void)uv_run(&loop, UV_RUN_NOWAIT);
    }
}

void TestReadCtrlFromSessionData()
{
    HdcSession session;
    if (!InitSessionLoop(session) || Base::CreateSocketPair(session.ctrlFd) != 0) {
        return;
    }
    uv_poll_t poll = {};
    if (uv_poll_init_socket(&session.childLoop, &poll, session.ctrlFd[STREAM_MAIN]) == 0) {
        poll.data = &session;
        uint8_t command = SP_ARK_NEWFD;
        (void)Base::SendToPollFd(session.ctrlFd[STREAM_WORK], &command, static_cast<int>(sizeof(command)));
        HdcSessionBase::ReadCtrlFromSession(&poll, 0, UV_READABLE);

        Base::CloseFd(session.ctrlFd[STREAM_WORK]);
        session.ctrlFd[STREAM_WORK] = -1;
        HdcSessionBase::ReadCtrlFromSession(&poll, 0, UV_READABLE);
        ClosePoll(session.childLoop, poll);
    }
    Base::CloseSocketPair(session.ctrlFd);
    (void)uv_loop_close(&session.childLoop);
}

void TestReadCtrlFromSessionError()
{
    HdcSession session;
    if (!InitSessionLoop(session) || Base::CreateSocketPair(session.ctrlFd) != 0) {
        return;
    }
    uv_poll_t poll = {};
    if (uv_poll_init_socket(&session.childLoop, &poll, session.ctrlFd[STREAM_MAIN]) == 0) {
        poll.data = &session;
        Base::CloseFd(session.ctrlFd[STREAM_MAIN]);
        session.ctrlFd[STREAM_MAIN] = -1;
        HdcSessionBase::ReadCtrlFromSession(&poll, 0, UV_READABLE);
        ClosePoll(session.childLoop, poll);
    }
    Base::CloseSocketPair(session.ctrlFd);
    (void)uv_loop_close(&session.childLoop);
}

void TestReadCtrlFromMainData()
{
    HdcSession session;
    if (!InitSessionLoop(session) || Base::CreateSocketPair(session.ctrlFd) != 0) {
        return;
    }
    uv_poll_t poll = {};
    if (uv_poll_init_socket(&session.childLoop, &poll, session.ctrlFd[STREAM_WORK]) == 0) {
        poll.data = &session;
        HdcSessionBase::CtrlStruct ctrl = {};
        ctrl.command = SP_DEATCH_CHANNEL;
        ctrl.channelId = 1;
        (void)Base::SendToPollFd(
            session.ctrlFd[STREAM_MAIN], reinterpret_cast<uint8_t *>(&ctrl), static_cast<int>(sizeof(ctrl)));
        ctrl.command = static_cast<InnerCtrlCommand>(UINT8_MAX);
        (void)Base::SendToPollFd(
            session.ctrlFd[STREAM_MAIN], reinterpret_cast<uint8_t *>(&ctrl), static_cast<int>(sizeof(ctrl)));
        HdcSessionBase::ReadCtrlFromMain(&poll, 0, UV_READABLE);

        uint8_t malformed[sizeof(HdcSessionBase::CtrlStruct) + 1] = {};
        (void)Base::SendToPollFd(session.ctrlFd[STREAM_MAIN], malformed, static_cast<int>(sizeof(malformed)));
        HdcSessionBase::ReadCtrlFromMain(&poll, 0, UV_READABLE);
        ClosePoll(session.childLoop, poll);
    }
    Base::CloseSocketPair(session.ctrlFd);
    (void)uv_loop_close(&session.childLoop);
}

void TestReadCtrlFromMainError()
{
    HdcSession session;
    if (!InitSessionLoop(session) || Base::CreateSocketPair(session.ctrlFd) != 0) {
        return;
    }
    uv_poll_t poll = {};
    if (uv_poll_init_socket(&session.childLoop, &poll, session.ctrlFd[STREAM_WORK]) == 0) {
        poll.data = &session;
        Base::CloseFd(session.ctrlFd[STREAM_WORK]);
        session.ctrlFd[STREAM_WORK] = -1;
        HdcSessionBase::ReadCtrlFromMain(&poll, 0, UV_READABLE);
        ClosePoll(session.childLoop, poll);
    }
    Base::CloseSocketPair(session.ctrlFd);
    (void)uv_loop_close(&session.childLoop);
}

void TestReadCtrlPaths()
{
    TestReadCtrlFromSessionData();
    TestReadCtrlFromSessionError();
    TestReadCtrlFromMainData();
    TestReadCtrlFromMainError();
}

void TestFreeSession(ConnType connType, uint32_t sessionId)
{
    HSession session = g_env->admin.MallocSession(false, connType, nullptr, sessionId);
    if (session == nullptr) {
        return;
    }
    g_env->admin.FreeSession(sessionId);
    RunAdminLoop();
    (void)g_env->admin.AdminSession(OP_QUERY, sessionId, nullptr);
}

void TestVoteReset()
{
    ResetSessions();
    HSession target = &g_env->sessions[0];
    HSession peer = &g_env->sessions[1];
    RegisterSession(target, VOTE_TARGET_SESSION_ID);
    RegisterSession(peer, VOTE_PEER_SESSION_ID);
    g_env->admin.serverOrDaemon = true;
    (void)g_env->admin.AdminSession(OP_VOTE_RESET, VOTE_TARGET_SESSION_ID, nullptr);
    g_env->admin.serverOrDaemon = false;
    ResetSessions();
}

void TestLowLevelSessionPaths()
{
    bool expected = false;
    if (!g_lowLevelTestsRan.compare_exchange_strong(expected, true)) {
        return;
    }
    TestAsyncMessages();
    TestReadCtrlPaths();
    TestFreeSession(CONN_USB, FREE_USB_SESSION_ID);
    TestFreeSession(CONN_TCP, FREE_TCP_SESSION_ID);
    TestVoteReset();
}

bool FuzzSessionAdminMap(const uint8_t *data, size_t size)
{
    if (!InitEnv()) {
        WRITE_LOG(LOG_FATAL, "FuzzSessionAdminMap init env failed");
        return false;
    }
    FuzzInput in = {};
    DecodeInput(data, size, in);
    ResetSessions();

    for (size_t i = 0; i < OPERATION_COUNT; ++i) {
        HdcSession *inputSession = &g_env->sessions[in.sessionIndex];
        HdcSession *existingSession = &g_env->sessions[in.existingIndex];
        inputSession->sessionId = in.inputId;
        inputSession->isDead = (in.flags & FLAG_INPUT_DEAD) != 0;

        if ((in.flags & FLAG_HAS_EXISTING) != 0) {
            existingSession->sessionId = in.requestedId;
            existingSession->isDead = (in.flags & FLAG_EXISTING_DEAD) != 0;
            (void)g_env->admin.AdminSession(OP_ADD, in.requestedId, existingSession);
        }

        HSession result = g_env->admin.AdminSession(OPERATIONS[i], in.requestedId, inputSession);
        if (OPERATIONS[i] == OP_QUERY_REF && result != nullptr) {
            result->ref.fetch_sub(1);
        }
        ResetSessions();
    }
    HSession session = &g_env->sessions[0];
    session->sessionId = SEND_TEST_SESSION_ID;
    TestSendByProtocolFailureCases(session);
    TestSendByProtocolUsbCases(session);
    TestSendCases();
    TestTaskClassDeleteRetry();
    TestWorkThreadStartSession();
    TestLowLevelSessionPaths();
    ResetSessions();
    return true;
}
} // namespace

bool FuzzHdcSessionAdmin(const uint8_t *data, size_t size)
{
    return FuzzSessionAdminMap(data, size);
}
} // namespace Hdc

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    Hdc::FuzzHdcSessionAdmin(data, size);
    return 0;
}
