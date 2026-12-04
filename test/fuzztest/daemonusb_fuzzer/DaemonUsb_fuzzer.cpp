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

#include "DaemonUsb_fuzzer.h"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <new>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

#include <uv.h>

#include "daemon_usb.h"

namespace Hdc {
namespace {
constexpr size_t OFFSET_MODE = 0;
constexpr size_t OFFSET_ACTION = 1;
constexpr size_t OFFSET_FLAGS = 2;
constexpr size_t OFFSET_READ_RESULT = 3;
constexpr size_t OFFSET_SESSION_ID = 4;
constexpr size_t OFFSET_PAYLOAD_SIZE = 8;
constexpr size_t HEADER_SIZE = 12;
constexpr size_t USB_HEADER_OPTION_INDEX = 2;
constexpr size_t USB_HEADER_SESSION_0_INDEX = 3;
constexpr size_t USB_HEADER_SESSION_1_INDEX = 4;
constexpr size_t USB_HEADER_SESSION_2_INDEX = 5;
constexpr size_t USB_HEADER_SESSION_3_INDEX = 6;
constexpr size_t USB_HEADER_SIZE_0_INDEX = 7;
constexpr size_t USB_HEADER_SIZE_1_INDEX = 8;
constexpr size_t USB_HEADER_SIZE_2_INDEX = 9;
constexpr size_t USB_HEADER_SIZE_3_INDEX = 10;
constexpr size_t MAX_PAYLOAD_SIZE = 64 * 1024;
constexpr size_t BYTE_OFFSET_1 = 1;
constexpr size_t BYTE_OFFSET_2 = 2;
constexpr size_t BYTE_OFFSET_3 = 3;
constexpr uint8_t FLAG_ALIVE = 0x01;
constexpr uint8_t FLAG_CLOSE_BULK_IN = 0x02;
constexpr uint8_t FLAG_CLOSE_BULK_OUT = 0x04;
constexpr uint8_t FLAG_QUEUED_READ = 0x08;
constexpr uint8_t ACTION_RESET = 0x01;
constexpr uint8_t ACTION_HEADER = 0x02;
constexpr uint8_t ACTION_ANTIQUE = 0x04;
constexpr uint8_t ACTION_WRITABLE = 0x01;
constexpr int16_t ANTIQUE_PACKET_SIZE = 24;
constexpr uint8_t RUN_MODE_AVAILABLE_PACKET = 0;
constexpr uint8_t RUN_MODE_SEND_IO = 1;
constexpr uint8_t RUN_MODE_PROTOCOL = 2;
constexpr uint8_t RUN_MODE_ON_USB_READ = 3;
constexpr uint8_t RUN_MODE_DISPATCH = 4;
constexpr uint8_t RUN_MODE_WATCH_TIMER = 5;
constexpr uint8_t RUN_MODE_COUNT = 6;
constexpr uint32_t SHIFT_BYTE = 8;
constexpr uint32_t SHIFT_WORD = 16;
constexpr uint32_t SHIFT_DWORD = 24;
constexpr int ONE_BYTE = 1;
constexpr int EINTR_RESULT = -EINTR;
constexpr int IO_ERROR_RESULT = -5;

class UsbStubDaemon : public HdcDaemon {
public:
    UsbStubDaemon() : HdcDaemon(false)
    {
    }
    ~UsbStubDaemon() override = default;

    HSession AdminSession(const uint8_t op, const uint32_t sessionId, HSession hInput) override
    {
        if (op == OP_QUERY_REF) {
            return nullptr;
        }
        if (op == OP_QUERY && session != nullptr) {
            return session;
        }
        return HdcDaemon::AdminSession(op, sessionId, hInput);
    }

    void FreeSession(const uint32_t sessionId) override
    {
        lastFreedSessionId = sessionId;
        ++freeCalls;
    }

    HSession session = nullptr;
    uint32_t lastFreedSessionId = 0;
    uint32_t freeCalls = 0;
};

struct UsbEnv {
    UsbStubDaemon *daemon;
    HdcDaemonUSB *usb;
};

UsbEnv *g_env = nullptr;

uint32_t ReadU32(const uint8_t *data, size_t offset)
{
    return static_cast<uint32_t>(data[offset]) | (static_cast<uint32_t>(data[offset + 1]) << SHIFT_BYTE) |
           (static_cast<uint32_t>(data[offset + BYTE_OFFSET_2]) << SHIFT_WORD) |
           (static_cast<uint32_t>(data[offset + BYTE_OFFSET_3]) << SHIFT_DWORD);
}

void ClosePipePair(int fds[2])
{
    if (fds[0] >= 0) {
        close(fds[0]);
        fds[0] = -1;
    }
    if (fds[1] >= 0) {
        close(fds[1]);
        fds[1] = -1;
    }
}

bool MakeSocketPair(int fds[2])
{
    fds[0] = -1;
    fds[1] = -1;
    return socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0;
}

void ResetUsbState()
{
    UsbEnv *env = g_env;
    env->usb->isAlive = false;
    env->usb->modRunning = true;
    env->usb->ctxRecv.atPollQueue = false;
    env->usb->usbHandle.bulkIn = -1;
    env->usb->usbHandle.bulkOut = -1;
    env->usb->usbHandle.isBulkInClosing = false;
    env->usb->usbHandle.isBulkOutClosing = false;
    env->usb->usbHandle.wMaxPacketSizeSend = MAX_PACKET_SIZE_HISPEED;
    env->usb->controlEp = 0;
    env->usb->currentSessionId = 0;
    env->daemon->session = nullptr;
    env->daemon->freeCalls = 0;
}

bool InitEnv()
{
    if (g_env != nullptr) {
        return true;
    }
    Base::SetLogLevel(LOG_OFF);
    UsbStubDaemon *daemon = new (std::nothrow) UsbStubDaemon();
    if (daemon == nullptr) {
        return false;
    }
    HdcDaemonUSB *usb = new (std::nothrow) HdcDaemonUSB(false, daemon);
    if (usb == nullptr) {
        delete daemon;
        return false;
    }
    usb->ctxRecv.bufSizeMax = MAX_PAYLOAD_SIZE;
    usb->ctxRecv.buf = new (std::nothrow) uint8_t[usb->ctxRecv.bufSizeMax]();
    if (usb->ctxRecv.buf == nullptr) {
        delete usb;
        delete daemon;
        return false;
    }
    UsbEnv *env = new (std::nothrow) UsbEnv { daemon, usb };
    if (env == nullptr) {
        delete usb;
        delete daemon;
        return false;
    }
    // Deliberately leaked so the libuv loop and callback state survive all
    // inputs.
    g_env = env;
    return true;
}

void BuildUsbHeader(uint8_t *header, uint32_t sessionId, uint8_t option, uint32_t dataSize)
{
    (void)memset_s(header, HEADER_SIZE, 0, HEADER_SIZE);
    header[0] = 'U';
    header[1] = 'B';
    header[USB_HEADER_OPTION_INDEX] = option;
    header[USB_HEADER_SESSION_0_INDEX] = static_cast<uint8_t>(sessionId >> SHIFT_DWORD);
    header[USB_HEADER_SESSION_1_INDEX] = static_cast<uint8_t>(sessionId >> SHIFT_WORD);
    header[USB_HEADER_SESSION_2_INDEX] = static_cast<uint8_t>(sessionId >> SHIFT_BYTE);
    header[USB_HEADER_SESSION_3_INDEX] = static_cast<uint8_t>(sessionId);
    header[USB_HEADER_SIZE_0_INDEX] = static_cast<uint8_t>(dataSize >> SHIFT_DWORD);
    header[USB_HEADER_SIZE_1_INDEX] = static_cast<uint8_t>(dataSize >> SHIFT_WORD);
    header[USB_HEADER_SIZE_2_INDEX] = static_cast<uint8_t>(dataSize >> SHIFT_BYTE);
    header[USB_HEADER_SIZE_3_INDEX] = static_cast<uint8_t>(dataSize);
}

void RunAvailablePacket(const uint8_t *data, size_t size)
{
    uint8_t packet[HEADER_SIZE] = {};
    if (size == HEADER_SIZE) {
        (void)memcpy_s(packet, sizeof(packet), data, HEADER_SIZE);
    } else {
        uint8_t option = size > OFFSET_ACTION ? data[OFFSET_ACTION] : 0;
        uint32_t sessionId = size >= HEADER_SIZE ? ReadU32(data, OFFSET_SESSION_ID) : 0x12345678;
        BuildUsbHeader(packet, sessionId, option, option & USB_OPTION_HEADER ? ONE_BYTE : 0);
    }
    uint32_t sessionIdOut = 0;
    g_env->usb->currentSessionId = 0x12345678;
    HdcSession session;
    session.sessionId = g_env->usb->currentSessionId;
    session.isSoftReset = false;
    g_env->daemon->session = &session;
    (void)g_env->usb->AvailablePacket(packet, sizeof(packet), &sessionIdOut);
}

void RunSendIo(const uint8_t *data, size_t size)
{
    UsbEnv *env = g_env;
    HdcSession session;
    HdcUSB usbHandle = {};
    int fds[2] = { -1, -1 };
    const int length = static_cast<int>(std::min(size, MAX_PAYLOAD_SIZE));
    const uint8_t *payload = size == 0 ? reinterpret_cast<const uint8_t *>("x") : data;
    env->usb->isAlive = true;
    env->usb->modRunning = true;
    session.isDead = false;
    if ((size > OFFSET_ACTION) && (data[OFFSET_ACTION] & ACTION_RESET) != 0) {
        usbHandle.bulkIn = open("/dev/full", O_WRONLY);
    } else if (MakeSocketPair(fds)) {
        usbHandle.bulkIn = fds[0];
    }
    (void)env->usb->SendUSBIOSync(&session, &usbHandle, payload, length);
    if (usbHandle.bulkIn >= 0) {
        close(usbHandle.bulkIn);
    }
    if (fds[1] >= 0) {
        close(fds[1]);
    }
}

void RunProtocol(const uint8_t *data, size_t size, bool writable)
{
    UsbEnv *env = g_env;
    uv_pipe_t pipe;
    int fds[2] = { -1, -1 };
    (void)uv_pipe_init(&env->daemon->loopMain, &pipe, 0);
    if (writable && MakeSocketPair(fds)) {
        (void)uv_pipe_open(&pipe, fds[0]);
        fds[0] = -1;
    }
    const int length = std::max(ONE_BYTE, static_cast<int>(std::min(size, MAX_PAYLOAD_SIZE)));
    std::vector<uint8_t> payload(length, 0);
    if (size > 0) {
        (void)memcpy_s(payload.data(), payload.size(), data, std::min(size, payload.size()));
    }
    (void)env->usb->UsbToHdcProtocol(reinterpret_cast<uv_stream_t *>(&pipe), payload.data(), length);
    (void)uv_run(&env->daemon->loopMain, UV_RUN_NOWAIT);
    uv_close(reinterpret_cast<uv_handle_t *>(&pipe), nullptr);
    (void)uv_run(&env->daemon->loopMain, UV_RUN_NOWAIT);
    if (fds[1] >= 0) {
        close(fds[1]);
    }
}

int16_t DecodeReadResult(const uint8_t *data, size_t size)
{
    if (size <= OFFSET_READ_RESULT) {
        return 0;
    }
    int8_t value = static_cast<int8_t>(data[OFFSET_READ_RESULT]);
    if (value == -1) {
        return EINTR_RESULT;
    }
    if (value < 0) {
        return IO_ERROR_RESULT;
    }
    return value;
}

void RunOnUsbRead(const uint8_t *data, size_t size)
{
    UsbEnv *env = g_env;
    uint8_t header[HEADER_SIZE] = {};
    int16_t readResult = DecodeReadResult(data, size);
    uint32_t sessionId = size >= OFFSET_SESSION_ID + 4 ? ReadU32(data, OFFSET_SESSION_ID) : 0x10203040;
    uint8_t action = size > OFFSET_ACTION ? data[OFFSET_ACTION] : 0;
    if ((action & ACTION_ANTIQUE) != 0) {
        readResult = ANTIQUE_PACKET_SIZE;
        (void)memset_s(env->usb->ctxRecv.buf, env->usb->ctxRecv.bufSizeMax, 0, ANTIQUE_PACKET_SIZE);
        env->usb->ctxRecv.buf[0] = 0x43;
        env->usb->ctxRecv.buf[BYTE_OFFSET_1] = 0x4e;
        env->usb->ctxRecv.buf[BYTE_OFFSET_2] = 0x58;
        env->usb->ctxRecv.buf[BYTE_OFFSET_3] = 0x4e;
    } else if ((action & ACTION_HEADER) != 0) {
        readResult = HEADER_SIZE;
        BuildUsbHeader(header, sessionId, (action & ACTION_RESET) != 0 ? USB_OPTION_RESET : USB_OPTION_HEADER, 0);
        (void)memcpy_s(env->usb->ctxRecv.buf, env->usb->ctxRecv.bufSizeMax, header, HEADER_SIZE);
    } else if (readResult > 0 && size > OFFSET_PAYLOAD_SIZE) {
        size_t payloadSize =
            std::min(static_cast<size_t>(readResult),
                     std::min(size - OFFSET_PAYLOAD_SIZE, static_cast<size_t>(env->usb->ctxRecv.bufSizeMax)));
        readResult = static_cast<int16_t>(payloadSize);
        (void)memcpy_s(env->usb->ctxRecv.buf, env->usb->ctxRecv.bufSizeMax, data + OFFSET_PAYLOAD_SIZE, payloadSize);
    }

    HdcSession session;
    session.sessionId = sessionId;
    session.isDead = false;
    session.childCleared = false;
    session.classInstance = env->daemon;
    session.classModule = env->usb;
    session.hUSB = &env->usb->usbHandle;
    env->daemon->session = &session;
    env->usb->currentSessionId = sessionId;
    env->usb->isAlive = true;
    env->usb->modRunning = true;
    env->usb->usbHandle.bulkOut = -1;
    env->usb->ctxRecv.data = &env->usb->usbHandle;
    env->usb->ctxRecv.thisClass = env->usb;
    env->usb->ctxRecv.req.data = &env->usb->ctxRecv;
    env->usb->ctxRecv.req.loop = &env->daemon->loopMain;
    env->usb->ctxRecv.req.result = readResult;
    env->usb->OnUSBRead(&env->usb->ctxRecv.req);
}

void RunDispatch(const uint8_t *data, size_t size)
{
    UsbEnv *env = g_env;
    HdcSession session;
    int fds[2] = { -1, -1 };
    uint32_t sessionId = size >= OFFSET_SESSION_ID + 4 ? ReadU32(data, OFFSET_SESSION_ID) : 0x55667788;
    session.sessionId = sessionId;
    session.isDead = size > OFFSET_FLAGS && (data[OFFSET_FLAGS] & FLAG_ALIVE) == 0;
    session.childCleared = false;
    session.classInstance = env->daemon;
    session.classModule = env->usb;
    session.hUSB = &env->usb->usbHandle;
    bool tcpInitialized = uv_tcp_init(&env->daemon->loopMain, &session.dataPipe[STREAM_MAIN]) == 0;
    if (tcpInitialized && MakeSocketPair(fds)) {
        session.dataFd[STREAM_MAIN] = fds[0];
        if (uv_tcp_open(&session.dataPipe[STREAM_MAIN], fds[0]) == 0) {
            fds[0] = -1;
        }
    }
    session.dataPipe[STREAM_MAIN].data = &session;
    env->daemon->session = &session;
    env->usb->currentSessionId =
        size > OFFSET_FLAGS && (data[OFFSET_FLAGS] & FLAG_QUEUED_READ) != 0 ? sessionId + 1 : sessionId;
    env->usb->usbHandle.payloadSize = 1;
    uint8_t payload[4] = { 0x55, 0x42, 0x01, 0x00 };
    (void)env->usb->DispatchToWorkThread(sessionId, payload, sizeof(payload));
    if (tcpInitialized) {
        uv_close(reinterpret_cast<uv_handle_t *>(&session.dataPipe[STREAM_MAIN]), nullptr);
        (void)uv_run(&env->daemon->loopMain, UV_RUN_NOWAIT);
    }
    ClosePipePair(fds);
}

void RunCloseBulkEp(const uint8_t *data, size_t size)
{
    UsbEnv *env = g_env;
    int fds[2] = { -1, -1 };
    bool bulkIn = size <= OFFSET_ACTION || (data[OFFSET_ACTION] & 1) != 0;
    if (MakeSocketPair(fds)) {
        (void)env->usb->CloseBulkEp(bulkIn, fds[0], &env->daemon->loopMain);
        fds[0] = -1;
    }
    (void)uv_run(&env->daemon->loopMain, UV_RUN_NOWAIT);
    ClosePipePair(fds);
}

void RunWatchTimer(const uint8_t *data, size_t size)
{
    UsbEnv *env = g_env;
    int inFds[2] = { -1, -1 };
    int outFds[2] = { -1, -1 };
    uint8_t flags = size > OFFSET_FLAGS ? data[OFFSET_FLAGS] : 0;
    uv_timer_t timer;
    (void)uv_timer_init(&env->daemon->loopMain, &timer);
    timer.data = env->usb;
    env->usb->isAlive = (flags & FLAG_ALIVE) != 0;
    env->usb->ctxRecv.atPollQueue = (flags & FLAG_QUEUED_READ) != 0;
    env->usb->usbHandle.isBulkInClosing = (flags & FLAG_CLOSE_BULK_IN) != 0;
    env->usb->usbHandle.isBulkOutClosing = (flags & FLAG_CLOSE_BULK_OUT) != 0;
    env->usb->basePath = "/nonexistent-hdc-usb-fuzz";
    if (!env->usb->isAlive && !env->usb->ctxRecv.atPollQueue) {
        if (MakeSocketPair(inFds)) {
            env->usb->usbHandle.bulkIn = inFds[0];
            inFds[0] = -1;
        }
        if (MakeSocketPair(outFds)) {
            env->usb->usbHandle.bulkOut = outFds[0];
            outFds[0] = -1;
        }
    }
    env->usb->WatchEPTimer(&timer);
    (void)uv_run(&env->daemon->loopMain, UV_RUN_NOWAIT);
    uv_close(reinterpret_cast<uv_handle_t *>(&timer), nullptr);
    (void)uv_run(&env->daemon->loopMain, UV_RUN_NOWAIT);
    ClosePipePair(inFds);
    ClosePipePair(outFds);
}

void RunClosedEndpoint()
{
    HdcUSB usbHandle = {};
    g_env->usb->ConnectEPPoint(&usbHandle);
}

void RunSeedBank()
{
    const uint8_t small[] = { 0 };
    uint8_t header[HEADER_SIZE] = {};
    BuildUsbHeader(header, 0x12345678, USB_OPTION_HEADER, 0);
    for (size_t i = 0; i < HEADER_SIZE; ++i) {
        RunAvailablePacket(header, sizeof(header));
    }
    RunSendIo(small, sizeof(small));
    RunSendIo(small, 0);
    RunProtocol(small, sizeof(small), true);
    RunProtocol(small, sizeof(small), false);
    RunOnUsbRead(small, sizeof(small));
    RunDispatch(small, sizeof(small));
    RunCloseBulkEp(small, sizeof(small));
    RunWatchTimer(small, sizeof(small));
    RunClosedEndpoint();
}

void RunSeedBankOnce()
{
    static bool initialized = false;
    if (!initialized) {
        RunSeedBank();
        initialized = true;
    }
}

bool FuzzDaemonUsb(const uint8_t *data, size_t size)
{
    if (!InitEnv()) {
        return false;
    }
    RunSeedBankOnce();
    ResetUsbState();
    uint8_t mode = size > OFFSET_MODE ? data[OFFSET_MODE] % RUN_MODE_COUNT : RUN_MODE_AVAILABLE_PACKET;
    switch (mode) {
        case RUN_MODE_AVAILABLE_PACKET:
            RunAvailablePacket(data, size);
            break;
        case RUN_MODE_SEND_IO:
            RunSendIo(data, size);
            break;
        case RUN_MODE_PROTOCOL:
            RunProtocol(data, size, (size > OFFSET_ACTION) && (data[OFFSET_ACTION] & ACTION_WRITABLE) != 0);
            break;
        case RUN_MODE_ON_USB_READ:
            RunOnUsbRead(data, size);
            break;
        case RUN_MODE_DISPATCH:
            RunDispatch(data, size);
            break;
        case RUN_MODE_WATCH_TIMER:
            RunWatchTimer(data, size);
            break;
        default:
            RunClosedEndpoint();
            break;
    }
    return true;
}
} // namespace

bool FuzzDaemonUsbEntry(const uint8_t *data, size_t size)
{
    return FuzzDaemonUsb(data, size);
}
} // namespace Hdc

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    return Hdc::FuzzDaemonUsbEntry(data, size) ? 0 : 1;
}
