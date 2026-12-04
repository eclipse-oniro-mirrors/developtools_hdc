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

#include "CommonProtocol_fuzzer.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <fcntl.h>
#include <memory>
#include <netinet/in.h>
#include <new>
#include <string>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

#include <uv.h>

#include "base.h"
#include "channel.h"
#include "common.h"
#include "credential_message.h"
#include "hdc_ssl.h"

namespace Hdc {
namespace {
constexpr size_t MAX_BODY_SIZE = 256;
constexpr uint32_t TEST_CHANNEL_ID = 0x10203040;
constexpr uint32_t TEST_SESSION_ID = 0x50607080;
constexpr int UNKNOWN_METHOD_TYPE = 10000;
constexpr size_t INVALID_STRING_INDEX_OFFSET = 8;
constexpr int SMALL_NUMBER = 12345;
constexpr int SMALL_PADDING = 3;
constexpr int LARGE_PADDING = 4;
constexpr size_t DRAIN_ROUNDS = 16;
constexpr size_t SMALL_BUFFER_SIZE = 32;
constexpr size_t BUFFER_SIZE = 64;
constexpr size_t COMMAND_DATA_SIZE = 8;
constexpr size_t CONNECTED_COMMAND_DATA_SIZE = 16;
constexpr size_t CONNECTED_DRAIN_ROUNDS = 8;
constexpr int CONNECTED_DRAIN_ROUND_MAX = 64;
constexpr int UDP_BUFFER_SIZE = 1024;
constexpr int UDP_TEST_READ_SIZE = 4;
constexpr size_t SHORT_PAYLOAD_SIZE = 3;
constexpr size_t ADDRESS_COUNT = 6;
constexpr int HANDSHAKE_STEP_MAX = 16;
constexpr size_t RSA_OUTPUT_SIZE = 64;

void InitLogger()
{
    static bool initialized = false;
    if (!initialized) {
        Base::SetLogLevel(LOG_OFF);
        initialized = true;
    }
}

std::string InputBody(const uint8_t *data, size_t size)
{
    if (data == nullptr || size == 0) {
        return "CommonProtocol";
    }
    size_t bodySize = std::min(size, MAX_BODY_SIZE);
    std::string body(reinterpret_cast<const char *>(data), bodySize);
    for (char &value : body) {
        if (value == '\0') {
            value = 'x';
        }
    }
    return body;
}

void FreeCredentialBody(const CredentialMessage &message)
{
    auto body = message.GetMessageBody();
    delete[] body.first;
}

void ExerciseCredentialConstructors(size_t size)
{
    CredentialMessage empty;
    (void)empty.GetMessageVersion();
    (void)empty.GetMessageMethodType();
    (void)empty.GetMessageBodyLen();
    FreeCredentialBody(empty);
    (void)empty.Construct();

    empty.SetMessageVersion(0);
    empty.SetMessageVersion(METHOD_CRYPTO_KEY);
    empty.SetMessageVersion(METHOD_VERSION_MAX);
    empty.SetMessageVersion(METHOD_VERSION_MAX + 1);
    empty.SetMessageMethodType(static_cast<int>(size));
    empty.SetMessageBodyLen(static_cast<int>(std::min(size, MAX_BODY_SIZE)));
    empty.SetMessageBody(nullptr, 0);
    empty.SetMessageBody(nullptr, 1);
    empty.SetMessageBody("", 0);
    empty.SetMessageBody(std::string(MESSAGE_STR_MAX_LEN + 1, 'a'));
    empty.SetMessageBody("valid", sizeof("valid") - 1);

    CredentialMessage initializedEmpty("");
    CredentialMessage initializedShort("1");
    CredentialMessage invalidLowVersion("0001000100");
    CredentialMessage invalidHighVersion("9001000100");
    CredentialMessage invalidMethod("1ab00100100");
    CredentialMessage invalidLength("1001xxxx00");
    CredentialMessage zeroLength("1001000000");
    CredentialMessage oversizedLength("1001409700");
    CredentialMessage truncated("1001000400");
}

void ExerciseCredentialInput(const uint8_t *data, size_t size)
{
    std::string body = InputBody(data, size);
    std::string message = SplicMessageStr(body, METHOD_ENCRYPT, METHOD_CRYPTO_KEY);
    CredentialMessage parsed(message);
    FreeCredentialBody(parsed);
    CredentialMessage constructed(message);
    (void)constructed.Construct();

    CredentialMessage setters;
    setters.SetMessageVersion(METHOD_REPORT);
    setters.SetMessageMethodType(METHOD_COMMAND_EVENT_REPORT);
    setters.SetMessageBody(body);
    (void)setters.Construct();
    setters.SetMessageBodyLen(-1);
    (void)setters.Construct();
    setters.SetMessageMethodType(UNKNOWN_METHOD_TYPE);
    (void)setters.Construct();
}

void ExerciseCredentialUtilities(const uint8_t *data, size_t size)
{
    std::string body = InputBody(data, size);
    (void)IsNumeric("");
    (void)IsNumeric("12345");
    (void)IsNumeric("12x");
    (void)StripLeadingZeros("");
    (void)StripLeadingZeros("0");
    (void)StripLeadingZeros("000");
    (void)StripLeadingZeros("000123");
    (void)StripLeadingZeros("012x");
    (void)String2Uint8(body, 0);
    (void)String2Uint8(body, body.size() + INVALID_STRING_INDEX_OFFSET);
    (void)IntToStringWithPadding(1, SMALL_PADDING);
    (void)IntToStringWithPadding(SMALL_NUMBER, LARGE_PADDING);

    std::vector<std::string> parts;
    SplitString("a,b,,c", ",", parts);
    SplitString("a;b;c", ";", parts, 1);
    SplitString("", ",", parts);
    SplitString("abc", "", parts);

    (void)SplicMessageStr("", METHOD_ENCRYPT, METHOD_CRYPTO_KEY);
    (void)SplicMessageStr(body, UNKNOWN_METHOD_TYPE, METHOD_CRYPTO_KEY);
    (void)SplicMessageStr(std::string(MESSAGE_STR_MAX_LEN, 'x'), METHOD_ENCRYPT, METHOD_CRYPTO_KEY);
}

void ExerciseCredentialMessage(const uint8_t *data, size_t size)
{
    ExerciseCredentialConstructors(size);
    ExerciseCredentialInput(data, size);
    ExerciseCredentialUtilities(data, size);
    std::string body = InputBody(data, size);
    std::string message = SplicMessageStr(body, METHOD_ENCRYPT, METHOD_CRYPTO_KEY);
    char credential[MESSAGE_STR_MAX_LEN] = {};
    (void)GetCredential(message, nullptr, sizeof(credential));
    (void)GetCredential(message, credential, MESSAGE_STR_MAX_LEN - 1);
}

class TestChannel : public HdcChannelBase {
public:
    TestChannel(bool serverOrClient, const std::string &address, uv_loop_t *loop)
        : HdcChannelBase(serverOrClient, address, loop)
    {
    }

    void SendForTest(uint32_t channelId, uint8_t *buffer, int size)
    {
        Send(channelId, buffer, size);
    }

    void SendChannelForTest(HChannel channel, uint8_t *buffer, int size, uint16_t command = 0)
    {
        SendChannel(channel, buffer, size, command);
    }

    void SendChannelWithCmdForTest(HChannel channel, uint16_t command, uint8_t *buffer, int size)
    {
        SendChannelWithCmd(channel, command, buffer, size);
    }

    void EchoToClientForTest(HChannel channel, uint8_t *buffer, int size)
    {
        EchoToClient(channel, buffer, size);
    }

    uint32_t MallocChannelForTest(HChannel *channel)
    {
        return MallocChannel(channel);
    }

    int readResult = 0;

protected:
    int ReadChannel(HChannel, uint8_t *, const int) override
    {
        return readResult;
    }

    bool ChannelSendSessionCtrlMsg(vector<uint8_t> &, uint32_t) override
    {
        return false;
    }
};

void DrainLoop(uv_loop_t *loop);

bool OpenConnectedTcpPair(int fds[2])
{
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0) {
        return false;
    }
    int enable = 1;
    (void)setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &enable, sizeof(enable));

    struct sockaddr_in address = {};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = 0;
    if (bind(listener, reinterpret_cast<struct sockaddr *>(&address), sizeof(address)) != 0 ||
        listen(listener, 1) != 0) {
        close(listener);
        return false;
    }

    socklen_t addressSize = sizeof(address);
    if (getsockname(listener, reinterpret_cast<struct sockaddr *>(&address), &addressSize) != 0) {
        close(listener);
        return false;
    }
    int client = socket(AF_INET, SOCK_STREAM, 0);
    if (client < 0) {
        close(listener);
        return false;
    }
    if (connect(client, reinterpret_cast<struct sockaddr *>(&address), sizeof(address)) != 0) {
        close(client);
        close(listener);
        return false;
    }
    int server = accept(listener, nullptr, nullptr);
    close(listener);
    if (server < 0) {
        close(client);
        return false;
    }

    for (int fd : { client, server }) {
        int flags = fcntl(fd, F_GETFL, 0);
        if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
            close(client);
            close(server);
            return false;
        }
    }
    fds[0] = client;
    fds[1] = server;
    return true;
}

void DrainLoopFor(uv_loop_t *loop, int rounds)
{
    for (int round = 0; round < rounds; ++round) {
        uv_run(loop, UV_RUN_NOWAIT);
        uv_sleep(1);
    }
}

HChannel MakeTestChannel(HdcChannelBase *owner, uv_loop_t *loop, uint32_t channelId, uint32_t sessionId, bool initChild)
{
    HChannel channel = new (std::nothrow) HdcChannel();
    if (channel == nullptr) {
        return nullptr;
    }
    channel->clsChannel = owner;
    channel->channelId = channelId;
    channel->targetSessionId = sessionId;
    channel->serverOrClient = true;
    channel->isDead = false;
    channel->ref = 0;
    channel->hWorkThread = uv_thread_self();
    channel->loopStatus = const_cast<LoopStatus *>(&owner->loopMainStatus);
    if (uv_tcp_init(loop, &channel->hWorkTCP) != 0) {
        delete channel;
        return nullptr;
    }
    channel->hWorkTCP.data = channel;
    if (initChild && uv_tcp_init(loop, &channel->hChildWorkTCP) != 0) {
        uv_close(reinterpret_cast<uv_handle_t *>(&channel->hWorkTCP), nullptr);
        DrainLoop(loop);
        delete channel;
        return nullptr;
    }
    if (initChild) {
        channel->hChildWorkTCP.data = channel;
    }
    return channel;
}

void InitConnectedChannelFields(HdcChannel channel, HdcChannelBase *owner, uint32_t channelId, uint32_t sessionId)
{
    channel->clsChannel = owner;
    channel->channelId = channelId;
    channel->targetSessionId = sessionId;
    channel->serverOrClient = true;
    channel->isDead = false;
    channel->childCleared = false;
    channel->ref = 0;
    channel->uvHandleRef = 1;
    channel->hWorkThread = uv_thread_self();
    channel->loopStatus = const_cast<LoopStatus *>(&owner->loopMainStatus);
    channel->ioBuf = nullptr;
    channel->bufSize = 0;
    channel->availTailIndex = 0;
}

HChannel MakeConnectedTestChannel(HdcChannelBase *owner, uv_loop_t *loop, uint32_t channelId, uint32_t sessionId)
{
    int fds[2] = { -1, -1 };
    if (!OpenConnectedTcpPair(fds)) {
        return nullptr;
    }
    HChannel channel = new (std::nothrow) HdcChannel();
    if (channel == nullptr) {
        close(fds[0]);
        close(fds[1]);
        return nullptr;
    }
    InitConnectedChannelFields(channel, owner, channelId, sessionId);
    if (uv_tcp_init(loop, &channel->hWorkTCP) != 0) {
        close(fds[1]);
        delete channel;
        return nullptr;
    }
    channel->hWorkTCP.data = channel;
    if (uv_tcp_open(&channel->hWorkTCP, fds[0]) != 0) {
        close(fds[0]);
        close(fds[1]);
        uv_close(reinterpret_cast<uv_handle_t *>(&channel->hWorkTCP), nullptr);
        DrainLoop(loop);
        delete channel;
        return nullptr;
    }
    if (uv_tcp_init(loop, &channel->hChildWorkTCP) != 0) {
        close(fds[1]);
        uv_close(reinterpret_cast<uv_handle_t *>(&channel->hWorkTCP), nullptr);
        DrainLoop(loop);
        delete channel;
        return nullptr;
    }
    channel->hChildWorkTCP.data = channel;
    if (uv_tcp_open(&channel->hChildWorkTCP, fds[1]) != 0) {
        close(fds[1]);
        uv_close(reinterpret_cast<uv_handle_t *>(&channel->hChildWorkTCP), nullptr);
        uv_close(reinterpret_cast<uv_handle_t *>(&channel->hWorkTCP), nullptr);
        DrainLoop(loop);
        delete channel;
        return nullptr;
    }
    return channel;
}

void CloseTcpHandle(uv_tcp_t *handle)
{
    if (handle != nullptr && !uv_is_closing(reinterpret_cast<uv_handle_t *>(handle))) {
        uv_close(reinterpret_cast<uv_handle_t *>(handle), nullptr);
    }
}

void DrainLoop(uv_loop_t *loop)
{
    for (int round = 0; round < DRAIN_ROUNDS; ++round) {
        uv_run(loop, UV_RUN_NOWAIT);
        if (!uv_loop_alive(loop)) {
            break;
        }
    }
}

void CloseAllHandles(uv_loop_t *loop)
{
    uv_walk(
        loop,
        [](uv_handle_t *handle, void *) {
            if (!uv_is_closing(handle)) {
                uv_close(handle, nullptr);
            }
        },
        nullptr);
    DrainLoop(loop);
}

void ExerciseAdminChannel(TestChannel &channel, uv_loop_t *loop)
{
    HChannel mainChannel = MakeTestChannel(&channel, loop, TEST_CHANNEL_ID, TEST_SESSION_ID, true);
    HChannel updateChannel = MakeTestChannel(&channel, loop, TEST_CHANNEL_ID + 1, TEST_SESSION_ID, false);
    if (mainChannel == nullptr || updateChannel == nullptr) {
        delete mainChannel;
        delete updateChannel;
        return;
    }

    (void)channel.AdminChannel(OP_ADD, mainChannel->channelId, mainChannel);
    (void)channel.AdminChannel(OP_QUERY, mainChannel->channelId, nullptr);
    HChannel referenced = channel.AdminChannel(OP_QUERY_REF, mainChannel->channelId, nullptr);
    if (referenced != nullptr) {
        --referenced->ref;
    }
    (void)channel.AdminChannel(OP_PRINT, mainChannel->channelId, nullptr);
    (void)channel.AdminChannel(OP_GET_ONLY, mainChannel->channelId, nullptr);
    channel.EchoToAllChannelsViaSessionId(TEST_SESSION_ID, "echo");
    (void)channel.AdminChannel(OP_UPDATE, mainChannel->channelId, updateChannel);
    (void)channel.AdminChannel(OP_QUERY, updateChannel->channelId, nullptr);
    (void)channel.AdminChannel(OP_REMOVE, updateChannel->channelId, nullptr);
    (void)channel.AdminChannel(OP_REMOVE, mainChannel->channelId, nullptr);

    (void)channel.AdminChannel(OP_QUERY, 0xffffffff, nullptr);
    (void)channel.AdminChannel(OP_QUERY_REF, 0xffffffff, nullptr);
    (void)channel.AdminChannel(OP_REMOVE, 0xffffffff, nullptr);
    (void)channel.AdminChannel(0xff, 0xffffffff, nullptr);

    std::string key(MAX_CONNECTKEY_SIZE - 1, 'k');
    (void)channel.GetChannelHandshake(key);
    key.assign(MAX_CONNECTKEY_SIZE + 1, 'k');
    (void)channel.GetChannelHandshake(key);

    channel.EchoToAllChannelsViaSessionId(TEST_SESSION_ID + 1, "miss");

    CloseTcpHandle(&mainChannel->hWorkTCP);
    CloseTcpHandle(&mainChannel->hChildWorkTCP);
    CloseTcpHandle(&updateChannel->hWorkTCP);
    DrainLoop(loop);
    delete mainChannel;
    delete updateChannel;
}

void ExerciseAllocationCallbacks(HChannel rawChannel)
{
    uv_buf_t allocated = {};
    uv_handle_t emptyHandle = {};
    emptyHandle.data = nullptr;
    HdcChannelBase::AllocCallback(&emptyHandle, BUFFER_SIZE, &allocated);

    uv_handle_t channelHandle = {};
    channelHandle.data = rawChannel;
    HdcChannelBase::AllocCallback(&channelHandle, SMALL_BUFFER_SIZE, &allocated);
}

void ExerciseRawChannelSends(TestChannel &channel, HChannel rawChannel)
{
    uint8_t commandData[COMMAND_DATA_SIZE] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    channel.SendWithCmd(rawChannel->channelId, CMD_KERNEL_ECHO, commandData, sizeof(commandData));
    channel.SendWithCmd(rawChannel->channelId, 0, nullptr, -1);
    channel.SendForTest(rawChannel->channelId, commandData, sizeof(commandData));
    channel.SendChannelForTest(rawChannel, commandData, sizeof(commandData));
    channel.SendChannelForTest(rawChannel, commandData, -1);
    channel.SendChannelWithCmdForTest(rawChannel, CMD_KERNEL_ECHO, commandData, sizeof(commandData));
    channel.SendChannelWithCmdForTest(rawChannel, CMD_KERNEL_ECHO, commandData, -1);
    channel.EchoToClientForTest(rawChannel, commandData, sizeof(commandData));
}

void ExerciseRawChannelReads(TestChannel &channel, HChannel rawChannel)
{
    rawChannel->ioBuf = new (std::nothrow) uint8_t[BUFFER_SIZE]();
    rawChannel->bufSize = BUFFER_SIZE;
    rawChannel->availTailIndex = 0;
    uv_stream_t *stream = reinterpret_cast<uv_stream_t *>(&rawChannel->hWorkTCP);
    uv_buf_t readBuf = uv_buf_init(reinterpret_cast<char *>(rawChannel->ioBuf), BUFFER_SIZE);
    HdcChannelBase::ReadStream(stream, UV_ENOBUFS, &readBuf);
    HdcChannelBase::ReadStream(stream, 0, &readBuf);
    HdcChannelBase::ReadStream(stream, SHORT_PAYLOAD_SIZE, &readBuf);
    if (rawChannel->ioBuf != nullptr) {
        uint32_t networkSize = htonl(1);
        (void)memcpy_s(rawChannel->ioBuf, rawChannel->bufSize, &networkSize, sizeof(networkSize));
        rawChannel->ioBuf[sizeof(networkSize)] = 'x';
        rawChannel->availTailIndex = sizeof(networkSize) + 1;
        channel.readResult = 0;
        HdcChannelBase::ReadStream(stream, sizeof(networkSize) + 1, &readBuf);
        rawChannel->availTailIndex = sizeof(networkSize) + 1;
        channel.readResult = -1;
        rawChannel->keepAlive = true;
        HdcChannelBase::ReadStream(stream, sizeof(networkSize) + 1, &readBuf);
    }
}

void ExerciseChannelDataPaths(TestChannel &channel, uv_loop_t *loop)
{
    HChannel rawChannel = MakeTestChannel(&channel, loop, TEST_CHANNEL_ID + 2, TEST_SESSION_ID, false);
    if (rawChannel == nullptr) {
        return;
    }
    rawChannel->ioBuf = new (std::nothrow) uint8_t[BUFFER_SIZE]();
    rawChannel->bufSize = BUFFER_SIZE;
    rawChannel->availTailIndex = 0;
    ExerciseAllocationCallbacks(rawChannel);
    if (rawChannel->ioBuf != nullptr) {
        delete[] rawChannel->ioBuf;
        rawChannel->ioBuf = nullptr;
    }

    uint8_t commandData[COMMAND_DATA_SIZE] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    ExerciseRawChannelSends(channel, rawChannel);
    ExerciseRawChannelReads(channel, rawChannel);
    channel.PushAsyncMessage(0xffffffff, 0, commandData, sizeof(commandData));
    channel.PushAsyncMessage(0xffffffff, ASYNC_FREE_CHANNEL, nullptr, 0);
    channel.PushAsyncMessage(0xffffffff, 0, nullptr, sizeof(commandData));
    channel.FreeChannel(0xffffffff);
    DrainLoop(loop);

    if (rawChannel->ioBuf != nullptr) {
        delete[] rawChannel->ioBuf;
        rawChannel->ioBuf = nullptr;
    }
    CloseTcpHandle(&rawChannel->hWorkTCP);
    DrainLoop(loop);
    delete rawChannel;
}

void ExerciseConnectedChannel(TestChannel &channel, uv_loop_t *loop)
{
    HChannel connected = MakeConnectedTestChannel(&channel, loop, TEST_CHANNEL_ID + 3, TEST_SESSION_ID);
    if (connected == nullptr) {
        return;
    }
    (void)channel.AdminChannel(OP_ADD, connected->channelId, connected);

    uint8_t commandData[CONNECTED_COMMAND_DATA_SIZE] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    channel.SendWithCmd(connected->channelId, CMD_KERNEL_ECHO, commandData, sizeof(commandData));
    channel.SendForTest(connected->channelId, commandData, sizeof(commandData));
    channel.SendChannelForTest(connected, commandData, sizeof(commandData), CMD_FILE_DATA);
    channel.SendChannelForTest(connected, commandData, sizeof(commandData), CMD_APP_DATA);
    channel.SendChannelWithCmdForTest(connected, CMD_FILE_DATA, commandData, sizeof(commandData));
    channel.EchoToClientForTest(connected, commandData, sizeof(commandData));

    for (int round = 0; round < CONNECTED_DRAIN_ROUND_MAX && connected->ref.load() != 0; ++round) {
        uv_run(loop, UV_RUN_NOWAIT);
        uv_sleep(1);
    }
    CloseTcpHandle(&connected->hChildWorkTCP);
    DrainLoopFor(loop, CONNECTED_DRAIN_ROUNDS);
    constexpr int cleanupRoundMax = 512;
    const uint32_t channelId = connected->channelId;
    channel.FreeChannel(channelId);
    for (int round = 0; round < cleanupRoundMax; ++round) {
        uv_run(loop, UV_RUN_NOWAIT);
        if (channel.AdminChannel(OP_QUERY, channelId, nullptr) == nullptr) {
            DrainLoopFor(loop, CONNECTED_DRAIN_ROUNDS);
            break;
        }
        uv_sleep(1);
    }
}

void ExerciseChannel(const uint8_t *data, size_t size)
{
    uv_loop_t loop;
    if (uv_loop_init(&loop) != 0) {
        return;
    }
    {
        std::array<std::string, ADDRESS_COUNT> addresses = {
            "127.0.0.1:5055", "::1:5055", "127.0.0.1:0", "127.0.0.1:not-a-port", "", "missing-port",
        };
        const std::string &address = addresses[size % addresses.size()];
        TestChannel channel((size & 1) == 0, address, &loop);
        ExerciseAdminChannel(channel, &loop);
        ExerciseChannelDataPaths(channel, &loop);
        ExerciseConnectedChannel(channel, &loop);

        HChannel allocated = nullptr;
#ifdef HOST_OHOS
        allocated = new (std::nothrow) HdcChannel();
        if (allocated == nullptr) {
            return;
        }
        allocated->isUds = false;
#endif
        uint32_t allocatedId = channel.MallocChannelForTest(&allocated);
        if (allocated != nullptr) {
            (void)channel.AdminChannel(OP_REMOVE, allocatedId, nullptr);
            CloseTcpHandle(&allocated->hWorkTCP);
            DrainLoop(&loop);
            delete allocated;
        }

        CloseAllHandles(&loop);
    }
    DrainLoop(&loop);
    (void)uv_loop_close(&loop);
}

class TestTCP : public HdcTCPBase {
public:
    TestTCP(bool serverOrDaemon, void *mainBase) : HdcTCPBase(serverOrDaemon, mainBase)
    {
    }

    static void RecvUDPForTest(
        uv_udp_t *handle, ssize_t nread, const uv_buf_t *buffer, const struct sockaddr *address, unsigned flags)
    {
        RecvUDP(handle, nread, buffer, address, flags);
    }

    static void AllocUDPForTest(uv_buf_t *buffer)
    {
        AllocStreamUDP(nullptr, UDP_BUFFER_SIZE, buffer);
    }

    static void SendUDPFinishForTest(uv_udp_send_t *request, int status)
    {
        SendUDPFinish(request, status);
    }

protected:
    void RecvUDPEntry(const sockaddr *, uv_udp_t *, const uv_buf_t *buffer, ssize_t nread) override
    {
        ++entryCount;
        lastRead = nread;
        lastBuffer = buffer;
    }

public:
    int entryCount = 0;
    ssize_t lastRead = 0;
    const uv_buf_t *lastBuffer = nullptr;
};

void ExerciseTCP()
{
    TestTCP tcp(true, nullptr);
    uint8_t data[COMMAND_DATA_SIZE] = {};
    int count = 0;
    uv_tcp_t tcpHandle = {};
    int invalidCount = -1;
    (void)tcp.WriteUvSslFd(nullptr, data, sizeof(data), count);
    (void)tcp.WriteUvSslFd(&tcpHandle, nullptr, sizeof(data), count);
    (void)tcp.WriteUvSslFd(&tcpHandle, data, -1, count);
    (void)tcp.WriteUvSslFd(&tcpHandle, data, sizeof(data), invalidCount);

    HdcSession session;
    session.serverOrDaemon = true;
    session.sessionId = TEST_SESSION_ID;
    session.sslHandshake = false;
    session.classSSL = nullptr;
    tcpHandle.data = nullptr;
    (void)tcp.WriteUvSslFd(&tcpHandle, data, sizeof(data), count);
    tcpHandle.data = &session;
    (void)tcp.WriteUvSslFd(&tcpHandle, data, sizeof(data), count);
#ifdef HDC_SUPPORT_ENCRYPT_TCP
    session.sslHandshake = true;
    session.classSSL = nullptr;
    (void)tcp.WriteUvSslFd(&tcpHandle, data, sizeof(data), count);
#endif

    uv_buf_t udpBuffer = {};
    TestTCP::AllocUDPForTest(&udpBuffer);
    TestTCP::SendUDPFinishForTest(new uv_udp_send_t(), 0);

    HdcSessionBase mainBase(false);
    TestTCP udpOwner(true, &mainBase);
    uv_udp_t udp = {};
    if (uv_udp_init(&mainBase.loopMain, &udp) == 0) {
        udp.data = &udpOwner;
        TestTCP::RecvUDPForTest(&udp, 0, nullptr, nullptr, 0);
        TestTCP::RecvUDPForTest(&udp, -1, nullptr, nullptr, 0);
        TestTCP::RecvUDPForTest(&udp, UDP_TEST_READ_SIZE, nullptr, nullptr, 0);
        uv_buf_t nullBase = uv_buf_init(nullptr, 0);
        TestTCP::RecvUDPForTest(&udp, UDP_TEST_READ_SIZE, &nullBase, nullptr, 0);
        std::array<char, BUFFER_SIZE> receive = {};
        uv_buf_t shortBuffer = uv_buf_init(receive.data(), receive.size());
        (void)memcpy_s(receive.data(), receive.size(), "bad", SHORT_PAYLOAD_SIZE);
        TestTCP::RecvUDPForTest(&udp, SHORT_PAYLOAD_SIZE, &shortBuffer, nullptr, 0);
        (void)memcpy_s(receive.data(), receive.size(), HANDSHAKE_MESSAGE.c_str(), HANDSHAKE_MESSAGE.size());
        TestTCP::RecvUDPForTest(&udp, HANDSHAKE_MESSAGE.size(), &shortBuffer, nullptr, 0);
        if (!uv_is_closing(reinterpret_cast<uv_handle_t *>(&udp))) {
            uv_close(reinterpret_cast<uv_handle_t *>(&udp), nullptr);
        }
    }
    TestTCP::RecvUDPForTest(nullptr, 0, nullptr, nullptr, 0);
    CloseAllHandles(&mainBase.loopMain);
}

#ifdef HDC_SUPPORT_ENCRYPT_TCP
class TestClientSSL : public HdcSSLBase {
public:
    explicit TestClientSSL(SSLInfoPtr info) : HdcSSLBase(info)
    {
    }

    static unsigned int ClientCallbackForTest(SSL *ssl,
                                              const char *hint,
                                              char *identity,
                                              unsigned int maxIdentityLength,
                                              unsigned char *psk,
                                              unsigned int maxPskLength)
    {
        return PskClientCallback(ssl, hint, identity, maxIdentityLength, psk, maxPskLength);
    }

protected:
    bool SetPskCallback() override
    {
        if (failCallback || sslCtx == nullptr) {
            return false;
        }
        if (SSL_CTX_set_ex_data(sslCtx, 0, preSharedKey) != 1) {
            return false;
        }
        SSL_CTX_set_psk_client_callback(sslCtx, PskClientCallback);
        return true;
    }

    void SetSSLState() override
    {
        SSL_set_connect_state(ssl);
    }

    const SSL_METHOD *SetSSLMethod() override
    {
        return failMethod ? nullptr : TLS_client_method();
    }

public:
    bool failCallback = false;
    bool failMethod = false;
};

class TestServerSSL : public HdcSSLBase {
public:
    explicit TestServerSSL(SSLInfoPtr info) : HdcSSLBase(info)
    {
    }

    static unsigned int ServerCallbackForTest(SSL *ssl,
                                              const char *identity,
                                              unsigned char *psk,
                                              unsigned int maxPskLength)
    {
        return PskServerCallback(ssl, identity, psk, maxPskLength);
    }

protected:
    bool SetPskCallback() override
    {
        if (failCallback || sslCtx == nullptr) {
            return false;
        }
        if (SSL_CTX_set_ex_data(sslCtx, 0, preSharedKey) != 1) {
            return false;
        }
        SSL_CTX_set_psk_server_callback(sslCtx, PskServerCallback);
        return true;
    }

    void SetSSLState() override
    {
        SSL_set_accept_state(ssl);
    }

    const SSL_METHOD *SetSSLMethod() override
    {
        return failMethod ? nullptr : TLS_server_method();
    }

public:
    bool failCallback = false;
    bool failMethod = false;
};

void ExercisePskCallbacks()
{
    std::array<unsigned char, BUF_SIZE_PSK> psk = {};
    for (size_t index = 0; index < psk.size(); ++index) {
        psk[index] = static_cast<unsigned char>(index + 1);
    }
    std::array<unsigned char, BUF_SIZE_PSK> output = {};
    std::array<char, BUF_SIZE_PSK> identity = {};

    SSL_CTX *clientContext = SSL_CTX_new(TLS_client_method());
    SSL_CTX *serverContext = SSL_CTX_new(TLS_server_method());
    if (clientContext != nullptr && serverContext != nullptr) {
        (void)SSL_CTX_set_ex_data(clientContext, 0, psk.data());
        (void)SSL_CTX_set_ex_data(serverContext, 0, psk.data());
        SSL_CTX_set_psk_client_callback(clientContext, HdcSSLBase::PskClientCallback);
        SSL_CTX_set_psk_server_callback(serverContext, HdcSSLBase::PskServerCallback);
        SSL *clientSSL = SSL_new(clientContext);
        SSL *serverSSL = SSL_new(serverContext);
        if (clientSSL != nullptr) {
            (void)TestClientSSL::ClientCallbackForTest(
                clientSSL, nullptr, identity.data(), identity.size(), output.data(), output.size());
            (void)TestClientSSL::ClientCallbackForTest(
                clientSSL, nullptr, identity.data(), 0, output.data(), output.size());
            (void)TestClientSSL::ClientCallbackForTest(
                clientSSL, nullptr, identity.data(), identity.size(), output.data(), 0);
            SSL_free(clientSSL);
        }
        if (serverSSL != nullptr) {
            (void)TestServerSSL::ServerCallbackForTest(
                serverSSL, STR_PSK_IDENTITY.c_str(), output.data(), output.size());
            (void)TestServerSSL::ServerCallbackForTest(serverSSL, "invalid", output.data(), output.size());
            (void)TestServerSSL::ServerCallbackForTest(serverSSL, STR_PSK_IDENTITY.c_str(), output.data(), 0);
            SSL_free(serverSSL);
        }
    }
    SSL_CTX_free(clientContext);
    SSL_CTX_free(serverContext);
}

bool TransferHandshake(HdcSSLBase &from, HdcSSLBase &to)
{
    vector<uint8_t> output;
    int result = from.PerformHandshake(output);
    if (result != RET_SUCCESS) {
        return result == RET_SSL_HANDSHAKE_FINISHED;
    }
    if (output.empty()) {
        return false;
    }
    return to.DoBIOWrite(output.data(), output.size()) == static_cast<int>(output.size());
}

bool CompleteHandshake(TestClientSSL &client, TestServerSSL &server)
{
    for (int step = 0; step < HANDSHAKE_STEP_MAX && (!client.IsHandshakeFinish() || !server.IsHandshakeFinish());
         ++step) {
        bool progressed = false;
        if (!client.IsHandshakeFinish()) {
            progressed = TransferHandshake(client, server) || progressed;
        }
        if (!server.IsHandshakeFinish()) {
            progressed = TransferHandshake(server, client) || progressed;
        }
        if (!progressed) {
            break;
        }
    }
    return client.IsHandshakeFinish() && server.IsHandshakeFinish();
}

void ExerciseTLSInputHandling(const uint8_t *data, size_t size, HdcSSLInfo &clientInfo)
{
    (void)HdcSSLBase::GetSSLBufLen(0);
    (void)HdcSSLBase::GetSSLBufLen(1);
    (void)HdcSSLBase::GetSSLBufLen(BUF_SIZE_DEFAULT16);
    (void)HdcSSLBase::GetSSLBufLen(static_cast<int>(size));
    std::array<unsigned char, RSA_OUTPUT_SIZE> rsaOutput = {};
    (void)HdcSSLBase::RsaPrikeyDecrypt(
        data, static_cast<int>(std::min(size, rsaOutput.size())), rsaOutput.data(), rsaOutput.size());

    TestClientSSL callbackFailure(&clientInfo);
    callbackFailure.failCallback = true;
    (void)callbackFailure.InitSSL();
    TestClientSSL methodFailure(&clientInfo);
    methodFailure.failMethod = true;
    (void)methodFailure.InitSSL();
}

void PrepareTLSPsk(TestClientSSL &client, TestServerSSL &server, const uint8_t *data, size_t size)
{
    std::array<unsigned char, BUF_SIZE_PSK> psk = {};
    for (size_t index = 0; index < psk.size(); ++index) {
        psk[index] = data != nullptr && size > 0 ? data[index % size] : static_cast<uint8_t>(index);
    }
    (void)client.InputPsk(psk.data(), static_cast<int>(psk.size() + 1));
    (void)client.InputPsk(psk.data(), psk.size());
    (void)server.InputPsk(psk.data(), psk.size());
    (void)client.GenPsk();
    (void)client.ClearPsk();
    (void)client.InputPsk(psk.data(), psk.size());
    (void)server.GenPsk();
    (void)server.InputPsk(psk.data(), psk.size());
}

void ExerciseTLSHandshake(TestClientSSL &client,
                          TestServerSSL &server,
                          HdcSession &clientSession,
                          HdcSession &serverSession)
{
    int beforeIndex = 0;
    (void)server.DoHandshake();
    int shortPskBuffer = 0;
    (void)client.GetPskEncrypt(reinterpret_cast<unsigned char *>(&shortPskBuffer), sizeof(shortPskBuffer), "invalid");

    if (client.InitSSL() == RET_SUCCESS && server.InitSSL() == RET_SUCCESS) {
        (void)server.Decrypt(0, 0, nullptr, beforeIndex);
        (void)client.GetOutPending();
        (void)client.GetInPending();
        (void)client.SetHandshakeLabel(&clientSession);
        (void)server.SetHandshakeLabel(&serverSession);
        if (CompleteHandshake(client, server)) {
            (void)client.ShowSSLInfo();
            (void)server.ShowSSLInfo();
            (void)client.SetHandshakeLabel(&clientSession);
            (void)server.SetHandshakeLabel(&serverSession);

            std::string plainText = "memory-bio-handshake";
            int sslBufferLength = HdcSSLBase::GetSSLBufLen(plainText.size());
            std::vector<uint8_t> cipherText(sslBufferLength);
            (void)memcpy_s(cipherText.data(), cipherText.size(), plainText.data(), plainText.size());
            int encrypted = client.Encrypt(plainText.size(), cipherText.data());
            if (encrypted > 0) {
                int plainIndex = 0;
                (void)server.Decrypt(encrypted, cipherText.size(), cipherText.data(), plainIndex);
            }
        }
    }
}

void ExerciseTLS(const uint8_t *data, size_t size)
{
    HdcSSLInfo clientInfo = {};
    HdcSSLInfo serverInfo = {};
    HdcSession clientSession = {};
    HdcSession serverSession = {};
    clientSession.serverOrDaemon = false;
    serverSession.serverOrDaemon = true;
    clientSession.sessionId = TEST_SESSION_ID;
    serverSession.sessionId = TEST_SESSION_ID + 1;
    HdcSSLBase::SetSSLInfo(&clientInfo, &clientSession);
    HdcSSLBase::SetSSLInfo(&serverInfo, &serverSession);
    ExerciseTLSInputHandling(data, size, clientInfo);

    TestClientSSL client(&clientInfo);
    TestServerSSL server(&serverInfo);
    PrepareTLSPsk(client, server, data, size);
    ExerciseTLSHandshake(client, server, clientSession, serverSession);
    ExercisePskCallbacks();
}
#endif
} // namespace

bool FuzzCommonProtocolInternal(const uint8_t *data, size_t size)
{
    static const uint8_t emptyInput[1] = { 0 };
    if (data == nullptr) {
        data = emptyInput;
        size = 0;
    }
    InitLogger();
    ExerciseCredentialMessage(data, size);
    ExerciseChannel(data, size);
    ExerciseTCP();
#ifdef HDC_SUPPORT_ENCRYPT_TCP
    ExerciseTLS(data, size);
#endif
    return true;
}

bool FuzzCommonProtocol(const uint8_t *data, size_t size)
{
    return FuzzCommonProtocolInternal(data, size);
}
} // namespace Hdc

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    return Hdc::FuzzCommonProtocol(data, size) ? 0 : 1;
}
