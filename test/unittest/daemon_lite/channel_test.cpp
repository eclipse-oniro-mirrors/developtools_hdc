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

#include <string>
#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "channel.h"

using namespace testing::ext;
using namespace testing;

namespace Hdc {
class HdcChannelBaseTest : public testing::Test {
public:
    static void SetUpTestCase(void);
    static void TearDownTestCase(void);
    void SetUp();
    void TearDown();
    HdcLoop loop{};
};

void HdcChannelBaseTest::SetUpTestCase() {}
void HdcChannelBaseTest::TearDownTestCase() {}
void HdcChannelBaseTest::SetUp()
{
    ASSERT_EQ(HdcLoopInit(&loop), 0);
}
void HdcChannelBaseTest::TearDown()
{
    HdcLoopClose(&loop);
}

// Ctor: valid host:port address string, must not crash
HWTEST_F(HdcChannelBaseTest, Constructor_ValidAddr_NoCrash, TestSize.Level0)
{
    ASSERT_NO_FATAL_FAILURE(HdcChannelBase ch(true, "127.0.0.1:5055", &loop));
}

// Ctor: empty address string, must not crash (SetChannelTCPString parse-failure branch)
HWTEST_F(HdcChannelBaseTest, Constructor_EmptyAddr_NoCrash, TestSize.Level0)
{
    ASSERT_NO_FATAL_FAILURE(HdcChannelBase ch(true, "", &loop));
}

// Ctor: address string without a port
HWTEST_F(HdcChannelBaseTest, Constructor_NoPort_NoCrash, TestSize.Level0)
{
    ASSERT_NO_FATAL_FAILURE(HdcChannelBase ch(false, "127.0.0.1", &loop));
}

// GetChannelHandshake: returns a non-empty vector, connectKey is filled
HWTEST_F(HdcChannelBaseTest, GetChannelHandshake_ReturnsNonEmpty, TestSize.Level0)
{
    HdcChannelBase ch(true, "127.0.0.1:5055", &loop);
    string key;
    auto v = ch.GetChannelHandshake(key);
    EXPECT_FALSE(v.empty());
}

// EchoToAllChannelsViaSessionId: must not crash with no channels (empty iteration branch)
HWTEST_F(HdcChannelBaseTest, EchoToAll_NoChannels_NoCrash, TestSize.Level0)
{
    HdcChannelBase ch(true, "127.0.0.1:5055", &loop);
    EXPECT_NO_FATAL_FAILURE(ch.EchoToAllChannelsViaSessionId(999, "hi"));
}

// PushAsyncMessage: unknown channelId, must not crash
HWTEST_F(HdcChannelBaseTest, PushAsyncMessage_UnknownChannel_NoCrash, TestSize.Level0)
{
    HdcChannelBase ch(true, "127.0.0.1:5055", &loop);
    uint8_t d = 1;
    EXPECT_NO_FATAL_FAILURE(ch.PushAsyncMessage(4321, 0, &d, sizeof(d)));
}

// SendWithCmd: unknown channelId, must not crash
HWTEST_F(HdcChannelBaseTest, SendWithCmd_UnknownChannel_NoCrash, TestSize.Level0)
{
    HdcChannelBase ch(true, "127.0.0.1:5055", &loop);
    uint8_t d = 0;
    EXPECT_NO_FATAL_FAILURE(ch.SendWithCmd(4321, 0, &d, sizeof(d)));
}

// ===== TestableChannel: derived class exposing protected methods =====
class TestableChannel : public HdcChannelBase {
public:
    using HdcChannelBase::HdcChannelBase;
    uint32_t PubMallocChannel(HChannel *hOutChannel) { return MallocChannel(hOutChannel); }
    void PubInitChannelTransport(HdcChannel *hChannel, uint32_t channelId)
    {
        InitChannelTransport(hChannel, channelId);
    }
    void PubSend(uint32_t channelId, uint8_t *buf, int size) { Send(channelId, buf, size); }
    void PubSendChannel(HChannel h, uint8_t *buf, int size, uint16_t cmd = 0)
    {
        SendChannel(h, buf, size, cmd);
    }
    void PubSendChannelWithCmd(HChannel h, uint16_t cmd, uint8_t *buf, int size)
    {
        SendChannelWithCmd(h, cmd, buf, size);
    }
    void PubEchoToClient(HChannel h, uint8_t *buf, int size) { EchoToClient(h, buf, size); }
};

// ===== AdminChannel op branches =====
// OP_QUERY: non-existent channelId -> returns nullptr
HWTEST_F(HdcChannelBaseTest, AdminChannel_OP_QUERY_NotFound_ReturnsNull, TestSize.Level0)
{
    HdcChannelBase ch(true, "127.0.0.1:5055", &loop);
    EXPECT_EQ(ch.AdminChannel(OP_QUERY, 9999, nullptr), nullptr);
}

// OP_QUERY_REF: non-existent channelId -> returns nullptr (ref not incremented)
HWTEST_F(HdcChannelBaseTest, AdminChannel_OP_QUERY_REF_NotFound_ReturnsNull, TestSize.Level0)
{
    HdcChannelBase ch(true, "127.0.0.1:5055", &loop);
    EXPECT_EQ(ch.AdminChannel(OP_QUERY_REF, 9999, nullptr), nullptr);
}

// OP_REMOVE: removing a non-existent channelId -> must not crash
HWTEST_F(HdcChannelBaseTest, AdminChannel_OP_REMOVE_NotExist_NoCrash, TestSize.Level0)
{
    HdcChannelBase ch(true, "127.0.0.1:5055", &loop);
    EXPECT_NO_FATAL_FAILURE(ch.AdminChannel(OP_REMOVE, 8888, nullptr));
}

// OP_PRINT: non-existent channelId -> must not crash (HDC_HOST goes to PrintChannel, otherwise default break)
HWTEST_F(HdcChannelBaseTest, AdminChannel_OP_PRINT_NoCrash, TestSize.Level0)
{
    HdcChannelBase ch(true, "127.0.0.1:5055", &loop);
    EXPECT_NO_FATAL_FAILURE(ch.AdminChannel(OP_PRINT, 7777, nullptr));
}

// default: unknown op -> must not crash
HWTEST_F(HdcChannelBaseTest, AdminChannel_OP_Default_UnknownOp_NoCrash, TestSize.Level0)
{
    HdcChannelBase ch(true, "127.0.0.1:5055", &loop);
    EXPECT_NO_FATAL_FAILURE(ch.AdminChannel(200, 1234, nullptr));
}

// OP_ADD + OP_QUERY: the added channel can be found afterwards
HWTEST_F(HdcChannelBaseTest, AdminChannel_OP_ADD_ThenQuery_Found, TestSize.Level0)
{
    HdcChannelBase ch(true, "127.0.0.1:5055", &loop);
    auto hChannel = new HdcChannel();
    hChannel->channelId = 42;
    hChannel->ref.store(0);
    hChannel->isDead = false;
    ch.AdminChannel(OP_ADD, 42, hChannel);
    HChannel found = ch.AdminChannel(OP_QUERY, 42, nullptr);
    EXPECT_NE(found, nullptr);
    EXPECT_EQ(found->channelId, 42u);
    ch.AdminChannel(OP_REMOVE, 42, nullptr);
    delete hChannel;
}

// OP_QUERY_REF: ref increments on a hit
HWTEST_F(HdcChannelBaseTest, AdminChannel_OP_QUERY_REF_IncrementsRef, TestSize.Level0)
{
    HdcChannelBase ch(true, "127.0.0.1:5055", &loop);
    auto hChannel = new HdcChannel();
    hChannel->channelId = 100;
    hChannel->ref.store(0);
    hChannel->isDead = false;
    ch.AdminChannel(OP_ADD, 100, hChannel);
    HChannel found = ch.AdminChannel(OP_QUERY_REF, 100, nullptr);
    EXPECT_NE(found, nullptr);
    EXPECT_EQ(found->ref.load(), 1u);
    --found->ref;
    ch.AdminChannel(OP_REMOVE, 100, nullptr);
    delete hChannel;
}

// OP_UPDATE: query returns the new channel after the update
HWTEST_F(HdcChannelBaseTest, AdminChannel_OP_UPDATE_UpdatesChannel, TestSize.Level0)
{
    HdcChannelBase ch(true, "127.0.0.1:5055", &loop);
    auto oldCh = new HdcChannel();
    oldCh->channelId = 200;
    oldCh->ref.store(0);
    oldCh->isDead = false;
    ch.AdminChannel(OP_ADD, 200, oldCh);
    auto newCh = new HdcChannel();
    newCh->channelId = 201;
    newCh->ref.store(0);
    newCh->isDead = false;
    ch.AdminChannel(OP_UPDATE, 200, newCh);
    HChannel found = ch.AdminChannel(OP_QUERY, 201, nullptr);
    EXPECT_NE(found, nullptr);
    EXPECT_EQ(found->channelId, 201u);
    ch.AdminChannel(OP_REMOVE, 201, nullptr);
    delete oldCh;
    delete newCh;
}

// ===== AllocCallback branches =====
// AllocCallback: null context -> buf.base=null, buf.len=0
HWTEST_F(HdcChannelBaseTest, AllocCallback_NullContext_ReturnsNullBuf, TestSize.Level0)
{
    HdcHandle handle{};
    handle.data = nullptr;
    HdcBuffer buf;
    EXPECT_NO_FATAL_FAILURE(HdcChannelBase::AllocCallback(&handle, 1024, &buf));
    EXPECT_EQ(buf.base, nullptr);
    EXPECT_EQ(buf.len, 0u);
}

// AllocCallback: valid context -> returns a usable buf
HWTEST_F(HdcChannelBaseTest, AllocCallback_ValidContext_ReturnsValidBuf, TestSize.Level0)
{
    auto ctx = new HdcChannel();
    ctx->ioBuf = new uint8_t[1024];
    ctx->bufSize = 1024;
    ctx->availTailIndex = 0;
    HdcHandle handle{};
    handle.data = ctx;
    HdcBuffer buf;
    EXPECT_NO_FATAL_FAILURE(HdcChannelBase::AllocCallback(&handle, 512, &buf));
    EXPECT_NE(buf.base, nullptr);
    EXPECT_GT(buf.len, 0u);
    delete[] ctx->ioBuf;
    delete ctx;
}

// AllocCallback: availSize <= 0 -> returns an empty buf
HWTEST_F(HdcChannelBaseTest, AllocCallback_AvailSizeZero_ReturnsNullBuf, TestSize.Level0)
{
    auto ctx = new HdcChannel();
    ctx->ioBuf = new uint8_t[64];
    ctx->bufSize = 64;
    ctx->availTailIndex = 64;  // bufSize - availTailIndex = 0
    HdcHandle handle{};
    handle.data = ctx;
    HdcBuffer buf;
    EXPECT_NO_FATAL_FAILURE(HdcChannelBase::AllocCallback(&handle, 128, &buf));
    EXPECT_EQ(buf.base, nullptr);
    EXPECT_EQ(buf.len, 0u);
    delete[] ctx->ioBuf;
    delete ctx;
}

// ===== ReadStream nread branches =====
// ReadStream: nread == -ENOBUFS -> nobufs early-return branch (after the posix_io port the
// error code changed from libuv's UV_ENOBUFS to a negative errno, see utils_lite/channel.cpp)
HWTEST_F(HdcChannelBaseTest, ReadStream_NreadEnobufs_NoCrash, TestSize.Level0)
{
    TestableChannel ch(true, "127.0.0.1:5055", &loop);
    HChannel hOut = nullptr;
    uint32_t cid = ch.PubMallocChannel(&hOut);
    ASSERT_NE(hOut, nullptr);
    HdcStream *stream = reinterpret_cast<HdcStream *>(&hOut->hWorkTCP);
    HdcBuffer buf = HdcBufInit(const_cast<char *>(""), 0);
    EXPECT_NO_FATAL_FAILURE(HdcChannelBase::ReadStream(stream, -ENOBUFS, &buf));
    ch.AdminChannel(OP_REMOVE, cid, nullptr);
    delete hOut;
}

// ReadStream: nread == 0 -> idle branch
HWTEST_F(HdcChannelBaseTest, ReadStream_NreadZero_NoCrash, TestSize.Level0)
{
    TestableChannel ch(true, "127.0.0.1:5055", &loop);
    HChannel hOut = nullptr;
    uint32_t cid = ch.PubMallocChannel(&hOut);
    ASSERT_NE(hOut, nullptr);
    HdcStream *stream = reinterpret_cast<HdcStream *>(&hOut->hWorkTCP);
    HdcBuffer buf = HdcBufInit(const_cast<char *>(""), 0);
    EXPECT_NO_FATAL_FAILURE(HdcChannelBase::ReadStream(stream, 0, &buf));
    ch.AdminChannel(OP_REMOVE, cid, nullptr);
    delete hOut;
}

// ReadStream: nread > 0 with no full packet -> while loop body not entered (availTailIndex <= DWORD_SERIALIZE_SIZE)
HWTEST_F(HdcChannelBaseTest, ReadStream_NreadPositive_NoFullPacket_NoCrash, TestSize.Level0)
{
    TestableChannel ch(true, "127.0.0.1:5055", &loop);
    HChannel hOut = nullptr;
    uint32_t cid = ch.PubMallocChannel(&hOut);
    ASSERT_NE(hOut, nullptr);
    HdcStream *stream = reinterpret_cast<HdcStream *>(&hOut->hWorkTCP);
    const char *data = "abc";
    HdcBuffer buf = HdcBufInit(const_cast<char *>(data), 3);
    // nread=3 -> availTailIndex=3 <= DWORD_SERIALIZE_SIZE(4) -> while not executed, ioBuf untouched
    EXPECT_NO_FATAL_FAILURE(HdcChannelBase::ReadStream(stream, 3, &buf));
    ch.AdminChannel(OP_REMOVE, cid, nullptr);
    delete hOut;
}

// ReadStream: nread > 0 with size==0 (wrong magic or zero size field) -> size-check branch
HWTEST_F(HdcChannelBaseTest, ReadStream_NreadPositive_ZeroSizeField_NoCrash, TestSize.Level0)
{
    TestableChannel ch(true, "127.0.0.1:5055", &loop);
    HChannel hOut = nullptr;
    uint32_t cid = ch.PubMallocChannel(&hOut);
    ASSERT_NE(hOut, nullptr);
    // Allocate ioBuf and fill an all-zero size field (simulating data already read in)
    hOut->ioBuf = new uint8_t[64]();
    hOut->bufSize = 64;
    hOut->availTailIndex = 0;
    HdcStream *stream = reinterpret_cast<HdcStream *>(&hOut->hWorkTCP);
    HdcBuffer buf = HdcBufInit(reinterpret_cast<char *>(hOut->ioBuf), 8);
    EXPECT_NO_FATAL_FAILURE(HdcChannelBase::ReadStream(stream, 8, &buf));
    delete[] hOut->ioBuf;
    hOut->ioBuf = nullptr;
    ch.AdminChannel(OP_REMOVE, cid, nullptr);
    delete hOut;
}

// ===== PushAsyncMessage methods =====

// PushAsyncMessage: method = 0 (unknown) -> must not crash
HWTEST_F(HdcChannelBaseTest, PushAsyncMessage_MethodZero_NoCrash, TestSize.Level0)
{
    HdcChannelBase ch(true, "127.0.0.1:5055", &loop);
    uint8_t d = 1;
    EXPECT_NO_FATAL_FAILURE(ch.PushAsyncMessage(123, 0, &d, sizeof(d)));
}

// PushAsyncMessage: method = ASYNC_FREE_CHANNEL -> must not crash
HWTEST_F(HdcChannelBaseTest, PushAsyncMessage_AsyncFreeChannel_NoCrash, TestSize.Level0)
{
    HdcChannelBase ch(true, "127.0.0.1:5055", &loop);
    EXPECT_NO_FATAL_FAILURE(ch.PushAsyncMessage(456, ASYNC_FREE_CHANNEL, nullptr, 0));
}

// PushAsyncMessage: with data -> must not crash
HWTEST_F(HdcChannelBaseTest, PushAsyncMessage_WithData_NoCrash, TestSize.Level0)
{
    HdcChannelBase ch(true, "127.0.0.1:5055", &loop);
    uint8_t data[16] = {0};
    EXPECT_NO_FATAL_FAILURE(ch.PushAsyncMessage(789, 1, data, sizeof(data)));
}

// PushAsyncMessage: dataSize = 0 -> must not crash
HWTEST_F(HdcChannelBaseTest, PushAsyncMessage_ZeroData_NoCrash, TestSize.Level0)
{
    HdcChannelBase ch(true, "127.0.0.1:5055", &loop);
    EXPECT_NO_FATAL_FAILURE(ch.PushAsyncMessage(111, ASYNC_FREE_CHANNEL, nullptr, 0));
}

// PushAsyncMessage: null data with dataSize > 0 -> must not crash (memcpy_s failure branch)
HWTEST_F(HdcChannelBaseTest, PushAsyncMessage_NullData_NoCrash, TestSize.Level0)
{
    HdcChannelBase ch(true, "127.0.0.1:5055", &loop);
    EXPECT_NO_FATAL_FAILURE(ch.PushAsyncMessage(222, 1, nullptr, 16));
}

// ===== SendWithCmd parameters =====
// SendWithCmd: size = 0 -> must not crash
HWTEST_F(HdcChannelBaseTest, SendWithCmd_ZeroSize_NoCrash, TestSize.Level0)
{
    HdcChannelBase ch(true, "127.0.0.1:5055", &loop);
    uint8_t d = 0;
    EXPECT_NO_FATAL_FAILURE(ch.SendWithCmd(4321, 0, &d, 0));
}

// SendWithCmd: null buf -> must not crash
HWTEST_F(HdcChannelBaseTest, SendWithCmd_NullBuf_NoCrash, TestSize.Level0)
{
    HdcChannelBase ch(true, "127.0.0.1:5055", &loop);
    EXPECT_NO_FATAL_FAILURE(ch.SendWithCmd(4321, 0, nullptr, 4));
}

// ===== Send parameters =====
// Send: unknown channelId -> must not crash
HWTEST_F(HdcChannelBaseTest, Send_UnknownChannel_NoCrash, TestSize.Level0)
{
    TestableChannel ch(true, "127.0.0.1:5055", &loop);
    uint8_t d = 0;
    EXPECT_NO_FATAL_FAILURE(ch.PubSend(9999, &d, sizeof(d)));
}

// Send: size = 0 -> must not crash
HWTEST_F(HdcChannelBaseTest, Send_ZeroSize_NoCrash, TestSize.Level0)
{
    TestableChannel ch(true, "127.0.0.1:5055", &loop);
    uint8_t d = 0;
    EXPECT_NO_FATAL_FAILURE(ch.PubSend(9999, &d, 0));
}

// ===== SendChannel parameters =====
// SendChannel: size < 0 -> invalid size branch
HWTEST_F(HdcChannelBaseTest, SendChannel_NegativeSize_NoCrash, TestSize.Level0)
{
    TestableChannel ch(true, "127.0.0.1:5055", &loop);
    auto hChannel = new HdcChannel();
    hChannel->ref.store(0);
    uint8_t d = 0;
    EXPECT_NO_FATAL_FAILURE(ch.PubSendChannel(hChannel, &d, -1));
    delete hChannel;
}

// SendChannel: size = 0 -> zero-length branch
HWTEST_F(HdcChannelBaseTest, SendChannel_ZeroSize_NoCrash, TestSize.Level0)
{
    TestableChannel ch(true, "127.0.0.1:5055", &loop);
    auto hChannel = new HdcChannel();
    hChannel->ref.store(0);
    uint8_t d = 0;
    EXPECT_NO_FATAL_FAILURE(ch.PubSendChannel(hChannel, &d, 0));
    delete hChannel;
}

// SendChannel: valid channel but not connected -> else branch deletes data
HWTEST_F(HdcChannelBaseTest, SendChannel_ValidChannel_NotConnected_NoCrash, TestSize.Level0)
{
    TestableChannel ch(true, "127.0.0.1:5055", &loop);
    HChannel hOut = nullptr;
    uint32_t cid = ch.PubMallocChannel(&hOut);
    ASSERT_NE(hOut, nullptr);
    uint8_t data[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    EXPECT_NO_FATAL_FAILURE(ch.PubSendChannel(hOut, data, sizeof(data)));
    ch.AdminChannel(OP_REMOVE, cid, nullptr);
    delete hOut;
}

// ===== SendChannelWithCmd parameters =====
// SendChannelWithCmd: size < 0 -> early return
HWTEST_F(HdcChannelBaseTest, SendChannelWithCmd_NegativeSize_NoCrash, TestSize.Level0)
{
    TestableChannel ch(true, "127.0.0.1:5055", &loop);
    auto hChannel = new HdcChannel();
    hChannel->ref.store(0);
    uint8_t d = 0;
    EXPECT_NO_FATAL_FAILURE(ch.PubSendChannelWithCmd(hChannel, 0, &d, -1));
    delete hChannel;
}

// SendChannelWithCmd: size = 0 -> writes only the commandFlag
HWTEST_F(HdcChannelBaseTest, SendChannelWithCmd_ZeroSize_NoCrash, TestSize.Level0)
{
    TestableChannel ch(true, "127.0.0.1:5055", &loop);
    auto hChannel = new HdcChannel();
    hChannel->ref.store(0);
    uint8_t d = 0;
    EXPECT_NO_FATAL_FAILURE(ch.PubSendChannelWithCmd(hChannel, CMD_KERNEL_ECHO, &d, 0));
    delete hChannel;
}

// ===== EchoToClient parameters =====
// EchoToClient: size = 0 -> must not crash
HWTEST_F(HdcChannelBaseTest, EchoToClient_ZeroSize_NoCrash, TestSize.Level0)
{
    TestableChannel ch(true, "127.0.0.1:5055", &loop);
    auto hChannel = new HdcChannel();
    hChannel->ref.store(0);
    uint8_t d = 0;
    EXPECT_NO_FATAL_FAILURE(ch.PubEchoToClient(hChannel, &d, 0));
    delete hChannel;
}

// EchoToClient: valid channel with hChildWorkTCP uninitialised -> else branch
HWTEST_F(HdcChannelBaseTest, EchoToClient_ValidChannel_NoCrash, TestSize.Level0)
{
    TestableChannel ch(true, "127.0.0.1:5055", &loop);
    HChannel hOut = nullptr;
    uint32_t cid = ch.PubMallocChannel(&hOut);
    ASSERT_NE(hOut, nullptr);
    uint8_t data[4] = {'t', 'e', 's', 't'};
    EXPECT_NO_FATAL_FAILURE(ch.PubEchoToClient(hOut, data, sizeof(data)));
    ch.AdminChannel(OP_REMOVE, cid, nullptr);
    delete hOut;
}

// ===== EchoToAllChannelsViaSessionId =====

// EchoToAll: channels exist but targetSessionId does not match -> must not crash
HWTEST_F(HdcChannelBaseTest, EchoToAll_NoMatchingSid_NoCrash, TestSize.Level0)
{
    HdcChannelBase ch(true, "127.0.0.1:5055", &loop);
    auto hChannel = new HdcChannel();
    hChannel->channelId = 55;
    hChannel->isDead = false;
    hChannel->targetSessionId = 100;
    hChannel->ref.store(0);
    ch.AdminChannel(OP_ADD, 55, hChannel);
    EXPECT_NO_FATAL_FAILURE(ch.EchoToAllChannelsViaSessionId(999, "hello"));
    ch.AdminChannel(OP_REMOVE, 55, nullptr);
    delete hChannel;
}

// ===== GetChannelHandshake =====
// GetChannelHandshake: with a key -> returns non-empty, key is filled
HWTEST_F(HdcChannelBaseTest, GetChannelHandshake_WithKey_ReturnsValid, TestSize.Level0)
{
    HdcChannelBase ch(true, "127.0.0.1:5055", &loop);
    string key = "127.0.0.1:5055";
    auto v = ch.GetChannelHandshake(key);
    EXPECT_FALSE(v.empty());
    // banner is HANDSHAKE_MESSAGE, length does not exceed 12
    size_t bannerLen = HANDSHAKE_MESSAGE.size();
    ASSERT_GE(v.size(), bannerLen);
    EXPECT_EQ(string(reinterpret_cast<const char *>(v.data()), bannerLen), HANDSHAKE_MESSAGE);
}

// GetChannelHandshake: overlong key -> strcpy_s fails -> returns empty
HWTEST_F(HdcChannelBaseTest, GetChannelHandshake_OverlongKey_ReturnsEmpty, TestSize.Level0)
{
    HdcChannelBase ch(true, "127.0.0.1:5055", &loop);
    string key(MAX_CONNECTKEY_SIZE + 10, 'x');
    auto v = ch.GetChannelHandshake(key);
    EXPECT_TRUE(v.empty());
}

// ===== FreeChannel =====
// FreeChannel: with an existing channel -> FreeChannel marks isDead
HWTEST_F(HdcChannelBaseTest, FreeChannel_ExistingChannel_NoCrash, TestSize.Level0)
{
    TestableChannel ch(true, "127.0.0.1:5055", &loop);
    HChannel hOut = nullptr;
    uint32_t cid = ch.PubMallocChannel(&hOut);
    ASSERT_NE(hOut, nullptr);
    EXPECT_NO_FATAL_FAILURE(ch.FreeChannel(cid));
    // channel is now marked dead, remove from map to prevent double-free in destructor
    ch.AdminChannel(OP_REMOVE, cid, nullptr);
    delete hOut;
}

// ===== MallocChannel =====
// MallocChannel: success -> returns >0, hOutChannel is filled
HWTEST_F(HdcChannelBaseTest, MallocChannel_Success_ReturnsChannelId, TestSize.Level0)
{
    TestableChannel ch(true, "127.0.0.1:5055", &loop);
    HChannel hOut = nullptr;
    uint32_t cid = ch.PubMallocChannel(&hOut);
    EXPECT_GT(cid, 0u);
    EXPECT_NE(hOut, nullptr);
    EXPECT_EQ(hOut->channelId, cid);
    ch.AdminChannel(OP_REMOVE, cid, nullptr);
    delete hOut;
}

// MallocChannel: client mode (isServerOrClient=false) -> channelId not incremented
HWTEST_F(HdcChannelBaseTest, MallocChannel_ClientMode_ReturnsChannelId, TestSize.Level0)
{
    TestableChannel ch(false, "127.0.0.1:5055", &loop);
    HChannel hOut = nullptr;
    uint32_t cid = ch.PubMallocChannel(&hOut);
    EXPECT_GT(cid, 0u);
    EXPECT_NE(hOut, nullptr);
    ch.AdminChannel(OP_REMOVE, cid, nullptr);
    delete hOut;
}

// ===== Constructor parameters =====
// Ctor: IPv6 address -> must not crash
HWTEST_F(HdcChannelBaseTest, Constructor_IPv6Addr_NoCrash, TestSize.Level0)
{
    ASSERT_NO_FATAL_FAILURE(HdcChannelBase ch(true, "::1:5055", &loop));
}

// Ctor: invalid port (non-numeric) -> SetChannelTCPString fails -> must not crash
HWTEST_F(HdcChannelBaseTest, Constructor_InvalidPort_NoCrash, TestSize.Level0)
{
    ASSERT_NO_FATAL_FAILURE(HdcChannelBase ch(true, "127.0.0.1:abc", &loop));
}

// Ctor: port 0 -> SetChannelTCPString fails -> must not crash
HWTEST_F(HdcChannelBaseTest, Constructor_ZeroPort_NoCrash, TestSize.Level0)
{
    ASSERT_NO_FATAL_FAILURE(HdcChannelBase ch(true, "127.0.0.1:0", &loop));
}
}  // namespace Hdc
