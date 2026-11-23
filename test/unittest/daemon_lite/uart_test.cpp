/*
 * Copyright (c) 2021 Huawei Device Co., Ltd.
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

#include "uart_test.h"

#include <random>

using namespace testing::ext;
using ::testing::_;
using ::testing::AnyNumber;
using ::testing::Return;
using namespace testing;

namespace Hdc {
class HdcUARTBaseTest : public testing::Test {
public:
    static void SetUpTestCase(void);
    static void TearDownTestCase(void);
    void SetUp();
    void TearDown();
    std::default_random_engine rnd;

    bool MakeData(std::vector<uint8_t> &data, UartHead &head);
    bool MakeRndData(std::vector<uint8_t> &data, uint32_t sessionId);
    bool MakeDemoData(std::vector<uint8_t> &data, uint32_t sessionId);

    static constexpr uint32_t SERVER_ID = 1235;
    static constexpr uint32_t DAEMON_SESSION_ID = 1236;
    static constexpr uint32_t PACKAGE_INDEX = 1237;
    std::unique_ptr<HdcUART> serverHdcUart;
    std::unique_ptr<HdcSession> server;
    std::unique_ptr<HdcUART> daemonHdcUart;
    std::unique_ptr<HdcSession> daemon;
    const std::string testString = "HDC_UART_TEST";

    class MockHdcSessionBase : public HdcSessionBase {
        explicit MockHdcSessionBase(bool serverOrDaemon) : HdcSessionBase(serverOrDaemon) {};
        MOCK_METHOD1(FreeSession, void(const uint32_t));
    } mockSessionBase;

    class MockBaseInterface : public ExternInterface {
    public:
        std::vector<uint8_t> expectUserData;

        MOCK_METHOD3(UvTcpInit, int(HdcLoop *, HdcTcp *, int));
        MOCK_METHOD3(UvRead, int(HdcStream *, HdcAllocCb, HdcReadCb));
        MOCK_METHOD3(SendToStream, int(HdcStream *, const uint8_t *, const int));
    } mockInterface;

    // this mock use to test SendUARTBlock
    // it will check from SendUARTRaw for data format and content
    class MockHdcUARTBase : public HdcUARTBase {
    public:
        std::vector<uint8_t> expectRawData;
        MOCK_METHOD2(SendUartSoftReset, void(HSession, uint32_t));
        MOCK_METHOD1(ResetOldSession, void(uint32_t));
        MOCK_METHOD3(RequestSendPackage, void(uint8_t *, const size_t, bool));
        MOCK_METHOD1(ProcessResponsePackage, void(const UartHead &));
        MOCK_METHOD3(ResponseUartTrans, void(uint32_t, uint32_t, UartProtocolOption));
        MOCK_METHOD3(UartToHdcProtocol, int(HdcStream *, uint8_t *, int));
        MOCK_METHOD1(OnTransferError, void(const HSession));
        MOCK_METHOD1(OnTransferErrorRaw, void(const HSession));
        MOCK_METHOD2(GetSession, HSession(uint32_t, bool));
        MOCK_METHOD1(ClearUARTOutMap, void(uint32_t));

        MockHdcUARTBase(HdcSessionBase &mockSessionBaseIn, MockBaseInterface &interfaceIn)
            : HdcUARTBase(mockSessionBaseIn, interfaceIn) {};
    } mockUARTBase;
#if HDC_HOST
    static constexpr bool serverOrDaemon = true;
#else
    static constexpr bool serverOrDaemon = false;
#endif
    HdcUARTBaseTest()
        : mockSessionBase(serverOrDaemon), mockUARTBase(mockSessionBase, mockInterface)
    {
    }
    const std::vector<size_t> testPackageSize = {
        0u,
        1u,
        MAX_UART_SIZE_IOBUF - 1u,
        MAX_UART_SIZE_IOBUF,
        MAX_UART_SIZE_IOBUF + 1u,
        MAX_UART_SIZE_IOBUF * 2u - 1u,
        MAX_UART_SIZE_IOBUF * 2u,
        MAX_UART_SIZE_IOBUF * 2u + 1u,
        MAX_UART_SIZE_IOBUF * 3u + 1u,
        MAX_UART_SIZE_IOBUF * 4u + 1u,
    };
};

void HdcUARTBaseTest::SetUpTestCase()
{
#ifdef UT_DEBUG
    Hdc::Base::SetLogLevel(LOG_ALL);
#else
    Hdc::Base::SetLogLevel(LOG_OFF);
#endif
}

void HdcUARTBaseTest::TearDownTestCase() {}

void HdcUARTBaseTest::SetUp()
{
    serverHdcUart = std::make_unique<HdcUART>();
    server = std::make_unique<HdcSession>();
    server->serverOrDaemon = true;
    server->sessionId = SERVER_ID;
    server->hUART = serverHdcUart.get();

    daemonHdcUart = std::make_unique<HdcUART>();
    daemon = std::make_unique<HdcSession>();
    daemon->serverOrDaemon = false;
    daemon->sessionId = DAEMON_SESSION_ID;
    daemon->hUART = daemonHdcUart.get();

    mockInterface.expectUserData.clear();
}

void HdcUARTBaseTest::TearDown() {}

bool HdcUARTBaseTest::MakeRndData(std::vector<uint8_t> &data, uint32_t sessionId)
{
    UartHead head;
    head.option = PKG_OPTION_TAIL;
    head.sessionId = sessionId;
    head.packageIndex = PACKAGE_INDEX;

    if (data.empty()) {
        const int MaxTestBufSize = MAX_UART_SIZE_IOBUF * 2 + 2;
        data.resize(MaxTestBufSize);
    }
    const constexpr int mod = 100;
    std::generate(data.begin(), data.end(), [&]() { return rnd() % mod; });
    return MakeData(data, head);
}

bool HdcUARTBaseTest::MakeDemoData(std::vector<uint8_t> &data, uint32_t sessionId)
{
    UartHead head;
    head.option = PKG_OPTION_TAIL;
    head.sessionId = sessionId;
    head.packageIndex = PACKAGE_INDEX;

    data.resize(sizeof(UartHead) + testString.size());
    head.dataSize = testString.size();

    return MakeData(data, head);
}

bool HdcUARTBaseTest::MakeData(std::vector<uint8_t> &data, UartHead &head)
{
    // head
    if (memcpy_s(data.data(), data.size(), &head, sizeof(UartHead)) != EOK) {
        return false;
    }

    // data
    unsigned char *dataPtr = data.data() + sizeof(UartHead);
    size_t dataSize = data.size() - sizeof(UartHead);
    if (memcpy_s(dataPtr, dataSize, testString.data(), testString.size()) != EOK) {
        return false;
    }

    return true;
}

/*
 * @tc.name: SendUARTRaw
 * @tc.desc: Virtual function verification
 * @tc.type: FUNC
 */
HWTEST_F(HdcUARTBaseTest, SendUARTRaw, TestSize.Level1)
{
    HSession hSession = nullptr;
    unsigned char dummyData[] = "1234567980";
    uint8_t *dummyPtr = static_cast<unsigned char *>(&dummyData[0]);
    int dummySize = sizeof(dummyData);
    EXPECT_CALL(mockUARTBase, GetSession).Times(1);
    EXPECT_EQ(mockUARTBase.SendUARTRaw(hSession, dummyPtr, dummySize), 0);
}

/*
 * @tc.name: ResetOldSession
 * @tc.desc: Virtual function verification
 * @tc.type: FUNC
 */
HWTEST_F(HdcUARTBaseTest, ResetOldSession, TestSize.Level1)
{
    EXPECT_CALL(mockUARTBase, ResetOldSession).WillRepeatedly([&](uint32_t sessionId) {
        mockUARTBase.HdcUARTBase::ResetOldSession(sessionId);
    });
    const uint32_t sessionId = 12345;
    EXPECT_CALL(mockUARTBase, ResetOldSession(sessionId)).Times(1);
    mockUARTBase.ResetOldSession(sessionId);
}

/*
 * @tc.name: SendUartSoftReset
 * @tc.desc: Virtual function verification
 * @tc.type: FUNC
 */
HWTEST_F(HdcUARTBaseTest, SendUartSoftReset, TestSize.Level1)
{
    EXPECT_CALL(mockUARTBase, SendUartSoftReset)
        .WillRepeatedly([&](HSession hUART, uint32_t sessionId) {
            mockUARTBase.HdcUARTBase::SendUartSoftReset(hUART, sessionId);
        });
    HSession hSession = nullptr;
    uint32_t sessionId = 1234567980;
    EXPECT_CALL(mockUARTBase, SendUartSoftReset(hSession, sessionId)).Times(1);
    mockUARTBase.SendUartSoftReset(hSession, sessionId);
}

/*
 * @tc.name: SendUARTBlock
 * @tc.desc: Check the data sub-package function, package content, header content.
 * @tc.type: FUNC
 */
HWTEST_F(HdcUARTBaseTest, SendUARTBlock, TestSize.Level1)
{
    std::vector<uint8_t> sourceData(testPackageSize.back());
    MakeRndData(sourceData, server->sessionId);
    ASSERT_GE(sourceData.size(), testPackageSize.back());
    for (size_t i = 0; i < testPackageSize.size(); i++) {
        size_t maxSendSize = MAX_UART_SIZE_IOBUF - sizeof(UartHead);
        int sendTimes =
            (testPackageSize[i] / maxSendSize) + (testPackageSize[i] % maxSendSize > 0 ? 1 : 0);
        if (testPackageSize[i] == 0) {
            sendTimes = 1; // we allow send empty package
        }
        const uint8_t *sourceDataPoint = sourceData.data();
        size_t sendOffset = 0;
        EXPECT_CALL(mockUARTBase, RequestSendPackage(_, Le(MAX_UART_SIZE_IOBUF), true))
            .Times(sendTimes)
            .WillRepeatedly(Invoke([&](uint8_t *data, const size_t length, bool queue) {
                // must big thean head
                ASSERT_GE(length, sizeof(UartHead));

                // check head
                const void *pHead = static_cast<const void *>(data);
                const UartHead *pUARTHead = static_cast<const UartHead *>(pHead);

                // magic check
                ASSERT_EQ(pUARTHead->flag[0], 'H');
                ASSERT_EQ(pUARTHead->flag[1], 'W');

                // sessionId always should this one
                ASSERT_EQ(pUARTHead->sessionId, server->sessionId);

                // check data size in head
                ASSERT_EQ(pUARTHead->dataSize, length - sizeof(UartHead));
                sendOffset += pUARTHead->dataSize;
                ASSERT_LE(sendOffset, testPackageSize[i]);

                // check data
                const uint8_t *pData = (data + sizeof(UartHead));

                // expectData_ only have data info . not include head
                for (uint32_t i = 0; i < pUARTHead->dataSize; i++) {
                    ASSERT_EQ(sourceDataPoint[i], pData[i]);
                }
                // after check ,move the pointer for next
                sourceDataPoint += pUARTHead->dataSize;

                printf("check %zu bytes\n", length);
            }));
        ASSERT_EQ(mockUARTBase.SendUARTData(server.get(), sourceData.data(), testPackageSize[i]),
                  static_cast<int>(testPackageSize[i]));
        ASSERT_EQ(sendOffset, testPackageSize[i]);
    }
}

/*
 * @tc.name: UartSendToHdcStream
 * @tc.desc: Check the behavior of the UartSendToHdcStream function
 *           buf does not reach the head length
 * @tc.type: FUNC
 */
HWTEST_F(HdcUARTBaseTest, UartSendToHdcStreamLessBuff, TestSize.Level1)
{
    std::vector<uint8_t> data;
    MakeRndData(data, server->sessionId);

    for (unsigned int i = 0; i < sizeof(UartHead); i++) {
        EXPECT_CALL(mockUARTBase, ResponseUartTrans).Times(0);
        ASSERT_EQ(mockUARTBase.UartSendToHdcStream(server.get(), data.data(), i), false);
    }
    for (unsigned int i = 0; i < sizeof(UartHead); i++) {
        EXPECT_CALL(mockUARTBase, ResponseUartTrans).Times(0);
        ASSERT_EQ(mockUARTBase.UartSendToHdcStream(daemon.get(), data.data(), i), false);
    }
}

/*
 * @tc.name: UartSendToHdcStream
 * @tc.desc: Check the behavior of the UartSendToHdcStream function
 *           magic head is not correct
 * @tc.type: FUNC
 */
HWTEST_F(HdcUARTBaseTest, UartSendToHdcStreamBadMagic, TestSize.Level1)
{
    std::vector<uint8_t> sourceData(testPackageSize.back());
    std::generate(sourceData.begin(), sourceData.end(), [&]() { return rnd() % 100; });
    for (size_t i = 0; i < testPackageSize.size() and testPackageSize[i] >= sizeof(UartHead); i++) {
        EXPECT_CALL(mockUARTBase, ResponseUartTrans(_, _, PKG_OPTION_NAK)).Times(1);
        ASSERT_EQ(
            mockUARTBase.UartSendToHdcStream(server.get(), sourceData.data(), testPackageSize[i]),
            false);
    }

    for (size_t i = 0; i < testPackageSize.size() and testPackageSize[i] >= sizeof(UartHead); i++) {
        EXPECT_CALL(mockUARTBase, ResponseUartTrans(_, _, PKG_OPTION_NAK))
            .Times(testPackageSize[i] > sizeof(UartHead) ? 1 : 0);
        ASSERT_EQ(
            mockUARTBase.UartSendToHdcStream(daemon.get(), sourceData.data(), testPackageSize[i]),
            false);
    }
}

/*
 * @tc.name: UartSendToHdcStream
 * @tc.desc: Check the behavior of the UartSendToHdcStream function
 *           head buffer merge multiple times
 * @tc.type: FUNC
 */
HWTEST_F(HdcUARTBaseTest, UartSendToHdcStreamAppend, TestSize.Level1)
{
    std::vector<uint8_t> data;
    ASSERT_TRUE(MakeDemoData(data, server->sessionId));

    // send head one by one
    for (unsigned int i = 0; i < sizeof(UartHead); i++) {
        ASSERT_EQ(mockUARTBase.UartSendToHdcStream(server.get(), &data.data()[i],
            sizeof(data.data()[i])), false);
    }

    // send content data  one by one
#if HDC_HOST
    EXPECT_CALL(mockUARTBase, UartToHdcProtocol).Times(0);
#else
    EXPECT_CALL(mockInterface, SendToStream).Times(0);
#endif
    for (unsigned int i = sizeof(UartHead); i < data.size(); i++) {
        ASSERT_EQ(mockUARTBase.UartSendToHdcStream(server.get(), &data.data()[i],
            sizeof(data.data()[i])), false);
        if (i + 1 == data.size()) {
            // if this is the last one , buf will clear after send
        } else {
        }
    }
}

/*
 * @tc.name: UartSendToHdcStream
 * @tc.desc: Check the behavior of the UartSendToHdcStream function
 *           soft reset when session id is not correct
 * @tc.type: FUNC
 */
HWTEST_F(HdcUARTBaseTest, UartSendToHdcStreamDiffSession, TestSize.Level1)
{
    bool sendResult = false;

    std::vector<uint8_t> data;
    ASSERT_TRUE(MakeDemoData(data, server->sessionId));

    std::vector<uint8_t> dataDiffSession;
    // here we make a server session
    uint32_t diffSessionId = server->sessionId + 1;
    ASSERT_TRUE(MakeDemoData(dataDiffSession, diffSessionId));

    // same session
    EXPECT_CALL(mockUARTBase, SendUartSoftReset(server.get(), server->sessionId)).Times(0);
    EXPECT_CALL(mockUARTBase, UartToHdcProtocol).Times(1);

    sendResult = mockUARTBase.UartSendToHdcStream(server.get(), data.data(), data.size());
    ASSERT_TRUE(sendResult);
    ASSERT_FALSE(server->hUART->resetIO);

    // diff session but not server serversession
    // SendUartSoftReset should only happend from server to daemon
    EXPECT_CALL(mockUARTBase, SendUartSoftReset(daemon.get(), server->sessionId)).Times(0);
    EXPECT_CALL(mockInterface, SendToStream).Times(0);
    sendResult = mockUARTBase.UartSendToHdcStream(daemon.get(), data.data(), data.size());
    ASSERT_TRUE(sendResult);
    ASSERT_FALSE(server->hUART->resetIO);

    // diff session should set reset resetIO to true
    // and also call SendUartSoftReset
    // here we use daemonSession_ with server_->sessionId (it's different)
    EXPECT_CALL(mockUARTBase, SendUartSoftReset(server.get(), diffSessionId)).Times(1);

    sendResult = mockUARTBase.UartSendToHdcStream(server.get(), dataDiffSession.data(),
                                                  dataDiffSession.size());
    ASSERT_FALSE(sendResult);
    ASSERT_TRUE(server->hUART->resetIO);
}
/*
 * @tc.name: ReadyForWorkThread
 * @tc.desc: Check the behavior of the ReadyForWorkThread function
 * @tc.type: FUNC
 */
HWTEST_F(HdcUARTBaseTest, ReadyForWorkThread, TestSize.Level1)
{
    HdcSession session;
    HdcSessionBase sessionBase(true);
    session.classInstance = &sessionBase;
    auto loop = &session.childLoop;
    auto tcp = &session.dataPipe[STREAM_WORK];
    session.dataFd[STREAM_WORK] = rnd();
    auto socket = session.dataFd[STREAM_WORK];
    auto alloc = sessionBase.AllocCallback;
    auto cb = HdcUARTBase::ReadDataFromUARTStream;

    EXPECT_CALL(mockInterface, UvTcpInit(loop, tcp, socket)).Times(1);
    EXPECT_CALL(mockInterface, UvRead((HdcStream *)tcp, alloc, cb)).Times(1);
    EXPECT_EQ(mockUARTBase.ReadyForWorkThread(&session), true);

    EXPECT_CALL(mockInterface, UvTcpInit(loop, tcp, socket)).Times(1).WillOnce(Return(-1));
    EXPECT_CALL(mockInterface, UvRead).Times(0);
    EXPECT_EQ(mockUARTBase.ReadyForWorkThread(&session), false);

    EXPECT_CALL(mockInterface, UvTcpInit(loop, tcp, socket)).Times(1);
    EXPECT_CALL(mockInterface, UvRead).Times(1).WillOnce(Return(-1));
    EXPECT_EQ(mockUARTBase.ReadyForWorkThread(&session), false);
}

/*
 * @tc.name: ReadDataFromUARTStream
 * @tc.desc: Check the behavior of the ReadDataFromUARTStream function
 * @tc.type: FUNC
 */
HWTEST_F(HdcUARTBaseTest, ReadDataFromUARTStream, TestSize.Level1)
{
    HdcStream uvStream{};
    HdcSession hdcSession;
    HdcUART uart;
    constexpr uint32_t testSessionId = 0x1234;
    hdcSession.sessionId = testSessionId;
    uint8_t dummyArray[] = {1, 2, 3, 4};
    uart.streamSize = sizeof(dummyArray);
    uint8_t *dummPtr = dummyArray;
    ssize_t dummySize = sizeof(dummyArray);
    class MockHdcSessionBase : public HdcSessionBase {
    public:
        MOCK_METHOD3(FetchIOBuf, int(HSession, uint8_t *, int));
        explicit MockHdcSessionBase(bool server) : HdcSessionBase(server) {}
    } mockSession(true);
    hdcSession.classInstance = static_cast<void *>(&mockSession);
    hdcSession.classModule = &mockUARTBase;
    hdcSession.ioBuf = dummPtr;
    hdcSession.hUART = &uart;

    uvStream.data = static_cast<void *>(&hdcSession);

    EXPECT_CALL(mockSession, FetchIOBuf(&hdcSession, dummPtr, dummySize)).Times(1);
    HdcUARTBase::ReadDataFromUARTStream(&uvStream, dummySize, nullptr);

    uart.streamSize = sizeof(dummyArray);
    EXPECT_CALL(mockSession, FetchIOBuf(&hdcSession, dummPtr, dummySize))
        .Times(1)
        .WillOnce(Return(-1));
    EXPECT_CALL(mockUARTBase, ResponseUartTrans(_, _, PKG_OPTION_FREE)).Times(1);
    HdcUARTBase::ReadDataFromUARTStream(&uvStream, dummySize, nullptr);
}

/*
 * @tc.name: UartToHdcProtocol
 * @tc.desc: Check the behavior of the UartToHdcProtocol function
 * @tc.type: FUNC
 */
HWTEST_F(HdcUARTBaseTest, UartToHdcProtocol, TestSize.Level1)
{
    HdcStream stream{};
    HdcSession session;
    const int MaxTestBufSize = MAX_UART_SIZE_IOBUF * 2 + 2;
    std::vector<uint8_t> data(MaxTestBufSize);
    std::generate(data.begin(), data.end(), [&]() { return rnd() % 100; });
    EXPECT_CALL(mockUARTBase, UartToHdcProtocol)
        .WillRepeatedly([&](HdcStream *stream, uint8_t *data, int dataSize) {
            return mockUARTBase.HdcUARTBase::UartToHdcProtocol(stream, data, dataSize);
        });

    stream.data = &session;

    // have socket
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, session.dataFd), 0);
    EXPECT_EQ(mockUARTBase.UartToHdcProtocol(&stream, data.data(), data.size()),
              signed(data.size()));
    std::string recvBuf;
    recvBuf.resize(data.size());
    read(session.dataFd[STREAM_WORK], recvBuf.data(), recvBuf.size());
    EXPECT_EQ(memcpy_s(recvBuf.data(), recvBuf.size(), data.data(), data.size()), 0);

    // close one of pair
    EXPECT_EQ(close(session.dataFd[STREAM_MAIN]), 0);
    EXPECT_EQ(mockUARTBase.UartToHdcProtocol(&stream, data.data(), data.size()), ERR_IO_FAIL);

    // close two of pair
    EXPECT_EQ(close(session.dataFd[STREAM_WORK]), 0);
    EXPECT_EQ(mockUARTBase.UartToHdcProtocol(&stream, data.data(), data.size()), ERR_IO_FAIL);
}

/*
 * @tc.name: ValidateUartPacket
 * @tc.desc: Check the behavior of the ValidateUartPacket function
 * @tc.type: FUNC
 */
HWTEST_F(HdcUARTBaseTest, ValidateUartPacket, TestSize.Level1)
{
    uint32_t sessionId = 0;
    uint32_t packageIndex = 0;
    constexpr uint32_t sessionIdTest = 1234;
    constexpr uint32_t dataSizeTest = MAX_UART_SIZE_IOBUF / 2;
    constexpr uint32_t packageIndexTest = 123;
    size_t pkgLenth = 0;
    UartHead testHead;
    testHead.flag[0] = PACKET_FLAG.at(0);
    testHead.flag[1] = PACKET_FLAG.at(1);
    uint8_t *bufPtr = reinterpret_cast<uint8_t *>(&testHead);
    testHead.sessionId = sessionIdTest;
    testHead.dataSize = dataSizeTest;
    testHead.packageIndex = packageIndexTest;
    UartHead *headPointer = nullptr;

    std::vector<uint8_t> buffer(MAX_UART_SIZE_IOBUF * 3);

    buffer.assign(bufPtr, bufPtr + sizeof(UartHead));
    headPointer = (UartHead *)buffer.data();
    headPointer->UpdateCheckSum();
    EXPECT_CALL(mockUARTBase, ProcessResponsePackage).Times(AnyNumber());
    EXPECT_CALL(mockUARTBase, ResponseUartTrans).Times(AnyNumber());
    EXPECT_EQ(mockUARTBase.ValidateUartPacket(buffer, sessionId, packageIndex, pkgLenth),
              RET_SUCCESS);

    testHead.flag[0] = PACKET_FLAG.at(0);
    buffer.assign(bufPtr, bufPtr + sizeof(UartHead));
    headPointer = (UartHead *)buffer.data();
    headPointer->UpdateCheckSum();
    EXPECT_EQ(mockUARTBase.ValidateUartPacket(buffer, sessionId, packageIndex, pkgLenth),
              RET_SUCCESS);

    testHead.flag[1] = PACKET_FLAG.at(1);
    buffer.assign(bufPtr, bufPtr + sizeof(UartHead));
    headPointer = (UartHead *)buffer.data();
    headPointer->UpdateCheckSum();
    EXPECT_EQ(mockUARTBase.ValidateUartPacket(buffer, sessionId, packageIndex, pkgLenth),
              RET_SUCCESS);
    EXPECT_EQ(sessionId, testHead.sessionId);
    EXPECT_EQ(pkgLenth, testHead.dataSize + sizeof(UartHead));

    testHead.dataSize = MAX_UART_SIZE_IOBUF * 2;
    buffer.assign(bufPtr, bufPtr + sizeof(UartHead));
    buffer.resize(testHead.dataSize + sizeof(UartHead));
    headPointer = (UartHead *)buffer.data();
    headPointer->UpdateCheckSum();
    EXPECT_EQ(mockUARTBase.ValidateUartPacket(buffer, sessionId, packageIndex, pkgLenth),
              ERR_BUF_OVERFLOW);

    testHead.dataSize = MAX_UART_SIZE_IOBUF * 1;
    buffer.assign(bufPtr, bufPtr + sizeof(UartHead));
    buffer.resize(testHead.dataSize + sizeof(UartHead));
    headPointer = (UartHead *)buffer.data();
    headPointer->UpdateCheckSum();
    EXPECT_EQ(mockUARTBase.ValidateUartPacket(buffer, sessionId, packageIndex, pkgLenth),
              ERR_BUF_OVERFLOW);

    testHead.dataSize = MAX_UART_SIZE_IOBUF / 2;
    buffer.assign(bufPtr, bufPtr + sizeof(UartHead));
    buffer.resize(testHead.dataSize + sizeof(UartHead));
    headPointer = (UartHead *)buffer.data();
    headPointer->UpdateCheckSum();
    EXPECT_EQ(mockUARTBase.ValidateUartPacket(buffer, sessionId, packageIndex, pkgLenth),
              RET_SUCCESS);
    EXPECT_EQ(sessionId, testHead.sessionId);
    EXPECT_EQ(pkgLenth, testHead.dataSize + sizeof(UartHead));

    testHead.option = PKG_OPTION_RESET;
    testHead.dataSize = MAX_UART_SIZE_IOBUF - sizeof(UartHead);
    buffer.assign(bufPtr, bufPtr + sizeof(UartHead));
    buffer.resize(testHead.dataSize + sizeof(UartHead));
    headPointer = (UartHead *)buffer.data();
    headPointer->UpdateCheckSum();

    EXPECT_CALL(mockUARTBase, ResetOldSession(sessionIdTest)).Times(1);
    EXPECT_EQ(mockUARTBase.ValidateUartPacket(buffer, sessionId, packageIndex, pkgLenth),
              ERR_IO_SOFT_RESET);

    testHead.option = PKG_OPTION_ACK;
    testHead.dataSize = MAX_UART_SIZE_IOBUF - sizeof(UartHead);
    buffer.assign(bufPtr, bufPtr + sizeof(UartHead));
    buffer.resize(testHead.dataSize + sizeof(UartHead));
    headPointer = (UartHead *)buffer.data();
    headPointer->UpdateCheckSum();
    EXPECT_CALL(mockUARTBase, ProcessResponsePackage).Times(1);
    EXPECT_EQ(mockUARTBase.ValidateUartPacket(buffer, sessionId, packageIndex, pkgLenth),
              RET_SUCCESS);
}

/*
 * @tc.name: ExternInterface
 * @tc.desc: Too many free functions, forcing increased coverage , just check not crash or not
 * successed
 * @tc.type: FUNC
 */
HWTEST_F(HdcUARTBaseTest, ExternInterface, TestSize.Level1)
{
    ExternInterface defaultInterface;
    HdcLoop dummyLoop{};
    HdcTcp server{};
    HdcTimer timer{};
    HdcLoopInit(&dummyLoop);
    HdcTimerInit(HdcDefaultLoop(), &timer);

    defaultInterface.SetTcpOptions(nullptr);
    EXPECT_NE(defaultInterface.SendToStream(nullptr, nullptr, 0), 0);
    EXPECT_NE(defaultInterface.UvTcpInit(HdcDefaultLoop(), &server, -1), 0);
    EXPECT_NE(defaultInterface.UvRead(nullptr, nullptr, nullptr), 0);
    // StartWorkThread 现在传播 HdcQueueWork 失败（patch 修复：loop 为空 → -EINVAL，
    // 不再虚报 0）
    EXPECT_NE(defaultInterface.StartWorkThread(nullptr, nullptr, nullptr, nullptr), 0);
    // TimerUvTask with a null callback fails inside HdcTimerStart and maps to false (0).
    EXPECT_EQ(defaultInterface.TimerUvTask(HdcDefaultLoop(), nullptr, nullptr), 0);
    EXPECT_NE(defaultInterface.UvTimerStart(&timer, nullptr, 0, 0), 0);
    // DelayDo no longer rejects a null callback (loop is valid), so it succeeds and returns true.
    EXPECT_NE(defaultInterface.DelayDo(HdcDefaultLoop(), 0, 0, "", nullptr, nullptr), 0);
    // HdcPipe was removed (P1 dead-code round); the close-on-unregistered-handle
    // path is exercised with the value-initialised server handle instead.
    defaultInterface.TryCloseHandle((HdcHandle *)&server, nullptr);
}

/*
 * @tc.name: GetUartSpeed
 * @tc.desc: Check the behavior of the GetUartSpeed function
 * successed
 * @tc.type: FUNC
 */
HWTEST_F(HdcUARTBaseTest, GetUartSpeed, TestSize.Level1)
{
    EXPECT_EQ(mockUARTBase.GetUartSpeed(UART_SPEED2400), B2400);
    EXPECT_EQ(mockUARTBase.GetUartSpeed(UART_SPEED4800), B4800);
    EXPECT_EQ(mockUARTBase.GetUartSpeed(UART_SPEED9600), B9600);
    EXPECT_EQ(mockUARTBase.GetUartSpeed(UART_SPEED115200), B115200);
    EXPECT_EQ(mockUARTBase.GetUartSpeed(UART_SPEED921600), B921600);
    EXPECT_EQ(mockUARTBase.GetUartSpeed(-1), B921600);
}

/*
 * @tc.name: GetUartBits
 * @tc.desc: Check the behavior of the GetUartSpeed function
 * successed
 * @tc.type: FUNC
 */
HWTEST_F(HdcUARTBaseTest, GetUartBits, TestSize.Level1)
{
    EXPECT_EQ(mockUARTBase.GetUartBits(UART_BIT1), CS7);
    EXPECT_EQ(mockUARTBase.GetUartBits(UART_BIT2), CS8);
    EXPECT_EQ(mockUARTBase.GetUartBits(-1), CS8);
}

/*
 * @tc.name: ToPkgIdentityString
 * @tc.desc: Check the behavior of the ToPkgIdentityString function
 * successed
 * @tc.type: FUNC
 */
HWTEST_F(HdcUARTBaseTest, ToPkgIdentityString, TestSize.Level1)
{
    const uint32_t sessionId = 12345;
    const uint32_t packageIndex = 54321;

    UartHead head;
    head.sessionId = sessionId;
    head.packageIndex = packageIndex;
    EXPECT_STREQ(head.ToPkgIdentityString().c_str(), "Id:1*****5pkgIdx:54321");
    EXPECT_STREQ(head.ToPkgIdentityString(true).c_str(), "R-Id:1*****5pkgIdx:54321");
}

/*
 * @tc.name: HandleOutputPkg
 * @tc.desc: Check the behavior of the HandleOutputPkg  function
 * successed
 * @tc.type: FUNC
 */
HWTEST_F(HdcUARTBaseTest, HandleOutputPkg, TestSize.Level1)
{
    const uint32_t sessionId = 12345;
    HdcUARTBase::HandleOutputPkg testPackage("key", sessionId, nullptr, 0);
    testPackage.sendTimePoint = std::chrono::steady_clock::now();
    std::string debugString = testPackage.ToDebugString();
    EXPECT_THAT(debugString, HasSubstr("pkgStatus"));
    EXPECT_THAT(debugString, Not(HasSubstr("sent")));

    testPackage.pkgStatus = HdcUARTBase::PKG_WAIT_RESPONSE;
    debugString = testPackage.ToDebugString();
    EXPECT_THAT(debugString, HasSubstr("pkgStatus"));
    EXPECT_THAT(debugString, HasSubstr("sent"));

    testPackage.response = true;
    debugString = testPackage.ToDebugString();
    EXPECT_THAT(debugString, HasSubstr("pkgStatus"));
    EXPECT_THAT(debugString, HasSubstr("NAK"));

    testPackage.response = true;
    testPackage.ack = true;
    debugString = testPackage.ToDebugString();
    EXPECT_THAT(debugString, HasSubstr("pkgStatus"));
    EXPECT_THAT(debugString, HasSubstr("ACK"));
}

/*
 * @tc.name: TransferStateMachine
 * @tc.desc: Check the behavior of the TransferStateMachine function
 * successed
 * @tc.type: FUNC
 */
HWTEST_F(HdcUARTBaseTest, TransferStateMachine, TestSize.Level1)
{
    HdcUARTBase::TransferStateMachine tsm;
    // case 1 timeout
    tsm.Request();
    EXPECT_EQ(tsm.requested, true);
    EXPECT_EQ(tsm.timeout, false);
    tsm.Sent();
    EXPECT_EQ(tsm.requested, true);
    EXPECT_EQ(tsm.timeout, true);
    tsm.Wait(); // not timeout
    EXPECT_EQ(tsm.requested, false);
    EXPECT_EQ(tsm.timeout, true);
    tsm.Wait(); // wait again until timeout
    EXPECT_EQ(tsm.timeout, false);

    // case 2 not timeout
    tsm.Request();
    EXPECT_EQ(tsm.requested, true);
    EXPECT_EQ(tsm.timeout, false);
    tsm.Wait();
    EXPECT_EQ(tsm.requested, false);
    EXPECT_EQ(tsm.timeout, false);
}

/*
 * @tc.name: TransferSlot
 * @tc.desc: Check the behavior of the TransferSlot   function
 * successed
 * @tc.type: FUNC
 */
HWTEST_F(HdcUARTBaseTest, TransferSlot, TestSize.Level1)
{
    const uint32_t sessionId = 12345;
    HdcUARTBase::TransferSlot slot;
    slot.Free(sessionId);
    EXPECT_THAT(slot.hasWaitPkg, Not(Contains(sessionId)));
    slot.Wait(sessionId);
    EXPECT_THAT(slot.hasWaitPkg, Contains(sessionId));
    slot.WaitFree();
    EXPECT_THAT(slot.hasWaitPkg, Contains(sessionId));
}

/*
 * @tc.name: HandleOutputPkgKeyFinder
 * @tc.desc: Check the behavior of the HandleOutputPkgKeyFinder function
 * successed
 * @tc.type: FUNC
 */
HWTEST_F(HdcUARTBaseTest, HandleOutputPkgKeyFinder, TestSize.Level1)
{
    vector<HdcUARTBase::HandleOutputPkg> outPkgs; // Pkg label, HOutPkg
    outPkgs.emplace_back("A", 0, nullptr, 0);
    outPkgs.emplace_back("B", 0, nullptr, 0);
    EXPECT_NE(
        std::find_if(outPkgs.begin(), outPkgs.end(), HdcUARTBase::HandleOutputPkgKeyFinder("A")),
        outPkgs.end());
    EXPECT_NE(
        std::find_if(outPkgs.begin(), outPkgs.end(), HdcUARTBase::HandleOutputPkgKeyFinder("B")),
        outPkgs.end());
    EXPECT_EQ(
        std::find_if(outPkgs.begin(), outPkgs.end(), HdcUARTBase::HandleOutputPkgKeyFinder("C")),
        outPkgs.end());
}

/*
 * @tc.name: Restartession
 * @tc.desc: Check the behavior of the Restartession function
 * successed
 * @tc.type: FUNC
 */
HWTEST_F(HdcUARTBaseTest, Restartession, TestSize.Level1)
{
    const uint32_t sessionId = 12345;
    HdcSession session;
    session.sessionId = sessionId;
    EXPECT_CALL(mockSessionBase, FreeSession(sessionId)).WillOnce(Return());
    mockUARTBase.Restartession(&session);

    EXPECT_CALL(mockUARTBase, ClearUARTOutMap).Times(0);
    EXPECT_CALL(mockSessionBase, FreeSession).Times(0);
    mockUARTBase.Restartession(nullptr);
}

/*
 * @tc.name: StopSession
 * @tc.desc: Check the behavior of the StopSession function
 * successed
 * @tc.type: FUNC
 */
HWTEST_F(HdcUARTBaseTest, StopSession, TestSize.Level1)
{
    const uint32_t sessionId = 12345;
    HdcSession session;
    session.sessionId = sessionId;
    EXPECT_CALL(mockSessionBase, FreeSession).Times(0);
    mockUARTBase.StopSession(&session);
}

/*
 * @tc.name: ResponseUartTrans
 * @tc.desc: Check the behavior of the ResponseUartTrans function
 * successed
 * @tc.type: FUNC
 */
HWTEST_F(HdcUARTBaseTest, ResponseUartTrans, TestSize.Level1)
{
    EXPECT_CALL(mockUARTBase, ResponseUartTrans)
        .WillRepeatedly([&](uint32_t sessionId, uint32_t packageIndex, UartProtocolOption option) {
            return mockUARTBase.HdcUARTBase::ResponseUartTrans(sessionId, packageIndex, option);
        });
    const uint32_t sessionId = 12345;
    const uint32_t packageIndex = 54321;
    EXPECT_CALL(mockUARTBase, RequestSendPackage(_, sizeof(UartHead), false));
    mockUARTBase.ResponseUartTrans(sessionId, packageIndex, PKG_OPTION_FREE);
}

/*
 * @tc.name: HeadCtorDefault
 * @tc.desc: Check the default ctor fields of UartHead
 * @tc.type: FUNC
 */
HWTEST_F(HdcUARTBaseTest, HeadCtorDefault, TestSize.Level1)
{
    UartHead head;
    EXPECT_EQ(head.flag[0], PACKET_FLAG[0]);
    EXPECT_EQ(head.flag[1], PACKET_FLAG[1]);
    EXPECT_EQ(head.option, 0);
    EXPECT_EQ(head.sessionId, 0);
    EXPECT_EQ(head.dataSize, 0);
    EXPECT_EQ(head.packageIndex, 0);
    EXPECT_EQ(head.dataCheckSum, 0);
    EXPECT_EQ(head.headCheckSum, 0);
}

/*
 * @tc.name: HeadCtorWithArgs
 * @tc.desc: Check the parameter ctor fields of UartHead
 * @tc.type: FUNC
 */
HWTEST_F(HdcUARTBaseTest, HeadCtorWithArgs, TestSize.Level1)
{
    UartHead head(12345, PKG_OPTION_ACK, 100, 7);
    EXPECT_EQ(head.flag[0], PACKET_FLAG[0]);
    EXPECT_EQ(head.flag[1], PACKET_FLAG[1]);
    EXPECT_EQ(head.option, PKG_OPTION_ACK);
    EXPECT_EQ(head.sessionId, 12345);
    EXPECT_EQ(head.dataSize, 100);
    EXPECT_EQ(head.packageIndex, 7);
    EXPECT_EQ(head.dataCheckSum, 0);
    EXPECT_EQ(head.headCheckSum, 0);
}

/*
 * @tc.name: HeadOperatorEqual
 * @tc.desc: Check the operator== of UartHead
 * @tc.type: FUNC
 */
HWTEST_F(HdcUARTBaseTest, HeadOperatorEqual, TestSize.Level1)
{
    UartHead headA(12345, PKG_OPTION_ACK, 100, 7);
    UartHead headB(12345, PKG_OPTION_ACK, 100, 7);
    EXPECT_TRUE(headA == headB);

    UartHead headC(12345, PKG_OPTION_ACK, 100, 7);
    headC.flag[1] = 0x22;
    EXPECT_FALSE(headA == headC);

    UartHead headD(12345, PKG_OPTION_TAIL, 100, 7);
    EXPECT_FALSE(headA == headD);

    UartHead headE(12345, PKG_OPTION_ACK, 200, 7);
    EXPECT_FALSE(headA == headE);

    UartHead headF(12345, PKG_OPTION_ACK, 100, 8);
    EXPECT_FALSE(headA == headF);

    UartHead headG;
    headG.flag[0] = 0x11;
    headG.option = PKG_OPTION_ACK;
    headG.sessionId = 12345;
    headG.dataSize = 100;
    headG.packageIndex = 7;
    EXPECT_FALSE(headA == headG);
}

/*
 * @tc.name: HeadIsResponsePackage
 * @tc.desc: Check the IsResponsePackage of UartHead
 * @tc.type: FUNC
 */
HWTEST_F(HdcUARTBaseTest, HeadIsResponsePackage, TestSize.Level1)
{
    UartHead headAck;
    headAck.option = PKG_OPTION_ACK;
    EXPECT_TRUE(headAck.IsResponsePackage());

    UartHead headNak;
    headNak.option = PKG_OPTION_NAK;
    EXPECT_TRUE(headNak.IsResponsePackage());

    UartHead headTail;
    headTail.option = PKG_OPTION_TAIL;
    EXPECT_FALSE(headTail.IsResponsePackage());

    UartHead headReset;
    headReset.option = PKG_OPTION_RESET;
    EXPECT_FALSE(headReset.IsResponsePackage());

    UartHead headFree;
    headFree.option = PKG_OPTION_FREE;
    EXPECT_FALSE(headFree.IsResponsePackage());

    UartHead headZero;
    EXPECT_FALSE(headZero.IsResponsePackage());
}

/*
 * @tc.name: HeadValidateHead
 * @tc.desc: Check the ValidateHead of UartHead
 * @tc.type: FUNC
 */
HWTEST_F(HdcUARTBaseTest, HeadValidateHead, TestSize.Level1)
{
    // UpdateCheckSum 按“线格式布局”累加 head 之后的 dataSize 字节 payload，
    // 孤立栈对象会越界读（L2 原版用例即如此，L2 无 ASAN 从未暴露）——按
    // HeadValidateData 的正确布局构造，断言语义不变
    constexpr uint32_t payloadSize = 100;
    uint8_t buf[sizeof(UartHead) + payloadSize] = { 0 };
    UartHead *head = reinterpret_cast<UartHead *>(buf);
    head->sessionId = 12345;
    head->dataSize = payloadSize;
    head->UpdateCheckSum();
    EXPECT_TRUE(head->ValidateHead());

    uint8_t bufBroken[sizeof(UartHead) + payloadSize] = { 0 };
    UartHead *headBroken = reinterpret_cast<UartHead *>(bufBroken);
    headBroken->sessionId = 12345;
    headBroken->dataSize = payloadSize;
    headBroken->UpdateCheckSum();
    headBroken->sessionId = 54321;
    EXPECT_FALSE(headBroken->ValidateHead());
}

/*
 * @tc.name: HeadValidateData
 * @tc.desc: Check the ValidateData of UartHead
 * @tc.type: FUNC
 */
HWTEST_F(HdcUARTBaseTest, HeadValidateData, TestSize.Level1)
{
    constexpr uint32_t dataSizeTest = 10;
    uint8_t buf[sizeof(UartHead) + dataSizeTest] = { 0 };
    UartHead *head = reinterpret_cast<UartHead *>(buf);
    head->sessionId = 12345;
    head->dataSize = 0;
    EXPECT_TRUE(head->ValidateData());

    head->dataSize = dataSizeTest;
    for (uint32_t i = 0; i < dataSizeTest; ++i) {
        buf[sizeof(UartHead) + i] = static_cast<uint8_t>(i + 1);
    }
    head->UpdateCheckSum();
    EXPECT_TRUE(head->ValidateData());

    buf[sizeof(UartHead) + 3] = 0xFF;
    EXPECT_FALSE(head->ValidateData());
}

/*
 * @tc.name: HeadToDebugString
 * @tc.desc: Check the ToDebugString of UartHead (dataSize==0 and !=0 branches),
 *           and the dataSize==0 branch of UpdateCheckSum
 * @tc.type: FUNC
 */
HWTEST_F(HdcUARTBaseTest, HeadToDebugString, TestSize.Level1)
{
    UartHead headZero;
    headZero.sessionId = 12345;
    headZero.UpdateCheckSum();
    std::string debugZero = headZero.ToDebugString();
    EXPECT_THAT(debugZero, HasSubstr("UartHead"));
    EXPECT_THAT(debugZero, HasSubstr("sessionId"));
    EXPECT_THAT(debugZero, HasSubstr("dataSize:0"));
    EXPECT_THAT(debugZero, Not(HasSubstr("dataCheckSum")));
    EXPECT_THAT(debugZero, HasSubstr("headCheckSum"));
    EXPECT_TRUE(headZero.ValidateHead());

    constexpr uint32_t dataSizeTest = 10;
    uint8_t buf[sizeof(UartHead) + dataSizeTest] = { 0 };
    UartHead *head = reinterpret_cast<UartHead *>(buf);
    head->sessionId = 54321;
    head->dataSize = dataSizeTest;
    for (uint32_t i = 0; i < dataSizeTest; ++i) {
        buf[sizeof(UartHead) + i] = static_cast<uint8_t>(i + 1);
    }
    head->UpdateCheckSum();
    std::string debugData = head->ToDebugString();
    EXPECT_THAT(debugData, HasSubstr("UartHead"));
    EXPECT_THAT(debugData, HasSubstr("dataSize:10"));
    EXPECT_THAT(debugData, HasSubstr("dataCheckSum"));
    EXPECT_THAT(debugData, HasSubstr("headCheckSum"));
}

// ResponseUartTrans：packageIndex=0 边界
HWTEST_F(HdcUARTBaseTest, ResponseUartTrans_ZeroIndex, TestSize.Level1)
{
    EXPECT_CALL(mockUARTBase, ResponseUartTrans)
        .WillRepeatedly([&](uint32_t sid, uint32_t idx, UartProtocolOption opt) {
            return mockUARTBase.HdcUARTBase::ResponseUartTrans(sid, idx, opt);
        });
    EXPECT_CALL(mockUARTBase, RequestSendPackage(_, sizeof(UartHead), false));
    mockUARTBase.ResponseUartTrans(123, 0, PKG_OPTION_FREE);
}

// ====== Incremental UT cases (2026) ======

// SendUARTRaw：null session + GetSession 返回 null → false
HWTEST_F(HdcUARTBaseTest, SendUARTRaw_NullSessionGetSessionNull, TestSize.Level1)
{
    EXPECT_CALL(mockUARTBase, GetSession).WillRepeatedly(Return(nullptr));
    uint8_t buf[sizeof(UartHead)] = {0};
    UartHead *head = reinterpret_cast<UartHead *>(buf);
    head->flag[0] = PACKET_FLAG[0];
    head->flag[1] = PACKET_FLAG[1];
    head->sessionId = SERVER_ID;
    EXPECT_FALSE(mockUARTBase.SendUARTRaw(nullptr, buf, sizeof(UartHead)));
}

// SendUARTData：length=0 → 0 (空包发送一次)
HWTEST_F(HdcUARTBaseTest, SendUARTData_ZeroLength, TestSize.Level1)
{
    EXPECT_CALL(mockUARTBase, RequestSendPackage(_, _, true)).Times(1);
    uint8_t dummy = 0;
    EXPECT_EQ(mockUARTBase.SendUARTData(server.get(), &dummy, 0), 0);
}

// SendUARTData：恰好一个 max payload → 返回 length
HWTEST_F(HdcUARTBaseTest, SendUARTData_ExactMaxPayload, TestSize.Level1)
{
    const size_t maxPayload = MAX_UART_SIZE_IOBUF - sizeof(UartHead);
    std::vector<uint8_t> data(maxPayload, 0xAB);
    EXPECT_CALL(mockUARTBase, RequestSendPackage(_, _, true)).Times(1);
    EXPECT_EQ(mockUARTBase.SendUARTData(server.get(), data.data(), maxPayload),
              static_cast<int>(maxPayload));
}

// SendUartSoftReset：sessionId=0 不崩溃
HWTEST_F(HdcUARTBaseTest, SendUartSoftReset_ZeroSessionId, TestSize.Level1)
{
    EXPECT_CALL(mockUARTBase, SendUartSoftReset)
        .WillRepeatedly([&](HSession h, uint32_t sid) {
            mockUARTBase.HdcUARTBase::SendUartSoftReset(h, sid);
        });
    EXPECT_CALL(mockUARTBase, SendUartSoftReset(nullptr, 0)).Times(1);
    mockUARTBase.SendUartSoftReset(nullptr, 0);
}

// UartSendToHdcStream：size=0 → false
HWTEST_F(HdcUARTBaseTest, UartSendToHdcStream_SizeZero, TestSize.Level1)
{
    uint8_t dummy = 0;
    EXPECT_FALSE(mockUARTBase.UartSendToHdcStream(server.get(), &dummy, 0));
}

// UartSendToHdcStream：size 恰好 sizeof(UartHead) 且 dataSize=0 → true (调用 UartToHdcProtocol)
HWTEST_F(HdcUARTBaseTest, UartSendToHdcStream_ExactHeadSize, TestSize.Level1)
{
    std::vector<uint8_t> data(sizeof(UartHead), 0);
    UartHead *head = reinterpret_cast<UartHead *>(data.data());
    head->flag[0] = PACKET_FLAG[0];
    head->flag[1] = PACKET_FLAG[1];
    head->sessionId = server->sessionId;
    head->dataSize = 0;
    EXPECT_CALL(mockUARTBase, UartToHdcProtocol(_, _, 0)).WillOnce(Return(0));
    EXPECT_TRUE(mockUARTBase.UartSendToHdcStream(server.get(), data.data(), data.size()));
}

// UartSendToHdcStream：head->dataSize > size - sizeof(UartHead) → false
HWTEST_F(HdcUARTBaseTest, UartSendToHdcStream_PayloadSizeMismatch, TestSize.Level1)
{
    std::vector<uint8_t> data(sizeof(UartHead) + 4, 0);
    UartHead *head = reinterpret_cast<UartHead *>(data.data());
    head->flag[0] = PACKET_FLAG[0];
    head->flag[1] = PACKET_FLAG[1];
    head->sessionId = server->sessionId;
    head->dataSize = 100; // 大于实际 payload 4
    EXPECT_FALSE(mockUARTBase.UartSendToHdcStream(server.get(), data.data(), data.size()));
}

// UartSendToHdcStream：daemon 侧同 session → 走 UartToHdcProtocol 成功
HWTEST_F(HdcUARTBaseTest, UartSendToHdcStream_DaemonSameSession, TestSize.Level1)
{
    std::vector<uint8_t> data(sizeof(UartHead) + 4, 0);
    UartHead *head = reinterpret_cast<UartHead *>(data.data());
    head->flag[0] = PACKET_FLAG[0];
    head->flag[1] = PACKET_FLAG[1];
    head->sessionId = daemon->sessionId;
    head->dataSize = 4;
    EXPECT_CALL(mockUARTBase, SendUartSoftReset).Times(0);
    EXPECT_CALL(mockUARTBase, UartToHdcProtocol).WillOnce(Return(4));
    EXPECT_TRUE(mockUARTBase.UartSendToHdcStream(daemon.get(), data.data(), data.size()));
    EXPECT_FALSE(daemon->hUART->resetIO);
}

// UartSendToHdcStream：daemon 侧 diff session → 不触发 soft reset，返回 true
HWTEST_F(HdcUARTBaseTest, UartSendToHdcStream_DaemonDiffSession, TestSize.Level1)
{
    std::vector<uint8_t> data(sizeof(UartHead), 0);
    UartHead *head = reinterpret_cast<UartHead *>(data.data());
    head->flag[0] = PACKET_FLAG[0];
    head->flag[1] = PACKET_FLAG[1];
    head->sessionId = daemon->sessionId + 1; // 不同 session
    head->dataSize = 0;
    EXPECT_CALL(mockUARTBase, SendUartSoftReset).Times(0);
    EXPECT_TRUE(mockUARTBase.UartSendToHdcStream(daemon.get(), data.data(), data.size()));
    EXPECT_FALSE(daemon->hUART->resetIO);
}

// ReadDataFromUARTStream：nread < 0 → 直接返回
HWTEST_F(HdcUARTBaseTest, ReadDataFromUARTStream_NegativeNread, TestSize.Level1)
{
    HdcStream uvStream{};
    HdcSession hdcSession;
    HdcUART uart;
    hdcSession.sessionId = 0x5678;
    uart.streamSize = 100;
    uint8_t ioBuf[16] = {0};
    hdcSession.classInstance = &mockSessionBase;
    hdcSession.classModule = &mockUARTBase;
    hdcSession.ioBuf = ioBuf;
    hdcSession.hUART = &uart;
    uvStream.data = static_cast<void *>(&hdcSession);
    EXPECT_CALL(mockUARTBase, ResponseUartTrans).Times(0);
    HdcUARTBase::ReadDataFromUARTStream(&uvStream, -1, nullptr);
}

// ReadDataFromUARTStream：nread == 0 → 直接返回
HWTEST_F(HdcUARTBaseTest, ReadDataFromUARTStream_ZeroNread, TestSize.Level1)
{
    HdcStream uvStream{};
    HdcSession hdcSession;
    HdcUART uart;
    uart.streamSize = 100;
    uint8_t ioBuf[16] = {0};
    hdcSession.classInstance = &mockSessionBase;
    hdcSession.classModule = &mockUARTBase;
    hdcSession.ioBuf = ioBuf;
    hdcSession.hUART = &uart;
    uvStream.data = static_cast<void *>(&hdcSession);
    EXPECT_CALL(mockUARTBase, ResponseUartTrans).Times(0);
    HdcUARTBase::ReadDataFromUARTStream(&uvStream, 0, nullptr);
}

// ReadDataFromUARTStream：nread > streamSize → 直接返回
HWTEST_F(HdcUARTBaseTest, ReadDataFromUARTStream_NreadOverflow, TestSize.Level1)
{
    HdcStream uvStream{};
    HdcSession hdcSession;
    HdcUART uart;
    uart.streamSize = 4;
    uint8_t ioBuf[16] = {0};
    hdcSession.classInstance = &mockSessionBase;
    hdcSession.classModule = &mockUARTBase;
    hdcSession.ioBuf = ioBuf;
    hdcSession.hUART = &uart;
    uvStream.data = static_cast<void *>(&hdcSession);
    EXPECT_CALL(mockUARTBase, ResponseUartTrans).Times(0);
    HdcUARTBase::ReadDataFromUARTStream(&uvStream, 100, nullptr);
}

// UartToHdcProtocol：dataSize=0 → 返回 0
HWTEST_F(HdcUARTBaseTest, UartToHdcProtocol_ZeroDataSize, TestSize.Level1)
{
    HdcStream stream{};
    HdcSession session;
    stream.data = &session;
    int fds[2] = {-1, -1};
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds), 0);
    session.dataFd[STREAM_MAIN] = fds[0];
    session.dataFd[STREAM_WORK] = fds[1];
    EXPECT_CALL(mockUARTBase, UartToHdcProtocol)
        .WillRepeatedly([&](HdcStream *s, uint8_t *d, int sz) {
            return mockUARTBase.HdcUARTBase::UartToHdcProtocol(s, d, sz);
        });
    EXPECT_EQ(mockUARTBase.UartToHdcProtocol(&stream, nullptr, 0), 0);
    close(fds[0]);
    close(fds[1]);
}

// ValidateUartPacket：flag 错误 → ERR_BUF_CHECK
HWTEST_F(HdcUARTBaseTest, ValidateUartPacket_BadFlag, TestSize.Level1)
{
    std::vector<uint8_t> buf(sizeof(UartHead), 0);
    UartHead *head = reinterpret_cast<UartHead *>(buf.data());
    head->flag[0] = 'X';
    head->flag[1] = 'Y';
    head->UpdateCheckSum();
    uint32_t sid = 0, idx = 0;
    size_t len = 0;
    EXPECT_EQ(mockUARTBase.ValidateUartPacket(buf, sid, idx, len), ERR_BUF_CHECK);
}

// ValidateUartPacket：head checksum 错误 → ERR_BUF_CHECK
HWTEST_F(HdcUARTBaseTest, ValidateUartPacket_BadHeadChecksum, TestSize.Level1)
{
    std::vector<uint8_t> buf(sizeof(UartHead), 0);
    UartHead *head = reinterpret_cast<UartHead *>(buf.data());
    head->flag[0] = PACKET_FLAG[0];
    head->flag[1] = PACKET_FLAG[1];
    head->headCheckSum = 0; // 故意错误
    uint32_t sid = 0, idx = 0;
    size_t len = 0;
    EXPECT_EQ(mockUARTBase.ValidateUartPacket(buf, sid, idx, len), ERR_BUF_CHECK);
}

// ValidateUartPacket：data checksum 错误 → ERR_BUF_CHECK
HWTEST_F(HdcUARTBaseTest, ValidateUartPacket_BadDataChecksum, TestSize.Level1)
{
    const uint32_t dataSize = 8;
    std::vector<uint8_t> buf(sizeof(UartHead) + dataSize, 0);
    UartHead *head = reinterpret_cast<UartHead *>(buf.data());
    head->flag[0] = PACKET_FLAG[0];
    head->flag[1] = PACKET_FLAG[1];
    head->sessionId = 1234;
    head->dataSize = dataSize;
    head->UpdateCheckSum();
    // 篡改数据使 data checksum 不匹配
    buf[sizeof(UartHead)] = 0xFF;
    uint32_t sid = 0, idx = 0;
    size_t len = 0;
    EXPECT_CALL(mockUARTBase, ProcessResponsePackage).Times(0);
    EXPECT_EQ(mockUARTBase.ValidateUartPacket(buf, sid, idx, len), ERR_BUF_CHECK);
}

// ValidateUartPacket：PKG_OPTION_FREE → 调用 Restartession
HWTEST_F(HdcUARTBaseTest, ValidateUartPacket_PkgOptionFree, TestSize.Level1)
{
    const uint32_t dataSize = 4;
    std::vector<uint8_t> buf(sizeof(UartHead) + dataSize, 0);
    UartHead *head = reinterpret_cast<UartHead *>(buf.data());
    head->flag[0] = PACKET_FLAG[0];
    head->flag[1] = PACKET_FLAG[1];
    head->sessionId = 4321;
    head->dataSize = dataSize;
    head->option = PKG_OPTION_FREE;
    head->UpdateCheckSum();
    uint32_t sid = 0, idx = 0;
    size_t len = 0;
    EXPECT_CALL(mockUARTBase, GetSession(4321, false)).WillOnce(Return(nullptr));
    EXPECT_CALL(mockUARTBase, ResponseUartTrans).Times(AnyNumber());
    EXPECT_CALL(mockUARTBase, ClearUARTOutMap).Times(0);
    EXPECT_EQ(mockUARTBase.ValidateUartPacket(buf, sid, idx, len), RET_SUCCESS);
}

// ValidateUartPacket：Response 包 NAK → 调用 ProcessResponsePackage
HWTEST_F(HdcUARTBaseTest, ValidateUartPacket_ResponsePackageNak, TestSize.Level1)
{
    std::vector<uint8_t> buf(sizeof(UartHead), 0);
    UartHead *head = reinterpret_cast<UartHead *>(buf.data());
    head->flag[0] = PACKET_FLAG[0];
    head->flag[1] = PACKET_FLAG[1];
    head->sessionId = 999;
    head->dataSize = 0;
    head->option = PKG_OPTION_NAK;
    head->UpdateCheckSum();
    uint32_t sid = 0, idx = 0;
    size_t len = 0;
    EXPECT_CALL(mockUARTBase, ProcessResponsePackage(::testing::Ref(*head))).Times(1);
    EXPECT_EQ(mockUARTBase.ValidateUartPacket(buf, sid, idx, len), RET_SUCCESS);
}

// ValidateUartPacket：普通包 → 调用 ResponseUartTrans ACK
HWTEST_F(HdcUARTBaseTest, ValidateUartPacket_PlainPackageResponseAck, TestSize.Level1)
{
    const uint32_t dataSize = 4;
    std::vector<uint8_t> buf(sizeof(UartHead) + dataSize, 0);
    UartHead *head = reinterpret_cast<UartHead *>(buf.data());
    head->flag[0] = PACKET_FLAG[0];
    head->flag[1] = PACKET_FLAG[1];
    head->sessionId = 888;
    head->dataSize = dataSize;
    head->option = 0; // 非 response
    head->UpdateCheckSum();
    uint32_t sid = 0, idx = 0;
    size_t len = 0;
    EXPECT_CALL(mockUARTBase, ResponseUartTrans(888, head->packageIndex, PKG_OPTION_ACK)).Times(1);
    EXPECT_EQ(mockUARTBase.ValidateUartPacket(buf, sid, idx, len), RET_SUCCESS);
}

// ResponseUartTrans：PKG_OPTION_ACK
HWTEST_F(HdcUARTBaseTest, ResponseUartTrans_OptionAck, TestSize.Level1)
{
    EXPECT_CALL(mockUARTBase, ResponseUartTrans)
        .WillRepeatedly([&](uint32_t sid, uint32_t idx, UartProtocolOption opt) {
            return mockUARTBase.HdcUARTBase::ResponseUartTrans(sid, idx, opt);
        });
    EXPECT_CALL(mockUARTBase, RequestSendPackage(_, sizeof(UartHead), false));
    mockUARTBase.ResponseUartTrans(100, 200, PKG_OPTION_ACK);
}

// ResponseUartTrans：PKG_OPTION_NAK
HWTEST_F(HdcUARTBaseTest, ResponseUartTrans_OptionNak, TestSize.Level1)
{
    EXPECT_CALL(mockUARTBase, ResponseUartTrans)
        .WillRepeatedly([&](uint32_t sid, uint32_t idx, UartProtocolOption opt) {
            return mockUARTBase.HdcUARTBase::ResponseUartTrans(sid, idx, opt);
        });
    EXPECT_CALL(mockUARTBase, RequestSendPackage(_, sizeof(UartHead), false));
    mockUARTBase.ResponseUartTrans(100, 200, PKG_OPTION_NAK);
}

// ResponseUartTrans：PKG_OPTION_RESET
HWTEST_F(HdcUARTBaseTest, ResponseUartTrans_OptionReset, TestSize.Level1)
{
    EXPECT_CALL(mockUARTBase, ResponseUartTrans)
        .WillRepeatedly([&](uint32_t sid, uint32_t idx, UartProtocolOption opt) {
            return mockUARTBase.HdcUARTBase::ResponseUartTrans(sid, idx, opt);
        });
    EXPECT_CALL(mockUARTBase, RequestSendPackage(_, sizeof(UartHead), false));
    mockUARTBase.ResponseUartTrans(100, 200, PKG_OPTION_RESET);
}

// ResponseUartTrans：PKG_OPTION_TAIL
HWTEST_F(HdcUARTBaseTest, ResponseUartTrans_OptionTail, TestSize.Level1)
{
    EXPECT_CALL(mockUARTBase, ResponseUartTrans)
        .WillRepeatedly([&](uint32_t sid, uint32_t idx, UartProtocolOption opt) {
            return mockUARTBase.HdcUARTBase::ResponseUartTrans(sid, idx, opt);
        });
    EXPECT_CALL(mockUARTBase, RequestSendPackage(_, sizeof(UartHead), false));
    mockUARTBase.ResponseUartTrans(100, 200, PKG_OPTION_TAIL);
}

// DispatchToWorkThread：null session → ERR_SESSION_NOFOUND
HWTEST_F(HdcUARTBaseTest, DispatchToWorkThread_NullSession, TestSize.Level1)
{
    uint8_t buf[16] = {0};
    EXPECT_EQ(mockUARTBase.DispatchToWorkThread(nullptr, buf, sizeof(buf)), ERR_SESSION_NOFOUND);
}

// DispatchToWorkThread：UartSendToHdcStream 返回 false → ERR_IO_FAIL
HWTEST_F(HdcUARTBaseTest, DispatchToWorkThread_SendFail, TestSize.Level1)
{
    uint8_t buf[4] = {0}; // size < sizeof(UartHead) → UartSendToHdcStream returns false
    EXPECT_EQ(mockUARTBase.DispatchToWorkThread(server.get(), buf, sizeof(buf)), ERR_IO_FAIL);
}

// PackageProcess：空数据 → 返回 0
HWTEST_F(HdcUARTBaseTest, PackageProcess_EmptyData, TestSize.Level1)
{
    std::vector<uint8_t> data;
    EXPECT_EQ(mockUARTBase.PackageProcess(data, nullptr), 0u);
}

// PackageProcess：数据不足一个 head 且 >1 字节 → 返回 sizeof(UartHead)
HWTEST_F(HdcUARTBaseTest, PackageProcess_PartialData, TestSize.Level1)
{
    std::vector<uint8_t> data(3, 0xAA); // 3 bytes, < sizeof(UartHead)
    EXPECT_EQ(mockUARTBase.PackageProcess(data, nullptr), sizeof(UartHead));
}

// PackageProcess：bad magic → ValidateUartPacket 返回错误 → 数据被清空
HWTEST_F(HdcUARTBaseTest, PackageProcess_BadMagic, TestSize.Level1)
{
    std::vector<uint8_t> data(sizeof(UartHead) + 4, 0);
    UartHead *head = reinterpret_cast<UartHead *>(data.data());
    head->flag[0] = 'X';
    head->flag[1] = 'Y';
    EXPECT_EQ(mockUARTBase.PackageProcess(data, nullptr), 0u);
    EXPECT_TRUE(data.empty());
}

// StopSession：null hSession → 不崩溃
HWTEST_F(HdcUARTBaseTest, StopSession_NullSession, TestSize.Level1)
{
    EXPECT_CALL(mockUARTBase, ClearUARTOutMap).Times(0);
    mockUARTBase.StopSession(nullptr);
}

// ClearUARTOutMap：空 outPkgs → 不崩溃
HWTEST_F(HdcUARTBaseTest, ClearUARTOutMap_EmptyNoCrash, TestSize.Level1)
{
    EXPECT_CALL(mockUARTBase, ClearUARTOutMap)
        .WillRepeatedly([&](uint32_t sid) {
            mockUARTBase.HdcUARTBase::ClearUARTOutMap(sid);
        });
    mockUARTBase.ClearUARTOutMap(12345);
}

// SendPkgInUARTOutMap：空 outPkgs → 不崩溃
HWTEST_F(HdcUARTBaseTest, SendPkgInUARTOutMap_EmptyNoCrash, TestSize.Level1)
{
    mockUARTBase.HdcUARTBase::SendPkgInUARTOutMap();
    SUCCEED();
}

// EnsureAllPkgsSent：空 outPkgs → 不崩溃
HWTEST_F(HdcUARTBaseTest, EnsureAllPkgsSent_EmptyNoCrash, TestSize.Level1)
{
    mockUARTBase.HdcUARTBase::EnsureAllPkgsSent();
    SUCCEED();
}
} // namespace Hdc
