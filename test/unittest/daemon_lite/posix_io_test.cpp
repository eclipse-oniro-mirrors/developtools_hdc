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
// Tier 0 first batch: utils_lite/posix_io — the libuv replacement layer, lite
// only, no L2 counterpart. Covers the loop/timer/async/poll core the channel
// modules build on; teardown always drains the loop first, then requires
// HdcLoopClose == 0 (any leftover handle fails the close with EBUSY, which
// doubles as a per-test leak check).
#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <thread>

#include "posix_io.h"

using namespace testing::ext;
using namespace testing;

namespace {
constexpr int DRIVE_GUARD = 200; // RUN_ONCE iterations before a test gives up

// drive RUN_ONCE until the loop reports drained (0); guards against a hang
int DriveUntilDrained(HdcLoop *loop)
{
    int r = 1;
    int guard = DRIVE_GUARD;
    while (r == 1 && guard-- > 0) {
        r = HdcRun(loop, HDC_IO_RUN_ONCE);
    }
    return r;
}

// init server + accept target, bind to an ephemeral loopback port, report it
void BindLoopbackServer(HdcLoop *loop, HdcTcp *server, HdcTcp *accepted, sockaddr_in &addr)
{
    ASSERT_EQ(HdcTcpInit(loop, server), 0);
    // accept target must be pre-initialized on the loop (libuv convention)
    ASSERT_EQ(HdcTcpInit(loop, accepted), 0);
    ASSERT_EQ(HdcIp4Addr("127.0.0.1", 0, &addr), 0);
    ASSERT_EQ(HdcTcpBind(server, reinterpret_cast<sockaddr *>(&addr), 0), 0);
    int slen = sizeof(addr);
    ASSERT_EQ(HdcTcpGetsockname(server, reinterpret_cast<sockaddr *>(&addr), &slen), 0);
}

// raw socket connect (this layer owns only accepted/server fds), then attach
// the fd to the loop
void ConnectClient(HdcLoop *loop, const sockaddr_in &addr, HdcTcp *client)
{
    int cfd = socket(AF_INET, SOCK_STREAM, 0);
    ASSERT_GE(cfd, 0);
    ASSERT_EQ(connect(cfd, reinterpret_cast<const sockaddr *>(&addr), sizeof(addr)), 0);
    ASSERT_EQ(HdcTcpInit(loop, client), 0);
    ASSERT_EQ(HdcTcpOpen(client, cfd), 0);
}

// ---- TCP loopback shared state: the capture-less callbacks need statics ----
char g_tcpPayload[] = "hdc-lite-tcp"; // non-const: HdcBufInit takes char*
char g_tcpRbuf[64];
ssize_t g_tcpGot;
bool g_tcpAcceptedFired;
bool g_tcpWrote;
HdcTcp g_tcpAccepted;

// connection callback: accept the peer and start reading into g_tcpRbuf
void TcpConnCb(HdcStream *srv, int status)
{
    EXPECT_EQ(status, 0);
    EXPECT_EQ(HdcAccept(srv, &g_tcpAccepted), 0);
    g_tcpAcceptedFired = true;
    auto alloc = [](HdcHandle *, size_t, HdcBuffer *b) {
        b->base = g_tcpRbuf;
        b->len = sizeof(g_tcpRbuf);
    };
    auto rd = [](HdcStream *s, ssize_t nread, const HdcBuffer *) {
        g_tcpGot = nread;
        HdcClose(s, nullptr);
    };
    EXPECT_EQ(HdcReadStart(&g_tcpAccepted, alloc, rd), 0);
}

// queue one payload write through `client` (the loop completes it async)
void WriteToClient(HdcTcp *client, char *payload)
{
    static HdcWriteRequest req {}; // the loop holds it until the write completes
    auto writeCb = [](HdcWriteRequest *, int status) {
        EXPECT_EQ(status, 0);
        g_tcpWrote = true;
    };
    HdcBuffer out = HdcBufInit(payload, strlen(payload));
    ASSERT_EQ(HdcWrite(&req, client, &out, 1, writeCb), 0); // 4th arg = buffer count
}
} // namespace

namespace Hdc {
class HdcLitePosixIOTest : public testing::Test {
public:
    static void SetUpTestCase(void) {}
    static void TearDownTestCase(void) {}
    void SetUp()
    {
        ASSERT_EQ(HdcLoopInit(&loop), 0);
    }
    void TearDown()
    {
        // plan-mandated discipline: stop + drain + close before destruction
        HdcStop(&loop);
        DriveUntilDrained(&loop);
        EXPECT_EQ(HdcLoopClose(&loop), 0) << "loop not empty: handle leak";
    }
    HdcLoop loop {};
};

// ---------------- loop lifecycle ----------------

HWTEST_F(HdcLitePosixIOTest, Loop_EmptyRunReturnsDrained, TestSize.Level1)
{
    EXPECT_EQ(HdcRun(&loop, HDC_IO_RUN_ONCE), 0);
}

HWTEST_F(HdcLitePosixIOTest, Loop_StopEndsRunDefault, TestSize.Level1)
{
    HdcStop(&loop);
    EXPECT_EQ(HdcRun(&loop, HDC_IO_RUN_DEFAULT), 0);
}

// ---------------- timers ----------------

HWTEST_F(HdcLitePosixIOTest, Timer_OneShotFiresOnceThenDrains, TestSize.Level1)
{
    static int fires = 0;
    fires = 0;
    HdcTimer timer {};
    ASSERT_EQ(HdcTimerInit(&loop, &timer), 0);
    auto cb = [](HdcTimer *) { fires++; };
    ASSERT_EQ(HdcTimerStart(&timer, cb, 30, 0), 0);
    const uint64_t t0 = HdcHrtime();
    EXPECT_EQ(DriveUntilDrained(&loop), 0);
    EXPECT_GE(HdcHrtime() - t0, 25000000u); // >= 25ms really elapsed (hrtime is ns)
    EXPECT_EQ(fires, 1);
    HdcClose(&timer, nullptr);
    DriveUntilDrained(&loop);
}

HWTEST_F(HdcLitePosixIOTest, Timer_RepeatedFiresThenStop, TestSize.Level1)
{
    static int fires;
    static HdcTimer *timerPtr;
    fires = 0;
    HdcTimer timer {};
    timerPtr = &timer;
    ASSERT_EQ(HdcTimerInit(&loop, &timer), 0);
    auto cb = [](HdcTimer *t) {
        fires++;
        if (fires >= 3) {
            ASSERT_EQ(HdcTimerStop(t), 0);
        }
    };
    ASSERT_EQ(HdcTimerStart(&timer, cb, 20, 20), 0);
    EXPECT_EQ(DriveUntilDrained(&loop), 0);
    EXPECT_GE(fires, 3);
    HdcClose(&timer, nullptr);
    DriveUntilDrained(&loop);
}

HWTEST_F(HdcLitePosixIOTest, Timer_CloseFiresCloseCallback, TestSize.Level1)
{
    static int closed;
    closed = 0;
    HdcTimer timer {};
    ASSERT_EQ(HdcTimerInit(&loop, &timer), 0);
    ASSERT_EQ(HdcTimerStart(&timer, [](HdcTimer *) {}, 50, 50), 0);
    HdcClose(&timer, [](HdcHandle *h) {
        closed++;
        EXPECT_EQ(h->type, HDC_IO_TIMER);
    });
    EXPECT_EQ(HdcIsClosing(&timer), 1);
    EXPECT_EQ(DriveUntilDrained(&loop), 0);
    EXPECT_EQ(closed, 1); // close cb runs exactly once, on the loop
}

// ---------------- idle ----------------

HWTEST_F(HdcLitePosixIOTest, Idle_FiresEveryIterationUntilClosed, TestSize.Level1)
{
    static int fires;
    fires = 0;
    HdcIdle idle {};
    ASSERT_EQ(HdcIdleInit(&loop, &idle), 0);
    auto cb = [](HdcIdle *h) {
        fires++;
        if (fires >= 3) {
            HdcClose(h, nullptr); // no idle-stop API: close the handle
        }
    };
    ASSERT_EQ(HdcIdleStart(&idle, cb), 0);
    EXPECT_EQ(DriveUntilDrained(&loop), 0);
    EXPECT_GE(fires, 3);
}

// ---------------- async: the only cross-thread wake path ----------------

HWTEST_F(HdcLitePosixIOTest, Async_CrossThreadWakeAndStop, TestSize.Level1)
{
    static std::atomic<int> wakes{ 0 };
    wakes = 0;
    HdcAsync async {};
    HdcLoop *loopPtr = &loop;
    ASSERT_EQ(HdcAsyncInit(&loop, &async, [](HdcAsync *a) {
        wakes++;
        HdcClose(a, nullptr);
        HdcStop(a->loop); // end RUN_DEFAULT in the worker thread
    }), 0);

    std::thread runner([loopPtr]() { HdcRun(loopPtr, HDC_IO_RUN_DEFAULT); });
    // wake from THIS (foreign) thread — the documented cross-thread contract
    ASSERT_EQ(HdcAsyncSend(&async), 0);
    runner.join();
    EXPECT_GE(wakes.load(), 1);
    DriveUntilDrained(&loop); // fire pending close callbacks
}

// ---------------- TCP loopback: bind/listen/accept/write/read ----------------

HWTEST_F(HdcLitePosixIOTest, Tcp_LoopbackAcceptWriteRead, TestSize.Level1)
{
    g_tcpGot = 0;
    g_tcpAcceptedFired = false;
    g_tcpWrote = false;

    HdcTcp server {};
    sockaddr_in addr {};
    BindLoopbackServer(&loop, &server, &g_tcpAccepted, addr);
    ASSERT_EQ(HdcListen(&server, 1, TcpConnCb), 0);

    // client side: raw connect (this layer owns only accepted/server fds), then
    // attach + write through the loop
    HdcTcp client {};
    ConnectClient(&loop, addr, &client);
    WriteToClient(&client, g_tcpPayload);

    // wait until the read landed (server/client stay open while exchanging)
    int guard = DRIVE_GUARD;
    while (g_tcpGot == 0 && guard-- > 0) {
        HdcRun(&loop, HDC_IO_RUN_ONCE);
    }
    EXPECT_TRUE(g_tcpAcceptedFired);
    EXPECT_TRUE(g_tcpWrote);
    ASSERT_EQ(g_tcpGot, static_cast<ssize_t>(strlen(g_tcpPayload)));
    EXPECT_EQ(memcmp(g_tcpRbuf, g_tcpPayload, strlen(g_tcpPayload)), 0);
    HdcClose(&client, nullptr);
    HdcClose(&server, nullptr);
    HdcClose(&g_tcpAccepted, nullptr); // idempotent: skipped when rd callback closed it
    EXPECT_EQ(DriveUntilDrained(&loop), 0);
}

// ---------------- thread pool: work off-loop, after-work on loop ----------------

HWTEST_F(HdcLitePosixIOTest, ThreadPool_WorkOffLoopAfterWorkOnLoop, TestSize.Level1)
{
    static HdcThread workThread {};
    static HdcThread afterThread {};
    static std::atomic<bool> afterRan{ false };
    afterRan = false;
    HdcWorkRequest req {};
    auto work = [](HdcWorkRequest *) { workThread = HdcThreadSelf(); };
    auto after = [](HdcWorkRequest *, int) {
        afterThread = HdcThreadSelf();
        afterRan = true;
    };
    ASSERT_EQ(HdcQueueWork(&loop, &req, work, after), 0);
    // drive: the pool completion wakes the loop, after-work runs on the loop
    int guard = DRIVE_GUARD;
    while (!afterRan.load() && guard-- > 0) {
        HdcRun(&loop, HDC_IO_RUN_ONCE);
    }
    ASSERT_TRUE(afterRan.load());
    EXPECT_EQ(pthread_equal(workThread, HdcThreadSelf()), 0) << "work must NOT run on the loop thread";
    EXPECT_NE(pthread_equal(afterThread, HdcThreadSelf()), 0) << "after-work must run on the loop thread";
}

// ---------------- misc helpers ----------------

HWTEST_F(HdcLitePosixIOTest, Helpers_BufRwlockHrtime, TestSize.Level1)
{
    char buf[8] = { 0 };
    HdcBuffer b = HdcBufInit(buf, sizeof(buf));
    EXPECT_EQ(b.base, buf);
    EXPECT_EQ(b.len, sizeof(buf));

    const uint64_t t1 = HdcHrtime();
    HdcSleep(10);
    const uint64_t t2 = HdcHrtime();
    EXPECT_GT(t2, t1);
    EXPECT_GE(t2 - t1, 8000000u); // ~10ms in ns, tolerance for timer slack

    HdcRwlock rw {};
    ASSERT_EQ(HdcRwlockInit(&rw), 0);
    HdcRwlockRdlock(&rw);
    HdcRwlockRdunlock(&rw);
    HdcRwlockWrlock(&rw);
    HdcRwlockWrunlock(&rw);
    HdcRwlockDestroy(&rw);
}
} // namespace Hdc
