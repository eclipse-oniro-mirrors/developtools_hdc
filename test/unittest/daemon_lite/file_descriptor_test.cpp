/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file in compliance with the License.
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

#include <cstdint>
#include <unistd.h>
#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "file_descriptor.h"

using namespace testing::ext;
using namespace testing;

namespace Hdc {
class HdcFileDescriptorTest : public testing::Test {
public:
    static void SetUpTestCase(void);
    static void TearDownTestCase(void);
    void SetUp();
    void TearDown();
    HdcLoop loop{};
    int fds[2] = {-1, -1};
};

void HdcFileDescriptorTest::SetUpTestCase() {}
void HdcFileDescriptorTest::TearDownTestCase() {}
void HdcFileDescriptorTest::SetUp()
{
    ASSERT_EQ(HdcLoopInit(&loop), 0);
    ASSERT_EQ(pipe(fds), 0);
}
void HdcFileDescriptorTest::TearDown()
{
    if (fds[0] >= 0) {
        close(fds[0]);
    }
    if (fds[1] >= 0) {
        close(fds[1]);
    }
    HdcLoopClose(&loop);
}

static bool DummyReadCb(const void *, uint8_t *, const int) { return true; }
static bool DummyFinishCb(const void *, const bool, const string) { return true; }

// Ctor/dtor: with the pipe read end as fd, must not crash
HWTEST_F(HdcFileDescriptorTest, ConstructorDestructor_NoCrash, TestSize.Level0)
{
    ASSERT_NO_FATAL_FAILURE(HdcFileDescriptor fd(&loop, fds[0], this, DummyReadCb, DummyFinishCb, false));
}

// ReadyForRelease: initial refCount=0 -> true (covers the initial-state branch)
HWTEST_F(HdcFileDescriptorTest, ReadyForRelease_Initial_True, TestSize.Level0)
{
    HdcFileDescriptor fd(&loop, fds[0], this, DummyReadCb, DummyFinishCb, false);
    EXPECT_TRUE(fd.ReadyForRelease());
}

// Write: small data to the fd, returns bytes written >=0 (covers the normal write branch)
HWTEST_F(HdcFileDescriptorTest, Write_SmallData, TestSize.Level0)
{
    HdcFileDescriptor fd(&loop, fds[0], this, DummyReadCb, DummyFinishCb, false);
    uint8_t data[4] = {1, 2, 3, 4};
    int rc = fd.Write(data, sizeof(data));
    EXPECT_GE(rc, 0);
}

// Write: size=0 -> the zero-length branch
HWTEST_F(HdcFileDescriptorTest, Write_ZeroSize, TestSize.Level0)
{
    HdcFileDescriptor fd(&loop, fds[0], this, DummyReadCb, DummyFinishCb, false);
    uint8_t data[4] = {0};
    int rc = fd.Write(data, 0);
    EXPECT_EQ(rc, -1);
}

// WriteWithMem: writes small data, must not crash
HWTEST_F(HdcFileDescriptorTest, WriteWithMem_SmallData, TestSize.Level0)
{
    HdcFileDescriptor fd(&loop, fds[0], this, DummyReadCb, DummyFinishCb, false);
    uint8_t data[4] = {5, 6, 7, 8};
    EXPECT_NO_FATAL_FAILURE(fd.WriteWithMem(data, sizeof(data)));
}

// Ctor with an invalid fd (-1): must not crash
HWTEST_F(HdcFileDescriptorTest, Constructor_InvalidFd_NoCrash, TestSize.Level0)
{
    ASSERT_NO_FATAL_FAILURE(HdcFileDescriptor fd(&loop, -1, this, DummyReadCb, DummyFinishCb, false));
}

// Write: null data -> returns -1 (covers the null data check branch)
HWTEST_F(HdcFileDescriptorTest, Write_NullData_ReturnsNegative, TestSize.Level0)
{
    HdcFileDescriptor fd(&loop, fds[0], this, DummyReadCb, DummyFinishCb, false);
    EXPECT_EQ(fd.Write(nullptr, 16), -1);
}

// Write: negative size -> returns -1 (covers the size<=0 branch)
HWTEST_F(HdcFileDescriptorTest, Write_NegativeSize_ReturnsNegative, TestSize.Level0)
{
    HdcFileDescriptor fd(&loop, fds[0], this, DummyReadCb, DummyFinishCb, false);
    uint8_t d = 0;
    EXPECT_EQ(fd.Write(&d, -1), -1);
}

// Write: a larger but valid size -> normal write (covers the large-size branch, clamp not triggered)
HWTEST_F(HdcFileDescriptorTest, Write_LargeData_NoCrash, TestSize.Level0)
{
    HdcFileDescriptor fd(&loop, fds[0], this, DummyReadCb, DummyFinishCb, false);
    constexpr int largeSize = 4096;
    auto data = new uint8_t[largeSize];
    for (int i = 0; i < largeSize; ++i) { data[i] = 0xAA; }
    int rc = fd.Write(data, largeSize);
    EXPECT_GE(rc, 0);
    delete[] data;
}

// WriteWithMem: size = 0 -> returns 0 (covers the zero-length branch)
HWTEST_F(HdcFileDescriptorTest, WriteWithMem_ZeroSize_ReturnsZero, TestSize.Level0)
{
    HdcFileDescriptor fd(&loop, fds[0], this, DummyReadCb, DummyFinishCb, false);
    auto buf = new uint8_t[1];
    EXPECT_EQ(fd.WriteWithMem(buf, 0), 0);
}

// WriteWithMem: negative size -> returns size (the negative value, covers the negative-length branch)
HWTEST_F(HdcFileDescriptorTest, WriteWithMem_NegativeSize_ReturnsSize, TestSize.Level0)
{
    HdcFileDescriptor fd(&loop, fds[0], this, DummyReadCb, DummyFinishCb, false);
    auto buf = new uint8_t[1];
    EXPECT_EQ(fd.WriteWithMem(buf, -1), -1);
    delete[] buf;
}

// WriteWithMem: null data with size = 0 -> must not crash
HWTEST_F(HdcFileDescriptorTest, WriteWithMem_NullDataZeroSize_NoCrash, TestSize.Level0)
{
    HdcFileDescriptor fd(&loop, fds[0], this, DummyReadCb, DummyFinishCb, false);
    EXPECT_NO_FATAL_FAILURE(fd.WriteWithMem(nullptr, 0));
}

// Write: interactive mode (isInteractive=true) with small data -> must not crash
// (ioWriteThread handles the write in the background)
HWTEST_F(HdcFileDescriptorTest, Write_InteractiveMode_NoCrash, TestSize.Level0)
{
    HdcFileDescriptor fd(&loop, fds[1], this, DummyReadCb, DummyFinishCb, true);
    uint8_t data[4] = {9, 8, 7, 6};
    EXPECT_NO_FATAL_FAILURE(fd.Write(data, sizeof(data)));
}

// Write: interactive mode with size=0 -> the zero-length branch
HWTEST_F(HdcFileDescriptorTest, Write_InteractiveZeroSize_NoCrash, TestSize.Level0)
{
    HdcFileDescriptor fd(&loop, fds[1], this, DummyReadCb, DummyFinishCb, true);
    uint8_t data[4] = {0};
    EXPECT_NO_FATAL_FAILURE(fd.Write(data, 0));
}

// ReadyForRelease: non-interactive mode with initial refIO=0 -> true
HWTEST_F(HdcFileDescriptorTest, ReadyForRelease_NonInteractive_True, TestSize.Level0)
{
    HdcFileDescriptor fd(&loop, fds[0], this, DummyReadCb, DummyFinishCb, false);
    EXPECT_TRUE(fd.ReadyForRelease());
}

// StopWorkOnThread: tryCloseFdIo=false -> the callback is not invoked
HWTEST_F(HdcFileDescriptorTest, StopWorkOnThread_TryCloseFalse_NoCrash, TestSize.Level0)
{
    HdcFileDescriptor fd(&loop, fds[0], this, DummyReadCb, DummyFinishCb, false);
    bool called = false;
    EXPECT_NO_FATAL_FAILURE(fd.StopWorkOnThread(false, [&called]() { called = true; }));
    EXPECT_FALSE(called);
}

// StopWorkOnThread: tryCloseFdIo=true but refIO=0 -> the callback is not invoked
HWTEST_F(HdcFileDescriptorTest, StopWorkOnThread_TryCloseTrueZeroRef_NoCallback, TestSize.Level0)
{
    HdcFileDescriptor fd(&loop, fds[0], this, DummyReadCb, DummyFinishCb, false);
    bool called = false;
    EXPECT_NO_FATAL_FAILURE(fd.StopWorkOnThread(true, [&called]() { called = true; }));
    EXPECT_FALSE(called);
}

// StopWorkOnThread: no callback -> must not crash
HWTEST_F(HdcFileDescriptorTest, StopWorkOnThread_NullCallback_NoCrash, TestSize.Level0)
{
    HdcFileDescriptor fd(&loop, fds[0], this, DummyReadCb, DummyFinishCb, false);
    EXPECT_NO_FATAL_FAILURE(fd.StopWorkOnThread(true, nullptr));
}

// StartWorkOnThread: returns true (a background thread reads the pipe; StopWorkOnThread right after the test)
HWTEST_F(HdcFileDescriptorTest, StartWorkOnThread_ReturnsTrue, TestSize.Level0)
{
    HdcFileDescriptor fd(&loop, fds[0], this, DummyReadCb, DummyFinishCb, false);
    EXPECT_TRUE(fd.StartWorkOnThread());
    // Close the write end so the read end sees EOF and the background thread exits
    fd.StopWorkOnThread(true, [this]() { close(fds[1]); fds[1] = -1; });
    // Give the background thread a moment to exit
    usleep(200 * 1000);
}
}  // namespace Hdc
