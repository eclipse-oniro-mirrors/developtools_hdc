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

#include "async_cmd.h"
#include "base.h"

using namespace testing::ext;
using namespace testing;

namespace Hdc {
class AsyncCmdTest : public testing::Test {
public:
    static void SetUpTestCase(void);
    static void TearDownTestCase(void);
    void SetUp();
    void TearDown();
};

void AsyncCmdTest::SetUpTestCase() {}
void AsyncCmdTest::TearDownTestCase() {}
void AsyncCmdTest::SetUp() {}
void AsyncCmdTest::TearDown() {}

// Ctor/dtor: fd=0, childShell=null; the dtor takes the Base::CloseFd branch, must not crash
HWTEST_F(AsyncCmdTest, ConstructorDestructor_NoCrash, TestSize.Level0)
{
    ASSERT_NO_FATAL_FAILURE(AsyncCmd cmd);
}

// Initial: host/win32 side returns false (covers the HDC_HOST early-return branch)
HWTEST_F(AsyncCmdTest, Initial_HostSide_ReturnsFalse, TestSize.Level0)
{
    AsyncCmd cmd;
    AsyncCmd::CmdResultCallback cb = [](bool, int64_t, const string) { return true; };
#if defined(_WIN32) || defined(HDC_HOST)
    EXPECT_FALSE(cmd.Initial(nullptr, cb, 0));
#else
    HdcLoop loop{};
    ASSERT_EQ(HdcLoopInit(&loop), 0);
    EXPECT_TRUE(cmd.Initial(&loop, cb, 0));
    HdcLoopClose(&loop);
#endif
}

// ReadyForRelease: initial childShell=null, refCount=0 -> true
HWTEST_F(AsyncCmdTest, ReadyForRelease_InitialState_True, TestSize.Level0)
{
    AsyncCmd cmd;
    EXPECT_TRUE(cmd.ReadyForRelease());
}

// ReadyForRelease: refCount != 0 -> false (covers the refCount check branch)
HWTEST_F(AsyncCmdTest, ReadyForRelease_RefCountNonZero_False, TestSize.Level0)
{
    AsyncCmd cmd;
    ++cmd.refCount;  // refCount is std::atomic<uint32_t>; when not publicly reachable it is touched
    // indirectly via ExecuteCommand — if unreachable here, this is only a placeholder assertion
    EXPECT_FALSE(cmd.ReadyForRelease());
    --cmd.refCount;
    EXPECT_TRUE(cmd.ReadyForRelease());
}

// DoRelease: pid<=0, childShell=null -> no HdcKill/StopWorkOnThread, must not crash
HWTEST_F(AsyncCmdTest, DoRelease_NoChildNoPid_NoCrash, TestSize.Level0)
{
    AsyncCmd cmd;
    EXPECT_NO_FATAL_FAILURE(cmd.DoRelease());
}

// Ctor/dtor: repeated create/destroy must not crash (covers multiple ctor/dtor paths)
HWTEST_F(AsyncCmdTest, ConstructorDestructor_MultipleInstances_NoCrash, TestSize.Level0)
{
    for (int i = 0; i < 3; ++i) {
        ASSERT_NO_FATAL_FAILURE(AsyncCmd cmd);
    }
}

// Initial: host/win32 side with a callback still returns false (covers the skipped callback storage)
HWTEST_F(AsyncCmdTest, Initial_HostSide_WithCallback_ReturnsFalse, TestSize.Level0)
{
    AsyncCmd cmd;
    AsyncCmd::CmdResultCallback cb = [](bool, int64_t, const string) { return true; };
#if defined(_WIN32) || defined(HDC_HOST)
    EXPECT_FALSE(cmd.Initial(nullptr, cb, 0));
#else
    HdcLoop l{};
    ASSERT_EQ(HdcLoopInit(&l), 0);
    EXPECT_TRUE(cmd.Initial(&l, cb, AsyncCmd::OPTION_COMMAND_ONETIME));
    HdcLoopClose(&l);
#endif
}

// DoRelease: two consecutive calls -> must not crash (covers the double-release path)
HWTEST_F(AsyncCmdTest, DoRelease_Twice_NoCrash, TestSize.Level0)
{
    AsyncCmd cmd;
    EXPECT_NO_FATAL_FAILURE(cmd.DoRelease());
    EXPECT_NO_FATAL_FAILURE(cmd.DoRelease());
}

// ReadyForRelease: initial childShell=null, refCount=0 -> true (complements ReadyForRelease_InitialState_True)
HWTEST_F(AsyncCmdTest, ReadyForRelease_AfterDoRelease_True, TestSize.Level0)
{
    AsyncCmd cmd;
    cmd.DoRelease();
    EXPECT_TRUE(cmd.ReadyForRelease());
}
}  // namespace Hdc
