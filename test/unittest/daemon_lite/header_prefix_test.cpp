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

// Tier 0/1 (adapted copy): Header::UpdataName long-path prefix boundary cases.
// Not placed in test/unittest/common/header_test.cpp: that file is a Tier 2 "reuse with zero
// modification" L2 case set (daemon_lite UT resolves it against the utils_lite headers via -I
// order); adding cases there would couple the two header versions (the serial robustness
// lesson, gate 00648 on 2026-11-25). This file targets only utils_lite/header.h and is
// self-contained. The prefix logic in L2 src/common/header.cpp and utils_lite/header.cpp is
// identical, so both case sets hold for either side; the L2-side coverage goes through a
// separate upstream MR.

#include <cstdint>
#include <string>
#include <gtest/gtest.h>

#include "header.h"

using namespace testing;
using namespace testing::ext;

namespace Hdc {

class HdcHeaderPrefixTest : public Test {
public:
    static void SetUpTestCase(void) {}
    static void TearDownTestCase(void) {}
    void SetUp() {}
    void TearDown() {}
};

// Long paths take the prefix-concatenation branch: prefix is a 155-byte field, the old code
// truncated at HEADER_NAME_LEN(100), wrote only 99 chars, and silently dropped characters,
// making the receiver reassemble at the wrong offset. A 200-char path has a 101-char prefix
// segment (the old code lost 2 chars); it must round-trip intact
HWTEST_F(HdcHeaderPrefixTest, TestUpdataName_LongPathPrefixRoundTrip, TestSize.Level0)
{
    Header header;
    std::string fileName = std::string(100, 'd') + "/" + std::string(99, 'n');
    ASSERT_EQ(fileName.length(), 200u);
    EXPECT_TRUE(header.UpdataName(fileName));
    EXPECT_EQ(header.Name(), fileName);
}

// Exact capacity boundary: name tail 99 + prefix segment 154 (HEADER_PREFIX_LEN-1) = 253 chars
HWTEST_F(HdcHeaderPrefixTest, TestUpdataName_MaxCapacityRoundTrip, TestSize.Level0)
{
    Header header;
    std::string fileName = std::string(153, 'd') + "/" + std::string(99, 'n');
    ASSERT_EQ(fileName.length(), 253u);
    EXPECT_TRUE(header.UpdataName(fileName));
    EXPECT_EQ(header.Name(), fileName);
}
} // namespace Hdc
