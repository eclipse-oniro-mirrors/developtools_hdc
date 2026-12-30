/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

// Tier 0/1（adapted copy）:Header::UpdataName 长路径 prefix 边界用例。
// 不放 test/unittest/common/header_test.cpp 的原因:该文件是 Tier 2"零修改
// 复用"的 L2 用例,往里加用例会形成共享文件的版本耦合(参照 serial 健壮性
// 用例的教训,2026-11-25 门禁 00648)。本文件只面向 utils_lite/header.h。
// 说明:L2 src/common/header.cpp 与 utils_lite/header.cpp 的 prefix 逻辑
// 一致,两组用例对两侧实现都成立;L2 侧的同等覆盖走单独的上游 MR。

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

// 长路径走 prefix 拼接分支：prefix 是 155 字节字段，旧代码用 HEADER_NAME_LEN(100)
// 截断、只写入 99 字符，长路径静默丢字符导致接收端重组到错误位置。
// 200 字符路径：prefix 段 101 字符（旧代码丢失 2 字符），必须完整往返
HWTEST_F(HdcHeaderPrefixTest, TestUpdataName_LongPathPrefixRoundTrip, TestSize.Level0)
{
    Header header;
    std::string fileName = std::string(100, 'd') + "/" + std::string(99, 'n');
    ASSERT_EQ(fileName.length(), 200u);
    EXPECT_TRUE(header.UpdataName(fileName));
    EXPECT_EQ(header.Name(), fileName);
}

// 精确容量边界：name 尾段 99 + prefix 段 154（HEADER_PREFIX_LEN-1）= 253 字符
HWTEST_F(HdcHeaderPrefixTest, TestUpdataName_MaxCapacityRoundTrip, TestSize.Level0)
{
    Header header;
    std::string fileName = std::string(153, 'd') + "/" + std::string(99, 'n');
    ASSERT_EQ(fileName.length(), 253u);
    EXPECT_TRUE(header.UpdataName(fileName));
    EXPECT_EQ(header.Name(), fileName);
}
} // namespace Hdc
