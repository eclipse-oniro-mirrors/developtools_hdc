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

// Tier 0/1（adapted copy）:wire 解析健壮性用例。
// 不放 test/unittest/common/serial_struct_define_test.cpp 的原因:该文件是
// Tier 2"零修改复用"的 L2 用例(daemon_lite UT 按 -I 顺序让它解析 utils_lite
// 头),往里加对 Descriptor 特化/API 命名敏感的代码,会同时绑死两套头文件的
// 版本(master 已把访问器 Type 改名 type,2026-11-25 门禁 00648 实证)。
// 本文件只面向 utils_lite/serial_struct_define.h(访问器 Type),自洽。

#include <securec.h>
#include <cstdint>
#include <map>
#include <string>
#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "serial_struct_define.h"

using namespace testing::ext;
using namespace testing;

namespace Hdc {

struct UtMapMsg {
    std::map<int32_t, int32_t> kv;
};

namespace SerialStruct {
template<> struct Descriptor<UtMapMsg> {
    static auto Type()
    {
        return Message(MapField<1, &Hdc::UtMapMsg::kv, flags::s, flags::s>("kv"));
    }
};
} // namespace SerialStruct

namespace {
class SerialMapRobustnessTest : public Test {
public:
    static void SetUpTestCase(void) {}
    static void TearDownTestCase(void) {}
    void SetUp() {}
    void TearDown() {}
};

// 读到缓冲尽头返回 0（模拟截断流）
struct TruncatedReader : public SerialStruct::reader {
    TruncatedReader(const uint8_t *data, size_t len) : data(data), len(len) {}
    size_t Read(void *bytes, size_t size) override
    {
        if (size == 0) {
            // securec memcpy_s 拒绝 destSize==0(即使 srcLen==0),0 字节请求
            // 直接返回"无进展"语义
            return 0;
        }
        size_t avail = len - pos;
        size_t n = size < avail ? size : avail;
        if (memcpy_s(bytes, size, data + pos, n) != 0) {
            ADD_FAILURE() << "memcpy_s failed";
            return 0;
        }
        pos += n;
        return n;
    }
    const uint8_t *data;
    size_t len;
    size_t pos = 0;
};
} // namespace

// 合法 map 往返 sanity：描述符 + 双端对称
HWTEST_F(SerialMapRobustnessTest, Map_RoundTrip, TestSize.Level0)
{
    UtMapMsg src;
    src.kv = { {1, 11}, {2, 22}, {3, 33} };
    std::string bytes = SerialStruct::SerializeToString(src);
    EXPECT_FALSE(bytes.empty());
    UtMapMsg dst;
    EXPECT_TRUE(SerialStruct::ParseFromString(dst, bytes));
    EXPECT_EQ(dst.kv.size(), 3u);
    EXPECT_EQ(dst.kv.at(1), 11);
    EXPECT_EQ(dst.kv.at(3), 33);
}

// 截断（条目中段被切）：框架宽容语义——ReadMap 对截断流返回 true（声明限度内
// 的完整条目保留），本次 patch 守卫保证的是"有限步终止（防死循环/OOM）"而非
// 失败上报；调用方的完整性校验属已知限制，见 R8 测试报告。
// 流构造：真实 wire 是每条目重复 [tag][len][entry]，ReadMap 的调用契约 =
// 调用方已消费 tag，in=[len varint][entry...]；此处 len 取首个条目的长度，
// 尾部多余字节在 limit 外（不参与解析）。
HWTEST_F(SerialMapRobustnessTest, Map_TruncatedEntry_TerminatesLenient, TestSize.Level0)
{
    UtMapMsg src;
    src.kv = { {1, 11}, {2, 22}, {3, 33} };
    std::string bytes = SerialStruct::SerializeToString(src);
    // 布局：3 × [tag 0x0A][len 0x04][entry 4B]，单条目 6B；取 [len][entry1] 并把
    // entry1 尾部截掉 2 字节（条目中段被切）
    std::string stream = bytes.substr(1, 5); // len(0x04) + entry1 前 4B
    stream[0] = static_cast<char>(0x04);     // 声明长度不变
    stream.resize(stream.size() - 2);        // 中段截断
    TruncatedReader in(reinterpret_cast<const uint8_t *>(stream.data()), stream.size());
    UtMapMsg dst;
    EXPECT_TRUE((SerialStruct::SerialDetail::ReadMap<static_cast<uint32_t>(SerialStruct::flags::s),
        static_cast<uint32_t>(SerialStruct::flags::s)>(SerialStruct::WireType::LENGTH_DELIMETED,
        dst.kv, in)));
    EXPECT_EQ(dst.kv.count(1), 1u); // 条目存在；值域未在流中完整出现，不可断言数值
}

// 声明长度 > 实际数据：旧实现下 AvailableBytes 永远为正、解析空转插空对（OOM）；
// 新实现（LimitedReader 截断清零 + ReadMap 零进度守卫）保证有限步终止。
// 主机实测（同一份头文件）：返回 true，最后写入的完整条目保留（{3,33}）
HWTEST_F(SerialMapRobustnessTest, Map_InflatedDeclaredSize_Terminates, TestSize.Level0)
{
    UtMapMsg src;
    src.kv = { {1, 11}, {2, 22}, {3, 33} };
    std::string bytes = SerialStruct::SerializeToString(src);
    // 布局：3 × [tag][len][entry]；取全部 [len][entry...]，把声明的 map 长度放大
    ASSERT_GT(bytes.size(), 2u);
    std::string stream = bytes.substr(1); // len varint(0x04) + 3 个 [tag][len][entry]
    stream[0] = static_cast<char>(static_cast<uint8_t>(0x04) + 100); // 声明 116 >> 实际
    TruncatedReader in(reinterpret_cast<const uint8_t *>(stream.data()), stream.size());
    UtMapMsg dst;
    EXPECT_TRUE((SerialStruct::SerialDetail::ReadMap<static_cast<uint32_t>(SerialStruct::flags::s),
        static_cast<uint32_t>(SerialStruct::flags::s)>(SerialStruct::WireType::LENGTH_DELIMETED,
        dst.kv, in)));
    EXPECT_FALSE(dst.kv.empty()); // 有限步终止且至少保留最后写入的完整条目
    EXPECT_EQ(dst.kv.count(3), 1u); // 主机实测：保留 {3,33}
    EXPECT_EQ(dst.kv.at(3), 33);
}

// LimitedReader：parent 提前耗尽 → limit 同步清零（旧实现保持正值 → 上层空转）
HWTEST_F(SerialMapRobustnessTest, LimitedReader_ParentExhausted_ClearsLimit, TestSize.Level0)
{
    const uint8_t data[4] = { 1, 2, 3, 4 };
    TruncatedReader parent(data, sizeof(data));
    SerialStruct::SerialDetail::LimitedReader limited(parent, 16);
    uint8_t out[8] = { 0 };
    EXPECT_EQ(limited.Read(out, sizeof(out)), 4u); // parent 只有 4 字节
    EXPECT_EQ(limited.AvailableBytes(), 0u);       // 旧实现返回 12 → 上层死循环
    EXPECT_EQ(limited.Read(out, sizeof(out)), 0u);
}
} // namespace Hdc
