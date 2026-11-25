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

#include <securec.h>
#include "serial_struct_define.h"
#include <filesystem>
#include <gmock/gmock.h>
#include <gtest/gtest.h>

using namespace testing::ext;
using namespace testing;

namespace Hdc {

class ZigzagTest : public Test {
public:
    static void SetUpTestCase(void);
    static void TearDownTestCase(void);
    void SetUp();
    void TearDown();
};

void ZigzagTest::SetUpTestCase() {}
void ZigzagTest::TearDownTestCase() {}
void ZigzagTest::SetUp() {}
void ZigzagTest::TearDown() {}

// 测试 32 位 Zigzag 编码
HWTEST_F(ZigzagTest, TestMakeZigzag32_PositiveNumbers, TestSize.Level0)
{
    EXPECT_EQ(SerialStruct::SerialDetail::MakeZigzagValue(static_cast<int32_t>(0)), 0u);
    EXPECT_EQ(SerialStruct::SerialDetail::MakeZigzagValue(static_cast<int32_t>(1)), 2u);
    EXPECT_EQ(SerialStruct::SerialDetail::MakeZigzagValue(static_cast<int32_t>(2)), 4u);
    EXPECT_EQ(SerialStruct::SerialDetail::MakeZigzagValue(static_cast<int32_t>(100)), 200u);
    EXPECT_EQ(SerialStruct::SerialDetail::MakeZigzagValue(static_cast<int32_t>(1000)), 2000u);
    EXPECT_EQ(SerialStruct::SerialDetail::MakeZigzagValue(std::numeric_limits<int32_t>::max()),
                static_cast<uint32_t>(std::numeric_limits<int32_t>::max()) * 2);
}

HWTEST_F(ZigzagTest, TestMakeZigzag32_NegativeNumbers, TestSize.Level0)
{
    EXPECT_EQ(SerialStruct::SerialDetail::MakeZigzagValue(static_cast<int32_t>(-1)), 1u);
    EXPECT_EQ(SerialStruct::SerialDetail::MakeZigzagValue(static_cast<int32_t>(-2)), 3u);
    EXPECT_EQ(SerialStruct::SerialDetail::MakeZigzagValue(static_cast<int32_t>(-100)), 199u);
    EXPECT_EQ(SerialStruct::SerialDetail::MakeZigzagValue(static_cast<int32_t>(-1000)), 1999u);
    EXPECT_EQ(SerialStruct::SerialDetail::MakeZigzagValue(std::numeric_limits<int32_t>::min()),
                static_cast<uint32_t>(std::numeric_limits<int32_t>::max()) * 2 + 1);
}

// 测试64位Zigzag编码
HWTEST_F(ZigzagTest, TestMakeZigzag64_PositiveNumbers, TestSize.Level0)
{
    EXPECT_EQ(SerialStruct::SerialDetail::MakeZigzagValue(static_cast<int64_t>(0LL)), 0ULL);
    EXPECT_EQ(SerialStruct::SerialDetail::MakeZigzagValue(static_cast<int64_t>(1LL)), 2ULL);
    EXPECT_EQ(SerialStruct::SerialDetail::MakeZigzagValue(static_cast<int64_t>(2LL)), 4ULL);
    EXPECT_EQ(SerialStruct::SerialDetail::MakeZigzagValue(static_cast<int64_t>(100LL)), 200ULL);
    EXPECT_EQ(SerialStruct::SerialDetail::MakeZigzagValue(static_cast<int64_t>(1000LL)), 2000ULL);
    EXPECT_EQ(SerialStruct::SerialDetail::MakeZigzagValue(std::numeric_limits<int64_t>::max()),
                static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) * 2);
}

HWTEST_F(ZigzagTest, TestMakeZigzag64_NegativeNumbers, TestSize.Level0)
{
    EXPECT_EQ(SerialStruct::SerialDetail::MakeZigzagValue(static_cast<int64_t>(-1LL)), 1ULL);
    EXPECT_EQ(SerialStruct::SerialDetail::MakeZigzagValue(static_cast<int64_t>(-2LL)), 3ULL);
    EXPECT_EQ(SerialStruct::SerialDetail::MakeZigzagValue(static_cast<int64_t>(-100LL)), 199ULL);
    EXPECT_EQ(SerialStruct::SerialDetail::MakeZigzagValue(static_cast<int64_t>(-1000LL)), 1999ULL);
    EXPECT_EQ(SerialStruct::SerialDetail::MakeZigzagValue(std::numeric_limits<int64_t>::min()),
                static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) * 2 + 1);
}

// 测试32位Zigzag解码
HWTEST_F(ZigzagTest, TestReadZigzag32_PositiveNumbers, TestSize.Level0)
{
    EXPECT_EQ(SerialStruct::SerialDetail::ReadZigzagValue(0u), 0);
    EXPECT_EQ(SerialStruct::SerialDetail::ReadZigzagValue(2u), 1);
    EXPECT_EQ(SerialStruct::SerialDetail::ReadZigzagValue(4u), 2);
    EXPECT_EQ(SerialStruct::SerialDetail::ReadZigzagValue(200u), 100);
    EXPECT_EQ(SerialStruct::SerialDetail::ReadZigzagValue(2000u), 1000);
}

HWTEST_F(ZigzagTest, TestReadZigzag32_NegativeNumbers, TestSize.Level0)
{
    EXPECT_EQ(SerialStruct::SerialDetail::ReadZigzagValue(1u), -1);
    EXPECT_EQ(SerialStruct::SerialDetail::ReadZigzagValue(3u), -2);
    EXPECT_EQ(SerialStruct::SerialDetail::ReadZigzagValue(199u), -100);
    EXPECT_EQ(SerialStruct::SerialDetail::ReadZigzagValue(1999u), -1000);
}

// 测试64位Zigzag解码
HWTEST_F(ZigzagTest, TestReadZigzag64_PositiveNumbers, TestSize.Level0)
{
    EXPECT_EQ(SerialStruct::SerialDetail::ReadZigzagValue(static_cast<uint64_t>(0ULL)), 0LL);
    EXPECT_EQ(SerialStruct::SerialDetail::ReadZigzagValue(static_cast<uint64_t>(2ULL)), 1LL);
    EXPECT_EQ(SerialStruct::SerialDetail::ReadZigzagValue(static_cast<uint64_t>(4ULL)), 2LL);
    EXPECT_EQ(SerialStruct::SerialDetail::ReadZigzagValue(static_cast<uint64_t>(200ULL)), 100LL);
    EXPECT_EQ(SerialStruct::SerialDetail::ReadZigzagValue(static_cast<uint64_t>(2000ULL)), 1000LL);
}

HWTEST_F(ZigzagTest, TestReadZigzag64_NegativeNumbers, TestSize.Level0)
{
    EXPECT_EQ(SerialStruct::SerialDetail::ReadZigzagValue(static_cast<uint64_t>(1ULL)), -1LL);
    EXPECT_EQ(SerialStruct::SerialDetail::ReadZigzagValue(static_cast<uint64_t>(3ULL)), -2LL);
    EXPECT_EQ(SerialStruct::SerialDetail::ReadZigzagValue(static_cast<uint64_t>(199ULL)), -100LL);
    EXPECT_EQ(SerialStruct::SerialDetail::ReadZigzagValue(static_cast<uint64_t>(1999ULL)), -1000LL);
}

// 测试编解码的往返一致性
HWTEST_F(ZigzagTest, TestRoundTrip32, TestSize.Level0)
{
    int32_t test_values[] = {0, 1, -1, 2, -2, 100, -100, 1000, -1000,
                                std::numeric_limits<int32_t>::max(),
                                std::numeric_limits<int32_t>::min()};

    for (auto value : test_values)
    {
        uint32_t encoded = SerialStruct::SerialDetail::MakeZigzagValue(value);
        int32_t decoded = SerialStruct::SerialDetail::ReadZigzagValue(encoded);
        EXPECT_EQ(decoded, value) << "Failed for value: " << value;
    }
}

HWTEST_F(ZigzagTest, TestRoundTrip64, TestSize.Level0)
{
    int64_t test_values[] = {0, 1, -1, 2, -2, 100, -100, 1000, -1000,
                                std::numeric_limits<int64_t>::max(),
                                std::numeric_limits<int64_t>::min()};

    for (auto value : test_values)
    {
        uint64_t encoded = SerialStruct::SerialDetail::MakeZigzagValue(value);
        int64_t decoded = SerialStruct::SerialDetail::ReadZigzagValue(encoded);
        EXPECT_EQ(decoded, value) << "Failed for value: " << value;
    }
}

// 边界值测试
HWTEST_F(ZigzagTest, TestBoundaryValues32, TestSize.Level0)
{
    // 测试最大值和最小值
    int32_t min_val = std::numeric_limits<int32_t>::min();
    int32_t max_val = std::numeric_limits<int32_t>::max();

    EXPECT_EQ(SerialStruct::SerialDetail::ReadZigzagValue(SerialStruct::SerialDetail::MakeZigzagValue(min_val)),
              min_val);
    EXPECT_EQ(SerialStruct::SerialDetail::ReadZigzagValue(SerialStruct::SerialDetail::MakeZigzagValue(max_val)),
              max_val);

    // 测试编码后的边界值
    EXPECT_EQ(SerialStruct::SerialDetail::MakeZigzagValue(min_val), 0xFFFFFFFFu);
    EXPECT_EQ(SerialStruct::SerialDetail::MakeZigzagValue(max_val), 0xFFFFFFFEu);
}

HWTEST_F(ZigzagTest, TestBoundaryValues64, TestSize.Level0)
{
    // 测试最大值和最小值
    int64_t min_val = std::numeric_limits<int64_t>::min();
    int64_t max_val = std::numeric_limits<int64_t>::max();

    EXPECT_EQ(SerialStruct::SerialDetail::ReadZigzagValue(SerialStruct::SerialDetail::MakeZigzagValue(min_val)),
              min_val);
    EXPECT_EQ(SerialStruct::SerialDetail::ReadZigzagValue(SerialStruct::SerialDetail::MakeZigzagValue(max_val)),
              max_val);

    // 测试编码后的边界值
    EXPECT_EQ(SerialStruct::SerialDetail::MakeZigzagValue(min_val), 0xFFFFFFFFFFFFFFFFULL);
    EXPECT_EQ(SerialStruct::SerialDetail::MakeZigzagValue(max_val), 0xFFFFFFFFFFFFFFFEULL);
}

// 特殊值测试
HWTEST_F(ZigzagTest, TestSpecialCases, TestSize.Level0)
{
    // 测试0
    EXPECT_EQ(SerialStruct::SerialDetail::MakeZigzagValue(0), 0u);
    EXPECT_EQ(SerialStruct::SerialDetail::ReadZigzagValue(0u), 0);

    // 测试-1和1
    EXPECT_EQ(SerialStruct::SerialDetail::MakeZigzagValue(-1), 1u);
    EXPECT_EQ(SerialStruct::SerialDetail::MakeZigzagValue(1), 2u);
    EXPECT_EQ(SerialStruct::SerialDetail::ReadZigzagValue(1u), -1);
    EXPECT_EQ(SerialStruct::SerialDetail::ReadZigzagValue(2u), 1);
}

// ---------------- wire 解析健壮性（P1：截断/超声明流必须终止，防死循环/OOM） ----------------

struct UtMapMsg {
    std::map<int32_t, int32_t> kv;
};
} // namespace Hdc

namespace Hdc {
namespace SerialStruct {
template<> struct Descriptor<UtMapMsg> {
    static auto Type()
    {
        return Message(MapField<1, &Hdc::UtMapMsg::kv, flags::s, flags::s>("kv"));
    }
};
}
} // namespace Hdc::SerialStruct

namespace Hdc {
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
}