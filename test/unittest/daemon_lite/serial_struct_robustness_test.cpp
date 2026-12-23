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

// Tier 0/1 (adapted copy): wire-parsing robustness cases.
// Not placed in test/unittest/common/serial_struct_define_test.cpp: that file is a Tier 2
// "reuse with zero modification" L2 case set (daemon_lite UT resolves it against the
// utils_lite headers via -I order); adding code sensitive to Descriptor specialisations or
// API naming there would pin both header versions together (master already renamed the
// accessor Type to type, proven by gate 00648 on 2026-11-25). This file targets only
// utils_lite/serial_struct_define.h (accessor Type) and is self-contained.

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

// Returns 0 at the end of the buffer (simulating a truncated stream)
struct TruncatedReader : public SerialStruct::reader {
    TruncatedReader(const uint8_t *data, size_t len) : data(data), len(len) {}
    size_t Read(void *bytes, size_t size) override
    {
        if (size == 0) {
            // securec memcpy_s rejects destSize==0 (even with srcLen==0), so a 0-byte request
            // directly means "no progress"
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

// Legitimate map round-trip sanity: descriptor + both ends symmetric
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

// Truncation (an entry cut mid-way): the framework is lenient — ReadMap returns true for a
// truncated stream (complete entries within the declared limit are kept). What this patch's
// guards ensure is "termination in finitely many steps (no infinite loop/OOM)", not failure
// reporting; integrity checking by the caller is a known limitation, see the R8 test report.
// Stream layout: the real wire repeats [tag][len][entry] per entry, and ReadMap's calling
// contract = the caller has consumed the tag, in=[len varint][entry...]; here len takes the
// first entry's length, and trailing extra bytes sit outside the limit (not parsed).
HWTEST_F(SerialMapRobustnessTest, Map_TruncatedEntry_TerminatesLenient, TestSize.Level0)
{
    UtMapMsg src;
    src.kv = { {1, 11}, {2, 22}, {3, 33} };
    std::string bytes = SerialStruct::SerializeToString(src);
    // Layout: 3 x [tag 0x0A][len 0x04][entry 4B], 6B per entry; take [len][entry1] and cut
    // 2 bytes off entry1's tail (the entry is cut mid-way)
    std::string stream = bytes.substr(1, 5); // len(0x04) + first 4B of entry1
    stream[0] = static_cast<char>(0x04);     // declared length unchanged
    stream.resize(stream.size() - 2);        // mid-entry truncation
    TruncatedReader in(reinterpret_cast<const uint8_t *>(stream.data()), stream.size());
    UtMapMsg dst;
    EXPECT_TRUE((SerialStruct::SerialDetail::ReadMap<static_cast<uint32_t>(SerialStruct::flags::s),
        static_cast<uint32_t>(SerialStruct::flags::s)>(SerialStruct::WireType::LENGTH_DELIMETED,
        dst.kv, in)));
    // the entry exists; its value never fully appears in the stream, so no numeric assertion
    EXPECT_EQ(dst.kv.count(1), 1u);
}

// Declared length > actual data: under the old implementation AvailableBytes stayed positive
// and parsing spun inserting empty pairs (OOM). The new implementation (LimitedReader zeroing
// the limit on truncation + ReadMap zero-progress guard) guarantees finite termination.
// Measured on host (same header): returns true, the last fully-written entry is kept ({3,33})
HWTEST_F(SerialMapRobustnessTest, Map_InflatedDeclaredSize_Terminates, TestSize.Level0)
{
    UtMapMsg src;
    src.kv = { {1, 11}, {2, 22}, {3, 33} };
    std::string bytes = SerialStruct::SerializeToString(src);
    // Layout: 3 x [tag][len][entry]; take all of [len][entry...] and enlarge the declared map length
    ASSERT_GT(bytes.size(), 2u);
    std::string stream = bytes.substr(1); // len varint(0x04) + three [tag][len][entry] groups
    stream[0] = static_cast<char>(static_cast<uint8_t>(0x04) + 100); // declares 116 >> actual
    TruncatedReader in(reinterpret_cast<const uint8_t *>(stream.data()), stream.size());
    UtMapMsg dst;
    EXPECT_TRUE((SerialStruct::SerialDetail::ReadMap<static_cast<uint32_t>(SerialStruct::flags::s),
        static_cast<uint32_t>(SerialStruct::flags::s)>(SerialStruct::WireType::LENGTH_DELIMETED,
        dst.kv, in)));
    EXPECT_FALSE(dst.kv.empty()); // terminates in finitely many steps and keeps at least the last complete entry
    EXPECT_EQ(dst.kv.count(3), 1u); // measured on host: {3,33} is kept
    EXPECT_EQ(dst.kv.at(3), 33);
}

// LimitedReader: parent exhausted early -> the limit is zeroed in sync (the old
// implementation kept it positive -> the upper layer spun)
HWTEST_F(SerialMapRobustnessTest, LimitedReader_ParentExhausted_ClearsLimit, TestSize.Level0)
{
    const uint8_t data[4] = { 1, 2, 3, 4 };
    TruncatedReader parent(data, sizeof(data));
    SerialStruct::SerialDetail::LimitedReader limited(parent, 16);
    uint8_t out[8] = { 0 };
    EXPECT_EQ(limited.Read(out, sizeof(out)), 4u); // the parent only has 4 bytes
    EXPECT_EQ(limited.AvailableBytes(), 0u);       // the old implementation returned 12 -> upper-layer infinite loop
    EXPECT_EQ(limited.Read(out, sizeof(out)), 0u);
}
} // namespace Hdc
