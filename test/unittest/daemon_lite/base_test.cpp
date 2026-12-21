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
#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <sys/stat.h>
#include <fstream>

#include "log.h"
#include "base.h"
#include "define.h"

using namespace testing::ext;
using namespace testing;

namespace Hdc {
class BaseTest : public ::testing::Test {
public:
    static void SetUpTestCase(void);
    static void TearDownTestCase(void);
    void SetUp();
    void TearDown();
private:
    char **argv = nullptr;
    int slotIndex = 0;
};

void BaseTest::SetUpTestCase() {}
void BaseTest::TearDownTestCase() {}
void BaseTest::SetUp() {}
void BaseTest::TearDown() {}

const Base::HdcFeatureSet& featureSet = Base::GetSupportFeature();

// daemon_lite port note: the 5 UpdateCmdLogSwitch_* cases were dropped — the
// server cmd-log feature (ENV_SERVER_CMD_LOG / UpdateCmdLogSwitch /
// GetCmdLogSwitch) is trimmed from utils_lite/base (L2-only, see
// src/common/server_cmd_log.cpp absent from the lite source set).

// Verify the returned feature set is not empty
HWTEST_F(BaseTest, FeatureSet_ReturnsNonEmpty, TestSize.Level0) {
    EXPECT_FALSE(featureSet.empty());
    EXPECT_EQ(featureSet.size(), 2);
}

// Verify multiple calls return the same reference
HWTEST_F(BaseTest, FeatureSet_ReturnsSameReferenceOnMultipleCalls, TestSize.Level0) {
    const Base::HdcFeatureSet& firstCall = Base::GetSupportFeature();
    const Base::HdcFeatureSet& secondCall = Base::GetSupportFeature();

    EXPECT_EQ(&firstCall, &secondCall);
    EXPECT_EQ(&featureSet, &firstCall);
}

// Verify the expected features are present
HWTEST_F(BaseTest, FeatureSet_ContainsExpectedFeatures, TestSize.Level0) {

    EXPECT_TRUE(std::find(featureSet.begin(), featureSet.end(), FEATURE_HEARTBEAT) != featureSet.end());
    EXPECT_TRUE(std::find(featureSet.begin(), featureSet.end(), FEATURE_ENCRYPT_TCP) != featureSet.end());
}

// Verify unexpected features are absent
HWTEST_F(BaseTest, FeatureSet_DoesNotContainUnexpectedFeatures, TestSize.Level0) {
    EXPECT_FALSE(std::find(featureSet.begin(), featureSet.end(), "unknown") != featureSet.end());

    EXPECT_EQ(featureSet.size(), 2);
}

// daemon_lite port note: TestRunPipeComand{Base,NullArgs,SizeOutBufZero} dropped —
// utils_lite/base.h still declares RunPipeComand but base.cpp no longer implements
// it (no lite caller; orphan declaration left as-is).

// Verify an empty input container yields an empty string
HWTEST_F(BaseTest, FeatureToStringTest_EmptyContainer, TestSize.Level0) {
    Base::HdcFeatureSet empty_feature;
    std::string result = Base::FeatureToString(empty_feature);
    EXPECT_EQ(result, "");
}

// Verify a single element is returned without a comma
HWTEST_F(BaseTest, FeatureToStringTest_SingleElement, TestSize.Level0) {
    Base::HdcFeatureSet single_feature = {"feature1"};
    std::string result = Base::FeatureToString(single_feature);
    EXPECT_EQ(result, "feature1");
}

// Verify two elements are joined with a comma separator
HWTEST_F(BaseTest, FeatureToStringTest_TwoElements, TestSize.Level0) {
    Base::HdcFeatureSet two_features = {"feature1", "feature2"};
    std::string result = Base::FeatureToString(two_features);
    EXPECT_EQ(result, "feature1,feature2");
}

// Verify all elements and separators are handled for multiple elements
HWTEST_F(BaseTest, FeatureToStringTest_MultipleElements, TestSize.Level0) {
    Base::HdcFeatureSet multiple_features = {"feature1", "feature2", "feature3", "feature4"};
    std::string result = Base::FeatureToString(multiple_features);
    EXPECT_EQ(result, "feature1,feature2,feature3,feature4");
}

// Verify empty-string elements are handled correctly
HWTEST_F(BaseTest, FeatureToStringTest_ElementsWithEmptyString, TestSize.Level0) {
    Base::HdcFeatureSet features_with_empty = {"feature1", "", "feature3"};
    std::string result = Base::FeatureToString(features_with_empty);
    EXPECT_EQ(result, "feature1,,feature3");
}

// Verify elements containing commas or other special characters are handled
HWTEST_F(BaseTest, FeatureToStringTest_ElementsWithSpecialCharacters, TestSize.Level0) {
    Base::HdcFeatureSet special_features = {"feature,1", "feature:2", "feature;3"};
    std::string result = Base::FeatureToString(special_features);
    EXPECT_EQ(result, "feature,1,feature:2,feature;3");
}

// String conversion for multiple features
HWTEST_F(BaseTest, StringToFeatureSet_NormalCase, TestSize.Level0) {
    Base::HdcFeatureSet features;
    std::string input = "feature1,feature2,feature3";

    Base::StringToFeatureSet(input, features);

    ASSERT_EQ(features.size(), 3);
    EXPECT_EQ(features[0], "feature1");
    EXPECT_EQ(features[1], "feature2");
    EXPECT_EQ(features[2], "feature3");
}

// Single feature case
HWTEST_F(BaseTest, StringToFeatureSet_SingleFeature, TestSize.Level0) {
    Base::HdcFeatureSet features;
    std::string input = "feature1";

    Base::StringToFeatureSet(input, features);

    ASSERT_EQ(features.size(), 1);
    EXPECT_EQ(features[0], "feature1");
}

// Empty string case
HWTEST_F(BaseTest, StringToFeatureSet_EmptyString, TestSize.Level0) {
    Base::HdcFeatureSet features;
    std::string input = "";

    Base::StringToFeatureSet(input, features);

    EXPECT_TRUE(features.empty());
}

// Case with empty elements
HWTEST_F(BaseTest, StringToFeatureSet_WithEmptyElements, TestSize.Level0) {
    Base::HdcFeatureSet features;
    std::string input = "feature1,,feature2";

    Base::StringToFeatureSet(input, features);

    ASSERT_EQ(features.size(), 2);
    EXPECT_EQ(features[0], "feature1");
    EXPECT_EQ(features[1], "feature2");
}

// Delimiter-only case
HWTEST_F(BaseTest, StringToFeatureSet_OnlyDelimiter, TestSize.Level0) {
    Base::HdcFeatureSet features;
    std::string input = ",";

    Base::StringToFeatureSet(input, features);

    ASSERT_EQ(features.size(), 0);
}

HWTEST_F(BaseTest, ReplaceAll_EmptyStr, TestSize.Level0) {
    std::string src = "";
    EXPECT_EQ(Base::ReplaceAll(src, "a", "b"), "");
}

HWTEST_F(BaseTest, ReplaceAll_NotMatch, TestSize.Level0) {
    std::string src = "ccc";
    EXPECT_EQ(Base::ReplaceAll(src, "a", "b"), "ccc");
}

HWTEST_F(BaseTest, ReplaceAll_Match_1, TestSize.Level0) {
    std::string src = "ccc";
    EXPECT_EQ(Base::ReplaceAll(src, "c", "b"), "bbb");
}

HWTEST_F(BaseTest, ReplaceAll_Match_2, TestSize.Level0) {
    std::string src = "abcde";
    EXPECT_EQ(Base::ReplaceAll(src, "c", "b"), "abbde");
}

HWTEST_F(BaseTest, CanonicalizeSpecPath_EmptyPath, TestSize.Level0) {
    std::string src = "";
    std::string res = Base::CanonicalizeSpecPath(src);
    EXPECT_TRUE(res.empty());
}

HWTEST_F(BaseTest, CanonicalizeSpecPath_NotExistPath_1, TestSize.Level0) {
    std::string src = "/notexist-path/xxx";
    std::string res = Base::CanonicalizeSpecPath(src);
    EXPECT_TRUE(res.empty());
}

HWTEST_F(BaseTest, CanonicalizeSpecPath_NotExistPath_2, TestSize.Level0) {
    std::string src = "/a/b/c";
    std::string res = Base::CanonicalizeSpecPath(src);
    EXPECT_TRUE(res.empty());
}

HWTEST_F(BaseTest, CanonicalizeSpecPath_RealPath, TestSize.Level0) {
    std::string src = "/data/local/tmp";
    std::string res = Base::CanonicalizeSpecPath(src);
    EXPECT_FALSE(res.empty());
    EXPECT_EQ(res, "/data/local/tmp");
}

HWTEST_F(BaseTest, CanonicalizeSpecPath_RealRelativePath_1, TestSize.Level0) {
    std::string src = "/data/local/tmp/../";
    std::string res = Base::CanonicalizeSpecPath(src);
    EXPECT_FALSE(res.empty());
    EXPECT_EQ(res, "/data/local");
}

HWTEST_F(BaseTest, CanonicalizeSpecPath_RealRelativePath_2, TestSize.Level0) {
    std::string src = "/data/local/tmp/../../";
    std::string res = Base::CanonicalizeSpecPath(src);
    EXPECT_FALSE(res.empty());
    EXPECT_EQ(res, "/data");
}

HWTEST_F(BaseTest, UnicodeToUtf8_EmptyStr, TestSize.Level0) {
    const char *src = "";
    EXPECT_TRUE(Base::UnicodeToUtf8(src, true).empty());
}

HWTEST_F(BaseTest, UnicodeToUtf8_ValidStr, TestSize.Level0) {
    const char *src = "abc";
    std::string res = Base::UnicodeToUtf8(src, true);
    EXPECT_FALSE(res.empty());
    EXPECT_EQ(res, "abc");
}

HWTEST_F(BaseTest, CalcCheckSum_EmptyInput, TestSize.Level0) {
    uint8_t data[] = {};
    EXPECT_EQ(Base::CalcCheckSum(data, 0), 0);
}

HWTEST_F(BaseTest, CalcCheckSum_SingleInput, TestSize.Level0) {
    uint8_t data[] = {0x01};
    EXPECT_EQ(Base::CalcCheckSum(data, 1), 0x01);
}

HWTEST_F(BaseTest, CalcCheckSum_MultiInput, TestSize.Level0) {
    uint8_t data[] = {0x01, 0x02, 0x03};
    EXPECT_EQ(Base::CalcCheckSum(data, 3), 0x06);
}

HWTEST_F(BaseTest, IsRoot, TestSize.Level0) {
    // run ut shoud be root
    EXPECT_TRUE(Base::IsRoot());
}

HWTEST_F(BaseTest, IsAbsolutePath_ExptyPath, TestSize.Level0) {
    std::string src = "";
    EXPECT_FALSE(Base::IsAbsolutePath(src));
}

HWTEST_F(BaseTest, IsAbsolutePath_AbsolutePath, TestSize.Level0) {
    std::string src = "/a/b/c";
    EXPECT_TRUE(Base::IsAbsolutePath(src));
}

HWTEST_F(BaseTest, IsAbsolutePath_RelativePath_1, TestSize.Level0) {
    std::string src = "../a/b/c";
    EXPECT_FALSE(Base::IsAbsolutePath(src));
}

HWTEST_F(BaseTest, IsAbsolutePath_RelativePath_2, TestSize.Level0) {
    std::string src = "a/b/c";
    EXPECT_FALSE(Base::IsAbsolutePath(src));
}

HWTEST_F(BaseTest, CloseFd_TEST_1, TestSize.Level0) {
    int fd = 0;
    EXPECT_EQ(Base::CloseFd(fd), 0);
}

HWTEST_F(BaseTest, CloseFd_TEST_2, TestSize.Level0) {
    int fd = -1;
    EXPECT_EQ(Base::CloseFd(fd), 0);
}

HWTEST_F(BaseTest, IsValidIpv4_EmptyStr, TestSize.Level0) {
    std::string ip = "";
    EXPECT_FALSE(Base::IsValidIpv4(ip));
}

HWTEST_F(BaseTest, IsValidIpv4_InvalidIP, TestSize.Level0) {
    std::string ip = "1.2.";
    EXPECT_FALSE(Base::IsValidIpv4(ip));
}

HWTEST_F(BaseTest, IsValidIpv4_ValidIP_1, TestSize.Level0) {
    std::string ip = "127.0.0.1";
    EXPECT_TRUE(Base::IsValidIpv4(ip));
}

HWTEST_F(BaseTest, IsValidIpv4_ValidIP_2, TestSize.Level0) {
    std::string ip = "0.0.0.0";
    EXPECT_TRUE(Base::IsValidIpv4(ip));
}

HWTEST_F(BaseTest, IsValidIpv4_IPv6, TestSize.Level0) {
    std::string ip = "2000:0:0:0:0:0:0:1";
    EXPECT_FALSE(Base::IsValidIpv4(ip));
}

HWTEST_F(BaseTest, StringToLong_Empty, TestSize.Level0) {
    std::string str = "";
    long int value = 0;
    EXPECT_FALSE(Base::StringToLong(str, value));
}

HWTEST_F(BaseTest, StringToLong_InvalidString, TestSize.Level0) {
    std::string str = "abcd123yyy";
    long int value = 0;
    EXPECT_FALSE(Base::StringToLong(str, value));
}

HWTEST_F(BaseTest, StringToLong_Underflow, TestSize.Level0) {
    std::string str = "-99999999999999999999";
    long int value = 0;
    EXPECT_FALSE(Base::StringToLong(str, value));
}

HWTEST_F(BaseTest, StringToLong_Overflow, TestSize.Level0) {
    std::string str = "99999999999999999999";
    long int value = 0;
    EXPECT_FALSE(Base::StringToLong(str, value));
}

HWTEST_F(BaseTest, StringToLong_ValidString, TestSize.Level0) {
    std::string str = "1234567890";
    long int value = 0;
    EXPECT_TRUE(Base::StringToLong(str, value));
    EXPECT_EQ(value, 1234567890);
}

HWTEST_F(BaseTest, StringToLong_Zero, TestSize.Level0) {
    std::string str = "0";
    long int value = 0;
    EXPECT_TRUE(Base::StringToLong(str, value));
    EXPECT_EQ(value, 0);
}

HWTEST_F(BaseTest, ShellCmdTrim_EmptyStr, TestSize.Level0) {
    std::string cmd = "";
    EXPECT_EQ(Base::ShellCmdTrim(cmd), "");
}

HWTEST_F(BaseTest, ShellCmdTrim_TooShort, TestSize.Level0) {
    std::string cmd = "\"";
    EXPECT_EQ(Base::ShellCmdTrim(cmd), "\"");
}

HWTEST_F(BaseTest, ShellCmdTrim_Trim, TestSize.Level0) {
    std::string cmd = "  \"  \"  ";
    EXPECT_EQ(Base::ShellCmdTrim(cmd), "  ");
}

HWTEST_F(BaseTest, TrimSubString_EmptyStr, TestSize.Level0) {
    std::string str = "";
    std::string sub = "xxx";
    Base::TrimSubString(str, sub);
    EXPECT_EQ(str, "");
}

HWTEST_F(BaseTest, TrimSubString_NotMatch, TestSize.Level0) {
    std::string str = "aaaaa";
    std::string sub = "b";
    Base::TrimSubString(str, sub);
    EXPECT_EQ(str, "aaaaa");
}

HWTEST_F(BaseTest, TrimSubString_Match, TestSize.Level0) {
    std::string str = "aaaaa";
    std::string sub = "a";
    Base::TrimSubString(str, sub);
    EXPECT_EQ(str, "");
}

HWTEST_F(BaseTest, TlvAppend_EmptyStr, TestSize.Level0) {
    std::string str = "";
    EXPECT_FALSE(Base::TlvAppend(str, "", ""));
}

HWTEST_F(BaseTest, TlvAppend_ShortStr, TestSize.Level0) {
    std::string tlv;
    std::string tag = "12345";
    std::string val = "";
    EXPECT_TRUE(Base::TlvAppend(tlv, tag, val));
    EXPECT_EQ(tlv.size(), 32);
    EXPECT_EQ(tlv, "12345           0               ");
}

HWTEST_F(BaseTest, TlvAppend_ShortStr_2, TestSize.Level0) {
    std::string tlv;
    std::string tag = "12345";
    std::string val = "123";
    EXPECT_TRUE(Base::TlvAppend(tlv, tag, val));
    EXPECT_EQ(tlv.size(), 35);
    EXPECT_EQ(tlv, "12345           3               123");
}

HWTEST_F(BaseTest, TlvAppend_ShortStr_3, TestSize.Level0) {
    std::string tlv;
    std::string tag = "12345";
    std::string val = "1234";
    EXPECT_TRUE(Base::TlvAppend(tlv, tag, val));
    EXPECT_EQ(tlv.size(), 36);
    EXPECT_EQ(tlv, "12345           4               1234");
}

HWTEST_F(BaseTest, TlvToStringMap_TooShort_1, TestSize.Level0) {
    std::map<string, string> mp;
    EXPECT_FALSE(Base::TlvToStringMap("", mp));
}

HWTEST_F(BaseTest, TlvToStringMap_TooShort_2, TestSize.Level0) {
    std::map<string, string> mp;
    EXPECT_FALSE(Base::TlvToStringMap("", mp));
}

HWTEST_F(BaseTest, TlvToStringMap_TEST, TestSize.Level0) {
    std::map<string, string> mp;
    EXPECT_TRUE(Base::TlvToStringMap("12345           3               123", mp));
    for (auto it = mp.begin(); it != mp.end(); ++it) {
        EXPECT_EQ(it->first, "12345");
        EXPECT_EQ(it->second, "123");
    }
}

HWTEST_F(BaseTest, CheckBundleName_EmptyStr, TestSize.Level0) {
    std::string bundleName = "";
    EXPECT_FALSE(Base::CheckBundleName(bundleName));
}

HWTEST_F(BaseTest, CheckBundleName_InvalidLength, TestSize.Level0) {
    // min_size=7
    std::string bundleName = "123456";
    EXPECT_FALSE(Base::CheckBundleName(bundleName));
}

HWTEST_F(BaseTest, CheckBundleName_InvalidLength_2, TestSize.Level0) {
    // max_size=128
    size_t size = 129;
    std::string bundleName(size, 'a');
    EXPECT_FALSE(Base::CheckBundleName(bundleName));
}

HWTEST_F(BaseTest, CheckBundleName_InvalidLength_3, TestSize.Level0) {
    // String composed of 0-9, a-Z, _ and .
    std::string bundleName = "<KEY>";
    EXPECT_FALSE(Base::CheckBundleName(bundleName));
}

HWTEST_F(BaseTest, CheckBundleName_Valid, TestSize.Level0) {
    // String composed of 0-9, a-Z, _ and .
    std::string bundleName = "com.xxx.xxx.xxx_xxx.xxx";
    EXPECT_TRUE(Base::CheckBundleName(bundleName));
}

HWTEST_F(BaseTest, CanPrintCmd_FORBIDEN_1, TestSize.Level0) {
    EXPECT_FALSE(Base::CanPrintCmd(CMD_APP_DATA));
}

HWTEST_F(BaseTest, CanPrintCmd_FORBIDEN_2, TestSize.Level0) {
    EXPECT_FALSE(Base::CanPrintCmd(CMD_FILE_DATA));
}

HWTEST_F(BaseTest, CanPrintCmd_FORBIDEN_3, TestSize.Level0) {
    // lite divergence: forward support is trimmed, CMD_FORWARD_DATA left the
    // forbidden-print table — printable here (L2 expected false)
    EXPECT_TRUE(Base::CanPrintCmd(CMD_FORWARD_DATA));
}

HWTEST_F(BaseTest, CanPrintCmd_FORBIDEN_4, TestSize.Level0) {
    EXPECT_FALSE(Base::CanPrintCmd(CMD_SHELL_DATA));
}

HWTEST_F(BaseTest, CanPrintCmd_FORBIDEN_5, TestSize.Level0) {
    EXPECT_FALSE(Base::CanPrintCmd(CMD_UNITY_BUGREPORT_DATA));
}

HWTEST_F(BaseTest, CanPrintCmd_ALLOW, TestSize.Level0) {
    EXPECT_TRUE(Base::CanPrintCmd(CMD_UNITY_BUGREPORT_INIT));
}

HWTEST_F(BaseTest, TestConnectKey2IPv4Port, TestSize.Level0) {
    const char* connectKey = "127.0.0.1:8710";
    char outIP[BUF_SIZE_TINY] = "";
    uint16_t outPort = 0;
    int result = Base::ConnectKey2IPPort(connectKey, outIP, &outPort, sizeof(outIP));

    EXPECT_EQ(result, RET_SUCCESS);
    EXPECT_EQ(std::string(outIP), "127.0.0.1");
    EXPECT_EQ(outPort, 8710);
}

HWTEST_F(BaseTest, TestConnectKey2IPv6Port, TestSize.Level0) {
    const char* connectKey = "::1:8710";
    char outIP[BUF_SIZE_TINY] = "";
    uint16_t outPort = 0;
    int result = Base::ConnectKey2IPPort(connectKey, outIP, &outPort, sizeof(outIP));

    EXPECT_EQ(result, RET_SUCCESS);
    EXPECT_EQ(std::string(outIP), "::1");
    EXPECT_EQ(outPort, 8710);
}

HWTEST_F(BaseTest, TestConnectKey2IPInvalid, TestSize.Level0) {
    const char* connectKey = "127.0.0.1";
    char outIP[BUF_SIZE_TINY] = "";
    uint16_t outPort = 0;

    int result = Base::ConnectKey2IPPort(connectKey, outIP, &outPort, sizeof(outIP));
    EXPECT_EQ(result, ERR_PARM_FORMAT);

    connectKey = "127.0.0.1:abc";
    result = Base::ConnectKey2IPPort(connectKey, outIP, &outPort, sizeof(outIP));
    EXPECT_EQ(result, ERR_PARM_FORMAT);   //StringToLong returns ERR_PARM_FORMAT when an error occurs
}

HWTEST_F(BaseTest, TestSplitCommandToArgsSingleParam, TestSize.Level0) {
    const char* cmdStringLine = "checkserver";
    argv = Base::SplitCommandToArgs(cmdStringLine, &slotIndex);

    EXPECT_NE(argv, nullptr);
    EXPECT_EQ(slotIndex, 1);
    EXPECT_EQ(std::string(argv[0]), "checkserver");
}

HWTEST_F(BaseTest, TestSplitCommandToArgsMultParam, TestSize.Level0) {
    const char* cmdStringLine = "target mount";
    argv = Base::SplitCommandToArgs(cmdStringLine, &slotIndex);

    EXPECT_NE(argv, nullptr);
    EXPECT_EQ(slotIndex, 2);
    EXPECT_EQ(std::string(argv[0]), "target");
    EXPECT_EQ(std::string(argv[1]), "mount");
}

HWTEST_F(BaseTest, TestSplitCommandToArgsQuotoArgs, TestSize.Level0) {
    const char* cmdStringLine = "\"shell ls\"";
    argv = Base::SplitCommandToArgs(cmdStringLine, &slotIndex);

    EXPECT_NE(argv, nullptr);
    EXPECT_EQ(slotIndex, 1);
    EXPECT_EQ(std::string(argv[0]), "shell ls");
}

HWTEST_F(BaseTest, TestSplitCommandToArgsMultQuoteArgs, TestSize.Level0) {
    const char* cmdStringLine = "\"shell\" \"ls\"";
    argv = Base::SplitCommandToArgs(cmdStringLine, &slotIndex);

    EXPECT_NE(argv, nullptr);
    EXPECT_EQ(slotIndex, 2);
    EXPECT_EQ(std::string(argv[0]), "shell");
    EXPECT_EQ(std::string(argv[1]), "ls");
}

HWTEST_F(BaseTest, TestSplitCommandToArgsUnmatchQuotesArgs, TestSize.Level0) {
    const char* cmdStringLine = "\"shell ls";
    argv = Base::SplitCommandToArgs(cmdStringLine, &slotIndex);

    EXPECT_NE(argv, nullptr);
    EXPECT_EQ(slotIndex, 1);
    EXPECT_EQ(std::string(argv[0]), "shell ls");
}

HWTEST_F(BaseTest, TestSplitCommandToArgsNullArgs, TestSize.Level0) {
    const char* cmdStringLine = "";
    argv = Base::SplitCommandToArgs(cmdStringLine, &slotIndex);

    EXPECT_EQ(argv, nullptr);
    EXPECT_EQ(slotIndex, 0);
}

HWTEST_F(BaseTest, TestSplitCommandToQuoteNullArgs, TestSize.Level0) {
    const char* cmdStringLine = "\"\"";
    argv = Base::SplitCommandToArgs(cmdStringLine, &slotIndex);

    EXPECT_NE(argv, nullptr);
    EXPECT_EQ(slotIndex, 1);
    EXPECT_EQ(std::string(argv[0]), "");
}

HWTEST_F(BaseTest, TestSplitCommandToArgsTabArgs, TestSize.Level0) {
    const char* cmdStringLine = "shell\tls";
    argv = Base::SplitCommandToArgs(cmdStringLine, &slotIndex);

    EXPECT_NE(argv, nullptr);
    EXPECT_EQ(slotIndex, 2);
    EXPECT_EQ(std::string(argv[0]), "shell");
    EXPECT_EQ(std::string(argv[1]), "ls");
}

HWTEST_F(BaseTest, TestSplitCommandToArgsSpacesArgs, TestSize.Level0) {
    const char* cmdStringLine = "      \t\n\rshell ls";
    argv = Base::SplitCommandToArgs(cmdStringLine, &slotIndex);

    EXPECT_NE(argv, nullptr);
    EXPECT_EQ(slotIndex, 2);
    EXPECT_EQ(std::string(argv[0]), "shell");
    EXPECT_EQ(std::string(argv[1]), "ls");
}

HWTEST_F(BaseTest, TestSplitCommandToArgsLongArgs, TestSize.Level0) {
    const char* cmdStringLine = "file send -b com.myapp ./aaaa ./bbbb";
    argv = Base::SplitCommandToArgs(cmdStringLine, &slotIndex);

    EXPECT_NE(argv, nullptr);
    EXPECT_EQ(slotIndex, 6);
    EXPECT_EQ(std::string(argv[0]), "file");
    EXPECT_EQ(std::string(argv[1]), "send");
    EXPECT_EQ(std::string(argv[2]), "-b");
    EXPECT_EQ(std::string(argv[3]), "com.myapp");
    EXPECT_EQ(std::string(argv[4]), "./aaaa");
    EXPECT_EQ(std::string(argv[5]), "./bbbb");
}

HWTEST_F(BaseTest, TestSplitString, TestSize.Level0) {
    const string origString = "a,b,c";
    const string seq = ",";
    vector<string> resultStrings;
    Base::SplitString(origString, seq, resultStrings);

    EXPECT_EQ(resultStrings.size(), 3);
    EXPECT_EQ(resultStrings[0], "a");
    EXPECT_EQ(resultStrings[1], "b");
    EXPECT_EQ(resultStrings[2], "c");
}

HWTEST_F(BaseTest, TestSplitStringNullArgs, TestSize.Level0) {
    const string origString = "";
    const string seq = ",";
    vector<string> resultStrings;
    Base::SplitString(origString, seq, resultStrings);

    EXPECT_EQ(resultStrings.size(), 0);
}

HWTEST_F(BaseTest, TestSplitStringLeadingSep, TestSize.Level0) {
    const string origString = ",b,c";
    const string seq = ",";
    vector<string> resultStrings;
    Base::SplitString(origString, seq, resultStrings);

    EXPECT_EQ(resultStrings.size(), 2);
    EXPECT_EQ(resultStrings[0], "b");
    EXPECT_EQ(resultStrings[1], "c");
}

HWTEST_F(BaseTest, TestSplitStringTrailingSep, TestSize.Level0) {
    const string origString = "a,,,,,b,,,,,c";
    const string seq = ",";
    vector<string> resultStrings;
    Base::SplitString(origString, seq, resultStrings);

    EXPECT_EQ(resultStrings.size(), 3);
    EXPECT_EQ(resultStrings[0], "a");
    EXPECT_EQ(resultStrings[1], "b");
    EXPECT_EQ(resultStrings[2], "c");
}

HWTEST_F(BaseTest, TestSplitStringNoSeq, TestSize.Level0) {
    const string origString = "abcdefg";
    const string seq = ",";
    vector<string> resultStrings;
    Base::SplitString(origString, seq, resultStrings);

    EXPECT_EQ(resultStrings.size(), 1);
    EXPECT_EQ(resultStrings[0], "abcdefg");
}

HWTEST_F(BaseTest, TestGetShellPath, TestSize.Level0) {
    string expect = "/bin/sh";
    string result = Base::GetShellPath();

    EXPECT_EQ(result, expect);
}

HWTEST_F(BaseTest, TestStringEndsWith, TestSize.Level0) {
    string s = "hello world";
    string sub = "world";
    EXPECT_EQ(Base::StringEndsWith(s, sub), 1);

    sub = "test";
    EXPECT_EQ(Base::StringEndsWith(s, sub), 0);

    sub = "";
    EXPECT_EQ(Base::StringEndsWith(s, sub), 1);

    sub = "hello world!!!";
    EXPECT_EQ(Base::StringEndsWith(s, sub), 0);

    s = "abcdefg";
    sub = "bcd";
    EXPECT_EQ(Base::StringEndsWith(s, sub), 0);
}

HWTEST_F(BaseTest, TestGetPathWithoutFilename, TestSize.Level0) {
    string s = "/datalocal/tmp/test.txt";
    string expect = "/datalocal/tmp/";
    string result = Base::GetPathWithoutFilename(s);

    EXPECT_EQ(result, expect);
}

HWTEST_F(BaseTest, TestGetPathWithoutFilenameEndWithSep, TestSize.Level0) {
    string s = "/datalocal/tmp/";
    string result = Base::GetPathWithoutFilename(s);

    EXPECT_EQ(result, s);
}

HWTEST_F(BaseTest, TestGetPathWithoutFilenameEmpty, TestSize.Level0) {
    string s = "";
    string result = Base::GetPathWithoutFilename(s);

    EXPECT_EQ(result, s);
}

HWTEST_F(BaseTest, TestGetPathWithoutFilenameMultSep, TestSize.Level0) {
    string s = "/datalocal//tmp/test.txt";
    string expect = "/datalocal//tmp/";
    string result = Base::GetPathWithoutFilename(s);

    EXPECT_EQ(result, expect);
}

HWTEST_F(BaseTest, TestBuildErrorString, TestSize.Level0) {
    const char* op = "Open";
    const char* localPath = "/system/bin/ls";
    const char* err = "Permisson dined";
    string str;
    Base::BuildErrorString(localPath, op, err, str);

    EXPECT_EQ(str, "Open /system/bin/ls failed, Permisson dined");

    Base::BuildErrorString("", "", "", str);
    EXPECT_EQ(str, "  failed, ");
}

HWTEST_F(BaseTest, TestBase64EncodeBufNormal, TestSize.Level0) {
    const uint8_t input[] = {0x48, 0x65, 0x6C, 0x6C, 0x6F}; // "Hello"
    const int length = sizeof(input) / sizeof(input[0]);
    uint8_t bufOut[BUF_SIZE_DEFAULT];

    int outputLength = Base::Base64EncodeBuf(input, length, bufOut);
    EXPECT_EQ(outputLength, 8);
    EXPECT_EQ(std::string(reinterpret_cast<char*>(bufOut), outputLength), "SGVsbG8=");
}

HWTEST_F(BaseTest, TestBase64EncodeBufEmpty, TestSize.Level0) {
    const uint8_t input[] = {};
    const int length = 0;
    uint8_t bufOut[BUF_SIZE_DEFAULT];

    int outputLength = Base::Base64EncodeBuf(input, length, bufOut);
    EXPECT_EQ(outputLength, 0);
    EXPECT_EQ(std::string(reinterpret_cast<char*>(bufOut), outputLength), "");
}

HWTEST_F(BaseTest, TestBase64EncodeNormal, TestSize.Level0) {
    const uint8_t input[] = {0x48, 0x65, 0x6C, 0x6C, 0x6F}; // "Hello"
    const int length = sizeof(input) / sizeof(input[0]);
    vector<uint8_t> encode = { 'S', 'G', 'V', 's', 'b', 'G', '8', '=' };
    vector<uint8_t> result = Base::Base64Encode(input, length);

    EXPECT_EQ(result, encode);
}

HWTEST_F(BaseTest, TestBase64EncodeEmpty, TestSize.Level0) {
    const uint8_t input[] = {};
    const int length = 0;
    vector<uint8_t> result = Base::Base64Encode(input, length);

    EXPECT_EQ(result.size(), 0);

    result = Base::Base64Encode(nullptr, length);
    EXPECT_EQ(result.size(), 0);
}

HWTEST_F(BaseTest, TestBase64DecodeBufPadding, TestSize.Level0) {
    const uint8_t input[] = "SGVsbG8=";
    int length = strlen(reinterpret_cast<char *>(const_cast<uint8_t *>(input)));
    uint8_t bufOut[BUF_SIZE_DEFAULT] = {};

    int outputLength = Base::Base64DecodeBuf(input, length, bufOut);
    EXPECT_EQ(outputLength, 5); // 5 : "Hello"
    EXPECT_EQ(std::string(reinterpret_cast<char*>(bufOut), outputLength), "Hello");

    const uint8_t input2[] = "SGVsbG8==";
    int length2 = strlen(reinterpret_cast<char *>(const_cast<uint8_t *>(input)));
    uint8_t bufOut2[BUF_SIZE_DEFAULT] = {};

    // lite (mbedtls) decodes the first 8 chars correctly to "Hello"; the L2
    // expectation 4/"Hell" pinned an OpenSSL EVP_DecodeBlock truncation quirk
    int outputLength2 = Base::Base64DecodeBuf(input2, length2, bufOut2);
    EXPECT_EQ(outputLength2, 5);
    EXPECT_EQ(std::string(reinterpret_cast<char*>(bufOut2), outputLength2), "Hello");
}

HWTEST_F(BaseTest, TestBase64DecodeBufSpecial, TestSize.Level0) {
    const uint8_t input[] = "Q2F0Y2xlIHRlc3Q=";    // "Catecle test"
    int length = strlen(reinterpret_cast<char *>(const_cast<uint8_t *>(input)));
    uint8_t bufOut[BUF_SIZE_DEFAULT];

    int outputLength = Base::Base64DecodeBuf(input, length, bufOut);
    EXPECT_EQ(outputLength, 11);    // 11 : "Catecle test"
    EXPECT_EQ(std::string(reinterpret_cast<char*>(bufOut), outputLength), "Catcle test");
}

HWTEST_F(BaseTest, TestBase64DecodeBufEmpty, TestSize.Level0) {
    const uint8_t* input = nullptr;
    int length = 0;
    uint8_t bufOut[BUF_SIZE_DEFAULT];

    int outputLength = Base::Base64DecodeBuf(input, length, bufOut);
    EXPECT_EQ(outputLength, 0);
}

HWTEST_F(BaseTest, TestBase64Decode, TestSize.Level0) {
    const uint8_t input[] = "SGVsbG8=";
    int length = strlen(reinterpret_cast<char *>(const_cast<uint8_t *>(input)));
    string result = Base::Base64Decode(input, length);
    EXPECT_EQ(result, "Hello");
}

HWTEST_F(BaseTest, TestBase64DecodeEmpty, TestSize.Level0) {
    const uint8_t* input = nullptr;
    int length = 0;
    string result = Base::Base64Decode(input, length);
    EXPECT_EQ(result, "");
}

HWTEST_F(BaseTest, TestBase64DecodeInvalidArgs, TestSize.Level0) {
    const uint8_t input[] = "XYZ%";
    int length = strlen(reinterpret_cast<char *>(const_cast<uint8_t *>(input)));
    string result = Base::Base64Decode(input, length);
    EXPECT_EQ(result, "");
}

HWTEST_F(BaseTest, TestReverseBytes, TestSize.Level0) {
    uint8_t start[] = { 0x12, 0x34, 0x56, 0x78};
    int size = sizeof(start) / sizeof(start[0]);
    Base::ReverseBytes(start, size);

    uint8_t result[] = { 0x78, 0x56, 0x34, 0x12};
    EXPECT_EQ(start[0], result[0]);
    EXPECT_EQ(start[1], result[1]);
    EXPECT_EQ(start[2], result[2]);
    EXPECT_EQ(start[3], result[3]);
}

HWTEST_F(BaseTest, TestReverseBytesZero, TestSize.Level0) {
    uint8_t start[] = { 0x00 };
    int size = 0;
    Base::ReverseBytes(start, size);

    EXPECT_EQ(start[0], 0x00);
}

HWTEST_F(BaseTest, TestConvert2HexStr, TestSize.Level0) {
    uint8_t arr[] = { 0x01, 0x02, 0x03 };
    int length = sizeof(arr) / sizeof(arr[0]);
    string result = Base::Convert2HexStr(arr, length);

    EXPECT_EQ(result, "01:02:03");
}

HWTEST_F(BaseTest, TestConvert2HexStrSingleByte, TestSize.Level0) {
    uint8_t arr[] = { 0xFF };
    int length = sizeof(arr) / sizeof(arr[0]);
    string result = Base::Convert2HexStr(arr, length);

    EXPECT_EQ(result, "FF");
}

HWTEST_F(BaseTest, TestConvert2HexStrZeroLength, TestSize.Level0) {
    uint8_t arr[] = {};
    int length = 0;
    string result = Base::Convert2HexStr(arr, length);

    EXPECT_EQ(result, "");
}

HWTEST_F(BaseTest, TestConvert2HexStrUp, TestSize.Level0) {
    uint8_t arr[] = { 0xab, 0xcd, 0xef };
    int length = sizeof(arr) / sizeof(arr[0]);
    string result = Base::Convert2HexStr(arr, length);

    EXPECT_EQ(result, "AB:CD:EF");
}

HWTEST_F(BaseTest, TestConvert2HexStrLargeArray, TestSize.Level0) {
    const int size = 1024;
    uint8_t *data = new uint8_t[size];

    for (int i = 0; i < size; ++i) {
        data[i] = static_cast<uint8_t>(i);
    }

    string result = Base::Convert2HexStr(data, size);

    EXPECT_NE(result.find("00:01:02"), std::string::npos);
    EXPECT_NE(result.find("FE:FF"), std::string::npos);

    delete[] data;
}

HWTEST_F(BaseTest, TestBasicStringFormat, TestSize.Level0) {
    {
        const char* formater = "The Number is %d";
        int number = 123;
        string result = Base::StringFormat(formater, number);
        EXPECT_EQ(result, "The Number is 123");
    }

    {
        const char* formater = "The Number is %.2f";
        double number = 3.14159;
        string result = Base::StringFormat(formater, number);
        EXPECT_EQ(result, "The Number is 3.14");
    }

    {
        const char* formater = "Hello %s";
        const char* name = "World";
        string result = Base::StringFormat(formater, name);
        EXPECT_EQ(result, "Hello World");
    }
}

HWTEST_F(BaseTest, TestChineseStringFormat, TestSize.Level0) {
    const char* formater = "中文：%s";
    const char* name = "你好，世界！";
    string result = Base::StringFormat(formater, name);
    EXPECT_EQ(result, "中文：你好，世界！");
}

HWTEST_F(BaseTest, TestStringToFeatureSetCase1, TestSize.Level0) {
    const Base::HdcFeatureSet features = {"feature1", "feature2"};
    string feature = "feature1";
    EXPECT_TRUE(Base::IsSupportFeature(features, feature));
}

HWTEST_F(BaseTest, TestStringToFeatureSetCase2, TestSize.Level0) {
    const Base::HdcFeatureSet features = {"feature1", "feature2"};
    string feature = "feature3";
    EXPECT_FALSE(Base::IsSupportFeature(features, feature));
}

HWTEST_F(BaseTest, TestStringToFeatureSetCase3, TestSize.Level0) {
    const Base::HdcFeatureSet features = {};
    string feature = "feature3";
    EXPECT_FALSE(Base::IsSupportFeature(features, feature));
}

HWTEST_F(BaseTest, TestUpdateHeartbeatSwitchCacheNoSetEnv, TestSize.Level0) {
    Base::g_heartbeatSwitch = false;
    unsetenv(ENV_SERVER_HEARTBEAT.c_str());
    Base::UpdateHeartbeatSwitchCache();
    EXPECT_TRUE(Base::g_heartbeatSwitch);
}

HWTEST_F(BaseTest, TestUpdateHeartbeatSwitchCacheEmptyEnv, TestSize.Level0) {
    Base::g_heartbeatSwitch = false;
    setenv(ENV_SERVER_HEARTBEAT.c_str(), "", 1);
    Base::UpdateHeartbeatSwitchCache();
    EXPECT_TRUE(Base::g_heartbeatSwitch);
    unsetenv(ENV_SERVER_HEARTBEAT.c_str());
}

HWTEST_F(BaseTest, TestUpdateHeartbeatSwitchCache, TestSize.Level0) {
    Base::g_heartbeatSwitch = false;
    setenv(ENV_SERVER_HEARTBEAT.c_str(), "1", 1);
    Base::UpdateHeartbeatSwitchCache();
    EXPECT_FALSE(Base::g_heartbeatSwitch);
    unsetenv(ENV_SERVER_HEARTBEAT.c_str());
}

HWTEST_F(BaseTest, TestGetheartbeatSwitch, TestSize.Level0) {
    Base::g_heartbeatSwitch = false;
    EXPECT_FALSE(Base::GetheartbeatSwitch());

    Base::g_heartbeatSwitch = true;
    EXPECT_TRUE(Base::GetheartbeatSwitch());
}

HWTEST_F(BaseTest, TestUpdateEncrpytTCPCacheNoSetEnv, TestSize.Level0) {
    Base::g_encryptTCPSwitch = false;
    unsetenv(ENV_ENCRYPT_CHANNEL.c_str());
    Base::UpdateEncrpytTCPCache();
    EXPECT_FALSE(Base::g_encryptTCPSwitch);
}

HWTEST_F(BaseTest, TestUpdateEncrpytTCPCacheEmptyEnv, TestSize.Level0) {
    Base::g_encryptTCPSwitch = false;
    setenv(ENV_ENCRYPT_CHANNEL.c_str(), "0", 1);
    Base::UpdateEncrpytTCPCache();
    EXPECT_FALSE(Base::g_encryptTCPSwitch);
    unsetenv(ENV_ENCRYPT_CHANNEL.c_str());
}

HWTEST_F(BaseTest, TestUpdateEncrpytTCPCache, TestSize.Level0) {
    Base::g_encryptTCPSwitch = false;
    setenv(ENV_ENCRYPT_CHANNEL.c_str(), "1", 1);
    Base::UpdateEncrpytTCPCache();
    EXPECT_TRUE(Base::g_encryptTCPSwitch);
    unsetenv(ENV_ENCRYPT_CHANNEL.c_str());
}

HWTEST_F(BaseTest, TestGetEncrpytTCPSwitch, TestSize.Level0) {
    Base::g_encryptTCPSwitch = false;
    EXPECT_FALSE(Base::GetEncrpytTCPSwitch());

    Base::g_encryptTCPSwitch = true;
    EXPECT_TRUE(Base::GetEncrpytTCPSwitch());
}

// daemon_lite port note: TestUpdateCmdLogSwitchNoSetEnv / EmptyEnv /
// InvalidEnv / TestUpdateCmdLogSwitch / TestGetCmdLogSwitch dropped — the
// cmd-log feature is trimmed from utils_lite/base (same reason as above).

HWTEST_F(BaseTest, TestWriteToFileSuccessfully, TestSize.Level0) {
    const string fileName = "/data/local/tmp/1.txt";
    const string content = "Hello, World!";
    const string expectedContent = content;

    remove(fileName.c_str());
    EXPECT_TRUE(Base::WriteToFile(fileName, content, std::ios_base::out));

    std::ifstream file(fileName);
    string actualContext;
    getline(file, actualContext);

    EXPECT_EQ(expectedContent, actualContext);
    remove(fileName.c_str());
}

HWTEST_F(BaseTest, TestWriteToFileSuccessfullyCase2, TestSize.Level0) {
    const string fileName = "/data/local/tmp/2.txt";
    const string content = "First line\nSecend line";
    const string expectedContent = content;

    remove(fileName.c_str());
    EXPECT_TRUE(Base::WriteToFile(fileName, content, std::ios_base::app));

    std::ifstream file(fileName);
    string actualContext;
    string line;
    while (getline(file, line)) {
        actualContext += line + "\n";
    }

    EXPECT_EQ(expectedContent + "\n", actualContext);
    remove(fileName.c_str());
}

HWTEST_F(BaseTest, TestWriteToFileSuccessfullyFileExist, TestSize.Level0) {
    const string fileName = "/data/local/tmp/3.txt";
    const string FirstLine = "First line\n";
    const string SecendLine = "Secend line";
    const string expectedContent = FirstLine + SecendLine;

    remove(fileName.c_str());
    {
        std::ofstream file(fileName);
        file << FirstLine;
    }

    EXPECT_TRUE(Base::WriteToFile(fileName, SecendLine, std::ios_base::app));

    std::ifstream file(fileName);
    string actualContext;
    string line;
    while (getline(file, line)) {
        actualContext += line + "\n";
    }

    EXPECT_EQ(expectedContent + "\n", actualContext);
    remove(fileName.c_str());
}

HWTEST_F(BaseTest, TestWriteToFileSuccessfullyPathInvalid, TestSize.Level0) {
    const string fileName = "/invalidpath/5.txt";
    const string content = "Hello, World!";

    EXPECT_FALSE(Base::WriteToFile(fileName, content, std::ios_base::app));
}


void CreateTestFileAndSetFileSize(const string& fileName, size_t size)
{
    std::ofstream file(fileName, std::ios::binary | std::ios::out);
    if (file.is_open()) {
        file.seekp(size - 1);
        file.put('\0');
        file.close();
    }
}


HWTEST_F(BaseTest, TestSetIsServerFlag, TestSize.Level0) {
    Base::g_isServer = false;
    Base::SetIsServerFlag(true);
    EXPECT_TRUE(Base::g_isServer);

    Base::SetIsServerFlag(false);
    EXPECT_FALSE(Base::g_isServer);
}

HWTEST_F(BaseTest, ListDirectoryFiles_EmptyDir, TestSize.Level0) {
    std::string emptyDir = "/tmp/test_empty_dir_" + std::to_string(getpid());
    mkdir(emptyDir.c_str(), S_IRWXU | S_IRGRP | S_IXGRP | S_IROTH | S_IXOTH); // rwxr-xr-x
    std::vector<std::string> files = Base::ListDirectoryFiles(emptyDir);
    EXPECT_TRUE(files.empty());
    rmdir(emptyDir.c_str());
}

HWTEST_F(BaseTest, ListDirectoryFiles_NonExistDir, TestSize.Level0) {
    std::string nonExistDir = "/tmp/non_exist_dir_" + std::to_string(getpid());
    std::vector<std::string> files = Base::ListDirectoryFiles(nonExistDir);
    EXPECT_TRUE(files.empty());
}

HWTEST_F(BaseTest, GetCaller_Success, TestSize.Level1) {
    Base::Caller caller = Base::GetCaller();
    EXPECT_TRUE(caller == Base::Caller::SERVER ||
                caller == Base::Caller::CLIENT ||
                caller == Base::Caller::DAEMON);
}

HWTEST_F(BaseTest, InitSubserverLogging_PathTraversal, TestSize.Level3) {
    std::string tmpDir = Base::GetTmpDir();
    std::string dirPath = tmpDir + ".hdc_subserver";

    // Invalid: path traversal with ../
    {
        std::string target = tmpDir + "hdc_traversal_test.log";
        remove(target.c_str());
        Base::InitSubserverLogging("../hdc_traversal_test.log");
        EXPECT_TRUE(access(target.c_str(), F_OK) != 0);
        remove(target.c_str());
    }

    // Valid: absolute path (no ".." component, passes CheckPathTraversal)
    {
        std::string target = "/tmp/hdc_abs_test.log";
        remove(target.c_str());
        Base::InitSubserverLogging("/tmp/hdc_abs_test.log");
        EXPECT_TRUE(access(target.c_str(), F_OK) != 0);
        remove(target.c_str());
    }

    // Valid: contains ".." as substring (not as path component)
    {
        std::string target = dirPath + Base::GetPathSep() + "app..log";
        remove(target.c_str());
        Base::InitSubserverLogging("app..log");
        EXPECT_TRUE(access(target.c_str(), F_OK) == 0);
        remove(target.c_str());
    }

    // Valid: leading dot (not ".." component)
    {
        std::string target = dirPath + Base::GetPathSep() + ".hidden.log";
        remove(target.c_str());
        Base::InitSubserverLogging(".hidden.log");
        EXPECT_TRUE(access(target.c_str(), F_OK) == 0);
        remove(target.c_str());
    }

    // Valid: normal filename — should succeed
    {
        std::string target = dirPath + Base::GetPathSep() + "hdc_valid_test.log";
        remove(target.c_str());
        Base::InitSubserverLogging("hdc_valid_test.log");
        EXPECT_TRUE(access(target.c_str(), F_OK) == 0);
        remove(target.c_str());
    }
}

HWTEST_F(BaseTest, CheckPathTraversal, TestSize.Level3) {
    // valid paths (no ".." component)
    EXPECT_TRUE(Base::CheckPathTraversal("test.hap"));
    EXPECT_TRUE(Base::CheckPathTraversal("a"));
    EXPECT_TRUE(Base::CheckPathTraversal("123_bundle.hsp"));
    EXPECT_TRUE(Base::CheckPathTraversal("a/b.hap"));
    EXPECT_TRUE(Base::CheckPathTraversal(".hidden"));
    EXPECT_TRUE(Base::CheckPathTraversal(""));

    // path traversal
    EXPECT_FALSE(Base::CheckPathTraversal("../etc/passwd"));
    EXPECT_FALSE(Base::CheckPathTraversal("a/../b.hap"));
    EXPECT_FALSE(Base::CheckPathTraversal("../"));
}

HWTEST_F(BaseTest, TestTrim, TestSize.Level0) {
    std::string s1 = "  abc  ";
    Base::RightTrim(s1);
    EXPECT_EQ(s1, "  abc");
    std::string s2 = "  abc  ";
    Base::LeftTrim(s2);
    EXPECT_EQ(s2, "abc  ");
    std::string s3 = "  abc\t\n";
    Base::Trim(s3);
    EXPECT_EQ(s3, "abc");
    std::string s4 = "abc";
    Base::Trim(s4);
    EXPECT_EQ(s4, "abc");
    std::string s5 = "";
    Base::RightTrim(s5);
    EXPECT_EQ(s5, "");
    std::string s6 = "";
    Base::LeftTrim(s6);
    EXPECT_EQ(s6, "");
}

HWTEST_F(BaseTest, TestIsDigitString, TestSize.Level0) {
    EXPECT_TRUE(Base::IsDigitString("12345"));
    EXPECT_TRUE(Base::IsDigitString("0"));
    EXPECT_FALSE(Base::IsDigitString("12a45"));
    EXPECT_FALSE(Base::IsDigitString("12.5"));
}

HWTEST_F(BaseTest, TestGetMaxBufSizeFuncs, TestSize.Level0) {
    EXPECT_EQ(Base::GetMaxBufSize(), MAX_SIZE_IOBUF);
    EXPECT_EQ(Base::GetUsbffsBulkSize(), MAX_USBFFS_BULK);
    EXPECT_EQ(Base::GetMaxBufSizeStable(), MAX_SIZE_IOBUF_STABLE);
    EXPECT_EQ(Base::GetUsbffsBulkSizeStable(), MAX_USBFFS_BULK_STABLE);
}

HWTEST_F(BaseTest, TestGetTarToolName, TestSize.Level0) {
    EXPECT_EQ(Base::GetTarToolName(), LOG_COMPRESS_TOOL_NAME);
}

HWTEST_F(BaseTest, TestGetTarParams, TestSize.Level0) {
    EXPECT_EQ(Base::GetTarParams(), LOG_COMPRESS_TOOL_PARAMS);
}

HWTEST_F(BaseTest, TestGetTarBinFile, TestSize.Level0) {
    EXPECT_EQ(Base::GetTarBinFile(), LOG_COMPRESS_TOOL_BIN_UNIX);
}

HWTEST_F(BaseTest, TestIsSessionDeleted_NotAdded, TestSize.Level0) {
    EXPECT_FALSE(Base::IsSessionDeleted(0xFFFF0001));
}

HWTEST_F(BaseTest, TestAddDeletedSessionId, TestSize.Level0) {
    Base::AddDeletedSessionId(0xFFFF0011);
    EXPECT_TRUE(Base::IsSessionDeleted(0xFFFF0011));
    Base::AddDeletedSessionId(0xFFFF0011);
    EXPECT_TRUE(Base::IsSessionDeleted(0xFFFF0011));
}

HWTEST_F(BaseTest, TestAddDeletedSessionId_Overflow, TestSize.Level0) {
    const uint32_t baseId = 0xFFFF0100;
    for (uint32_t i = 0; i <= MAX_DELETED_SESSION_ID_RECORD_COUNT; ++i) {
        Base::AddDeletedSessionId(baseId + i);
    }
    EXPECT_FALSE(Base::IsSessionDeleted(baseId));
    EXPECT_TRUE(Base::IsSessionDeleted(baseId + MAX_DELETED_SESSION_ID_RECORD_COUNT));
}

HWTEST_F(BaseTest, TestDelayDo_NullLoop, TestSize.Level0) {
    EXPECT_FALSE(Base::DelayDo(nullptr, 0, 0, "", nullptr,
        [](const uint8_t, string &, const void *) {}));
}

HWTEST_F(BaseTest, TestDelayDoSimple, TestSize.Level0) {
    HdcLoop loop{};
    ASSERT_EQ(HdcLoopInit(&loop), 0);
    bool called = false;
    EXPECT_TRUE(Base::DelayDoSimple(&loop, 0, [&called](const uint8_t, string &, const void *) {
        called = true;
    }));
    HdcRun(&loop, HDC_IO_RUN_DEFAULT);
    EXPECT_TRUE(called);
    EXPECT_EQ(HdcLoopClose(&loop), 0);
}

HWTEST_F(BaseTest, TestDoNextLoop, TestSize.Level0) {
    HdcLoop loop{};
    ASSERT_EQ(HdcLoopInit(&loop), 0);
    int data = 0;
    EXPECT_TRUE(Base::DoNextLoop(&loop, &data, [&data](const uint8_t, string &, const void *d) {
        data = *static_cast<const int *>(d);
    }));
    HdcRun(&loop, HDC_IO_RUN_DEFAULT);
    EXPECT_EQ(data, 0);
    EXPECT_EQ(HdcLoopClose(&loop), 0);
}

HWTEST_F(BaseTest, TestGetRandomNum_FixedRange, TestSize.Level0) {
    EXPECT_EQ(Base::GetRandomNum(7, 7), 7);
    EXPECT_EQ(Base::GetRandomNum(-3, -3), -3);
}

HWTEST_F(BaseTest, TestGetRandomNum_InRange, TestSize.Level0) {
    int value = Base::GetRandomNum(1, 100);
    EXPECT_GE(value, 1);
    EXPECT_LE(value, 100);
}

HWTEST_F(BaseTest, TestGetRandom_FixedRange, TestSize.Level0) {
    EXPECT_EQ(Base::GetRandom(42, 42), 42);
}

HWTEST_F(BaseTest, TestGetRandomString, TestSize.Level0) {
    EXPECT_EQ(Base::GetRandomString(8).size(), 8);
    EXPECT_EQ(Base::GetRandomString(0).size(), 0);
}

HWTEST_F(BaseTest, TestGetSecureRandomString, TestSize.Level0) {
    EXPECT_EQ(Base::GetSecureRandomString(8).size(), 8);
}

HWTEST_F(BaseTest, TestGetFileType, TestSize.Level0) {
    EXPECT_STREQ(Base::GetFileType(S_IFDIR), "directory");
    EXPECT_STREQ(Base::GetFileType(S_IFREG), "regular file");
    EXPECT_STREQ(Base::GetFileType(0), "Unknown");
}

HWTEST_F(BaseTest, TestHostToNetRoundTrip, TestSize.Level0) {
    const uint64_t value = 0x1234567890ABCDEF;
    EXPECT_EQ(Base::NetToHost(Base::HostToNet(value)), value);
    EXPECT_EQ(Base::HostToNet(Base::NetToHost(value)), value);
}

HWTEST_F(BaseTest, TestGetPathSep, TestSize.Level0) {
    char sep = Base::GetPathSep();
    EXPECT_TRUE(sep == '/' || sep == '\\');
}

HWTEST_F(BaseTest, TestGetFullFilePath, TestSize.Level0) {
    const char sep = Base::GetPathSep();
    string path = string("a") + sep + "b" + sep + "c" + sep;
    EXPECT_EQ(Base::GetFullFilePath(path), "c");
    string path2 = "plain";
    EXPECT_EQ(Base::GetFullFilePath(path2), "plain");
}

HWTEST_F(BaseTest, TestGetFileNameAny, TestSize.Level0) {
    const char sep = Base::GetPathSep();
    string p1 = string("a") + sep + "b" + sep + "file.txt";
    EXPECT_EQ(Base::GetFileNameAny(p1), "file.txt");
    string p2 = "plain";
    EXPECT_EQ(Base::GetFileNameAny(p2), "plain");
    string p3 = "C:\\dir\\x.bin";
    EXPECT_EQ(Base::GetFileNameAny(p3), "x.bin");
}

HWTEST_F(BaseTest, TestGetVersion, TestSize.Level0) {
    EXPECT_THAT(Base::GetVersion(), HasSubstr("Ver: "));
}

HWTEST_F(BaseTest, TestGetCwd, TestSize.Level0) {
    EXPECT_FALSE(Base::GetCwd().empty());
}

HWTEST_F(BaseTest, TestGetRuntimeMSec, TestSize.Level0) {
    EXPECT_GT(Base::GetRuntimeMSec(), 0);
}

HWTEST_F(BaseTest, TestGetHdcAbsolutePath, TestSize.Level0) {
    EXPECT_FALSE(Base::GetHdcAbsolutePath().empty());
}

HWTEST_F(BaseTest, TestBase64RoundTrip, TestSize.Level0) {
    const char *input = "hello";
    vector<uint8_t> encoded =
        Base::Base64Encode(reinterpret_cast<const uint8_t *>(input), strlen(input));
    EXPECT_FALSE(encoded.empty());
    vector<uint8_t> encodedTerminated = encoded;
    encodedTerminated.push_back(0);
    string decoded = Base::Base64Decode(encodedTerminated.data(), encoded.size());
    EXPECT_EQ(decoded, "hello");
}

HWTEST_F(BaseTest, TestBase64Encode_Empty, TestSize.Level0) {
    EXPECT_TRUE(Base::Base64Encode(nullptr, 5).empty());
    EXPECT_TRUE(Base::Base64Encode(nullptr, 0).empty());
    uint8_t data[] = { 1 };
    EXPECT_TRUE(Base::Base64Encode(data, 0).empty());
}

HWTEST_F(BaseTest, TestConnectKey2IPPort, TestSize.Level0) {
    char ip[64] = { 0 };
    uint16_t port = 0;
    EXPECT_EQ(Base::ConnectKey2IPPort("127.0.0.1:5555", ip, &port, sizeof(ip)), RET_SUCCESS);
    EXPECT_EQ(port, 5555);
    EXPECT_STREQ(ip, "127.0.0.1");
    EXPECT_EQ(Base::ConnectKey2IPPort("no_port", ip, &port, sizeof(ip)), ERR_PARM_FORMAT);
    EXPECT_EQ(Base::ConnectKey2IPPort("127.0.0.1:abc", ip, &port, sizeof(ip)), ERR_PARM_FORMAT);
    EXPECT_EQ(Base::ConnectKey2IPPort(":5555", ip, &port, sizeof(ip)), ERR_PARM_SIZE);
}

HWTEST_F(BaseTest, TestStringFormat, TestSize.Level0) {
    EXPECT_EQ(Base::StringFormat("%d-%s", 7, "x"), "7-x");
}

HWTEST_F(BaseTest, TestWriteToFdReadFromFd, TestSize.Level0) {
    int fds[STREAM_SIZE] = { -1, -1 };
    if (Base::CreateSocketPair(fds) == 0) {
        const char *msg = "hi";
        EXPECT_GT(Base::WriteToFd(fds[0], msg, strlen(msg)), 0);
        char buf[8] = { 0 };
        EXPECT_GT(Base::ReadFromFd(fds[1], buf, sizeof(buf)), 0);
        EXPECT_EQ(strncmp(buf, msg, strlen(msg)), 0);
        Base::CloseSocketPair(fds);
    }
}

HWTEST_F(BaseTest, TestTryCreateDirectory, TestSize.Level0) {
    string err;
    string dirPath = Base::GetTmpDir() + "hdc_ut_dir_test";
    EXPECT_TRUE(Base::TryCreateDirectory(dirPath, err));
    EXPECT_TRUE(Base::TryCreateDirectory(dirPath, err));
    string filePath = Base::GetTmpDir() + "hdc_ut_dir_file";
    Base::WriteToFile(filePath, "x", std::ios::out);
    EXPECT_FALSE(Base::TryCreateDirectory(filePath, err));
}

HWTEST_F(BaseTest, TestCheckDirectoryOrPath_NotExist, TestSize.Level0) {
    string err;
    mode_t fm = 0;
    EXPECT_FALSE(Base::CheckDirectoryOrPath("/nonexistent_hdc_ut_path", true, true, err, fm));
    EXPECT_FALSE(Base::CheckDirectoryOrPath("/nonexistent_hdc_ut_dir", false, true, err, fm));
}

HWTEST_F(BaseTest, TestWriteToFile, TestSize.Level0) {
    string filePath = Base::GetTmpDir() + "hdc_ut_write_file";
    EXPECT_TRUE(Base::WriteToFile(filePath, "content", std::ios::out));
    EXPECT_EQ(Base::GetLogLevelByEnv(), Base::GetLogLevel());
}

// Log level set/get round trip, covering SetLogLevel and GetLogLevel
HWTEST_F(BaseTest, SetLogLevel_GetLogLevel_RoundTrip_001, TestSize.Level0) {
    Base::SetLogLevel(0);
    EXPECT_EQ(Base::GetLogLevel(), 0);
    Base::SetLogLevel(6);
    EXPECT_EQ(Base::GetLogLevel(), 6);
    Base::SetLogLevel(4);  // restore default LOG_DEBUG
    EXPECT_EQ(Base::GetLogLevel(), 4);
}

// Falls back to the current log level when the env variable is unset
HWTEST_F(BaseTest, GetLogLevelByEnv_Unset_001, TestSize.Level0) {
    unsetenv(ENV_SERVER_LOG.c_str());
    EXPECT_EQ(Base::GetLogLevelByEnv(), Base::GetLogLevel());
}

// Falls back to the current log level when the env variable is longer than 1 char
HWTEST_F(BaseTest, GetLogLevelByEnv_TooLong_002, TestSize.Level0) {
    setenv(ENV_SERVER_LOG.c_str(), "12", 1);
    EXPECT_EQ(Base::GetLogLevelByEnv(), Base::GetLogLevel());
    unsetenv(ENV_SERVER_LOG.c_str());
}

// Falls back to the current log level when the env variable is not a digit
HWTEST_F(BaseTest, GetLogLevelByEnv_NonDigit_002, TestSize.Level0) {
    setenv(ENV_SERVER_LOG.c_str(), "a", 1);
    EXPECT_EQ(Base::GetLogLevelByEnv(), Base::GetLogLevel());
    unsetenv(ENV_SERVER_LOG.c_str());
}

// Valid log levels 0-6 are parsed correctly
HWTEST_F(BaseTest, GetLogLevelByEnv_Valid_001, TestSize.Level0) {
    setenv(ENV_SERVER_LOG.c_str(), "3", 1);
    EXPECT_EQ(Base::GetLogLevelByEnv(), 3);
    setenv(ENV_SERVER_LOG.c_str(), "6", 1);
    EXPECT_EQ(Base::GetLogLevelByEnv(), 6);
    setenv(ENV_SERVER_LOG.c_str(), "0", 1);
    EXPECT_EQ(Base::GetLogLevelByEnv(), 0);
    unsetenv(ENV_SERVER_LOG.c_str());
}

// Out-of-range level (7 > LOG_LAST) falls back to the current log level
HWTEST_F(BaseTest, GetLogLevelByEnv_OutOfRange_003, TestSize.Level0) {
    setenv(ENV_SERVER_LOG.c_str(), "7", 1);
    EXPECT_EQ(Base::GetLogLevelByEnv(), Base::GetLogLevel());
    unsetenv(ENV_SERVER_LOG.c_str());
}

// ReallocBuf valid allocation: succeeds and writes back the requested size
HWTEST_F(BaseTest, ReallocBuf_ValidAlloc_001, TestSize.Level0) {
    uint8_t *buf = nullptr;
    int size = 0;
    Base::ReallocBuf(&buf, &size, 64);
    ASSERT_NE(buf, nullptr);
    EXPECT_EQ(size, 64);
    delete[] buf;
}

// ReallocBuf returns directly when already allocated, keeping buffer and size
HWTEST_F(BaseTest, ReallocBuf_AlreadyAlloc_001, TestSize.Level0) {
    int size = 10;
    uint8_t stackBuf[10] = { 0 };
    uint8_t *buf = stackBuf;
    Base::ReallocBuf(&buf, &size, 100);
    EXPECT_EQ(size, 10);
    EXPECT_EQ(buf, stackBuf);
}

// ReallocBuf does not allocate for invalid sizes (0 and >= HDC_BUF_MAX_BYTES)
HWTEST_F(BaseTest, ReallocBuf_InvalidSize_002, TestSize.Level0) {
    uint8_t *buf = nullptr;
    int size = 0;
    Base::ReallocBuf(&buf, &size, 0);
    EXPECT_EQ(buf, nullptr);
    EXPECT_EQ(size, 0);
    Base::ReallocBuf(&buf, &size, HDC_BUF_MAX_BYTES);
    EXPECT_EQ(buf, nullptr);
    EXPECT_EQ(size, 0);
}

// GetTimeString output format: %Y%m%d-%H%M%S (15) + 3-digit milliseconds
HWTEST_F(BaseTest, GetTimeString_001, TestSize.Level0) {
    string timeStr;
    Base::GetTimeString(timeStr);
    ASSERT_FALSE(timeStr.empty());
    EXPECT_EQ(timeStr.size(), 18u);
}

// Compressed log file name appends the .tgz suffix to the original name
HWTEST_F(BaseTest, GetCompressLogFileName_001, TestSize.Level0) {
    EXPECT_EQ(Base::GetCompressLogFileName("hdc-2023.log"), "hdc-2023.log.tgz");
}

// Timed log names have fixed prefix and suffix
HWTEST_F(BaseTest, GetLogNameWithTime_001, TestSize.Level0) {
    string name = Base::GetLogNameWithTime();
    ASSERT_GE(name.size(), 8u);
    EXPECT_EQ(name.substr(0, 4), "hdc-");
    EXPECT_EQ(name.substr(name.size() - 4), ".log");
}

// Without FEATURE_HOST_LOG_COMPRESS, the log dir equals the tmp dir
HWTEST_F(BaseTest, GetLogDirName_001, TestSize.Level0) {
    EXPECT_EQ(Base::GetLogDirName(), Base::GetTmpDir());
}

// An empty file list has no over-limit files
HWTEST_F(BaseTest, GetLogOverCount_Empty_001, TestSize.Level0) {
    vector<string> empty;
    EXPECT_EQ(Base::GetLogOverCount(empty, 0), 0u);
}

// Non-existent files do not count toward the over-limit number
HWTEST_F(BaseTest, GetLogOverCount_NotExist_002, TestSize.Level0) {
    vector<string> files = { "hdc_ut_not_exist_001.log", "hdc_ut_not_exist_002.log" };
    EXPECT_EQ(Base::GetLogOverCount(files, 1), 0u);
}

// Reading a non-existent file returns -1
HWTEST_F(BaseTest, ReadBinFile_NotExist_002, TestSize.Level0) {
    void *buf = nullptr;
    EXPECT_EQ(Base::ReadBinFile("/nonexistent_hdc_ut_bin", &buf, 0), -1);
}

// bufLen == 0: allocates dynamically and reads back the full content
HWTEST_F(BaseTest, ReadBinFile_DynamicAlloc_001, TestSize.Level0) {
    string path = Base::GetTmpDir() + "hdc_ut_read_dyn";
    const uint8_t data[] = { 1, 2, 3, 4, 5 };
    ASSERT_EQ(Base::WriteBinFile(path.c_str(), data, sizeof(data), true), RET_SUCCESS);
    void *buf = nullptr;
    int ret = Base::ReadBinFile(path.c_str(), &buf, 0);
    EXPECT_EQ(ret, static_cast<int>(sizeof(data)));
    ASSERT_NE(buf, nullptr);
    EXPECT_EQ(memcmp(buf, data, sizeof(data)), 0);
    delete[] static_cast<uint8_t *>(buf);
    std::remove(path.c_str());
}

// Returns -2 when the static buffer is too small
HWTEST_F(BaseTest, ReadBinFile_BufTooSmall_002, TestSize.Level0) {
    string path = Base::GetTmpDir() + "hdc_ut_read_small";
    const uint8_t data[] = { 1, 2, 3, 4, 5 };
    ASSERT_EQ(Base::WriteBinFile(path.c_str(), data, sizeof(data), true), RET_SUCCESS);
    uint8_t small[3] = { 0 };
    EXPECT_EQ(Base::ReadBinFile(path.c_str(), reinterpret_cast<void **>(small), sizeof(small)), -2);
    std::remove(path.c_str());
}

// Reads the full content when the static buffer is large enough
HWTEST_F(BaseTest, ReadBinFile_StaticBuf_001, TestSize.Level0) {
    string path = Base::GetTmpDir() + "hdc_ut_read_static";
    const uint8_t data[] = { 9, 8, 7 };
    ASSERT_EQ(Base::WriteBinFile(path.c_str(), data, sizeof(data), true), RET_SUCCESS);
    uint8_t out[3] = { 0 };
    int ret = Base::ReadBinFile(path.c_str(), reinterpret_cast<void **>(out), sizeof(out));
    EXPECT_EQ(ret, static_cast<int>(sizeof(data)));
    EXPECT_EQ(memcmp(out, data, sizeof(data)), 0);
    std::remove(path.c_str());
}

// newFile: write succeeds and reads back for verification
HWTEST_F(BaseTest, WriteBinFile_NewFile_001, TestSize.Level0) {
    string path = Base::GetTmpDir() + "hdc_ut_write_bin";
    const uint8_t data[] = { 10, 20, 30 };
    EXPECT_EQ(Base::WriteBinFile(path.c_str(), data, sizeof(data), true), RET_SUCCESS);
    void *buf = nullptr;
    EXPECT_EQ(Base::ReadBinFile(path.c_str(), &buf, 0), static_cast<int>(sizeof(data)));
    ASSERT_NE(buf, nullptr);
    EXPECT_EQ(memcmp(buf, data, sizeof(data)), 0);
    delete[] static_cast<uint8_t *>(buf);
    std::remove(path.c_str());
}

// newFile with a path containing ".." returns a path-check error
HWTEST_F(BaseTest, WriteBinFile_PathTraversal_002, TestSize.Level0) {
    const uint8_t data[] = { 1 };
    EXPECT_EQ(Base::WriteBinFile("../etc/passwd", data, sizeof(data), true), ERR_FILE_PATH_CHECK);
}

// Fopen read/write round trip
HWTEST_F(BaseTest, Fopen_ReadWrite_001, TestSize.Level0) {
    string path = Base::GetTmpDir() + "hdc_ut_fopen";
    FILE *f = Base::Fopen(path.c_str(), "w");
    ASSERT_NE(f, nullptr);
    fputs("hello", f);
    fclose(f);

    f = Base::Fopen(path.c_str(), "r");
    ASSERT_NE(f, nullptr);
    char buf[16] = { 0 };
    ASSERT_NE(fgets(buf, sizeof(buf), f), nullptr);
    EXPECT_STREQ(buf, "hello");
    fclose(f);
    std::remove(path.c_str());
}

// FopenNoFollow returns nullptr for null arguments
HWTEST_F(BaseTest, FopenNoFollow_Null_002, TestSize.Level0) {
    EXPECT_EQ(Base::FopenNoFollow(nullptr, "r"), nullptr);
    EXPECT_EQ(Base::FopenNoFollow("/tmp/hdc_ut_nf", nullptr), nullptr);
}

// FopenNoFollow returns nullptr for an empty mode
HWTEST_F(BaseTest, FopenNoFollow_EmptyMode_002, TestSize.Level0) {
    EXPECT_EQ(Base::FopenNoFollow("/tmp/hdc_ut_nf", ""), nullptr);
}

// FopenNoFollow returns nullptr for an invalid mode
HWTEST_F(BaseTest, FopenNoFollow_InvalidMode_002, TestSize.Level0) {
    EXPECT_EQ(Base::FopenNoFollow("/tmp/hdc_ut_nf_nonexist", "x"), nullptr);
}

// FopenNoFollow opens an existing file read-only
HWTEST_F(BaseTest, FopenNoFollow_Read_001, TestSize.Level0) {
    string path = Base::GetTmpDir() + "hdc_ut_fopen_nf";
    FILE *f = Base::Fopen(path.c_str(), "w");
    ASSERT_NE(f, nullptr);
    fputs("nfdata", f);
    fclose(f);
    FILE *r = Base::FopenNoFollow(path.c_str(), "r");
    ASSERT_NE(r, nullptr);
    char buf[16] = { 0 };
    ASSERT_NE(fgets(buf, sizeof(buf), r), nullptr);
    EXPECT_STREQ(buf, "nfdata");
    fclose(r);
    std::remove(path.c_str());
}

// UpdateEnvCache also refreshes the heartbeat switch cache
HWTEST_F(BaseTest, UpdateEnvCache_001, TestSize.Level0) {
    setenv(ENV_SERVER_HEARTBEAT.c_str(), "1", 1);
    Base::UpdateEnvCache();
    EXPECT_FALSE(Base::GetheartbeatSwitch());
    // Restore default: heartbeat switch is true without the env variable
    unsetenv(ENV_SERVER_HEARTBEAT.c_str());
    Base::UpdateEnvCache();
    EXPECT_TRUE(Base::GetheartbeatSwitch());
}

// Log directory creation succeeds
HWTEST_F(BaseTest, CreateLogDir_001, TestSize.Level0) {
    EXPECT_TRUE(Base::CreateLogDir());
}

// Re-opening the log cache file after removal should fail
HWTEST_F(BaseTest, RemoveLogCache_001, TestSize.Level0) {
    string cachePath = Base::GetLogDirName() + LOG_CACHE_NAME;
    FILE *f = Base::Fopen(cachePath.c_str(), "w");
    ASSERT_NE(f, nullptr);
    fclose(f);
    Base::RemoveLogCache();
    EXPECT_EQ(Base::Fopen(cachePath.c_str(), "r"), nullptr);
}

// GetRandomString: returns a string of the requested length
HWTEST_F(BaseTest, GetRandomString_Length, TestSize.Level0)
{
    EXPECT_EQ(Base::GetRandomString(16).size(), 16u);
    EXPECT_EQ(Base::GetRandomString(0).size(), 0u);
}

// GetRandomNum: result falls within [min,max]
HWTEST_F(BaseTest, GetRandomNum_InRange, TestSize.Level0)
{
    for (int i = 0; i < 20; ++i) {
        int r = Base::GetRandomNum(5, 10);
        EXPECT_GE(r, 5);
        EXPECT_LE(r, 10);
    }
}

// GetRandomU32: returns a non-negative value
HWTEST_F(BaseTest, GetRandomU32_NonNeg, TestSize.Level0)
{
    EXPECT_GE(Base::GetRandomU32(), 0u);
}

// SplitString: basic split
HWTEST_F(BaseTest, SplitString_Basic, TestSize.Level0)
{
    vector<string> out;
    Base::SplitString("a,b,c", ",", out);
    EXPECT_EQ(out.size(), 3u);
    EXPECT_EQ(out[0], "a");
    EXPECT_EQ(out[2], "c");
}

// SplitString: empty string
HWTEST_F(BaseTest, SplitString_Empty, TestSize.Level0)
{
    vector<string> out;
    Base::SplitString("", ",", out);
    EXPECT_TRUE(out.empty());
}

// StringEndsWith: match and mismatch
HWTEST_F(BaseTest, StringEndsWith_Match, TestSize.Level0)
{
    EXPECT_NE(Base::StringEndsWith("file.txt", ".txt"), 0);
    EXPECT_EQ(Base::StringEndsWith("file.txt", ".hap"), 0);
}

// Base64 encode/decode round trip
HWTEST_F(BaseTest, Base64_RoundTrip, TestSize.Level0)
{
    uint8_t in[] = "hdc-ut-base64";
    uint8_t enc[64] = {0};
    int encLen = Base::Base64EncodeBuf(in, sizeof(in) - 1, enc);
    EXPECT_GT(encLen, 0);
    uint8_t dec[64] = {0};
    int decLen = Base::Base64DecodeBuf(enc, encLen, dec);
    EXPECT_GT(decLen, 0);
    EXPECT_EQ(memcmp(dec, in, sizeof(in) - 1), 0);
}

// Convert2HexStr: byte array to hex string
HWTEST_F(BaseTest, Convert2HexStr, TestSize.Level0)
{
    uint8_t arr[] = {0xAB, 0xCD, 0xEF};
    string s = Base::Convert2HexStr(arr, sizeof(arr));
    EXPECT_EQ(s, "AB:CD:EF");
}

// ReverseBytes: byte order is reversed
HWTEST_F(BaseTest, ReverseBytes, TestSize.Level0)
{
    uint8_t buf[4] = {0x01, 0x02, 0x03, 0x04};
    Base::ReverseBytes(buf, sizeof(buf));
    EXPECT_EQ(buf[0], 0x04);
    EXPECT_EQ(buf[3], 0x01);
}

// GetVersion: returns non-empty
HWTEST_F(BaseTest, GetVersion_NonEmpty, TestSize.Level0)
{
    EXPECT_FALSE(Base::GetVersion().empty());
}

// ConnectKey2IPPort: parses a valid IP:port
HWTEST_F(BaseTest, ConnectKey2IPPort_Valid, TestSize.Level0)
{
    char ip[64] = {0};
    uint16_t port = 0;
    int rc = Base::ConnectKey2IPPort("127.0.0.1:5055", ip, &port, sizeof(ip));
    EXPECT_EQ(rc, 0);
    EXPECT_EQ(port, 5055);
}

// ConnectKey2IPPort: invalid string
HWTEST_F(BaseTest, ConnectKey2IPPort_Invalid, TestSize.Level0)
{
    char ip[64] = {0};
    uint16_t port = 0;
    EXPECT_NE(Base::ConnectKey2IPPort("not_a_addr", ip, &port, sizeof(ip)), 0);
}

// GetPathWithoutFilename / GetFullFilePath: must not crash
HWTEST_F(BaseTest, PathHelpers_NoCrash, TestSize.Level0)
{
    string p = "/a/b/c.txt";
    EXPECT_NO_FATAL_FAILURE(Base::GetPathWithoutFilename(p));
    string q = "file.txt";
    EXPECT_NO_FATAL_FAILURE(Base::GetFullFilePath(q));
}

// CanonicalizeSpecPath: must not crash
HWTEST_F(BaseTest, CanonicalizeSpecPath_NoCrash, TestSize.Level0)
{
    string p = "/a/b/../c";
    EXPECT_NO_FATAL_FAILURE(Base::CanonicalizeSpecPath(p));
}

// ReallocBuf: returns directly without reallocating when nOrigSize>0
HWTEST_F(BaseTest, ReallocBuf_AlreadyAllocated, TestSize.Level0)
{
    uint8_t *buf = new uint8_t[100];
    int size = 100;
    Base::ReallocBuf(&buf, &size, 200);
    EXPECT_EQ(size, 100);
    delete[] buf;
}

// ReallocBuf: does not allocate when sizeWanted<=0
HWTEST_F(BaseTest, ReallocBuf_ZeroSize, TestSize.Level0)
{
    uint8_t *buf = nullptr;
    int size = 0;
    Base::ReallocBuf(&buf, &size, 0);
    EXPECT_EQ(buf, nullptr);
    EXPECT_EQ(size, 0);
}

// ReallocBuf: does not allocate when sizeWanted>=HDC_BUF_MAX_BYTES
HWTEST_F(BaseTest, ReallocBuf_TooLarge, TestSize.Level0)
{
    uint8_t *buf = nullptr;
    int size = 0;
    Base::ReallocBuf(&buf, &size, static_cast<size_t>(HDC_BUF_MAX_BYTES) + 1);
    EXPECT_EQ(buf, nullptr);
    EXPECT_EQ(size, 0);
}

// ReallocBuf: normal allocation
HWTEST_F(BaseTest, ReallocBuf_Success, TestSize.Level0)
{
    uint8_t *buf = nullptr;
    int size = 0;
    Base::ReallocBuf(&buf, &size, 256);
    EXPECT_NE(buf, nullptr);
    EXPECT_EQ(size, 256);
    delete[] buf;
}

// GetMaxBufSize / GetUsbffsBulkSize and the Stable variants return the expected constants
HWTEST_F(BaseTest, BufSizeConstants, TestSize.Level0)
{
    EXPECT_EQ(Base::GetMaxBufSize(), static_cast<int>(MAX_SIZE_IOBUF));
    EXPECT_EQ(Base::GetUsbffsBulkSize(), static_cast<int>(MAX_USBFFS_BULK));
    EXPECT_EQ(Base::GetMaxBufSizeStable(), static_cast<int>(MAX_SIZE_IOBUF_STABLE));
    EXPECT_EQ(Base::GetUsbffsBulkSizeStable(), static_cast<int>(MAX_USBFFS_BULK_STABLE));
}

// GetRuntimeMSec: returns non-zero (based on CLOCK_MONOTONIC)
HWTEST_F(BaseTest, GetRuntimeMSec_NonZero, TestSize.Level0)
{
    EXPECT_GT(Base::GetRuntimeMSec(), 0ULL);
}

// GetSecureRandom: the return value is always valid (0..UINT32_MAX)
HWTEST_F(BaseTest, GetSecureRandom_NonNeg, TestSize.Level0)
{
    uint32_t v = Base::GetSecureRandom();
    (void)v;  // any uint32_t is valid; only verifies no crash
    EXPECT_NO_FATAL_FAILURE((void)Base::GetSecureRandom());
}

// GetVersion: the returned string starts with "Ver:"
HWTEST_F(BaseTest, GetVersion_HasVerPrefix, TestSize.Level0)
{
    std::string v = Base::GetVersion();
    EXPECT_EQ(v.substr(0, 4), "Ver:");
}

// ConnectKey2IPPort: port=0 -> ERR_PARM_FORMAT
HWTEST_F(BaseTest, ConnectKey2IPPort_PortZero, TestSize.Level0)
{
    char ip[64] = {0};
    uint16_t port = 0;
    int rc = Base::ConnectKey2IPPort("127.0.0.1:0", ip, &port, sizeof(ip));
    EXPECT_NE(rc, RET_SUCCESS);
}

// ConnectKey2IPPort: port>MAX_IP_PORT -> ERR_PARM_FORMAT
HWTEST_F(BaseTest, ConnectKey2IPPort_PortTooLarge, TestSize.Level0)
{
    char ip[64] = {0};
    uint16_t port = 0;
    int rc = Base::ConnectKey2IPPort("127.0.0.1:99999", ip, &port, sizeof(ip));
    EXPECT_NE(rc, RET_SUCCESS);
}

// ConnectKey2IPPort: empty IP (leading colon) -> ERR_PARM_SIZE
HWTEST_F(BaseTest, ConnectKey2IPPort_EmptyIP, TestSize.Level0)
{
    char ip[64] = {0};
    uint16_t port = 0;
    int rc = Base::ConnectKey2IPPort(":5055", ip, &port, sizeof(ip));
    EXPECT_NE(rc, RET_SUCCESS);
}

// ConnectKey2IPPort: IP too long (>40) -> ERR_PARM_SIZE
HWTEST_F(BaseTest, ConnectKey2IPPort_LongIP, TestSize.Level0)
{
    char ip[64] = {0};
    uint16_t port = 0;
    std::string longIp(50, '1');
    std::string key = longIp + ":5055";
    int rc = Base::ConnectKey2IPPort(key.c_str(), ip, &port, sizeof(ip));
    EXPECT_NE(rc, RET_SUCCESS);
}

// GetFullFilePath: trailing separators are stripped
HWTEST_F(BaseTest, GetFullFilePath_WithTrailingSep, TestSize.Level0)
{
    std::string s = "/a/b/c/";
    std::string r = Base::GetFullFilePath(s);
    EXPECT_EQ(r, "c");
}

// GetFullFilePath: returns the original string when no separator exists
HWTEST_F(BaseTest, GetFullFilePath_NoSep, TestSize.Level0)
{
    std::string s = "abc";
    std::string r = Base::GetFullFilePath(s);
    EXPECT_EQ(r, "abc");
}

// GetFullFilePath: consecutive trailing separators
HWTEST_F(BaseTest, GetFullFilePath_MultiTrailingSep, TestSize.Level0)
{
    std::string s = "/a/b/c//";
    std::string r = Base::GetFullFilePath(s);
    EXPECT_EQ(r, "c");
}

// Base64Encode: length over INT_MAX/2 -> returns an empty vector
HWTEST_F(BaseTest, Base64Encode_OverflowThreshold, TestSize.Level0)
{
    uint8_t buf[1] = {0x41};
    auto result = Base::Base64Encode(buf, INT_MAX);
    EXPECT_TRUE(result.empty());
}

// Base64Encode: length<=0 -> returns empty
HWTEST_F(BaseTest, Base64Encode_NegativeLength, TestSize.Level0)
{
    uint8_t buf[1] = {0x41};
    auto result = Base::Base64Encode(buf, -1);
    EXPECT_TRUE(result.empty());
}

// ReverseBytes: odd lengths are reversed too
HWTEST_F(BaseTest, ReverseBytes_OddSize, TestSize.Level0)
{
    uint8_t buf[3] = {0x01, 0x02, 0x03};
    Base::ReverseBytes(buf, 3);
    EXPECT_EQ(buf[0], 0x03);
    EXPECT_EQ(buf[1], 0x02);
    EXPECT_EQ(buf[2], 0x01);
}

// GetFileType: directory
HWTEST_F(BaseTest, GetFileType_Directory, TestSize.Level0)
{
    EXPECT_STREQ(Base::GetFileType(S_IFDIR), "directory");
}

// GetFileType: regular file
HWTEST_F(BaseTest, GetFileType_RegularFile, TestSize.Level0)
{
    EXPECT_STREQ(Base::GetFileType(S_IFREG), "regular file");
}

// GetFileType: unknown
HWTEST_F(BaseTest, GetFileType_Unknown, TestSize.Level0)
{
    EXPECT_STREQ(Base::GetFileType(0), "Unknown");
}

// HostToNet / NetToHost: round trip is consistent
HWTEST_F(BaseTest, HostToNet_NetToHost_RoundTrip, TestSize.Level0)
{
    uint64_t v = 0x12345678ABCDEF00ULL;
    uint64_t net = Base::HostToNet(v);
    uint64_t back = Base::NetToHost(net);
    EXPECT_EQ(back, v);
}

// IsDigitString: digits only -> true
HWTEST_F(BaseTest, IsDigitString_True, TestSize.Level0)
{
    EXPECT_TRUE(Base::IsDigitString("12345"));
    EXPECT_TRUE(Base::IsDigitString("0"));
}

// IsDigitString: contains a non-digit character -> false
HWTEST_F(BaseTest, IsDigitString_False, TestSize.Level0)
{
    EXPECT_FALSE(Base::IsDigitString("12a45"));
    EXPECT_FALSE(Base::IsDigitString(" 12"));
}

// IsDigitString: empty string -> all_of returns true
HWTEST_F(BaseTest, IsDigitString_Empty, TestSize.Level0)
{
    EXPECT_TRUE(Base::IsDigitString(""));
}

// TryCreateDirectory: creating a new directory succeeds
HWTEST_F(BaseTest, TryCreateDirectory_New, TestSize.Level0)
{
    std::string err;
    const std::string path = "/data/local/tmp/hdc_ut_newdir_" + std::to_string(getpid());
    rmdir(path.c_str());
    EXPECT_TRUE(Base::TryCreateDirectory(path, err));
    rmdir(path.c_str());
}

// TryCreateDirectory: directory already exists -> true
HWTEST_F(BaseTest, TryCreateDirectory_AlreadyExist, TestSize.Level0)
{
    std::string err;
    EXPECT_TRUE(Base::TryCreateDirectory("/data/local/tmp", err));
}

// TryCreateDirectory: path exists as a file -> false
HWTEST_F(BaseTest, TryCreateDirectory_ExistAsFile, TestSize.Level0)
{
    std::string err;
    const std::string path = "/data/local/tmp/hdc_ut_file_" + std::to_string(getpid());
    std::ofstream f(path);
    f << "x";
    f.close();
    EXPECT_FALSE(Base::TryCreateDirectory(path, err));
    remove(path.c_str());
}

// CheckDirectoryOrPath: pathOrDir=false -> takes the dir branch and returns false
HWTEST_F(BaseTest, CheckDirectoryOrPath_DirOption, TestSize.Level0)
{
    std::string err;
    mode_t mode = 0;
    bool r = Base::CheckDirectoryOrPath("/tmp", false, true, err, mode);
    EXPECT_FALSE(r);
    EXPECT_NE(err.find("Not support"), std::string::npos);
}

// CheckDirectoryOrPath: pathOrDir=true but file missing -> false
HWTEST_F(BaseTest, CheckDirectoryOrPath_NotExistFile, TestSize.Level0)
{
    std::string err;
    mode_t mode = 0;
    bool r = Base::CheckDirectoryOrPath("/tmp/hdc_ut_nonexist_xyz_file", true, true, err, mode);
    EXPECT_FALSE(r);
}

// CheckDirectoryOrPath: two-arg overload, existing file -> true
HWTEST_F(BaseTest, CheckDirectoryOrPath_ExistingFileTwoArg, TestSize.Level0)
{
    const std::string fileName = "/data/local/tmp/hdc_ut_check_file.txt";
    std::ofstream f(fileName);
    f << "test";
    f.close();
    bool r = Base::CheckDirectoryOrPath(fileName.c_str(), true, true);
    EXPECT_TRUE(r);
    remove(fileName.c_str());
}

// AddDeletedSessionId / IsSessionDeleted: an added id can be found
HWTEST_F(BaseTest, AddDeletedSessionId_ThenQuery, TestSize.Level0)
{
    uint32_t sid = static_cast<uint32_t>(getpid());
    Base::AddDeletedSessionId(sid);
    EXPECT_TRUE(Base::IsSessionDeleted(sid));
}

// SetLogLevel / GetLogLevel: read matches write
HWTEST_F(BaseTest, SetLogLevel_GetLogLevel_RoundTrip, TestSize.Level0)
{
    Base::SetLogLevel(LOG_WARN);
    EXPECT_EQ(Base::GetLogLevel(), static_cast<uint8_t>(LOG_WARN));
    Base::SetLogLevel(LOG_DEBUG);
    EXPECT_EQ(Base::GetLogLevel(), static_cast<uint8_t>(LOG_DEBUG));
}

// GetCaller: called after setting the server flag
HWTEST_F(BaseTest, GetCaller_AfterSetServer, TestSize.Level0)
{
    bool old = Base::g_isServer.load();
    Base::SetIsServerFlag(true);
    Base::Caller c = Base::GetCaller();
    EXPECT_TRUE(c == Base::Caller::SERVER || c == Base::Caller::DAEMON);
    Base::SetIsServerFlag(old);
}

// PrintMessage: must not crash
HWTEST_F(BaseTest, PrintMessage_NoCrash, TestSize.Level0)
{
    EXPECT_NO_FATAL_FAILURE(Base::PrintMessage("ut-test %d %s", 42, "ok"));
}

// PrintMessageAndWriteLog: must not crash
HWTEST_F(BaseTest, PrintMessageAndWriteLog_NoCrash, TestSize.Level0)
{
    EXPECT_NO_FATAL_FAILURE(Base::PrintMessageAndWriteLog("ut-test-msg %d", 7));
}

// GetHdcAbsolutePath: returns the executable path (may be empty; verifies no crash only)
HWTEST_F(BaseTest, GetHdcAbsolutePath_NoCrash, TestSize.Level0)
{
    EXPECT_NO_FATAL_FAILURE((void)Base::GetHdcAbsolutePath());
}

// GetCwd: must not crash, result ends with the path separator
HWTEST_F(BaseTest, GetCwd_NoCrash, TestSize.Level0)
{
    std::string cwd;
    EXPECT_NO_FATAL_FAILURE(cwd = Base::GetCwd());
    if (!cwd.empty()) {
        EXPECT_EQ(cwd.back(), Base::GetPathSep());
    }
}

// WriteToFile: returns false when the write fails (invalid path)
HWTEST_F(BaseTest, WriteToFile_OpenFail_ReturnsFalse, TestSize.Level0)
{
    EXPECT_FALSE(Base::WriteToFile("/proc/null/cannot_write", "x", std::ios_base::out));
}

// IsSessionDeleted: a sessionId that was never added -> false
HWTEST_F(BaseTest, IsSessionDeleted_NotAdded, TestSize.Level0)
{
    uint32_t sid = static_cast<uint32_t>(0xDEADBEEF);
    EXPECT_FALSE(Base::IsSessionDeleted(sid));
}

} // namespace Hdc
