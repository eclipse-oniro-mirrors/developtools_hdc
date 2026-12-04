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

#include "BaseUtils_fuzzer.h"

#include <algorithm>
#include <map>
#include <string>
#include <vector>

#include "base.h"

namespace Hdc {
namespace {
constexpr size_t SELECTOR_SIZE = 1;
constexpr size_t MAX_TLV_TAG_SIZE = 64;

enum FuzzOperation : uint8_t {
    OP_PARSE_LOG_LEVEL,
    OP_TRIM,
    OP_SPLIT_STRING,
    OP_SHELL_CMD_TRIM,
    OP_REPLACE_ALL,
    OP_CALC_CHECKSUM,
    OP_GET_PATH_WITHOUT_FILENAME,
    OP_STRING_ENDS_WITH,
    OP_BASE64,
    OP_REVERSE_BYTES,
    OP_CONNECT_KEY_TO_IP_PORT,
    OP_IS_VALID_IPV4,
    OP_STRING_TO_LONG,
    OP_STRING_TO_INT,
    OP_TLV,
    OP_FEATURE_SET,
    OP_COUNT,
};

void RunBase64(const std::string &input)
{
    const auto *bytes = reinterpret_cast<const uint8_t *>(input.data());
    int size = static_cast<int>(input.size());
    std::vector<uint8_t> encoded = Base::Base64Encode(bytes, size);
    if (!encoded.empty()) {
        (void)Base::Base64Encode(encoded.data(), static_cast<int>(encoded.size()));
    }

    std::vector<uint8_t> terminated(input.begin(), input.end());
    terminated.push_back(0);
    (void)Base::Base64Decode(terminated.data(), size);
}

void RunConnectKey(const std::string &input)
{
    std::string connectKey = input.substr(0, BUF_SIZE_TINY - 1);
    char outIp[BUF_SIZE_TINY] = {};
    uint16_t outPort = 0;
    (void)Base::ConnectKey2IPPort(connectKey.c_str(), outIp, &outPort, sizeof(outIp));
}

void RunTlv(const std::string &input)
{
    std::map<std::string, std::string> tlvMap;
    (void)Base::TlvToStringMap(input, tlvMap);

    std::string tag = input.substr(0, MAX_TLV_TAG_SIZE);
    std::string tlv;
    if (Base::TlvAppend(tlv, tag, input)) {
        (void)Base::TlvToStringMap(tlv, tlvMap);
    }
}

void RunFeatureSet(const std::string &input)
{
    Base::HdcFeatureSet features;
    Base::StringToFeatureSet(input, features);
    (void)Base::FeatureToString(features);
}

void RunStringOperation(uint8_t operation, const std::string &input)
{
    switch (operation) {
        case OP_PARSE_LOG_LEVEL: {
            uint8_t level = 0;
            std::string oneChar(1, input.empty() ? '0' : input[0]);
            (void)Base::ParseLogLevel(oneChar, level);
            (void)Base::ParseLogLevel(input, level);
            break;
        }
        case OP_TRIM: {
            std::string value = input;
            (void)Base::Trim(value);
            break;
        }
        case OP_SPLIT_STRING: {
            std::string separator = input.empty() ? std::string(",") : input.substr(0, 1);
            std::vector<std::string> result;
            Base::SplitString(input, separator, result);
            break;
        }
        case OP_SHELL_CMD_TRIM: {
            std::string value = input;
            (void)Base::ShellCmdTrim(value);
            break;
        }
        case OP_REPLACE_ALL: {
            std::string from = input.empty() ? std::string("a") : input.substr(0, 1);
            std::string to = input.size() > 1 ? input.substr(1, 1) : std::string("b");
            (void)Base::ReplaceAll(input, from, to);
            break;
        }
        default:
            break;
    }
}

void RunByteOperation(uint8_t operation, const std::string &input)
{
    switch (operation) {
        case OP_CALC_CHECKSUM:
            (void)Base::CalcCheckSum(reinterpret_cast<const uint8_t *>(input.data()), static_cast<int>(input.size()));
            break;
        case OP_GET_PATH_WITHOUT_FILENAME:
            (void)Base::GetPathWithoutFilename(input);
            break;
        case OP_STRING_ENDS_WITH:
            (void)Base::StringEndsWith(input, input.empty() ? std::string() : input.substr(0, 1));
            break;
        case OP_BASE64:
            RunBase64(input);
            break;
        case OP_REVERSE_BYTES: {
            std::vector<uint8_t> bytes(input.begin(), input.end());
            if (!bytes.empty()) {
                Base::ReverseBytes(bytes.data(), static_cast<int>(bytes.size()));
            }
            break;
        }
        case OP_CONNECT_KEY_TO_IP_PORT:
            RunConnectKey(input);
            break;
        case OP_IS_VALID_IPV4:
            (void)Base::IsValidIpv4(input);
            break;
        default:
            break;
    }
}

void RunConversionOperation(uint8_t operation, const std::string &input)
{
    switch (operation) {
        case OP_STRING_TO_LONG: {
            long int value = 0;
            (void)Base::StringToLong(input, value);
            break;
        }
        case OP_STRING_TO_INT: {
            int value = 0;
            (void)Base::StringToInt(input, value);
            break;
        }
        case OP_TLV:
            RunTlv(input);
            break;
        case OP_FEATURE_SET:
        default:
            RunFeatureSet(input);
            break;
    }
}

void RunBaseUtils(uint8_t operation, const std::string &input)
{
    if (operation <= OP_REPLACE_ALL) {
        RunStringOperation(operation, input);
    } else if (operation <= OP_IS_VALID_IPV4) {
        RunByteOperation(operation, input);
    } else {
        RunConversionOperation(operation, input);
    }
}

bool FuzzBaseUtils(const uint8_t *data, size_t size)
{
    static const uint8_t emptyInput[1] = { 0 };
    if (data == nullptr) {
        data = emptyInput;
        size = 0;
    }

    size_t controlSize = std::min(size, SELECTOR_SIZE);
    const uint8_t *body = data + controlSize;
    size_t bodySize = size - controlSize;
    std::string input(reinterpret_cast<const char *>(body), bodySize);
    for (uint8_t operation = 0; operation < static_cast<uint8_t>(OP_COUNT); ++operation) {
        RunBaseUtils(operation, input);
    }
    return true;
}
} // namespace

bool FuzzHdcBaseUtils(const uint8_t *data, size_t size)
{
    return FuzzBaseUtils(data, size);
}
} // namespace Hdc

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    Hdc::FuzzHdcBaseUtils(data, size);
    return 0;
}
