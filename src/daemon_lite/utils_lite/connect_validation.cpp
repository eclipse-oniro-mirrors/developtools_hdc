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

#include "connect_validation.h"

#include <charconv>
#include <cstdlib>
#include <fstream>
#include <sys/socket.h>

#include "auth.h"
#include "base.h"
#include "common.h"
#include "log.h"

using namespace Hdc;
using namespace HdcAuth;

namespace HdcValidation {

namespace {
// Param domain 0-255: at most 3 decimal digits, value capped at 255
constexpr size_t MAX_VALUE_DIGITS = 3;
constexpr int MAX_VALID_VALUE = 255;

bool IsValidParamFormat(const std::string &value)
{
    if (value.empty() || value.size() > MAX_VALUE_DIGITS) {
        return false;
    }
    if (value.size() > 1 && value[0] == '0') {  // no leading zeros
        return false;
    }
    for (char c : value) {
        if (c < '0' || c > '9') {
            return false;
        }
    }
    return std::atoi(value.c_str()) <= MAX_VALID_VALUE;
}
}  // namespace

int GetConnectValidationParam()
{
    // daemon_lite: HDC_LITE_TRIM — libbegetutil removed, enterprise connect
    // validation parameter is unavailable, keep the feature closed by default.
    // When the adapter layer restores parameter reading, plug the value into
    // parameterValue and reuse the original validation flow below.
    std::string parameterValue;
    if (parameterValue.empty()) {
        WRITE_LOG(LOG_FATAL, "Parameter not found or value is empty.");
        return VALIDATION_CLOSE;
    }

    // ROM: std::regex pulled ~29KB of template code for this one check; the
    // handwritten form validates the same set (0-255, no leading zeros).
    if (!IsValidParamFormat(parameterValue)) {
        return VALIDATION_CLOSE;
    }

    uint8_t result = VALIDATION_CLOSE;
    unsigned long num;
    auto [ptr, ec] = std::from_chars(parameterValue.data(), parameterValue.data() + parameterValue.size(), num);
    if (ec == std::errc() && num <= VALIDATION_HDC_HOST_AND_DAEMON) {
        result = static_cast<uint8_t>(num);
    }

    return result;
}

// daemon_lite(mbedtls): the HDC_HOST branch (GetPubKeyHash/GetPublicKeyHashInfo/
// GetPrivateKeyInfo/StringToEVP/RsaSignAndBase64 with their OpenSSL APIs) was
// removed in the OpenSSL -> mbedTLS round: daemon_lite never defines HDC_HOST and
// the L2 src/common/connect_validation.cpp owns those paths, see MBEDTLS_MIGRATION.md.

bool CheckAuthPubKeyIsValid(std::string &key)
{
    char const *keyfile = "/data/service/el2/public/hdc_service/daemon_public_key.pem";

    std::ifstream keyifs(keyfile);
    if (!keyifs.is_open()) {
        WRITE_LOG(LOG_FATAL, "open public keyfile error");
        return false;
    }

    std::string keys((std::istreambuf_iterator<char>(keyifs)), std::istreambuf_iterator<char>());
    // the length of pubkey is 625
    const int keyLength = 625;
    if (key.size() == keyLength && keys.find(key) != std::string::npos) {
        keyifs.close();
        return true;
    }

    WRITE_LOG(LOG_FATAL, "pubkey is invalid");

    keyifs.close();
    return false;
}
}  // namespace HdcValidation