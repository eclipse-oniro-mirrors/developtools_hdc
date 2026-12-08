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

#include "SerialStruct_fuzzer.h"

#include <algorithm>
#include <mutex>
#include <string>
#include <vector>

#include "serial_struct.h"

namespace Hdc {
namespace {
constexpr size_t SELECTOR_SIZE = 1;
constexpr uint64_t DEFAULT_FILE_PERMISSIONS = 0644;
constexpr size_t RESERVED_STRING_LENGTH = 256;

template <class T> void ParseAndSerialize(const std::string &input)
{
    T value {};
    if (!SerialStruct::ParseFromString(value, input)) {
        return;
    }
    std::string serialized = SerialStruct::SerializeToString(value);
    T parsedAgain {};
    (void)SerialStruct::ParseFromString(parsedAgain, serialized);
}

template <class T> void RunSerializedSeed(const T &value)
{
    std::string serialized = SerialStruct::SerializeToString(value);
    ParseAndSerialize<T>(serialized);
}

void RunTransferSeeds()
{
    HdcTransferBase::TransferConfig config = {};
    config.fileSize = UINT64_MAX;
    config.atime = 1;
    config.mtime = UINT64_MAX;
    config.options = "-a -sync -z";
    config.path = "/data/local/tmp/fuzz";
    config.optionalName = "fuzz";
    config.updateIfNew = true;
    config.compressType = HdcTransferBase::COMPRESS_LZ4;
    config.holdTimestamp = true;
    config.functionName = "fuzz";
    config.clientCwd = "/";
    RunSerializedSeed(config);

    HdcTransferBase::FileMode mode = {};
    mode.perm = DEFAULT_FILE_PERMISSIONS;
    mode.uId = UINT64_MAX;
    mode.gId = UINT64_MAX;
    mode.context = "u:object_r:app_data_file:s0";
    mode.fullName = "/data/local/tmp/fuzz";
    RunSerializedSeed(mode);

    HdcTransferBase::TransferPayload payload = {};
    payload.index = UINT64_MAX;
    payload.compressType = HdcTransferBase::COMPRESS_BROTLI;
    payload.compressSize = UINT32_MAX;
    payload.uncompressSize = UINT32_MAX;
    RunSerializedSeed(payload);
}

void RunSessionSeeds()
{
    HdcSessionBase::SessionHandShake handshake = {};
    handshake.banner = HANDSHAKE_MESSAGE;
    handshake.authType = HdcSessionBase::AUTH_SSL_TLS_PSK;
    handshake.sessionId = UINT32_MAX;
    handshake.connectKey = "127.0.0.1:5555";
    handshake.buf = "auth=rsa";
    handshake.version = "Ver: 3.0.0b";
    RunSerializedSeed(handshake);

    HdcSessionBase::PayloadProtect protect = {};
    protect.channelId = UINT32_MAX;
    protect.commandFlag = CMD_KERNEL_HANDSHAKE;
    protect.checkSum = UINT8_MAX;
    protect.vCode = UINT8_MAX;
    RunSerializedSeed(protect);

    HdcSessionBase::HeartbeatMsg heartbeat = {};
    heartbeat.heartbeatCount = UINT64_MAX;
    heartbeat.reserved = std::string(RESERVED_STRING_LENGTH, 'x');
    RunSerializedSeed(heartbeat);
}

void RunMalformedSeeds()
{
    static const std::vector<std::string> malformed = {
        "", "{}", "1", "1=a", "1=a\n2=b", "\0\1\2", std::string(4096, 'x'),
    };
    for (const auto &input : malformed) {
        ParseAndSerialize<HdcTransferBase::TransferConfig>(input);
        ParseAndSerialize<HdcTransferBase::FileMode>(input);
        ParseAndSerialize<HdcTransferBase::TransferPayload>(input);
        ParseAndSerialize<HdcSessionBase::SessionHandShake>(input);
        ParseAndSerialize<HdcSessionBase::PayloadProtect>(input);
        ParseAndSerialize<HdcSessionBase::HeartbeatMsg>(input);
    }
}

void RunSeedBank()
{
    RunTransferSeeds();
    RunSessionSeeds();
    RunMalformedSeeds();
}

void RunSeedBankOnce()
{
    static std::once_flag once;
    std::call_once(once, RunSeedBank);
}

bool FuzzSerialStruct(const uint8_t *data, size_t size)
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

    ParseAndSerialize<HdcTransferBase::TransferConfig>(input);
    ParseAndSerialize<HdcTransferBase::FileMode>(input);
    ParseAndSerialize<HdcTransferBase::TransferPayload>(input);
    ParseAndSerialize<HdcSessionBase::SessionHandShake>(input);
    ParseAndSerialize<HdcSessionBase::PayloadProtect>(input);
    ParseAndSerialize<HdcSessionBase::HeartbeatMsg>(input);
    return true;
}
} // namespace

bool FuzzHdcSerialStruct(const uint8_t *data, size_t size)
{
    return FuzzSerialStruct(data, size);
}
} // namespace Hdc

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    Hdc::RunSeedBankOnce();
    Hdc::FuzzHdcSerialStruct(data, size);
    return 0;
}
