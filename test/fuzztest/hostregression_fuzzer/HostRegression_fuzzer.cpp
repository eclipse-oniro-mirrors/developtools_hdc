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

#include "HostRegression_fuzzer.h"

#include <mutex>
#include <string>
#include <vector>

#include <gtest/gtest.h>

#include "extra_auth.h"

namespace Hdc {
namespace {
constexpr char TEST_FILTER[] =
    "HdcHostAppTest.*:"
    "HdcAuthTest.*:"
    "HdcDefineTest.*:"
    "ConnectValidationTest.*:"
    "HdcPasswordTest.*:"
    "HdcHuksTest.*:"
    "HdcSSLTest.*:"
    "HdcCommonTest.*:"
    "HdcHostFportListenIpTest.*:"
    "HdcHostUdsServerTest.*:"
    "HostShellOptionTest.*:"
    "HdcTranslateTest.*:"
    "HdcHostRemoveForwardTest.*:"
    "HdcHostUARTTest.*:"
    "HdcHostReceivePermitTest.RegisterAbsoluteTargetWithoutCwd:"
    "HdcHostReceivePermitTest.RegisterRelativeTargetWithoutCwd:"
    "HdcHostReceivePermitTest.CheckPermitUsesChannelSessionBinding:"
    "HdcHostReceivePermitTest.DuplicateRegistrationClearsPermit:"
    "HdcHostReceivePermitTest.CheckPermitRejectsEscapingOptionalName:"
    "HdcHostReceivePermitTest.DispatcherRejectsMismatchedChannelSession:"
    "HdcHostReceivePermitTest.DispatcherRejectsDaemonFileInit:"
    "HdcHostReceivePermitTest.DispatcherRejectsDaemonBugreportInit:"
    "HdcHostReceivePermitTest.DispatcherRejectsDaemonBugreportInitWithFilePermit:"
    "HdcHostReceivePermitTest.RegisterReceiveWithSupportedOptions:"
    "HdcHostReceivePermitTest.RegisterReceiveWithDefaultTarget:"
    "HdcHostReceivePermitTest.FailedRegistrationClearsStalePermit:"
    "HdcHostReceivePermitTest.PermitFailureDoesNotRejectTaskCommand:"
    "HdcHostReceivePermitTest.ForwardInitStoresRemoteEndpoint:"
    "HdcHostReceivePermitTest.CheckForwardEndpointAcceptsMatchingSlave:"
    "HdcHostReceivePermitTest.CheckForwardEndpointRejectsEndpointMismatch:"
    "HdcHostReceivePermitTest.CheckForwardEndpointRejectsSessionMismatch:"
    "HdcHostReceivePermitTest.CheckForwardEndpointRejectsUnregisteredChannel:"
    "HdcHostReceivePermitTest.CheckForwardEndpointRejectsInvalidPayload:"
    "HdcHostReceivePermitTest.ChannelFreeClearsForwardEndpoint:"
    "HdcHostReceivePermitTest.SessionFreeClearsForwardEndpoint:"
    "HdcHostReceivePermitTest.DispatcherRejectsUnauthorizedForwardSlave:"
    "HdcHostReceivePermitTest.DispatcherRejectsForwardSlaveSessionMismatch:"
    "-"
    "HdcAuthTest.GenerateKey_ValidPath_ReturnsTrue:"
    "HdcAuthTest.GetUserKeyPath_ReturnsNonEmpty:"
    "HdcAuthTest.WritePublicKeyfile_SmallKey:"
    "HdcAuthTest.GenerateKeyPair_Success:"
    "HdcSSLTest.GetPskEncryptTest001:"
    "HdcCommonTest.TestIsHishell_2:"
    "HdcCommonTest.TestIsHishell_3:"
    "HdcCommonTest.TestIsHishell_4";

int g_testResult = 1;

void ExerciseExtraAuth(const uint8_t *data, size_t size)
{
    const std::string input =
        size == 0 ? std::string() : std::string(reinterpret_cast<const char *>(data), size);
    (void)HdcExtraAuth::IsClientVersionSupported(input);
    std::vector<uint8_t> decoded;
    (void)HdcExtraAuth::Hex2Bytes(input, decoded);

    static std::once_flag applyPdaOnce;
    std::call_once(applyPdaOnce, []() {
        std::string pda = "stale";
        (void)HdcExtraAuth::ApplyPda(std::string{}, pda);
    });
}

void RunRegisteredTests()
{
    char program[] = "HostRegressionFuzzTest";
    char *argv[] = { program, nullptr };
    int argc = 1;
    testing::InitGoogleTest(&argc, argv);
    testing::GTEST_FLAG(shuffle) = false;
    testing::GTEST_FLAG(filter) = TEST_FILTER;
    testing::GTEST_FLAG(break_on_failure) = false;
    testing::GTEST_FLAG(print_time) = false;
    g_testResult = RUN_ALL_TESTS();
}
} // namespace

bool FuzzHostRegression(const uint8_t *data, size_t size)
{
    ExerciseExtraAuth(data, size);
    static std::once_flag runOnce;
    std::call_once(runOnce, RunRegisteredTests);
    return g_testResult == 0;
}
} // namespace Hdc

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    return Hdc::FuzzHostRegression(data, size) ? 0 : 1;
}
