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

#include "CommonRegression_fuzzer.h"

#include <mutex>
#include <string>
#include <vector>

#include <gtest/gtest.h>

#include "extra_auth.h"

namespace Hdc {
namespace {
constexpr char TEST_FILTER[] =
    "BaseTest.*:"
    "CircleBufferTest.*:"
    "ConnectValidationTest.*:"
    "EntryTest.*:"
    "HdcAuthTest.*:"
    "HdcChannelBaseTest.*:"
    "HdcCommandEventReportTest.*:"
    "HdcCredentialMessageTest.*:"
    "HdcFileDescriptorTest.*:"
    "HdcFileTest.*:"
    "HdcForwardBaseTest.*:"
    "HeaderTest.*:"
    "HdcHeaderTest.*:"
    "HdcSSLTest.*:"
    "HdcHeartbeatTest.*:"
    "HdcHuksTest.*:"
    "HdcPasswordTest.*:"
    "HdcSessionBaseTest.*:"
    "HdcStatisticReporterTest.*:"
    "HdcTCPBaseTest.*:"
    "HdcTLVTest.*:"
    "HdcTaskBaseTest.*:"
    "HdcTransferTest.*:"
    "HdcUSBBaseTest.*:"
    "HdcUARTBaseTest.*:"
    "CompressTest.*:"
    "DecompressTest.*:"
    "HandleTest.HandleStart_*:"
    "HandleTest.HandleEnd_*:"
    "HandleTest.Busy_*:"
    "HandleTest.Display_*:"
    "HandleTest.HungCheck_*:"
    "HandleTest.Handle_NoHungTest_001:"
    "HandleTest.Handle_HungTest_001:"
    "HandleTest.StartReportTimer_001:"
    "HandleTest.DispAllLoopStatus_*:"
    "HandleTest.Constructor_*:"
    "HandleTest.ReportTimerProc_001:"
    "HandleTest.CallStatGuard_*:"
    "AsyncCmdTest.ConstructorDestructor_*:"
    "AsyncCmdTest.GetDefaultOption_*:"
    "AsyncCmdTest.Initial_HostSide_*:"
    "AsyncCmdTest.ReadyForRelease_*:"
    "AsyncCmdTest.DoRelease_*:"
    "HdcExtTest.1:"
    "HdcExtTest.2:"
    "HdcExtTest.3:"
    "HdcExtTest.7:"
    "HdcExtTest.9:"
    "HdcExtTest.10:"
    "HdcExtTest.11:"
    "HdcExtTest.13:"
    "HdcExtTest.14:"
    "HdcExtTest.15:"
    "HdcExtTest.17:"
    "HdcExtTest.19:"
    "HdcExtTest.20:"
    "HdcExtTest.21:"
    "HdcExtTest.22:"
    "HdcExtTest.23:"
    "HdcExtTest.24:"
    "HdcExtTest.25:"
    "HdcExtTest.26:"
    "HdcExtTest.27:"
    "HdcExtTest.28:"
    "HdcExtTest.29:"
    "HdcExtTest.30:"
    "HdcExtTest.31:"
    "HdcExtTest.32:"
    "HdcExtTest.34:"
    "HdcExtTest.35:"
    "HdcExtTest.36:"
    "HdcExtTest.37:"
    "HdcExtTest.38:"
    "HdcExtTest.39:"
    "HdcExtTest.40:"
    "HdcExtTest.41:"
    "HdcExtTest.42:"
    "HdcExtTest.43:"
    "HdcExtTest.44:"
    "HdcExtTest.45:"
    "HdcExtTest.46:"
    "HdcExtTest.47:"
    "HdcExtTest.48:"
    "HdcExtTest.49:"
    "HdcExtTest.50:"
    "HdcExtTest.51:"
    "HdcExtTest.52:"
    "HdcExtTest.53:"
    "HdcExtTest.54:"
    "HdcExtTest.55:"
    "HdcExtTest.56:"
    "HdcExtTest.57:"
    "HdcExtTest.58:"
    "HdcExtTest.59:"
    "HdcExtTest.60:"
    "HdcExtTest.61:"
    "HdcExtTest.62:"
    "HdcExtTest.63:"
    "HdcExtTest.64:"
    "HdcExtTest.65:"
    "HdcExtTest.66:"
    "HdcExtTest.67:"
    "HdcExtTest.68:"
    "HdcExtTest.69:"
    "HdcExtTest.70:"
    "HdcExtTest.71:"
    "HdcExtTest.72:"
    "HdcExtTest.73:"
    "HdcExtTest.74:"
    "HdcExtTest.75:"
    "HdcExtTest.76:"
    "HdcExtTest.77:"
    "HdcExtTest.78:"
    "HdcExtTest.79:"
    "HdcExtTest.92:"
    "HdcExtTest.93:"
    "HdcExtTest.94:"
    "HdcExtTest.95:"
    "HdcExtTest.96:"
    "HdcExtTest.97:"
    "HdcExtTest.98:"
    "HdcExtTest.99:"
    "HdcExtTest.100:"
    "HdcExtTest.102:"
    "MemoryPoolTest.*:"
    "ServerCmdLogTest.*:"
    "SessionBaseTest.*:"
    "ZigzagTest.*:"
    "-"
    "HdcExtTest.33:"
    "HdcAuthTest.GenerateKey_ValidPath_ReturnsTrue:"
    "HdcAuthTest.GetUserKeyPath_ReturnsNonEmpty:"
    "HdcAuthTest.WritePublicKeyfile_SmallKey:"
    "BaseTest.CreateLogDir_001:"
    "BaseTest.RemoveLogCache_001";

int g_testResult = 1;

void ExerciseExtraAuth(const uint8_t *data, size_t size)
{
    const std::string input =
        size == 0 ? std::string() : std::string(reinterpret_cast<const char *>(data), size);
    (void)HdcExtraAuth::IsClientVersionSupported(input);
    std::vector<uint8_t> decoded;
    (void)HdcExtraAuth::Hex2Bytes(input, decoded);
}

void RunRegisteredTests()
{
    char program[] = "CommonRegressionFuzzTest";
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

bool FuzzCommonRegression(const uint8_t *data, size_t size)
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
    return Hdc::FuzzCommonRegression(data, size) ? 0 : 1;
}
