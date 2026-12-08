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

#include "UartRegression_fuzzer.h"

#include <mutex>

#include <gtest/gtest.h>

namespace Hdc {
namespace {
constexpr char TEST_FILTER[] = "HdcUARTBaseTest.*";
int g_testResult = 1;

void RunRegisteredTests()
{
    char program[] = "UartRegressionFuzzTest";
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

bool FuzzUartRegression(const uint8_t *data, size_t size)
{
    (void)data;
    (void)size;
    static std::once_flag runOnce;
    std::call_once(runOnce, RunRegisteredTests);
    return g_testResult == 0;
}
} // namespace Hdc

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    return Hdc::FuzzUartRegression(data, size) ? 0 : 1;
}
