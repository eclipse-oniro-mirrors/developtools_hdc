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
#ifndef HDC_ADAPTER_LOG_H
#define HDC_ADAPTER_LOG_H
// Log output abstraction. Pure interface: no OS headers.
// The business layer (utils_lite/base.cpp PrintLogEx) keeps level filtering,
// privacy masking and file rotation, and calls LogOutput for the final
// system-log emission. adapter/small forwards to HiLog (when the HDC_HILOG
// backend is enabled); adapter/mini prints to the debug console (to be
// replaced by the LiteOS dlog binding).
#include <cstdint>

namespace Hdc {
namespace Adapter {
// level follows the business LogLevel (LOG_DEBUG..LOG_FATAL).
void LogOutput(int level, const char *file, int line, const char *msg);
}  // namespace Adapter
}  // namespace Hdc
#endif  // HDC_ADAPTER_LOG_H
