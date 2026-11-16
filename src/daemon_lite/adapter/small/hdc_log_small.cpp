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
// Linux (small system) implementation of the log adapter.
// With the HDC_HILOG backend enabled the business layer funnels the final
// emission here (HiLog); otherwise the business printf/file fallback path in
// utils_lite/base.cpp already produced the output and LogOutput is unused.
#include "hdc_log.h"

#include <cstdio>

#ifdef HDC_HILOG
#include "hilog/log.h"
#endif

namespace Hdc {
namespace Adapter {
#ifdef HDC_HILOG
// LOG_DOMAIN / LOG_TAG are provided by utils_lite/base.h at the call site;
// redefine the same identity here so the emission is equivalent.
namespace {
constexpr unsigned int HDC_LOG_DOMAIN = 0xD002D13;
constexpr const char *HDC_LOG_TAG = "HDC_LOG";
}  // namespace

void LogOutput(int level, const char *file, int line, const char *msg)
{
    switch (level) {
        case static_cast<int>(LogLevel::LOG_DEBUG):
        case static_cast<int>(LogLevel::LOG_INFO):
            // Info level log can be printed default in hilog, debug can't
            ((void)HILOG_IMPL(LOG_CORE, LogLevel::LOG_INFO, HDC_LOG_DOMAIN, HDC_LOG_TAG,
                "[%{public}s:%{public}d] %{public}s", file, line, msg));
            break;
        case static_cast<int>(LogLevel::LOG_WARN):
            ((void)HILOG_IMPL(LOG_CORE, LogLevel::LOG_WARN, HDC_LOG_DOMAIN, HDC_LOG_TAG,
                "[%{public}s:%{public}d] %{public}s", file, line, msg));
            break;
        case static_cast<int>(LogLevel::LOG_FATAL):
            ((void)HILOG_IMPL(LOG_CORE, LogLevel::LOG_FATAL, HDC_LOG_DOMAIN, HDC_LOG_TAG,
                "[%{public}s:%{public}d] %{public}s", file, line, msg));
            break;
        default:
            ((void)HILOG_IMPL(LOG_CORE, LogLevel::LOG_ERROR, HDC_LOG_DOMAIN, HDC_LOG_TAG,
                "[%{public}s:%{public}d] %{public}s", file, line, msg));
            break;
    }
}
#else
void LogOutput(int level, const char *file, int line, const char *msg)
{
    (void)level;
    // printf fallback for non-hilog small-system builds; output is best-effort
    ((void)fprintf(stdout, "[HDC][%s:%d] %s\n", file, line, msg));
}
#endif
}  // namespace Adapter
}  // namespace Hdc
