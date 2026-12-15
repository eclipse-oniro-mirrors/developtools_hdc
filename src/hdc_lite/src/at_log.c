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

/**
 * @file at_log.c
 * @brief hdc_lite logging implementation (interface contract in at_log.h).
 */

#include "at_log.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

/*
 * Runtime log level gate, same semantics as Base::IsLoggable in hdc:
 * a larger level value means more verbose output. Written by
 * AtLogSetLevel(), read by AtLogIsLoggable()/AtLogGetLevel();
 * initialized from AT_CFG_LOG_LEVEL.
  */
static AtLogLevel g_logLevel = AT_CFG_LOG_LEVEL;

/**
 * @brief Set the runtime log level.
 *
 * @param level Target level, AT_LOG_OFF(0)..AT_LOG_ALL(6); out-of-range
 *              values make AtLogIsLoggable() behave unexpectedly.
 * @return No return value.
 * @note Only writes the global g_logLevel, no lock; affects whether
 *       subsequent logs are emitted, never already-emitted content.
 *       Set once by AtTaskMain() from AT_CFG_LOG_LEVEL after init.
 */
void AtLogSetLevel(AtLogLevel level)
{
    g_logLevel = level;
}

/**
 * @brief Get the current runtime log level.
 *
 * @return Current level, AT_LOG_OFF..AT_LOG_ALL.
 * @note Reads the global g_logLevel directly, no lock.
 */
AtLogLevel AtLogGetLevel(void)
{
    return g_logLevel;
}

/**
 * @brief Tell whether a log of the given level should be emitted now.
 *
 * @param level Level to test.
 * @return 1 to emit (level within AT_LOG_FATAL..g_logLevel); 0 to drop
 *         (level is AT_LOG_OFF or above the current level).
 * @note Called by the AT_LOG_* macros in at_log.h before each print to
 *       decide whether to reach the output channel.
 */
int AtLogIsLoggable(AtLogLevel level)
{
    return (level > AT_LOG_OFF && level <= g_logLevel) ? 1 : 0;
}

/**
 * @brief Name of a log level, used for the output prefix.
 *
 * @param level Log level.
 * @return Pointer to a static constant string, never NULL; unknown
 *         levels return "LOG".
 * @note The return value needs no release but must not be modified.
 */
const char *AtLogGetLevelName(AtLogLevel level)
{
    switch (level) {
        case AT_LOG_FATAL:
            return "FATAL";
        case AT_LOG_ERROR:
            return "ERROR";
        case AT_LOG_WARN:
            return "WARN";
        case AT_LOG_INFO:
            return "INFO";
        case AT_LOG_DEBUG:
            return "DEBUG";
        default:
            return "LOG";
    }
}

#if defined(AT_CFG_TARGET_LITEOS_M)

/**
 * @brief Initialize the device-side log backend.
 *
 * @return No return value.
 * @note Nothing to initialize on the device: the AT_LOG_* macros printf
 *       straight to the console UART shared with SDK boot logs. On L0,
 *       hilog_lite(mini) module names are letters-only with module ids
 *       limited to 0..4, so a custom "HDC_LITE" module cannot register
 *       and hilog is not used. Safe to call repeatedly.
 */
void AtLogInit(void)
{
    /*
     * Empty on purpose: keeps a unified call site; device logging
     * depends on no backend registration.
      */
}

#else /* POSIX host */

/**
 * @brief Initialize the host-side log backend.
 *
 * @return No return value.
 * @note The host uses printf directly with no backend to register, hence
 *       the empty body; the function is kept so AtTaskInit() has a single
 *       call path. Safe to call repeatedly.
 */
void AtLogInit(void)
{
}

/**
 * @brief Emit one host-style log line; not used in device builds.
 *
 * @param file  Source file name (usually __FILE__); only the part after
 *              the last '/' is kept.
 * @param line  Source line number.
 * @param level Log level, names the bracketed prefix.
 * @param fmt   Format string, printf semantics.
 * @return No return value.
 * @note Compiled on the POSIX host only; output is truncated at
 *       AT_CFG_TEXT_MAX - 1 bytes. A negative vsnprintf result (encoding
 *       error) returns without printing. stdout is flushed right after
 *       the line so logs appear promptly, matching hdc's EchoLog.
 */
void AtLogPrint(const char *file, int line, AtLogLevel level, const char *fmt, ...)
{
    /*
     * Formatting buffer of AT_CFG_TEXT_MAX bytes; longer content is
     * truncated by vsnprintf.
      */
    char buf[AT_CFG_TEXT_MAX];
    va_list args;

    va_start(args, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);
    if (n < 0) {
        return;
    }
    /*
     * Keep the basename only: everything after the last '/', matching
     * hdc's GetFileNameAny behavior.
      */
    const char *base = strrchr(file, '/');
    base = (base != NULL) ? (base + 1) : file;
    (void)printf("[%s][%s:%d] %s\n", AtLogGetLevelName(level), base, line, buf);
    (void)fflush(stdout); /* Same as hdc EchoLog: flush immediately so the line shows up promptly */
}

#endif /* AT_CFG_TARGET_LITEOS_M */
