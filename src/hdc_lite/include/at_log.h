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
 * @file at_log.h
 * @brief hdc_lite logging interface, following the hdc conventions.
 *
 * The interface aligns with developtools/hdc (base.h / log.h):
 * AT_LOG_FATAL/ERROR/WARN/INFO/DEBUG correspond to HDC_LOG_*, the level
 * order matches HdcLogLevel (OFF=0 ... DEBUG=5), the runtime gate
 * AtLogIsLoggable corresponds to Base::IsLoggable, and the default
 * level is INFO.
 *
 * The output backend depends on the platform:
 * - liteos_m device: the AT_LOG_* macros printf straight to the console
 *   UART (the L0 hilog_lite module table is fixed to builtin modules,
 *   custom ones cannot register), shared with the SDK boot log.
 * - POSIX host: prints to stdout in hdc host style, formatted as
 *   "[LEVEL][file:line] message".
 */

#ifndef AT_LOG_H
#define AT_LOG_H

#include "at_cfg.h"

#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

/** Log level, ordered like HdcLogLevel in developtools/hdc (larger is more verbose). */
typedef enum {
    AT_LOG_OFF = 0,   /**< Logging off */
    AT_LOG_FATAL = 1, /**< Fatal error */
    AT_LOG_ERROR = 2, /**< Error */
    AT_LOG_WARN = 3,  /**< Warning */
    AT_LOG_INFO = 4,  /**< Normal information (default level) */
    AT_LOG_DEBUG = 5, /**< Debug trace (traffic/execution) */
    AT_LOG_ALL = 6,   /**< Everything */
} AtLogLevel;

/**
 * @brief Initialize the log backend.
 *
 * @return No return value.
 * @note Called by AtTaskInit(), safe to call repeatedly. Empty on both
 *       device and host: the device AT_LOG_* macros printf straight to
 *       the console, the host uses printf directly; no backend to
 *       register on either side.
 */
void AtLogInit(void);

/**
 * @brief Runtime log level gate, hdc's Base::IsLoggable equivalent.
 *
 * @param level Level to test.
 * @return 1 when a log of this level should be emitted, 0 to drop.
 * @note Called by the AT_LOG_* macros before each print; reads the
 *       global g_logLevel only, no lock.
 */
int AtLogIsLoggable(AtLogLevel level);

/**
 * @brief Set the runtime log level.
 *
 * @param level Target level, AT_LOG_OFF(0)..AT_LOG_ALL(6); the default
 *              comes from at_cfg.h.
 * @return No return value.
 * @note Only writes the global g_logLevel and affects later output; no
 *       lock, call during initialization.
 */
void AtLogSetLevel(AtLogLevel level);

/**
 * @brief Get the current runtime log level.
 *
 * @return Current level, AT_LOG_OFF..AT_LOG_ALL.
 * @note Reads the global g_logLevel directly, no lock.
 */
AtLogLevel AtLogGetLevel(void);

/**
 * @brief Name of a log level, used for the output prefix.
 *
 * @param level Log level.
 * @return Pointer to a static string constant, never NULL; unknown
 *         levels return "LOG".
 * @note The return value needs no release but must not be modified.
 */
const char *AtLogGetLevelName(AtLogLevel level);

/**
 * @brief Emit one host-style log line; not compiled in device builds.
 *
 * @param file  Source file name (usually __FILE__); only the part after
 *              the last '/' is kept.
 * @param line  Source line number.
 * @param level Log level, names the prefix.
 * @param fmt   Format string, printf semantics.
 * @return No return value.
 * @note Implemented on the POSIX host only (conditional in at_log.c);
 *       prints to stdout with an immediate fflush, formatted as
 *       "[LEVEL][file:line] message". The device side outputs through
 *       the AT_LOG_EMIT macro directly.
 */
void AtLogPrint(const char *file, int line, AtLogLevel level, const char *fmt, ...);

#if defined(AT_CFG_TARGET_LITEOS_M)


/*
 * On L0, hilog_lite(mini) has only builtin modules 0..4 in its module
 * table; OEM components cannot register their own module (registration
 * fails and prints are silently dropped), so device logs go straight to
 * the console shared with the SDK's own boot log.
 */
/*
 * Common device-side output macro: prints the "[hdc_lite][X]" prefix plus
 * CRLF, X being the level character supplied by the caller. Compiled on
 * liteos_m only; uses printf directly on the console UART shared with the
 * SDK boot log.
  */
#define AT_LOG_EMIT(levelChar, ...)                                                  \
    do {                                                                             \
        (void)printf("[hdc_lite][" levelChar "] " __VA_ARGS__);                      \
        (void)printf("\r\n");                                                        \
    } while (0)

/* Fatal log (device): emitted via AT_LOG_EMIT when the level allows, prefix "F". */
#define AT_LOG_FATAL(...)                                                            \
    do {                                                                             \
        if (AtLogIsLoggable(AT_LOG_FATAL)) {                                         \
            AT_LOG_EMIT("F", __VA_ARGS__);                              \
        }                                                                            \
    } while (0)

/* Error log (device): emitted via AT_LOG_EMIT when the level allows, prefix "E". */
#define AT_LOG_ERROR(...)                                                            \
    do {                                                                             \
        if (AtLogIsLoggable(AT_LOG_ERROR)) {                                         \
            AT_LOG_EMIT("E", __VA_ARGS__);                              \
        }                                                                            \
    } while (0)

/* Warning log (device): emitted via AT_LOG_EMIT when the level allows, prefix "W". */
#define AT_LOG_WARN(...)                                                             \
    do {                                                                             \
        if (AtLogIsLoggable(AT_LOG_WARN)) {                                          \
            AT_LOG_EMIT("W", __VA_ARGS__);                               \
        }                                                                            \
    } while (0)

/* Info log (device): emitted via AT_LOG_EMIT when the level allows, prefix "I". */
#define AT_LOG_INFO(...)                                                             \
    do {                                                                             \
        if (AtLogIsLoggable(AT_LOG_INFO)) {                                          \
            AT_LOG_EMIT("I", __VA_ARGS__);                               \
        }                                                                            \
    } while (0)

/* Debug trace log (device): emitted via AT_LOG_EMIT when the level allows, prefix "D". */
#define AT_LOG_DEBUG(...)                                                            \
    do {                                                                             \
        if (AtLogIsLoggable(AT_LOG_DEBUG)) {                                         \
            AT_LOG_EMIT("D", __VA_ARGS__);                              \
        }                                                                            \
    } while (0)

#else /* POSIX host */

/* Fatal log (host): printed via AtLogPrint() to stdout when the level allows. */
#define AT_LOG_FATAL(...)                                                            \
    do {                                                                             \
        if (AtLogIsLoggable(AT_LOG_FATAL)) {                                         \
            AtLogPrint(__FILE__, __LINE__, AT_LOG_FATAL, __VA_ARGS__);               \
        }                                                                            \
    } while (0)

/* Error log (host): printed via AtLogPrint() to stdout when the level allows. */
#define AT_LOG_ERROR(...)                                                            \
    do {                                                                             \
        if (AtLogIsLoggable(AT_LOG_ERROR)) {                                         \
            AtLogPrint(__FILE__, __LINE__, AT_LOG_ERROR, __VA_ARGS__);               \
        }                                                                            \
    } while (0)

/* Warning log (host): printed via AtLogPrint() to stdout when the level allows. */
#define AT_LOG_WARN(...)                                                             \
    do {                                                                             \
        if (AtLogIsLoggable(AT_LOG_WARN)) {                                          \
            AtLogPrint(__FILE__, __LINE__, AT_LOG_WARN, __VA_ARGS__);                \
        }                                                                            \
    } while (0)

/* Info log (host): printed via AtLogPrint() to stdout when the level allows. */
#define AT_LOG_INFO(...)                                                             \
    do {                                                                             \
        if (AtLogIsLoggable(AT_LOG_INFO)) {                                          \
            AtLogPrint(__FILE__, __LINE__, AT_LOG_INFO, __VA_ARGS__);                \
        }                                                                            \
    } while (0)

/* Debug trace log (host): printed via AtLogPrint() to stdout when the level allows. */
#define AT_LOG_DEBUG(...)                                                            \
    do {                                                                             \
        if (AtLogIsLoggable(AT_LOG_DEBUG)) {                                         \
            AtLogPrint(__FILE__, __LINE__, AT_LOG_DEBUG, __VA_ARGS__);               \
        }                                                                            \
    } while (0)

#endif /* AT_CFG_TARGET_LITEOS_M */

#ifdef __cplusplus
}
#endif // __cplusplus

#endif // AT_LOG_H
