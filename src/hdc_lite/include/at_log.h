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
 * @brief hdc_lite 的日志接口，沿用 hdc 的日志约定。
 *
 * 接口与 developtools/hdc（base.h / log.h）对齐：AT_LOG_FATAL/ERROR/WARN/INFO/DEBUG
 * 对应 HDC_LOG_*，级别序与 HdcLogLevel 相同（OFF=0 ... DEBUG=5），运行期闸门
 * AtLogIsLoggable 对应 Base::IsLoggable，默认级别为 INFO。
 *
 * 输出后端随平台不同：
 * - liteos_m 设备：AT_LOG_* 宏直接 printf 到控制台串口（L0 的 hilog_lite 模块表
 *   固定为内置模块，无法注册自建模块），与 SDK 启动日志共用同一路串口。
 * - POSIX 主机：按 hdc 主机风格输出到 stdout，格式为 "[LEVEL][file:line] message"。
 */

#ifndef AT_LOG_H
#define AT_LOG_H

#include "at_cfg.h"

#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

/** 日志级别，顺序与 developtools/hdc 的 HdcLogLevel 一致（数值越大越详细）。 */
typedef enum {
    AT_LOG_OFF = 0,   /**< 关闭日志输出 */
    AT_LOG_FATAL = 1, /**< 致命错误 */
    AT_LOG_ERROR = 2, /**< 错误 */
    AT_LOG_WARN = 3,  /**< 警告 */
    AT_LOG_INFO = 4,  /**< 一般信息（默认级别） */
    AT_LOG_DEBUG = 5, /**< 调试跟踪（收发/执行） */
    AT_LOG_ALL = 6,   /**< 全部输出 */
} AtLogLevel;

/**
 * @brief 初始化日志后端。
 *
 * @return 无返回值。
 * @note 由 AtTaskInit() 调用，可重复调用。设备侧与主机侧均为空实现：设备侧的
 *       AT_LOG_* 宏直接 printf 到控制台，主机侧直接使用 printf，均无需注册后端。
 */
void AtLogInit(void);

/**
 * @brief 运行期日志级别闸门，对应 hdc 的 Base::IsLoggable。
 *
 * @param level 待判断的级别。
 * @return 1 表示该级别日志应输出，0 表示应丢弃。
 * @note 被 AT_LOG_* 宏在每次打印前调用；只读全局 g_logLevel，无锁。
 */
int AtLogIsLoggable(AtLogLevel level);

/**
 * @brief 设置运行期日志级别。
 *
 * @param level 目标级别，取值 AT_LOG_OFF(0)~AT_LOG_ALL(6)；默认值来自 at_cfg.h。
 * @return 无返回值。
 * @note 只改写全局 g_logLevel，影响此后的日志输出；无锁，应在初始化阶段调用。
 */
void AtLogSetLevel(AtLogLevel level);

/**
 * @brief 获取当前运行期日志级别。
 *
 * @return 当前级别，取值 AT_LOG_OFF~AT_LOG_ALL。
 * @note 直接读取全局 g_logLevel，无锁。
 */
AtLogLevel AtLogGetLevel(void);

/**
 * @brief 取日志级别的名称，用于输出前缀。
 *
 * @param level 日志级别。
 * @return 指向静态字符串常量的指针，不会为 NULL；未知级别返回 "LOG"。
 * @note 返回值无需释放，但不可修改。
 */
const char *AtLogGetLevelName(AtLogLevel level);

/**
 * @brief 输出一行主机风格的日志；设备构建不编译本函数。
 *
 * @param file  源文件名（通常为 __FILE__），只取最后一个 '/' 之后的部分。
 * @param line  源码行号。
 * @param level 日志级别，用于生成前缀名称。
 * @param fmt   格式串，语义同 printf。
 * @return 无返回值。
 * @note 仅 POSIX 主机侧提供实现（见 at_log.c 的条件编译）；输出到 stdout 并立即
 *       fflush，格式为 "[LEVEL][file:line] message"。设备侧由 AT_LOG_EMIT 宏直接输出。
 */
void AtLogPrint(const char *file, int line, AtLogLevel level, const char *fmt, ...);

#if defined(AT_CFG_TARGET_LITEOS_M)


/*
 * L0 上 hilog_lite(mini) 的模块表只有 0~4 这几个内置模块，OEM 组件无法注册
 * 自己的模块（注册必然失败、打印被静默丢弃），因此设备侧日志直接走控制台，
 * 与 SDK 自身的启动日志共用同一路串口。
 */
/* 设备侧日志公共输出宏：打印 "[hdc_lite][X]" 前缀并补 CRLF，X 为调用方传入的级别字符。
 * 仅在 liteos_m 设备编译；直接走 printf，与 SDK 启动日志共用控制台串口。 */
#define AT_LOG_EMIT(levelChar, ...)                                                  \
    do {                                                                             \
        (void)printf("[hdc_lite][" levelChar "] " __VA_ARGS__);                      \
        (void)printf("\r\n");                                                        \
    } while (0)

/* 致命错误日志（设备侧）：级别允许时经 AT_LOG_EMIT 输出，前缀标识为 "F"。 */
#define AT_LOG_FATAL(...)                                                            \
    do {                                                                             \
        if (AtLogIsLoggable(AT_LOG_FATAL)) {                                         \
            AT_LOG_EMIT("F", __VA_ARGS__);                              \
        }                                                                            \
    } while (0)

/* 错误日志（设备侧）：级别允许时经 AT_LOG_EMIT 输出，前缀标识为 "E"。 */
#define AT_LOG_ERROR(...)                                                            \
    do {                                                                             \
        if (AtLogIsLoggable(AT_LOG_ERROR)) {                                         \
            AT_LOG_EMIT("E", __VA_ARGS__);                              \
        }                                                                            \
    } while (0)

/* 警告日志（设备侧）：级别允许时经 AT_LOG_EMIT 输出，前缀标识为 "W"。 */
#define AT_LOG_WARN(...)                                                             \
    do {                                                                             \
        if (AtLogIsLoggable(AT_LOG_WARN)) {                                          \
            AT_LOG_EMIT("W", __VA_ARGS__);                               \
        }                                                                            \
    } while (0)

/* 一般信息日志（设备侧）：级别允许时经 AT_LOG_EMIT 输出，前缀标识为 "I"。 */
#define AT_LOG_INFO(...)                                                             \
    do {                                                                             \
        if (AtLogIsLoggable(AT_LOG_INFO)) {                                          \
            AT_LOG_EMIT("I", __VA_ARGS__);                               \
        }                                                                            \
    } while (0)

/* 调试跟踪日志（设备侧）：级别允许时经 AT_LOG_EMIT 输出，前缀标识为 "D"。 */
#define AT_LOG_DEBUG(...)                                                            \
    do {                                                                             \
        if (AtLogIsLoggable(AT_LOG_DEBUG)) {                                         \
            AT_LOG_EMIT("D", __VA_ARGS__);                              \
        }                                                                            \
    } while (0)

#else /* POSIX 主机 */

/* 致命错误日志（主机侧）：级别允许时调用 AtLogPrint() 输出到 stdout。 */
#define AT_LOG_FATAL(...)                                                            \
    do {                                                                             \
        if (AtLogIsLoggable(AT_LOG_FATAL)) {                                         \
            AtLogPrint(__FILE__, __LINE__, AT_LOG_FATAL, __VA_ARGS__);               \
        }                                                                            \
    } while (0)

/* 错误日志（主机侧）：级别允许时调用 AtLogPrint() 输出到 stdout。 */
#define AT_LOG_ERROR(...)                                                            \
    do {                                                                             \
        if (AtLogIsLoggable(AT_LOG_ERROR)) {                                         \
            AtLogPrint(__FILE__, __LINE__, AT_LOG_ERROR, __VA_ARGS__);               \
        }                                                                            \
    } while (0)

/* 警告日志（主机侧）：级别允许时调用 AtLogPrint() 输出到 stdout。 */
#define AT_LOG_WARN(...)                                                             \
    do {                                                                             \
        if (AtLogIsLoggable(AT_LOG_WARN)) {                                          \
            AtLogPrint(__FILE__, __LINE__, AT_LOG_WARN, __VA_ARGS__);                \
        }                                                                            \
    } while (0)

/* 一般信息日志（主机侧）：级别允许时调用 AtLogPrint() 输出到 stdout。 */
#define AT_LOG_INFO(...)                                                             \
    do {                                                                             \
        if (AtLogIsLoggable(AT_LOG_INFO)) {                                          \
            AtLogPrint(__FILE__, __LINE__, AT_LOG_INFO, __VA_ARGS__);                \
        }                                                                            \
    } while (0)

/* 调试跟踪日志（主机侧）：级别允许时调用 AtLogPrint() 输出到 stdout。 */
#define AT_LOG_DEBUG(...)                                                            \
    do {                                                                             \
        if (AtLogIsLoggable(AT_LOG_DEBUG)) {                                         \
            AtLogPrint(__FILE__, __LINE__, AT_LOG_DEBUG, __VA_ARGS__);               \
        }                                                                            \
    } while (0)

#endif /* AT_CFG_TARGET_LITEOS_M 条件编译分支结束 */

#ifdef __cplusplus
}
#endif // __cplusplus

#endif // 头文件保护 AT_LOG_H 结束
