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
 * @brief hdc_lite 的日志实现（接口契约见 at_log.h）。
 */

#include "at_log.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

/* 运行期日志级别闸门，语义与 hdc 中 Base::IsLoggable 一致：级别数值越大越详细。
 * 由 AtLogSetLevel() 写、AtLogIsLoggable()/AtLogGetLevel() 读；初值取 AT_CFG_LOG_LEVEL。 */
static AtLogLevel g_logLevel = AT_CFG_LOG_LEVEL;

/**
 * @brief 设置运行期日志级别。
 *
 * @param level 目标级别，取值 AT_LOG_OFF(0)~AT_LOG_ALL(6)；超出范围的取值会
 *              使 AtLogIsLoggable() 的判断结果异常。
 * @return 无返回值。
 * @note 仅改写全局 g_logLevel，无锁；影响此后所有日志的输出与否，不改变已输出内容。
 *       由 AtTaskMain() 在初始化后按 AT_CFG_LOG_LEVEL 设置一次。
 */
void AtLogSetLevel(AtLogLevel level)
{
    g_logLevel = level;
}

/**
 * @brief 获取当前运行期日志级别。
 *
 * @return 当前级别，取值 AT_LOG_OFF~AT_LOG_ALL。
 * @note 直接读取全局 g_logLevel，无锁。
 */
AtLogLevel AtLogGetLevel(void)
{
    return g_logLevel;
}

/**
 * @brief 判断指定级别的日志当前是否应输出。
 *
 * @param level 待判断的级别。
 * @return 1 表示应输出（level 在 AT_LOG_FATAL~g_logLevel 之间）；0 表示应丢弃
 *         （level 为 AT_LOG_OFF 或高于当前级别）。
 * @note 被 at_log.h 中的 AT_LOG_* 宏在每次打印前调用，决定是否走输出通道。
 */
int AtLogIsLoggable(AtLogLevel level)
{
    return (level > AT_LOG_OFF && level <= g_logLevel) ? 1 : 0;
}

/**
 * @brief 取日志级别的名称，用于输出前缀。
 *
 * @param level 日志级别。
 * @return 指向静态常量字符串的指针，不会为 NULL；未知级别返回 "LOG"。
 * @note 返回值无需释放，但不可修改。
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
 * @brief 初始化设备侧日志后端。
 *
 * @return 无返回值。
 * @note 设备侧无需初始化：AT_LOG_* 宏直接 printf 到控制台串口，与 SDK 启动日志
 *       共用同一路串口。L0 上 hilog_lite(mini) 的模块名只允许字母、模块号有效区间
 *       为 0~4，无法注册自建的 "HDC_LITE" 模块，因此不走 hilog。可重复调用。
 */
void AtLogInit(void)
{
    /* 空实现：保留统一调用点，设备侧日志不依赖任何后端注册。 */
}

#else /* POSIX 主机 */

/**
 * @brief 初始化主机侧日志后端。
 *
 * @return 无返回值。
 * @note 主机侧直接使用 printf，没有需要注册的后端，故为空实现；保留本函数以统一
 *       AtTaskInit() 的调用路径，可重复调用。
 */
void AtLogInit(void)
{
}

/**
 * @brief 输出一行主机风格的日志，设备构建不使用本函数。
 *
 * @param file  源文件名（通常为 __FILE__），仅取最后一个 '/' 之后的部分。
 * @param line  源码行号。
 * @param level 日志级别，用于生成方括号中的前缀名称。
 * @param fmt   格式串，语义同 printf。
 * @return 无返回值。
 * @note 仅在 POSIX 主机侧编译；格式化结果超过 AT_CFG_TEXT_MAX - 1 字节时被截断。
 *       vsnprintf 返回负值（编码错误）时直接返回、不输出。输出后立即
 *       fflush(stdout)，保证日志及时可见；与 hdc 的 EchoLog 行为一致。
 */
void AtLogPrint(const char *file, int line, AtLogLevel level, const char *fmt, ...)
{
    /* 格式化缓冲区，容量 AT_CFG_TEXT_MAX 字节，超长内容由 vsnprintf 截断。 */
    char buf[AT_CFG_TEXT_MAX];
    va_list args;

    va_start(args, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);
    if (n < 0) {
        return;
    }
    /* 只保留文件名：取最后一个 '/' 之后的部分，与 hdc 的 GetFileNameAny 行为一致。 */
    const char *base = strrchr(file, '/');
    base = (base != NULL) ? (base + 1) : file;
    (void)printf("[%s][%s:%d] %s\n", AtLogGetLevelName(level), base, line, buf);
    (void)fflush(stdout); /* 与 hdc EchoLog 一致：立即刷新，保证日志行及时输出 */
}

#endif /* AT_CFG_TARGET_LITEOS_M 条件编译分支结束 */
