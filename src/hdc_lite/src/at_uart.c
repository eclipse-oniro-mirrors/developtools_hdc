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
 * @file at_uart.c
 * @brief AT 通道 UART 层（AtCmd 接收侧）：在板级端口适配层之上完成按行组包与原始发送。
 */

#include "at_uart.h"

#include "at_cfg.h"
#include "at_command_lite.h"
#include "at_log.h"

#include <string.h>

/* UART 参数：初值取 at_cfg.h 默认值，可经 AtUartOverride() 在初始化前覆盖。
 * 仅由 AtUartOverride() 写，由 AtUartInit() 读并下发给端口适配层；非线程安全。 */
static AtUartConfig g_uartConfig = AT_CFG_UART_DEFAULT_CONFIG;

/* 响应输出重定向目标：NULL 表示直接写本端口。
 * 由 AtUartSetSink() 写、AtUartSend() 读；传 NULL 即恢复串口直发。 */
static AtUartSink g_atUartSink = NULL;

/**
 * @brief 在 AtUartInit() 之前按需覆盖 UART 参数。
 *
 * @param cfg 待应用的参数；为 NULL 时直接返回，不做任何修改。
 * @return 无返回值。
 * @note 逐字段判断：port 为 AT_UART_PORT_KEEP、baudRate/dataBits/stopBits 为 0、
 *       parity 为 AT_UART_PARITY_NONE 时均保留原值，因此无法用本接口把校验位
 *       显式改回无校验。只改写全局 g_uartConfig，须在初始化前调用。
 */
void AtUartOverride(const AtUartConfig *cfg)
{
    if (cfg == NULL) {
        return;
    }
    if (cfg->port != AT_UART_PORT_KEEP) {
        g_uartConfig.port = cfg->port;
    }
    if (cfg->baudRate != 0) {
        g_uartConfig.baudRate = cfg->baudRate;
    }
    if (cfg->dataBits != 0) {
        g_uartConfig.dataBits = cfg->dataBits;
    }
    if (cfg->stopBits != 0) {
        g_uartConfig.stopBits = cfg->stopBits;
    }
    if (cfg->parity != AT_UART_PARITY_NONE) {
        g_uartConfig.parity = cfg->parity;
    }
}

/**
 * @brief 记录当前 UART 参数并初始化端口。
 *
 * @return AT_OK 表示成功；AT_ERROR 表示端口打开或参数配置失败（来自
 *         AtUartPortInit()）。
 * @note 由 AtTaskInit() 在 AT 任务体内调用；先经 AT_LOG_INFO 输出端口号、波特率、
 *       数据位、停止位与校验方式，再打开端口。POSIX 侧会改写全局 g_portFd。
 */
int AtUartInit(void)
{
    AT_LOG_INFO("uart config: port=%u baud=%u data=%u stop=%u parity=%d",
        (unsigned)g_uartConfig.port, (unsigned)g_uartConfig.baudRate,
        (unsigned)g_uartConfig.dataBits, (unsigned)g_uartConfig.stopBits,
        (int)g_uartConfig.parity);
    return AtUartPortInit(&g_uartConfig);
}

/**
 * @brief 关闭 AT UART。
 *
 * @return 无返回值。
 * @note 直接转调 AtUartPortDeinit()；关闭后需重新 AtUartInit() 才能收发。
 */
void AtUartDeinit(void)
{
    AtUartPortDeinit();
}

/**
 * @brief 发送原始字节，不做转义、不分片、不追加 CRLF。
 *
 * @param data 数据起始地址，不允许为 NULL。
 * @param len  字节数，必须大于 0。
 * @return AT_OK 表示全部写出；AT_ERROR 表示参数非法或端口写失败。
 * @note 整段一次性交给 AtUartPortWrite()，由端口层内部循环写完；本函数不关心
 *       分片边界，调用方需保证 data 在返回前有效。
 */
int AtUartSendData(const uint8_t *data, size_t len)
{
    if (data == NULL || len == 0) {
        return AT_ERROR;
    }
    return AtUartPortWrite(data, len);
}

/**
 * @brief 设置或清空响应输出重定向。
 *
 * @param sink 输出回调；非 NULL 时 AtUartSend() 改为调用它输出，传 NULL 表示
 *             清空重定向、恢复直接写串口。
 * @return 无返回值。
 * @note 仅写全局 g_atUartSink，无锁保护；应在 AT 任务启动前或与发送互斥时调用。
 */
void AtUartSetSink(AtUartSink sink)
{
    g_atUartSink = sink;
}

/**
 * @brief 发送一个以 '\0' 结尾的字符串，原样输出，不追加换行。
 *
 * @param text 待发送文本，不允许为 NULL。
 * @return AT_OK 表示已交给 sink 或全部字节写出；AT_ERROR 表示 text 为 NULL 或
 *         端口写失败。
 * @note 已设置 sink 时不写串口，直接回调并返回 AT_OK；否则按 strlen 长度调用
 *       AtUartSendData()。CRLF 需由调用方附加（如 AtRespPrintf() 会追加 "\r\n"）。
 */
int AtUartSend(const char *text)
{
    if (text == NULL) {
        return AT_ERROR;
    }
    if (g_atUartSink != NULL) {
        g_atUartSink(text);
        return AT_OK;
    }
    return AtUartSendData((const uint8_t *)text, strlen(text));
}

/**
 * @brief 以轮询方式从端口组装一行以 '\n' 结尾的文本。
 *
 * @param line      输出缓冲区，不允许为 NULL；进入时先写 line[0] = '\0'。
 * @param size      缓冲区字节数，必须大于 0；最多保存 size - 1 个字符。
 * @param timeoutMs 最长等待时间，单位 ms；-1 表示一直等到完整一行。
 * @return AT_OK（取到一行，含超时返回的部分行）、AT_ERR_EMPTY（超时且未收到
 *         任何字节）、AT_ERR_OVERFLOW（行超长，剩余部分已丢弃）、AT_ERROR
 *         （参数非法或端口读失败）。
 * @note 在 AT 任务主循环中阻塞调用：无数据时等待 AT_CFG_RECV_IDLE_MS 毫秒并累加
 *       超时计数；'\r' 一律跳过，只有收到 '\n' 或等待超时才结束一行。
 */
int AtUartRecvLine(char *line, size_t size, int timeoutMs)
{
    if (line == NULL || size == 0) {
        return AT_ERROR;
    }
    line[0] = '\0';

    /* 已写入 line 的字符数，不含结尾 '\0'。 */
    size_t used = 0;
    /* 已累计的空轮询等待时间，单位 ms；每收到一个字节即清零。 */
    int waited = 0;
    /* 置 1 表示本行已溢出，后续字符全部丢弃直到遇到 '\n'。 */
    int overflow = 0;
    for (;;) {
        uint8_t ch = 0;
        int n = AtUartPortReadByte(&ch);
        if (n < 0) {
            return AT_ERROR;
        }
        if (n == 1) {
            waited = 0;
            if (ch == '\n') {
                break;
            }
            if (ch == '\r') {
                continue;
            }
            if (used + 1 < size && !overflow) {
                line[used++] = (char)ch;
            } else {
                overflow = 1; /* 溢出：丢弃本行剩余字符，直到遇到 '\n' */
            }
            continue;
        }
        if (timeoutMs >= 0) {
            waited += AT_CFG_RECV_IDLE_MS;
            if (waited >= timeoutMs) {
                break;
            }
        }
        AtUartPortIdle(AT_CFG_RECV_IDLE_MS);
    }

    line[used] = '\0';
    if (overflow) {
        return AT_ERR_OVERFLOW;
    }
    return (used > 0) ? AT_OK : AT_ERR_EMPTY;
}
