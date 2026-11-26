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
 * @file at_uart.h
 * @brief AT 通道 UART 接口：可配置参数、面向行的收发，以及各板级端口适配层契约。
 *
 * UART 参数（端口号、波特率、数据位、停止位、校验位）由 AtUartConfig 承载，
 * 厂商只需调整数值；默认值位于 at_cfg.h（AT_CFG_UART_*），无需改动代码。
 *
 * src/at_uart.c 在端口适配层之上实现通道层（按行组包、原始发送）。端口适配层
 * 按平台各实现一份：vendor/hi3863 面向 ws63 板（IoT UART HAL），
 * src/at_port_posix.c 面向 POSIX 主机（termios，供主机侧测试使用）。
 */

#ifndef AT_UART_H
#define AT_UART_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

/** AT UART 的校验方式。 */
typedef enum {
    AT_UART_PARITY_NONE = 0, /**< 无校验位 */
    AT_UART_PARITY_ODD = 1,  /**< 奇校验 */
    AT_UART_PARITY_EVEN = 2, /**< 偶校验 */
} AtUartParity;

/** AtUartOverride() 的哨兵值：保持当前已配置的端口号不变（0xFFFFFFFF 不是合法端口号）。 */
#define AT_UART_PORT_KEEP 0xFFFFFFFFU

/**
 * @brief AT 通道的 UART 参数。
 *
 * 默认值来自 at_cfg.h（AT_CFG_UART_*）；厂商按板型调整（端口号因芯片而异，
 * 例如 ws63：UART0 = SDK AT 通道，UART1 = 日志输出，UART2 = 备用）。
 */
typedef struct {
    uint32_t port;       /**< UART 总线/端口号，取值范围由芯片决定。 */
    uint32_t baudRate;   /**< 波特率，单位 bit/s，例如 115200。 */
    uint8_t dataBits;    /**< 数据位，取值 5~8，常用 8。 */
    uint8_t stopBits;    /**< 停止位，取值 1 或 2。 */
    AtUartParity parity; /**< 校验方式，取值见 AtUartParity。 */
} AtUartConfig;

/**
 * @brief 使用当前参数（at_cfg.h 默认值或 AtUartOverride() 覆盖值）初始化 AT UART。
 *
 * @return AT_OK 表示成功；AT_ERROR 表示端口打开或参数配置失败。
 * @note 由 AtTaskInit() 在 AT 任务体内调用，会打开并配置端口；POSIX 侧会改写
 *       全局 g_portFd，重复调用先关闭旧句柄再重新打开。
 */
int AtUartInit(void);

/**
 * @brief 关闭 AT UART 并释放端口资源。
 *
 * @return 无返回值。
 * @note 由主机侧 main() 收尾或任务退出路径调用；关闭后端口句柄置为 -1，
 *       再次收发会失败，可重新调用 AtUartInit() 恢复。
 */
void AtUartDeinit(void);

/**
 * @brief 原样发送一个以 '\0' 结尾的字符串，不追加换行。
 *
 * @param text 待发送文本，必须以 '\0' 结尾，不允许为 NULL。
 * @return AT_OK 表示全部字节写出；AT_ERROR 表示 text 为 NULL 或端口写失败。
 * @note 若已通过 AtUartSetSink() 设置了重定向回调，则改为调用 sink 输出并直接
 *       返回 AT_OK；否则走 AtUartSendData() 写串口。CRLF 由调用方（如
 *       AtRespPrintf()）自行附加，本函数不做行封装。
 */
int AtUartSend(const char *text);

/**
 * @brief 响应输出重定向回调类型，入参为以 '\0' 结尾的文本。
 * @param text 待输出的文本，非 NULL，仅在本次回调期间有效。
 */
typedef void (*AtUartSink)(const char *text);

/**
 * @brief 设置响应输出重定向通道。
 *
 * @param sink 输出回调；非 NULL 时 AtUartSend() 不再写串口，而由 sink 输出；
 *             传 NULL 表示清空重定向、恢复直接写串口。
 * @return 无返回值。
 * @note 用于把同一套命令逻辑复用到板级 AT 框架的通道上。仅写全局 g_atUartSink，
 *       非线程安全，应在无并发发送时调用。
 */
void AtUartSetSink(AtUartSink sink);

/**
 * @brief 发送一段原始字节，不做转义、不分片、不追加换行。
 *
 * @param data 待发送数据起始地址，不允许为 NULL。
 * @param len  待发送字节数，单位字节，必须大于 0。
 * @return AT_OK 表示全部字节写出；AT_ERROR 表示参数非法或端口写失败。
 * @note 整段一次性交给端口层，端口层内部循环直到写完或出错（见
 *       AtUartPortWrite()）；调用方需保证 data 在返回前有效。
 */
int AtUartSendData(const uint8_t *data, size_t len);

/**
 * @brief 从端口组装一行以 '\n' 结尾的文本。
 *
 * 收到 '\r' 时跳过；收到 '\n' 即认为本行结束，结果以 '\0' 结尾。行长度超过
 * size - 1 字节时，溢出部分持续丢弃直到遇到 '\n'，并返回 AT_ERR_OVERFLOW。
 * 若超时到期仍未收到 '\n'，已收到的部分行按 AT_OK 返回，以兼容不带结束符的
 * 上位机工具。
 *
 * @param line      输出缓冲区，不允许为 NULL，进入时先置 line[0] = '\0'。
 * @param size      输出缓冲区字节数，必须大于 0，最多可存 size - 1 个字符。
 * @param timeoutMs 最长等待时间，单位 ms；传 -1 表示一直等到完整一行。
 * @return AT_OK（取到一行，含超时返回的部分行）、AT_ERR_EMPTY（超时且一个字节
 *         都没收到）、AT_ERR_OVERFLOW（行超长已丢弃）、AT_ERROR（参数非法或
 *         端口致命错误）。
 * @note 在 AT 任务主循环中阻塞调用；无数据时通过 AtUartPortIdle() 让出 CPU，
 *       每次轮询间隔 AT_CFG_RECV_IDLE_MS 毫秒并累加到超时计数。
 */
int AtUartRecvLine(char *line, size_t size, int timeoutMs);

/**
 * @brief 在 AtUartInit() 之前覆盖 UART 参数。
 *
 * 仅非默认字段生效：baudRate/dataBits/stopBits 为 0、parity 为
 * AT_UART_PARITY_NONE 时保留原配置；port 必须使用 AT_UART_PORT_KEEP 表示不变
 * （部分芯片上 0 是合法端口号，故不能用 0 表示“保持”）。主机测试用它传入 -b
 * 选项；设备构建通常直接使用 at_cfg.h。
 *
 * @param cfg 待应用的参数，传 NULL 时直接忽略。
 * @return 无返回值。
 * @note 只改写全局 g_uartConfig，必须在 AtUartInit() 前调用才生效。
 */
void AtUartOverride(const AtUartConfig *cfg);

/**
 * 端口适配层：按平台各实现一份。
 */
/**
 * @brief 选择端口设备路径。
 * @param dev 设备节点路径，如 "/dev/ttyUSB0"；NULL、空串或超长时保持原值。
 * @return 无返回值。
 * @note 仅 POSIX 主机实现有意义；设备侧为空实现，忽略入参。
 */
void AtUartPortSetDevice(const char *dev);
/**
 * @brief 按给定参数初始化端口。
 * @param config 端口参数，不允许为 NULL。
 * @return AT_OK 表示成功；AT_ERROR 表示参数非法或端口初始化失败。
 * @note 设备侧走 IoT UART HAL，POSIX 侧用 termios 打开设备节点。
 */
int AtUartPortInit(const AtUartConfig *config);
/**
 * @brief 从端口读取一个字节。
 * @param byte 输出参数，接收读到的字节，不允许为 NULL。
 * @return 1 表示读到 1 字节；0 表示当前无数据（POSIX 侧含 EAGAIN/EINTR）；
 *         -1 表示参数非法或端口发生致命错误。
 * @note POSIX 实现受 VTIME = 1 控制，单次 read 最多阻塞 100 ms。
 */
int AtUartPortReadByte(uint8_t *byte);
/**
 * @brief 向端口写出原始字节，内部循环直到写完或出错。
 * @param data 数据起始地址，不允许为 NULL。
 * @param len  数据长度，单位字节。
 * @return AT_OK 表示全部写完；AT_ERROR 表示参数非法、端口未初始化或写失败。
 * @note 由 AtUartSendData() 调用；POSIX 侧对 EAGAIN/EINTR 重试，设备侧直接写 HAL。
 */
int AtUartPortWrite(const uint8_t *data, size_t len);
/**
 * @brief 空闲等待，让出 CPU 若干毫秒后再轮询。
 * @param ms 等待时长，单位 ms；0 表示不等待（仍会走一次睡眠系统调用）。
 * @return 无返回值。
 * @note 被 AtUartRecvLine() 在无数据时调用，避免忙等。
 */
void AtUartPortIdle(int ms);
/**
 * @brief 关闭端口并释放资源。
 * @return 无返回值。
 * @note 由 AtUartDeinit() 调用；关闭后需重新 AtUartPortInit() 才能收发。
 */
void AtUartPortDeinit(void);

#ifdef __cplusplus
}
#endif // __cplusplus

#endif // 头文件保护 AT_UART_H 结束
