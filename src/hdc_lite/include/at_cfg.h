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
 * @file at_cfg.h
 * @brief hdc_lite AT 命令模块的编译期配置。
 *
 * 缓冲区、AT 任务与板级 UART 均在此调整。取值必须控制在目标板 RAM 预算内
 * （L0 设备的堆内存仅有数十 KiB）。
 */

#ifndef AT_CFG_H
#define AT_CFG_H

#include "at_uart.h"

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

/** 单条 AT 命令行最大长度（字符），不含 '\r\n'；超长行被丢弃并返回 AT_ERR_OVERFLOW。 */
#define AT_CFG_LINE_MAX 256
/** 单个命令名最大长度（字符），不含 "AT " 前缀；名字达到该长度时解析报语法错。 */
#define AT_CFG_CMD_NAME_MAX 32
/** 命令表最大条目数（内置命令 + 厂商命令），注册满后返回 AT_ERR_FULL。 */
#define AT_CFG_CMD_MAX 32
/** 单个格式化输出缓冲区的字节数（响应行含 CRLF、日志行），超出部分被截断。 */
#define AT_CFG_TEXT_MAX 192
/** 一次任务/CPU 列表最多上报的条目数；同时决定命令处理函数在 AT 任务栈上的数组大小。 */
#define AT_CFG_TASK_LIST_MAX 32

/** RX 中断环形缓冲区大小（字节），需为 2 的幂；设备侧作为静态数组占用 RAM，越大越能抗突发。 */
#define AT_CFG_RX_RING_SIZE 512
/** RX 回调注册时传入的触发长度（字节），决定驱动的“数据充足”门限；越小中断越频繁。 */
#define AT_CFG_RX_CHUNK 16

/** AT 通道任务名，出现在内核任务列表中，长度受内核任务名上限约束。 */
#define AT_CFG_TASK_NAME "at_cmd"
/** AT 通道任务栈大小，单位字节（此处为 4 KiB）；需容纳行缓冲与格式化调用，过小会栈溢出。 */
#define AT_CFG_TASK_STACK_SIZE 4096
/** AT 通道任务优先级：对应 osPriorityNormal（24），低于关键实时任务；CMSIS-RTOS 中数值越大优先级越高。 */
#define AT_CFG_TASK_PRIORITY 24

/** 串口空轮询时的空闲等待，单位 ms；决定无数据时的 CPU 占用与命令响应延迟。 */
#define AT_CFG_RECV_IDLE_MS 10
/** 接收超时，单位 ms；-1 表示一直等到完整一行（设备模式默认）。 */
#define AT_CFG_RECV_TIMEOUT_MS (-1)

/**
 * 通信方式编号（编译期选择，由 GN 参数 developtools_hdc_lite_feature_transport 映射，见 src/BUILD.gn）。
 * 取值写入 AT_CFG_TRANSPORT 宏，代码中用 #if 区分不同通道实现。
 */
/** 板级 UART 串口通道（当前唯一实现）。 */
#define AT_CFG_TRANSPORT_UART 1
/** 网络 TCP 通道（预留编号，尚未实现）。 */
#define AT_CFG_TRANSPORT_TCP 2
#ifndef AT_CFG_TRANSPORT
#define AT_CFG_TRANSPORT AT_CFG_TRANSPORT_UART
#endif

/**
 * UART 参数默认值（厂商按板型差异在此调整，无需改动代码）。
 * 不同厂商/板型的 UART 口配置存在差异，主要参数：端口号、波特率、
 * 数据位、停位、校验位，均通过 AT_CFG_UART_* 提供配置化能力。
 * 亦可在编译命令行/GN defines 中直接覆盖（如 -DAT_CFG_UART_PORT=3）。
 * ws63 参考：UART_BUS_0 = SDK AT 通道，UART_BUS_1 = 日志输出，
 * UART_BUS_2 = 空闲（本模块默认使用，避免冲突）。
 */
/** UART 端口号（ws63 上 2 为备用口）；取值由芯片 UART 总线编号决定。 */
#ifndef AT_CFG_UART_PORT
#define AT_CFG_UART_PORT 2
#endif
/** 波特率，单位 bit/s；须与上位机一致，默认 115200。 */
#ifndef AT_CFG_UART_BAUD
#define AT_CFG_UART_BAUD 115200
#endif
/** 数据位，取值 5~8；默认 8。 */
#ifndef AT_CFG_UART_DATA_BITS
#define AT_CFG_UART_DATA_BITS 8
#endif
/** 停止位，取值 1 或 2；默认 1。 */
#ifndef AT_CFG_UART_STOP_BITS
#define AT_CFG_UART_STOP_BITS 1
#endif
/** 校验方式，取值见 AtUartParity；默认无校验。 */
#ifndef AT_CFG_UART_PARITY
#define AT_CFG_UART_PARITY AT_UART_PARITY_NONE
#endif

/**
 * UART 参数默认值汇总为 AtUartConfig 初始化器。
 * 按 AtUartConfig 字段顺序（port、baudRate、dataBits、stopBits、parity）做聚合初始化，
 * 供 at_uart.c 的 g_uartConfig 定义使用；调整默认值请改上面的 AT_CFG_UART_*。
 */
#define AT_CFG_UART_DEFAULT_CONFIG        \
    {                                     \
        AT_CFG_UART_PORT,                 \
        AT_CFG_UART_BAUD,                 \
        AT_CFG_UART_DATA_BITS,            \
        AT_CFG_UART_STOP_BITS,            \
        AT_CFG_UART_PARITY,               \
    }

/**
 * 日志配置：复用 hdc 日志约定（级别序与 HdcLogLevel 一致，OFF=0..DEBUG=5，
 * 接口见 at_log.h）。设备侧 AT_LOG_* 经 printf 输出到控制台串口（L0 的
 * hilog_lite 模块表固定，无法注册自建模块）；主机侧按 hdc 风格打印到 stdout。
 * 默认级别 INFO（DEBUG 级收发跟踪默认关闭）。
 */
/** 默认日志级别，取值 AtLogLevel（0~6），数值越大输出越详细；可用 -D 覆盖。 */
#ifndef AT_CFG_LOG_LEVEL
#define AT_CFG_LOG_LEVEL AT_LOG_INFO
#endif

#ifdef __cplusplus
}
#endif // __cplusplus

#endif // 头文件保护 AT_CFG_H 结束
