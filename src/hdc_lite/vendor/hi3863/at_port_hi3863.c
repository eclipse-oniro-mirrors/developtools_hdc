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
 * @file at_port_hi3863.c
 * @brief Hi3863（ws63v100，NearLink DK）移植适配层：UART 与任务创建。
 *
 * 板级说明：
 * - ws63 的 IoTUartRead 会在驱动内自旋到凑满 dataLen 字节才返回
 *   （uapi_uart_read 忽略 timeout 参数），因此不能用它做轮询读：
 *   空闲时会把任务钉死在驱动里。这里改为中断接收：驱动在 UART RX
 *   中断里把数据交给 AtUartRxCallback，写入本文件的环形缓冲区，
 *   AT 任务每次取 1 字节后立即返回，空闲时由 osDelay 让出 CPU。
 * - UART 参数来自 AtUartConfig（默认值在 at_cfg.h）；ws63 上默认使用空闲的
 *   UART_BUS_2（UART0 是 SDK 的 AT 通道，UART1 是日志输出）。换用其他板子时
 *   只需调整 AT_CFG_UART_* 配置值，无需改代码。
 * - liteos_m 是单地址空间内核，没有进程模型：串口通过 IoT UART HAL 初始化，
 *   通道以单个内核任务（osThreadNew）运行，由 SYS_RUN(AtTaskEntry) 启动。
 */

#include "at_command_lite.h"
#include "at_uart.h"

#include "iot_errno.h"
#include "iot_uart.h"

#include "cmsis_os2.h"

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

/* 当前使用的 UART 端口号：AtUartPortInit 时由 config->port 写入，读写共用。 */
static uint32_t g_portId = AT_CFG_UART_PORT;

/*
 * uapi_uart_register_rx_callback() 由 SDK 的 libdriver.a 提供。这里不直接
 * 包含 <uart.h>：该头依赖 SDK 构建期的 CONFIG_UART_* 宏，developtools 的
 * GN 构建环境里没有这些定义（uart.h 会 #error）。
 * 触发条件取值见 sdk/include/driver/uart.h：
 * FULL(4) | SUFFICIENT_DATA(2) | IDLE(1)。
 */

/* RX 中断触发条件：缓冲满 / 数据足够 / 总线空闲，三者按位或，取值 0x7。 */
#define AT_SDK_UART_RX_CONDITION_FULL_OR_SUFFICIENT_DATA_OR_IDLE 0x7U
/* uapi_uart_register_rx_callback 的成功返回码：0 表示注册成功。 */
#define AT_SDK_UART_ERRCODE_SUCC 0U

/* SDK UART 接收回调原型：buffer 为数据首地址，length 为字节数，error 为驱动错误标志。 */
typedef void (*AtSdkUartRxCallback)(const void *buffer, uint16_t length, bool error);

/*
 * SDK 驱动接口声明（由 libdriver.a 提供）：
 * bus 为 UART 端口号，condition 为触发条件位图，size 为接收缓冲大小（单位：字节）。
 */
extern uint32_t uapi_uart_register_rx_callback(uint32_t bus, uint32_t condition, uint32_t size,
                                               AtSdkUartRxCallback callback);

/* RX 环形缓冲区：中断侧只写 g_rxHead，AT 任务只写 g_rxTail。 */
static uint8_t g_rxRing[AT_CFG_RX_RING_SIZE]; /* 接收环形缓冲，容量 AT_CFG_RX_RING_SIZE 字节 */
static volatile uint32_t g_rxHead = 0;        /* 写索引：仅 ISR 修改，指向下一个可写位置 */
static volatile uint32_t g_rxTail = 0;        /* 读索引：仅 AT 任务修改，指向下一个可读位置 */

/**
 * @brief UART 接收中断回调：把驱动收到的字节放入环形缓冲区。
 * @param buffer 收到的数据首地址；为 NULL 时直接返回。
 * @param length 本次收到的字节数，单位：字节；为 0 时循环体不执行。
 * @param error 驱动错误标志，非 false 时丢弃本次数据。
 * @return 无返回值。
 * @note 运行在 UART RX 中断上下文，禁止阻塞与打印。单生产者/单消费者模型：
 *       ISR 只写 g_rxHead，任务只写 g_rxTail，32 位索引读写天然原子，因此无需
 *       关中断保护；缓冲区满（next == g_rxTail）时丢弃剩余字节，循环结束后
 *       才统一回写 g_rxHead，任务侧在此期间看不到未写完的数据。
 */
static void AtUartRxCallback(const void *buffer, uint16_t length, bool error)
{
    const uint8_t *data = (const uint8_t *)buffer; /* 按字节访问的接收数据 */
    uint32_t head = g_rxHead;                      /* 本次写入起点，循环结束后统一回写 */
    uint16_t i;                                    /* 遍历下标，单位：字节 */

    if (error || data == NULL) {
        return;
    }
    for (i = 0; i < length; i++) {
        uint32_t next = (head + 1U) % AT_CFG_RX_RING_SIZE;
        if (next == g_rxTail) {
            break;
        }
        g_rxRing[head] = data[i];
        head = next;
    }
    g_rxHead = head;
}

/**
 * @brief 设置串口设备路径，本平台为空实现。
 * @param dev 设备路径字符串，未使用，允许为 NULL。
 * @return 无返回值。
 * @note ws63 通过端口号（AT_CFG_UART_PORT）选择 UART，不存在 POSIX 风格的
 *       设备文件路径，因此这里忽略入参。
 */
void AtUartPortSetDevice(const char *dev)
{
    (void)dev; /* 设备路径是 POSIX 主机的概念，本平台用端口号选择 UART */
}

/**
 * @brief 把配置中的数据位个数映射成 SDK 枚举。
 * @param dataBits 数据位个数，取值 5/6/7/8；其他取值按 8 位处理。
 * @return 对应的 IotUartIdxDataBit 枚举值。
 * @note 纯函数，无副作用。
 */
static IotUartIdxDataBit AtPortDataBits(uint8_t dataBits)
{
    switch (dataBits) {
        case 5:
            return IOT_UART_DATA_BIT_5;
        case 6:
            return IOT_UART_DATA_BIT_6;
        case 7:
            return IOT_UART_DATA_BIT_7;
        case 8:
        default:
            return IOT_UART_DATA_BIT_8;
    }
}

/**
 * @brief 把配置中的停止位个数映射成 SDK 枚举。
 * @param stopBits 停止位个数，2 表示 2 位，其他取值按 1 位处理。
 * @return 对应的 IotUartStopBit 枚举值。
 * @note 纯函数，无副作用。
 */
static IotUartStopBit AtPortStopBits(uint8_t stopBits)
{
    return (stopBits == 2) ? IOT_UART_STOP_BIT_2 : IOT_UART_STOP_BIT_1;
}

/**
 * @brief 把 AT 层的校验方式映射成 SDK 枚举。
 * @param parity 校验方式：AT_UART_PARITY_ODD / AT_UART_PARITY_EVEN / AT_UART_PARITY_NONE。
 * @return 对应的 IotUartParity 枚举值；未知取值按无校验处理。
 * @note 纯函数，无副作用。
 */
static IotUartParity AtPortParity(AtUartParity parity)
{
    switch (parity) {
        case AT_UART_PARITY_ODD:
            return IOT_UART_PARITY_ODD;
        case AT_UART_PARITY_EVEN:
            return IOT_UART_PARITY_EVEN;
        case AT_UART_PARITY_NONE:
        default:
            return IOT_UART_PARITY_NONE;
    }
}

/**
 * @brief 初始化 AT 使用的 UART 端口，清空接收缓冲并注册 RX 中断回调。
 * @param config UART 配置（端口号、波特率、数据位、停止位、校验），不允许为 NULL。
 * @return AT_OK 成功；AT_ERROR 表示 config 为 NULL、IoTUartInit 失败或回调注册失败。
 * @note 副作用：先反初始化该端口再重新初始化，并把 g_rxHead / g_rxTail 清零；
 *       回调注册失败时会再次反初始化，避免留下半初始化状态。运行在 AT 任务
 *       初始化阶段，非中断上下文。注册后由 RX 中断填充 g_rxRing。
 */
int AtUartPortInit(const AtUartConfig *config)
{
    IotUartAttribute attr; /* 由 AtUartConfig 转换得到的 SDK UART 属性 */

    if (config == NULL) {
        return AT_ERROR;
    }
    (void)memset(&attr, 0, sizeof(attr));
    attr.baudRate = config->baudRate;
    attr.dataBits = AtPortDataBits(config->dataBits);
    attr.stopBits = AtPortStopBits(config->stopBits);
    attr.parity = AtPortParity(config->parity);
    attr.rxBlock = IOT_UART_BLOCK_STATE_NONE_BLOCK;
    attr.txBlock = IOT_UART_BLOCK_STATE_NONE_BLOCK;

    g_portId = config->port;
    g_rxHead = 0;
    g_rxTail = 0;
    (void)IoTUartDeinit(g_portId); /* 未初始化端口时驱动直接返回成功 */

    if (IoTUartInit(g_portId, &attr) != IOT_SUCCESS) {
        return AT_ERROR;
    }
    /* 注册 RX 中断回调：驱动置好接收缓冲后，由中断填充 g_rxRing。 */
    if (uapi_uart_register_rx_callback(g_portId,
        AT_SDK_UART_RX_CONDITION_FULL_OR_SUFFICIENT_DATA_OR_IDLE,
        AT_CFG_RX_CHUNK, AtUartRxCallback) != AT_SDK_UART_ERRCODE_SUCC) {
        (void)IoTUartDeinit(g_portId);
        return AT_ERROR;
    }
    return AT_OK;
}

/**
 * @brief 从环形缓冲区取 1 个字节（非阻塞）。
 * @param byte 输出字节地址；不允许为 NULL。
 * @return 1 表示取到 1 字节；0 表示当前无数据；-1 表示 byte 为 NULL。
 * @note 只由 AT 任务调用，只修改 g_rxTail；无数据时立即返回，由调用方
 *       osDelay 让出 CPU，避免忙等。数据由 RX 中断写入。
 */
int AtUartPortReadByte(uint8_t *byte)
{
    uint32_t tail = g_rxTail; /* 本次读取位置，取到数据后再回写 */

    if (byte == NULL) {
        return -1;
    }
    if (tail == g_rxHead) {
        return 0; /* 无数据：立即返回，由调用方 osDelay 让出 CPU */
    }
    *byte = g_rxRing[tail];
    g_rxTail = (tail + 1U) % AT_CFG_RX_RING_SIZE;
    return 1;
}

/**
 * @brief 通过 UART 发送一段数据（阻塞直到驱动写完）。
 * @param data 待发送数据首地址，不允许为 NULL。
 * @param len 待发送字节数，单位：字节；为 0 时返回错误。
 * @return AT_OK 全部写出；AT_ERROR 参数非法或实际写入长度不足。
 * @note 直接调用 IoTUartWrite，可能阻塞当前任务；运行在 AT 任务上下文。
 */
int AtUartPortWrite(const uint8_t *data, size_t len)
{
    unsigned int written; /* 驱动实际写出的字节数 */

    if (data == NULL || len == 0) {
        return AT_ERROR;
    }
    written = IoTUartWrite(g_portId, data, (unsigned int)len);
    if ((size_t)written != len) {
        return AT_ERROR;
    }
    return AT_OK;
}

/**
 * @brief 空闲等待指定毫秒数，把 CPU 让给其他任务。
 * @param ms 等待时间，单位 ms；0 表示仅触发一次任务调度。
 * @return 无返回值。
 * @note 内部调用 osDelay，不能在中断上下文中使用。入参先被转换为 uint32_t，
 *       传负数会得到极长的延时。
 */
void AtUartPortIdle(int ms)
{
    (void)osDelay((uint32_t)ms);
}

/**
 * @brief 关闭 UART 端口并释放驱动资源。
 * @param 无参数。
 * @return 无返回值。
 * @note 未检查 IoTUartDeinit 的返回值；调用后不应再进行读写，否则行为未定义。
 */
void AtUartPortDeinit(void)
{
    (void)IoTUartDeinit(g_portId);
}

/**
 * @brief 创建并启动跑 AT 命令处理的 liteos_m 内核任务。
 * @param body 任务入口函数（AtTaskEntry），不允许为 NULL。
 * @return AT_OK 任务创建成功；AT_ERROR 表示 body 为 NULL 或 osThreadNew 失败。
 * @note 任务名、栈大小（单位字节）与优先级分别取自 AT_CFG_TASK_NAME /
 *       AT_CFG_TASK_STACK_SIZE / AT_CFG_TASK_PRIORITY；stack_mem 与 cb_mem 传
 *       NULL，由内核动态分配栈和 TCB。创建成功即参与调度，失败不产生副作用。
 */
int AtTaskSpawn(AtTaskBody body)
{
    osThreadAttr_t attr; /* 任务属性：名称、栈大小、优先级来自 AT_CFG_* */

    if (body == NULL) {
        return AT_ERROR;
    }
    (void)memset(&attr, 0, sizeof(attr));
    attr.name = AT_CFG_TASK_NAME;
    attr.attr_bits = 0U;
    attr.cb_mem = NULL;
    attr.cb_size = 0U;
    attr.stack_mem = NULL;
    attr.stack_size = AT_CFG_TASK_STACK_SIZE;
    attr.priority = (osPriority_t)AT_CFG_TASK_PRIORITY;
    if (osThreadNew((osThreadFunc_t)body, NULL, &attr) == NULL) {
        return AT_ERROR;
    }
    return AT_OK;
}
