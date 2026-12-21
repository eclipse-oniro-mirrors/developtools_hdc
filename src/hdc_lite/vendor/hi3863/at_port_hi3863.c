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
 * @brief Hi3863 (ws63v100, NearLink DK) porting layer: UART and task creation.
 *
 * Board notes:
 * - IoTUartRead on ws63 spins inside the driver until dataLen bytes are
 *   collected (uapi_uart_read ignores the timeout parameter), so it
 *   cannot be used for polling reads: an idle line would pin the task
 *   inside the driver. Reception is interrupt-driven instead: the driver
 *   hands data to AtUartRxCallback in the UART RX interrupt, which fills
 *   the ring buffer in this file; the AT task fetches one byte at a
 *   time and returns immediately, yielding the CPU with osDelay when
 *   idle.
 * - UART parameters come from AtUartConfig (defaults in at_cfg.h); the
 *   compiled default is AT_CFG_UART_PORT 0: on this board UART0 is
 *   owned by this module (the SDK AT engine is disabled by the nearlink
 *   product patch), UART1 is the log output and UART2 stays free.
 *   Another ws63-based board only needs adjusted AT_CFG_UART_* values;
 *   a different SoC requires a new port layer under vendor/ (selected
 *   by the hdc_lite_vendor GN argument, see src/BUILD.gn).
 * - liteos_m is a single-address-space kernel with no process model:
 *   the UART is initialized through the IoT UART HAL and the channel
 *   runs as a single kernel task (osThreadNew) started by
 *   SYS_RUN(AtTaskEntry).
 */

#include "at_command_lite.h"
#include "at_uart.h"

#include "iot_errno.h"
#include "iot_uart.h"

#include "cmsis_os2.h"

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

/* UART port in use: written from config->port by AtUartPortInit, shared by read and write. */
static uint32_t g_portId = AT_CFG_UART_PORT;

/*
 * uapi_uart_register_rx_callback() comes from the SDK's libdriver.a.
 * <uart.h> is deliberately not included: it depends on CONFIG_UART_*
 * macros defined only in the SDK build, absent from the developtools GN
 * environment (uart.h would #error).
 * Trigger condition values, from sdk/include/driver/uart.h:
 * FULL(4) | SUFFICIENT_DATA(2) | IDLE(1).
 */

/* RX interrupt trigger: buffer full / enough data / bus idle, ORed together, 0x7. */
#define AT_SDK_UART_RX_CONDITION_FULL_OR_SUFFICIENT_DATA_OR_IDLE 0x7U
/* Success return code of uapi_uart_register_rx_callback: 0 means registered. */
#define AT_SDK_UART_ERRCODE_SUCC 0U

/* SDK UART receive callback prototype: buffer is the data start, length the byte count, error the driver error flag. */
typedef void (*AtSdkUartRxCallback)(const void *buffer, uint16_t length, bool error);

/*
 * SDK driver interface declaration (provided by libdriver.a):
 * bus is the UART port number, condition the trigger bitmap, size the
 * receive buffer size in bytes.
 */
extern uint32_t uapi_uart_register_rx_callback(uint32_t bus, uint32_t condition, uint32_t size,
                                               AtSdkUartRxCallback callback);

/* RX ring buffer: the interrupt side writes g_rxHead only, the AT task writes g_rxTail only. */
static uint8_t g_rxRing[AT_CFG_RX_RING_SIZE]; /* receive ring, AT_CFG_RX_RING_SIZE bytes */
static volatile uint32_t g_rxHead = 0;        /* write index: ISR only, points at the next free slot */
static volatile uint32_t g_rxTail = 0;        /* read index: AT task only, points at the next readable byte */

/**
 * @brief UART receive interrupt callback: stores the received bytes into the ring buffer.
 * @param buffer Start of the received data; returns immediately when NULL.
 * @param length Number of bytes received this time; the loop body does not run when 0.
 * @param error Driver error flag; non-false discards this batch.
 * @return No return value.
 * @note Runs in the UART RX interrupt context; blocking and printing are
 *       forbidden. Single-producer/single-consumer: the ISR writes
 *       g_rxHead only, the task writes g_rxTail only, 32-bit indices are
 *       naturally atomic so no interrupt masking is needed; when the
 *       buffer is full (next == g_rxTail) the remaining bytes are
 *       dropped, and g_rxHead is written back once after the loop, so
 *       the task never sees partially written data.
 */
static void AtUartRxCallback(const void *buffer, uint16_t length, bool error)
{
    const uint8_t *data = (const uint8_t *)buffer; /* received data accessed bytewise */
    uint32_t head = g_rxHead;                      /* write start of this round, written back after the loop */
    uint16_t i;                                    /* iteration index in bytes */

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
 * @brief Select the serial device path; empty on this platform.
 * @param dev Device path string, unused, may be NULL.
 * @return No return value.
 * @note ws63 selects the UART by port number (AT_CFG_UART_PORT); there
 *       is no POSIX-style device file path, so the argument is ignored.
 */
void AtUartPortSetDevice(const char *dev)
{
    (void)dev; /* device paths are a POSIX host concept; this platform selects the UART by port number */
}

/**
 * @brief Map the configured data-bit count to the SDK enum.
 * @param dataBits Data bits, 5/6/7/8; other values are treated as 8.
 * @return The corresponding IotUartIdxDataBit value.
 * @note Pure function, no side effects.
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
 * @brief Map the configured stop-bit count to the SDK enum.
 * @param stopBits Stop bits, 2 means two, other values are treated as one.
 * @return The corresponding IotUartStopBit value.
 * @note Pure function, no side effects.
 */
static IotUartStopBit AtPortStopBits(uint8_t stopBits)
{
    return (stopBits == 2) ? IOT_UART_STOP_BIT_2 : IOT_UART_STOP_BIT_1;
}

/**
 * @brief Map the AT-layer parity to the SDK enum.
 * @param parity Parity: AT_UART_PARITY_ODD / AT_UART_PARITY_EVEN / AT_UART_PARITY_NONE.
 * @return The corresponding IotUartParity value; unknown values are
 *         treated as no parity.
 * @note Pure function, no side effects.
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
 * @brief Initialize the UART port used by AT, clear the receive buffer and register the RX interrupt callback.
 * @param config UART configuration (port, baud rate, data bits, stop bits, parity), must not be NULL.
 * @return AT_OK on success; AT_ERROR when config is NULL, IoTUartInit
 *         fails or the callback registration fails.
 * @note Side effects: de-initializes the port before re-initializing
 *       and zeroes g_rxHead / g_rxTail; when callback registration
 *       fails, the port is de-initialized again to avoid a half
 *       initialized state. Runs during AT task initialization, not in
 *       interrupt context. After registration the RX interrupt fills
 *       g_rxRing.
 */
int AtUartPortInit(const AtUartConfig *config)
{
    IotUartAttribute attr; /* SDK UART attributes converted from AtUartConfig */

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
    (void)IoTUartDeinit(g_portId); /* the driver returns success on an uninitialized port */

    if (IoTUartInit(g_portId, &attr) != IOT_SUCCESS) {
        return AT_ERROR;
    }
    /*
     * Register the RX interrupt callback: once the driver has set up its
     * receive buffer, the interrupt fills g_rxRing.
      */
    if (uapi_uart_register_rx_callback(g_portId,
        AT_SDK_UART_RX_CONDITION_FULL_OR_SUFFICIENT_DATA_OR_IDLE,
        AT_CFG_RX_CHUNK, AtUartRxCallback) != AT_SDK_UART_ERRCODE_SUCC) {
        (void)IoTUartDeinit(g_portId);
        return AT_ERROR;
    }
    return AT_OK;
}

/**
 * @brief Fetch one byte from the ring buffer (non-blocking).
 * @param byte Output address for the byte; must not be NULL.
 * @return 1 when one byte was fetched; 0 when no data right now; -1
 *         when byte is NULL.
 * @note Called by the AT task only, modifies g_rxTail only; returns
 *       immediately with no data so the caller can osDelay instead of
 *       busy waiting. Data is written by the RX interrupt.
 */
int AtUartPortReadByte(uint8_t *byte)
{
    uint32_t tail = g_rxTail; /* read position of this round, written back on success */

    if (byte == NULL) {
        return -1;
    }
    if (tail == g_rxHead) {
        return 0; /* no data: return immediately, the caller osDelays to yield the CPU */
    }
    *byte = g_rxRing[tail];
    g_rxTail = (tail + 1U) % AT_CFG_RX_RING_SIZE;
    return 1;
}

/**
 * @brief Send a block of data over the UART (blocking until the driver finishes).
 * @param data Start of the data to send, must not be NULL.
 * @param len Number of bytes to send; 0 returns an error.
 * @return AT_OK when fully written; AT_ERROR on invalid arguments or a
 *         short write.
 * @note Calls IoTUartWrite directly and may block the current task;
 *       runs in the AT task context.
 */
int AtUartPortWrite(const uint8_t *data, size_t len)
{
    unsigned int written; /* byte count actually written by the driver */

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
 * @brief Idle wait for the given milliseconds, yielding the CPU to other tasks.
 * @param ms Wait in ms; 0 only triggers one scheduling round.
 * @return No return value.
 * @note Calls osDelay internally and must not be used in interrupt
 *       context. osDelay takes ticks, not ms, so the value is converted
 *       with osKernelGetTickFreq() (rounded up, minimum 1 tick); at the
 *       common 1000 Hz tick this equals the plain ms value.
 */
void AtUartPortIdle(int ms)
{
    /* osDelay receives ticks, not ms: convert with the kernel tick
     * frequency, rounding up so the wait never undershoots. */
    uint32_t freq = osKernelGetTickFreq();
    uint32_t ticks = (uint32_t)(((uint64_t)(uint32_t)ms * (uint64_t)freq + 999U) / 1000U);
    if (ticks == 0U) {
        ticks = 1U;
    }
    (void)osDelay(ticks);
}

/**
 * @brief Close the UART port and release driver resources.
 * @param No parameters.
 * @return No return value.
 * @note The IoTUartDeinit return value is unchecked; do not read or
 *       write afterwards, otherwise the behavior is undefined.
 */
void AtUartPortDeinit(void)
{
    (void)IoTUartDeinit(g_portId);
}

/**
 * @brief Bind the receive callback on the already-initialized port.
 * @param cb Callback to register; NULL binds the port layer's own
 *           AtUartRxCallback.
 * @return AT_OK when the driver accepts the registration; AT_ERROR
 *         otherwise.
 * @note Overwrites whatever callback was registered before — this is
 *       the handover primitive of the AT^HDC_LITE engine switch. Also
 *       resets the ring indices so the new owner starts from a clean
 *       buffer. The UART itself must already be initialized (by a
 *       previous AtUartPortInit() or by the SDK AT engine); this call
 *       must not re-initialize the hardware.
 */
int AtUartPortBindRx(AtUartRxIsr cb)
{
    AtSdkUartRxCallback target = (AtSdkUartRxCallback)((cb != NULL) ? cb : AtUartRxCallback);
    g_rxHead = 0;
    g_rxTail = 0;
    if (uapi_uart_register_rx_callback(g_portId,
        AT_SDK_UART_RX_CONDITION_FULL_OR_SUFFICIENT_DATA_OR_IDLE,
        AT_CFG_RX_CHUNK, target) != AT_SDK_UART_ERRCODE_SUCC) {
        return AT_ERROR;
    }
    return AT_OK;
}

/**
 * @brief Drop everything buffered on the receive path.
 * @return AT_OK when the ring indices were reset.
 * @note Resets the ring indices; the interrupt side rewrites g_rxHead
 *       from scratch on the next callback invocation.
 */
int AtUartPortPurgeRx(void)
{
    g_rxHead = 0;
    g_rxTail = 0;
    return AT_OK;
}

/**
 * @brief Create and start the liteos_m kernel task that processes AT commands.
 * @param body Task entry function (AtTaskEntry), must not be NULL.
 * @return AT_OK when the task was created; AT_ERROR when body is NULL
 *         or osThreadNew fails.
 * @note Task name, stack size (bytes) and priority come from
 *       AT_CFG_TASK_NAME / AT_CFG_TASK_STACK_SIZE /
 *       AT_CFG_TASK_PRIORITY; stack_mem and cb_mem are NULL so the
 *       kernel allocates the stack and TCB dynamically. Once created
 *       the task joins the schedule; failure has no side effect.
 */
int AtTaskSpawn(AtTaskBody body)
{
    osThreadAttr_t attr; /* task attributes: name, stack size, priority from AT_CFG_* */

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

/**
 * @brief Block task scheduling for a short critical section.
 * @return No return value.
 * @note Implemented with LOS_TaskLock: on liteos_m a tick interrupt may
 *       still fire but no task switch happens, so the check-and-register
 *       sequence against the command table cannot interleave. The
 *       section must stay short and contain no blocking call; nesting
 *       is not supported.
 */
void AtPortEnterCritical(void)
{
    (void)LOS_TaskLock();
}

/**
 * @brief Restore task scheduling after AtPortEnterCritical().
 * @return No return value.
 */
void AtPortExitCritical(void)
{
    (void)LOS_TaskUnlock();
}

/**
 * @brief Identity of the calling task for sink binding.
 * @return The CMSIS-RTOS2 thread id of the caller.
 * @note osThreadGetId() is callable from task context (including the
 *       SDK AT task); the value distinguishes the AT-related tasks so
 *       each channel's responses stay on its own port.
 */
uintptr_t AtPortTaskId(void)
{
    return (uintptr_t)osThreadGetId();
}
