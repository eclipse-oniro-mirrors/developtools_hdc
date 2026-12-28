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
 * @brief Compile-time configuration of the hdc_lite AT command module.
 *
 * Buffers, the AT task and board-level UART settings are tuned here.
 * Values must stay within the RAM budget of the target board (an L0
 * device has only tens of KiB of heap).
 */

#ifndef AT_CFG_H
#define AT_CFG_H

#include "at_uart.h"

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

/** Max length of one AT command line in characters, excluding '\r\n'; longer lines are dropped with AT_ERR_OVERFLOW. */
#define AT_CFG_LINE_MAX 256
/**
 * Max command name length in characters, excluding the "AT " prefix;
 * a name of this length fails parsing with a syntax error.
 */
#define AT_CFG_CMD_NAME_MAX 32
/**
 * Max entries of the command table (builtin + vendor); registering
 * beyond it returns AT_ERR_FULL.
 */
#define AT_CFG_CMD_MAX 32
/**
 * Size in bytes of the buffer for formatting one output line. The
 * buffer is shared by response lines and log lines, each ending with
 * CRLF; a line longer than this size is truncated.
 */
#define AT_CFG_TEXT_MAX 192
/** Max entries reported for a task/CPU list. */
#define AT_CFG_TASK_LIST_MAX 32
/** Max registrable shell-style aliases (builtin hidumper set + vendor). */
#define AT_CFG_SHELL_ALIAS_MAX 16

/**
 * RX interrupt ring buffer size in bytes, must be a power of two; a
 * static array on the device side, a larger buffer absorbs bursts.
 */
#define AT_CFG_RX_RING_SIZE 512
/**
 * Trigger length in bytes passed when registering the RX callback;
 * the driver's "enough data" threshold, smaller means more
 * interrupts.
 */
#define AT_CFG_RX_CHUNK 16

/**
 * AT channel task name shown in the kernel task list; the length is
 * limited by the kernel task-name limit.
 */
#define AT_CFG_TASK_NAME "at_cmd"
/**
 * AT channel task stack size in bytes (6 KiB here); it must hold the
 * line buffer and formatting calls (board-measured peak 4268 B), a
 * smaller one overflows.
 */
#define AT_CFG_TASK_STACK_SIZE 6144
/**
 * AT channel task priority: osPriorityNormal (24), below critical
 * real-time tasks; in CMSIS-RTOS a larger number means a higher
 * priority.
 */
#define AT_CFG_TASK_PRIORITY 24

/** Idle wait when the UART polls with no data, in ms; controls CPU usage and command response latency. */
#define AT_CFG_RECV_IDLE_MS 10
/**
 * Receive timeout in ms; -1 waits indefinitely for a complete line.
 * A finite value (default 100) lets the AT task main loop poll the
 * engine-switch flag regularly; the partial line is kept in the module
 * across calls, so no typed character is ever lost to the timeout.
 */
#define AT_CFG_RECV_TIMEOUT_MS 100

/**
 * Channel autostart: 1 = the AT task opens the UART and serves commands
 * right after boot (takeover and host builds); 0 = standby — the port
 * stays with the SDK AT engine until AT^HDC_LITE=1 (set automatically
 * by src/BUILD.gn when the coexistence SDK bridge is compiled in).
 */
#ifndef AT_CFG_CHANNEL_AUTOSTART
#define AT_CFG_CHANNEL_AUTOSTART 1
#endif

/**
 * Transport ids (selected at compile time, mapped from the GN argument
 * hdc_lite_feature_transport, see src/BUILD.gn).
 * The value goes into the AT_CFG_TRANSPORT macro; code separates channel
 * implementations with #if.
 */
/** Board UART serial channel (the only implementation today). */
#define AT_CFG_TRANSPORT_UART 1
/** Network TCP channel (reserved id, not implemented yet). */
#define AT_CFG_TRANSPORT_TCP 2
#ifndef AT_CFG_TRANSPORT
#define AT_CFG_TRANSPORT AT_CFG_TRANSPORT_UART
#endif

/**
 * UART parameter defaults (vendors adjust per board here, no code change).
 * Vendors/boards differ in UART wiring; the main parameters — port,
 * baud rate, data bits, stop bits, parity — are all configurable via
 * AT_CFG_UART_*. They can also be overridden on the compiler command
 * line / GN defines (e.g. -DAT_CFG_UART_PORT=3).
 * ws63 reference: UART_BUS_0 = owned by this module (the SDK AT engine is
 * disabled by the nearlink product patch), UART_BUS_1 = log output,
 * UART_BUS_2 = free.
 */
/** UART port number (0 is the module-owned console port on ws63); valid values follow the chip's UART bus numbering. */
#ifndef AT_CFG_UART_PORT
#define AT_CFG_UART_PORT 0
#endif
/** Baud rate in bit/s; must match the host tool, 115200 by default. */
#ifndef AT_CFG_UART_BAUD
#define AT_CFG_UART_BAUD 115200
#endif
/** Data bits, 5..8; 8 by default. */
#ifndef AT_CFG_UART_DATA_BITS
#define AT_CFG_UART_DATA_BITS 8
#endif
/** Stop bits, 1 or 2; 1 by default. */
#ifndef AT_CFG_UART_STOP_BITS
#define AT_CFG_UART_STOP_BITS 1
#endif
/** Parity, values from AtUartParity; none by default. */
#ifndef AT_CFG_UART_PARITY
#define AT_CFG_UART_PARITY AT_UART_PARITY_NONE
#endif

/**
 * UART defaults aggregated as an AtUartConfig initializer.
 * Aggregate-initializes in AtUartConfig field order (port, baudRate,
 * dataBits, stopBits, parity) for the g_uartConfig definition in
 * at_uart.c; change the AT_CFG_UART_* macros above to adjust defaults.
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
 * Log configuration: follows the hdc logging conventions (level order
 * matches HdcLogLevel, OFF=0..DEBUG=5, interface in at_log.h). On the
 * device, AT_LOG_* output goes to the console UART via printf (the L0
 * hilog_lite module table is fixed, custom modules cannot register);
 * on the host it prints to stdout in hdc style. Default level INFO
 * (DEBUG-level trace of traffic is off by default).
 */
/** Default log level, an AtLogLevel value (0..6); larger is more verbose; override with -D. */
#ifndef AT_CFG_LOG_LEVEL
#define AT_CFG_LOG_LEVEL AT_LOG_INFO
#endif

#ifdef __cplusplus
}
#endif // __cplusplus

#endif // AT_CFG_H
