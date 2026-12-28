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
 * @brief AT channel UART interface: configurable parameters, line-oriented
 *        send/receive, and the port adaptation contract for boards.
 *
 * UART parameters (port, baud rate, data bits, stop bits, parity) live in
 * AtUartConfig; vendors only tune the values, defaults being in at_cfg.h
 * (AT_CFG_UART_*), with no code change.
 *
 * src/at_uart.c implements the channel layer (line assembly, raw send) on
 * top of the port layer. The port layer has one implementation per
 * platform: vendor/hi3863 targets the ws63 board (IoT UART HAL), and
 * src/at_port_posix.c targets the POSIX host (termios, for host-side
 * testing).
 */

#ifndef AT_UART_H
#define AT_UART_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

/** Parity of the AT UART. */
typedef enum {
    AT_UART_PARITY_NONE = 0, /**< No parity bit */
    AT_UART_PARITY_ODD = 1,  /**< Odd parity */
    AT_UART_PARITY_EVEN = 2, /**< Even parity */
} AtUartParity;

/** Sentinel for AtUartOverride(): keep the currently configured port (0xFFFFFFFF is not a valid port). */
#define AT_UART_PORT_KEEP 0xFFFFFFFFU

/**
 * @brief UART parameters of the AT channel.
 *
 * Defaults come from at_cfg.h (AT_CFG_UART_*); vendors adjust per board
 * (the port number depends on the chip, e.g. ws63: UART0 = SDK AT
 * channel, UART1 = log output, UART2 = spare).
 */
typedef struct {
    uint32_t port;       /**< UART bus/port number, range defined by the chip. */
    uint32_t baudRate;   /**< Baud rate in bit/s, e.g. 115200. */
    uint8_t dataBits;    /**< Data bits, 5..8, commonly 8. */
    uint8_t stopBits;    /**< Stop bits, 1 or 2. */
    AtUartParity parity; /**< Parity, values from AtUartParity. */
} AtUartConfig;

/**
 * @brief Initialize the AT UART with the current parameters (at_cfg.h
 *        defaults or AtUartOverride() values).
 *
 * @return AT_OK on success; AT_ERROR when the port open or parameter
 *         setup fails.
 * @note Called by AtTaskInit() inside the AT task; opens and configures
 *       the port. The POSIX side rewrites the global g_portFd; repeated
 *       calls close the old handle before reopening.
 */
int AtUartInit(void);

/**
 * @brief Close the AT UART and release port resources.
 *
 * @return No return value.
 * @note Called by the host main() teardown or the task exit path; after
 *       closing, the handle is -1, further I/O fails until AtUartInit()
 *       is called again.
 */
void AtUartDeinit(void);

/**
 * @brief Send a null-terminated string as is, no line break appended.
 *
 * @param text Text to send, must be null-terminated, must not be NULL.
 * @return AT_OK when all bytes are written; AT_ERROR when text is NULL
 *         or the port write fails.
 * @note When a redirection callback is set via AtUartSetSink(), the sink
 *       is invoked and AT_OK returned instead of writing the UART;
 *       otherwise AtUartSendData() is used. CRLF is appended by the
 *       caller (AtRespPrintf() does), this function adds none.
 */
int AtUartSend(const char *text);

/**
 * @brief Redirection callback type for response output; the argument is
 *        a null-terminated text.
 * @param text Text to output, non-NULL, valid only during the callback.
 */
typedef void (*AtUartSink)(const char *text);

/**
 * @brief Set the response output redirection channel.
 *
 * @param sink Output callback; when non-NULL, AtUartSend() no longer
 *             writes the UART but calls the sink; NULL clears the
 *             redirection and restores direct UART output.
 * @return No return value.
 * @note Used to reuse the same command logic on the board-level AT
 *       framework channel. Only writes the global g_atUartSink; not
 *       thread safe, call with no concurrent sends.
 */
void AtUartSetSink(AtUartSink sink);

/**
 * @brief Send a block of raw bytes, no escaping, no chunking, no CRLF.
 *
 * @param data Start of the data, must not be NULL.
 * @param len  Number of bytes, must be greater than 0.
 * @return AT_OK when fully written; AT_ERROR on invalid arguments or a
 *         port write failure.
 * @note The block is handed to the port layer at once, which loops
 *       internally until done or failed (see AtUartPortWrite()); the
 *       caller keeps data valid until the call returns.
 */
int AtUartSendData(const uint8_t *data, size_t len);

/**
 * @brief Assemble one line of text ending at '\n' from the port.
 *
 * '\r' is skipped; '\n' ends the line, the result is null-terminated.
 * When the line exceeds size - 1 bytes the overflow is dropped until
 * '\n' and AT_ERR_OVERFLOW is returned. Only a complete line is ever
 * handed to the caller: on timeout without '\n' the partial text stays
 * in the module and the next call resumes it, so a sender that omits the
 * terminator gets no reply until it sends one.
 *
 * @param line      Output buffer, must not be NULL; line[0] is set to
 *                  '\0' on entry and only written when a line completes.
 * @param size      Buffer size in bytes, must be greater than 0; at
 *                  most size - 1 characters are stored.
 * @param timeoutMs Maximum wait in ms; -1 waits indefinitely.
 * @return AT_OK (a complete line ending in '\n'), AT_ERR_EMPTY (timeout
 *         with the line unfinished — the partial text is kept in the
 *         module and the next call resumes it), AT_ERR_OVERFLOW (line
 *         too long, dropped), AT_ERROR (invalid arguments or a fatal
 *         port error).
 * @note Called from the AT task main loop; with no data it yields the
 *       CPU via AtUartPortIdle() and polls every AT_CFG_RECV_IDLE_MS
 *       ms, accumulating into the timeout count. Partial persistence
 *       lets the loop poll the engine-switch flag every timeout without
 *       losing typed characters.
 */
int AtUartRecvLine(char *line, size_t size, int timeoutMs);

/**
 * @brief Discard the unfinished partial line kept by AtUartRecvLine().
 * @return No return value.
 * @note Called by the channel start/stop lifecycle (AT^HDC_LITE switch)
 *       so a stale half-typed line never leaks into the next session.
 */
void AtUartFlushLine(void);

/**
 * @brief Override UART parameters before AtUartInit().
 *
 * Only non-default fields apply: baudRate/dataBits/stopBits of 0 and
 * parity of AT_UART_PARITY_NONE keep the current config; port must use
 * AT_UART_PORT_KEEP to stay unchanged (0 is a legal port on some chips,
 * so it cannot mean "keep"). The host test passes its -b option this
 * way; device builds usually just use at_cfg.h.
 *
 * @param cfg Parameters to apply; NULL is ignored.
 * @return No return value.
 * @note Only writes the global g_uartConfig; must be called before
 *       AtUartInit() to take effect.
 */
void AtUartOverride(const AtUartConfig *cfg);

/**
 * Port adaptation layer: one implementation per platform.
 */
/**
 * @brief Select the port device path.
 * @param dev Device node path, e.g. "/dev/ttyUSB0"; NULL, empty or
 *            overlong values keep the current one.
 * @return No return value.
 * @note Meaningful on the POSIX host only; empty on the device side,
 *       the argument is ignored.
 */
void AtUartPortSetDevice(const char *dev);
/**
 * @brief Initialize the port with the given parameters.
 * @param config Port parameters, must not be NULL.
 * @return AT_OK on success; AT_ERROR on invalid arguments or a port
 *         init failure.
 * @note The device side uses the IoT UART HAL; the POSIX side opens the
 *       device node with termios.
 */
int AtUartPortInit(const AtUartConfig *config);
/**
 * @brief Read one byte from the port.
 * @param byte Output for the byte read, must not be NULL.
 * @return 1 when one byte was read; 0 when no data right now (EAGAIN/
 *         EINTR included on POSIX); -1 on invalid arguments or a fatal
 *         port error.
 * @note The POSIX implementation is bounded by VTIME = 1, at most
 *       100 ms of blocking per read.
 */
int AtUartPortReadByte(uint8_t *byte);
/**
 * @brief Write raw bytes to the port, looping internally until done or
 *        failed.
 * @param data Start of the data, must not be NULL.
 * @param len  Data length in bytes.
 * @return AT_OK when fully written; AT_ERROR on invalid arguments, an
 *         uninitialized port or a write failure.
 * @note Called by AtUartSendData(); POSIX retries on EAGAIN/EINTR, the
 *       device side writes the HAL directly.
 */
int AtUartPortWrite(const uint8_t *data, size_t len);
/**
 * @brief Idle wait that yields the CPU for some milliseconds before the
 *        next poll.
 * @param ms Wait in ms; 0 still performs one sleep syscall.
 * @return No return value.
 * @note Called by AtUartRecvLine() when out of data, to avoid busy
 *       waiting.
 */
void AtUartPortIdle(int ms);
/**
 * @brief Close the port and release resources.
 * @return No return value.
 * @note Called by AtUartDeinit(); after closing, AtUartPortInit() is
 *       required again before any I/O.
 */
void AtUartPortDeinit(void);
/**
 * @brief RX interrupt callback signature of the port layer.
 * @param buffer Data handed over by the driver, valid during the call.
 * @param length Number of bytes in buffer.
 * @param error  1 when the driver reports a receive error.
 */
typedef void (*AtUartRxIsr)(const void *buffer, uint16_t length, bool error);
/**
 * @brief Bind the RX callback on the already-initialized port.
 * @param cb Callback to register; NULL binds the port layer's own
 *           receive callback (the one that fills the module ring
 *           buffer). Any previously registered callback is replaced,
 *           which is exactly the handover primitive used by the
 *           AT^HDC_LITE engine switch.
 * @return AT_OK when bound; AT_ERROR on an uninitialized port or a
 *         driver rejection.
 * @note The UART must already be initialized (by a previous
 *       AtUartPortInit() or by the SDK AT engine); this call must not
 *       re-initialize the hardware.
 */
int AtUartPortBindRx(AtUartRxIsr cb);
/**
 * @brief Drop everything buffered on the receive path.
 * @return AT_OK when flushed; AT_ERROR on an uninitialized port.
 * @note Device side resets the RX ring-buffer indices; POSIX side
 *       tcflush()es the input queue. Called by the channel start/stop
 *       lifecycle so stale bytes never leak across an engine switch.
 */
int AtUartPortPurgeRx(void);

#ifdef __cplusplus
}
#endif // __cplusplus

#endif // AT_UART_H
