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
 * @brief AT channel UART layer (AtCmd receive side): line assembly and raw
 *        transmission on top of the board port adaptation layer.
 */

#include "at_uart.h"

#include "at_cfg.h"
#include "at_command_lite.h"
#include "at_log.h"

#include <string.h>

/*
 * UART parameters: initialized from the at_cfg.h defaults, overridable via
 * AtUartOverride() before init. Written by AtUartOverride() only, read by
 * AtUartInit() and passed down to the port layer; not thread safe.
  */
static AtUartConfig g_uartConfig = AT_CFG_UART_DEFAULT_CONFIG;

/*
 * Response output redirection target: NULL means write to this port.
 * The sink is bound to the task that installed it (g_sinkOwner): only
 * output from that task is redirected, so a command handler running in
 * another task's context never diverts responses of the self-built
 * UART channel task (and vice versa). Written by AtUartSetSink(), read
 * by AtUartSend(); passing NULL clears the redirection.
  */
static AtUartSink g_atUartSink = NULL;
/* Task id of the sink installer, from AtPortTaskId(); 0 = no sink. */
static uintptr_t g_sinkOwner = 0;

/**
 * @brief Override UART parameters before AtUartInit().
 *
 * @param cfg Parameters to apply; a NULL pointer returns without changes.
 * @return No return value.
 * @note Field by field: port == AT_UART_PORT_KEEP, baudRate/dataBits/
 *       stopBits == 0 and parity == AT_UART_PARITY_NONE all keep the
 *       current value, so the interface cannot explicitly set parity
 *       back to none. Only writes the global g_uartConfig; must be
 *       called before initialization.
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
 * @brief Log the current UART parameters and initialize the port.
 *
 * @return AT_OK on success; AT_ERROR when the port open or parameter
 *         setup fails (from AtUartPortInit()).
 * @note Called by AtTaskInit() inside the AT task; logs port, baud rate,
 *       data bits, stop bits and parity via AT_LOG_INFO first, then opens
 *       the port. The POSIX side rewrites the global g_portFd.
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
 * @brief Close the AT UART.
 *
 * @return No return value.
 * @note Forwards to AtUartPortDeinit(); after closing, AtUartInit() is
 *       required again before any I/O.
 */
void AtUartDeinit(void)
{
    AtUartPortDeinit();
}

/**
 * @brief Send raw bytes with no escaping, no chunking, no CRLF appended.
 *
 * @param data Start of the data, must not be NULL.
 * @param len  Number of bytes, must be greater than 0.
 * @return AT_OK when fully written; AT_ERROR on invalid arguments or a
 *         port write failure.
 * @note The whole block goes to AtUartPortWrite() at once; the port layer
 *       loops internally until done. This function is unaware of chunk
 *       boundaries; the caller keeps data valid until it returns.
 */
int AtUartSendData(const uint8_t *data, size_t len)
{
    if (data == NULL || len == 0) {
        return AT_ERROR;
    }
    return AtUartPortWrite(data, len);
}

/**
 * @brief Set or clear the response output redirection.
 *
 * @param sink Output callback; when non-NULL, AtUartSend() calls it
 *             instead — but only for output issued by the task that
 *             called this function; NULL clears the redirection and
 *             restores direct UART output for everyone.
 * @return No return value.
 * @note Binds the sink to the calling task (AtPortTaskId()): a command
 *       handler executed from another task redirects only its own
 *       output, while the self-built UART channel keeps answering on
 *       its own port. Not thread safe against a concurrent SetSink
 *       from the same task; call serialized with the command
 *       execution.
 */
void AtUartSetSink(AtUartSink sink)
{
    g_atUartSink = sink;
    g_sinkOwner = (sink != NULL) ? AtPortTaskId() : 0;
}

/**
 * @brief Send a null-terminated string as is, no line break appended.
 *
 * @param text Text to send, must not be NULL.
 * @return AT_OK when handed to the sink or fully written; AT_ERROR when
 *         text is NULL or the port write fails.
 * @note With a sink set by the calling task, the sink is invoked and
 *       AT_OK returned without touching the UART; output of any other
 *       task (and the no-sink case) goes through AtUartSendData().
 *       CRLF is the caller's business (AtRespPrintf() appends "\r\n").
 */
int AtUartSend(const char *text)
{
    if (text == NULL) {
        return AT_ERROR;
    }
    if (g_atUartSink != NULL && g_sinkOwner == AtPortTaskId()) {
        g_atUartSink(text);
        return AT_OK;
    }
    return AtUartSendData((const uint8_t *)text, strlen(text));
}

/*
 * Partial line accumulator, kept across AtUartRecvLine() calls so a
 * finite timeout never loses typed characters mid-line; flushed by
 * AtUartFlushLine() when the channel starts/stops.
 */
static char g_partial[AT_CFG_LINE_MAX];
static size_t g_partialUsed = 0;
static int g_partialOverflow = 0;

/**
 * @brief Assemble one line of text from the port by polling.
 *
 * @param line      Output buffer, must not be NULL; line[0] is set to
 *                  '\0' on entry and only written when a line completes.
 * @param size      Buffer size in bytes, must be greater than 0; at most
 *                  size - 1 characters are stored.
 * @param timeoutMs Maximum wait in ms; -1 waits indefinitely for a
 *                  complete line.
 * @return AT_OK (a complete line ending in '\n' was read), AT_ERR_EMPTY
 *         (timeout with the line still unfinished; the partial text is
 *         kept in the module and the next call resumes it), AT_ERR_OVERFLOW
 *         (line too long, remainder dropped), AT_ERROR (invalid arguments
 *         or a port read failure).
 * @note Called from the AT task main loop: with no data it waits
 *       AT_CFG_RECV_IDLE_MS ms and accumulates the timeout count; '\r'
 *       is always skipped; only '\n' or a timeout ends the call. The
 *       partial line is kept in a module buffer so a finite timeout
 *       never loses typed characters mid-line (the standby/running
 *       channel switch relies on this to poll the stop flag).
 */
int AtUartRecvLine(char *line, size_t size, int timeoutMs)
{
    if (line == NULL || size == 0) {
        return AT_ERROR;
    }
    line[0] = '\0';

    /* Accumulated idle wait in ms; reset on every received byte. */
    int waited = 0;
    for (;;) {
        uint8_t ch = 0;
        int n = AtUartPortReadByte(&ch);
        if (n < 0) {
            return AT_ERROR;
        }
        if (n == 1) {
            waited = 0;
            if (ch == '\n') {
                size_t copy = (g_partialUsed < size - 1) ? g_partialUsed
                                                         : size - 1;
                if (copy > 0) {
                    (void)memcpy(line, g_partial, copy);
                }
                line[copy] = '\0';
                int ret = g_partialOverflow ? AT_ERR_OVERFLOW
                          : ((copy > 0) ? AT_OK : AT_ERR_EMPTY);
                g_partialUsed = 0;
                g_partialOverflow = 0;
                return ret;
            }
            if (ch == '\r') {
                continue;
            }
            if (g_partialUsed + 1 < sizeof(g_partial) && !g_partialOverflow) {
                g_partial[g_partialUsed++] = (char)ch;
            } else {
                g_partialOverflow = 1; /* overflow: drop the rest until '\n' */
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

    /* Timeout with the line unfinished: keep the partial text, tell the
     * caller there is nothing to execute yet. */
    return AT_ERR_EMPTY;
}

/**
 * @brief Discard the unfinished partial line kept by AtUartRecvLine().
 * @return No return value.
 * @note Called by the channel start/stop lifecycle so a stale half-typed
 *       line never leaks into the next session.
 */
void AtUartFlushLine(void)
{
    g_partialUsed = 0;
    g_partialOverflow = 0;
}
