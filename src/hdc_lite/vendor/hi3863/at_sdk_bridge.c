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
 * @file at_sdk_bridge.c
 * @brief Minimal bridge between the SDK AT engine and this module: the
 *        runtime AT^HDC_LITE engine switch of the coexistence build.
 *
 * Always compiled in: the SDK AT engine stays in the firmware
 * on liteos_m), where the SDK AT engine owns the port at boot and this
 * module's channel starts in standby:
 * - AT^HDC_LITE=1 (typed into the SDK AT port) hands the port to this
 *   module's channel: AtChannelStart() binds the module RX callback on
 *   the already-initialized UART0 and the main loop starts serving the
 *   self-developed commands;
 * - AT^HDC_LITE=0 (typed into the self-developed port) re-registers the
 *   SDK RX stand-in below and calls AtChannelStop(), so the SDK AT
 *   engine resumes serving its native commands.
 *
 * The bridge registers exactly one command into the SDK AT framework
 * (HDC_LITE) through the weak at_custom_cmd_register() hook of the
 * application main.c; everything else of the legacy command bridge was
 * removed on purpose.
 *
 * OCCUPANCY NOTE — this file provides the STRONG at_custom_cmd_register()
 * symbol, so it takes over the application-level hook slot:
 * - a product main.c must NOT define a strong at_custom_cmd_register()
 *   of its own (that would be a duplicate symbol at link time);
 * - to register product-specific AT commands, implement the weak
 *   at_app_custom_cmd_register() hook instead: the bridge calls it
 *   first, before registering HDC_LITE, so nothing is silently dropped;
 * - the weak at_custom_cmd_register() stub in the SDK main.c becomes
 *   dead code once this component is linked in.
 *
 * Concurrency: the HDC_LITE handler runs in the SDK RX-callback (i.e.
 * interrupt) context, so it only records the request and releases a
 * semaphore; the dedicated switch task performs the actual callback
 * handover in task context.
 */

#include "at_command_lite.h"
#include "at_log.h"

#include "cmsis_os2.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* ---------------- Minimal ABI of the SDK AT framework ---------------- */

/*
 * Values and layouts match the SDK's at.h / at_config.h exactly,
 * changing them breaks the ABI (the SDK headers are not included on
 * purpose: they drag in securec/soc_osal include paths that only exist
 * inside the SDK's own cmake, not in the developtools GN include paths).
 */
typedef int32_t AtSdkRet;
#define AT_SDK_RET_OK 0
#define AT_SDK_RET_ERR (-1)

#define AT_SDK_SYNTAX_TYPE_STRING 1
#define AT_SDK_ATTR_OPTIONAL 0x0002
#define AT_SDK_ATTR_MAX_LENGTH 0x0020
#define AT_SDK_ATTR_FIX_CASE 0x0080

/*
 * One syntax element: describes the type and value range of the Nth
 * parameter of an AT command (bitfield layout matches at.h).
 */
typedef struct {
    uint32_t type : 4;       /* 1 = string parameter */
    uint32_t last : 1;       /* 1 = last syntax element */
    uint32_t attribute : 12; /* AT_SDK_ATTR_* bitmap */
    uint32_t offset : 15;    /* byte offset of the parse result in the arg struct */
    union {
        struct {
            int32_t minVal; /* integer parameter lower bound (unused) */
            int32_t maxVal; /* integer parameter upper bound (unused) */
        } intRange;
        struct {
            uint32_t maxLength; /* string parameter max length in bytes */
        } string;
    } entry;
} AtSdkSyntax;

/*
 * One command table entry: name, id, argument syntax and the four
 * operation callbacks of an AT command (field order matches at.h).
 */
typedef struct {
    const char *name;            /* command name without "AT+"/"AT^" */
    uint16_t cmdId;              /* identification only; NOT const — the
                                  * framework fills fields at registration,
                                  * so the registered table must be
                                  * writable (.data), never .rodata */
    uint16_t attribute;          /* command-level attribute bitmap */
    const AtSdkSyntax *syntax;   /* argument syntax table, NULL = none */
    AtSdkRet (*cmd)(void);       /* "AT^NAME" no-argument callback */
    AtSdkRet (*set)(const void *arg); /* "AT^NAME=..." argument callback */
    AtSdkRet (*read)(void);      /* "AT^NAME?" query callback */
    AtSdkRet (*test)(void);      /* "AT^NAME=?" test callback */
} AtSdkCmdEntry;

/*
 * Parse result of the single optional string argument (the framework
 * copies it by structMaxSize; option is valid during the callback).
 */
typedef struct {
    uint32_t paraMap;   /* one bit per present syntax argument, unused */
    const char *option; /* parsed string argument, NULL when omitted */
} AtSdkStringArgs;

/* SDK AT framework interfaces (exported by the SDK AT component). */
int32_t uapi_at_cmd_table_register(const AtSdkCmdEntry *table, uint32_t len, uint32_t structMaxSize);
void uapi_at_report(const char *str);

/*
 * SDK UART interfaces used by the stand-in RX callback and the echo.
 * The bus number is the module port (UART0 in the coexistence build).
 */
#define HDC_LITE_SDK_AT_BUS ((uint32_t)AT_CFG_UART_PORT)
#define HDC_LITE_SDK_AT_PORT ((uint32_t)AT_CFG_UART_PORT)
#define HDC_LITE_RX_CONDITION 0x7U /* FULL_OR_SUFFICIENT_DATA_OR_IDLE */
#define HDC_LITE_CRLF "\r\n"
#define HDC_LITE_CR '\r'

int32_t uapi_uart_write(uint32_t bus, const uint8_t *data, uint32_t len, uint32_t timeout);
int32_t uapi_uart_register_rx_callback(uint32_t bus, uint32_t condition, uint32_t size,
                                       void (*callback)(const void *buffer, uint16_t length, bool error));
int32_t uapi_at_channel_data_recv(uint32_t id, uint8_t *data, uint32_t len);

/* SDK success code of the registration/write interfaces (0 = success). */
#define HDC_LITE_ERRCODE_SUCC 0

/* ---------------- Engine switch state and task ---------------- */

/* Set once at_custom_cmd_register() registered the HDC_LITE command. */
static int g_hdcLiteSdkReady = 0;
/* Pending switch request of the switch task: 1 = start channel, 0 = stop. */
static volatile int g_switchReq = 0;
/* Semaphore the HDC_LITE handler releases to wake the switch task. */
static osSemaphoreId_t g_switchSem = NULL;

/*
 * SDK RX stand-in: replays the echo behavior of the application's own
 * callback and feeds the received bytes back into the SDK AT engine,
 * so the native commands keep working while this module stands by.
 * Runs in the UART RX interrupt context.
 */
static void HdcLiteSdkRxStandIn(const void *buffer, uint16_t length, bool error)
{
    const uint8_t *data = (const uint8_t *)buffer;
    if (error || data == NULL || length == 0) {
        return;
    }
    if (data[0] == HDC_LITE_CR) {
        (void)uapi_uart_write(HDC_LITE_SDK_AT_BUS, (const uint8_t *)HDC_LITE_CRLF,
                              (uint32_t)sizeof(HDC_LITE_CRLF) - 1U, 0);
    } else {
        (void)uapi_uart_write(HDC_LITE_SDK_AT_BUS, data, (uint32_t)length, 0);
    }
    (void)uapi_at_channel_data_recv(HDC_LITE_SDK_AT_PORT, (uint8_t *)(uintptr_t)data, (uint32_t)length);
}

/**
 * @brief Body of the switch task: performs the callback handover.
 * @param arg Task argument, unused (NULL passed).
 * @return No return value; the task waits forever on the semaphore.
 * @note Created by at_custom_cmd_register() at SDK boot; woken by
 *       AtHdcLiteSwitchRequest() whenever AT^HDC_LITE=1/0 is accepted.
 *       Sequence per request: 1 = AtChannelStart() binds the module RX
 *       callback; 0 = bind the SDK stand-in first, then AtChannelStop()
 *       returns this module's loop to standby. A short notice line goes
 *       to the port through uapi_at_report() so the operator sees the
 *       switch took effect.
 */
static void HdcLiteSwitchTask(void *arg)
{
    (void)arg;
    for (;;) {
        (void)osSemaphoreAcquire(g_switchSem, osWaitForever);
        if (g_switchReq != 0) {
            /*
             * Only report success when the port really handed over: a
             * rejected bind leaves the SDK callback owning the port and
             * g_channelRunning at 0, so an unconditional "active" line
             * would leave both engines believing the other one is on duty.
             */
            if (AtChannelStart() != AT_OK) {
                (void)uapi_at_report("hdc_lite: switch FAILED (rx bind rejected), SDK AT still active\r\n");
            } else {
                (void)uapi_at_report("hdc_lite: self-developed AT active (AT^HDC_LITE=0 restores SDK AT)\r\n");
            }
        } else {
            /*
             * The stand-in must own the port before this module goes to
             * standby: if the SDK registration is rejected the module RX
             * callback keeps filling the ring buffer while the loop no
             * longer drains it, so every incoming byte would be lost
             * silently. Keep the channel running and report the failure
             * instead of stopping it.
             */
            if (uapi_uart_register_rx_callback(HDC_LITE_SDK_AT_BUS, HDC_LITE_RX_CONDITION,
                                               (uint32_t)AT_CFG_RX_CHUNK, HdcLiteSdkRxStandIn) !=
                HDC_LITE_ERRCODE_SUCC) {
                (void)uapi_at_report("hdc_lite: switch FAILED (sdk rx bind rejected), "
                                     "self-developed AT still active\r\n");
            } else {
                (void)AtChannelStop();
                (void)uapi_at_report("hdc_lite: SDK AT restored (AT^HDC_LITE=1 switches)\r\n");
            }
        }
    }
}

/**
 * @brief Bridge-side switch request entry.
 * @param on 1 = start this module's channel, 0 = restore the SDK AT.
 * @return AT_OK when the request was queued; AT_ERROR when the switch
 *         task is not up yet.
 * @note Called from the SDK HDC_LITE handler (interrupt context: the
 *       semaphore release is ISR-safe, everything else happens in the
 *       switch task) and from the self-developed HDC_LITE command
 *       (task context) when the operator switches back.
 */
int AtHdcLiteSwitchRequest(int on)
{
    if (g_switchSem == NULL) {
        return AT_ERROR;
    }
    g_switchReq = on;
    (void)osSemaphoreRelease(g_switchSem);
    return AT_OK;
}

/**
 * @brief Bridge readiness probe of the AT^HDC_LITE command.
 * @return 1 once the HDC_LITE command is registered with the SDK AT
 *         engine (the switch task is up), 0 before that.
 * @note Read by the self-developed HDC_LITE command to decide whether a
 *       switch back to the SDK AT engine is possible.
 */
int AtHdcLiteBridgeReady(void)
{
    return g_hdcLiteSdkReady;
}

/* ---------------- SDK AT command registration ---------------- */

/*
 * HDC_LITE takes one optional string argument: "1"/"0" on the set
 * callback (FIX_CASE keeps "1"/"0" verbatim; MAX_LENGTH caps it at 1
 * byte). Command id 0x5A10 sits behind the builtin range 0x5A01..09.
 */
#define HDC_LITE_CMD_ID 0x5A10U
#define HDC_LITE_ARG_MAX_LEN 4U /* room for stray blanks around 1/0; trimmed in-handler */

static const AtSdkSyntax g_hdcLiteSyntax[] = {
    {
        .type = AT_SDK_SYNTAX_TYPE_STRING,
        .last = 1,
        .attribute = AT_SDK_ATTR_OPTIONAL | AT_SDK_ATTR_MAX_LENGTH | AT_SDK_ATTR_FIX_CASE,
        .entry.string.maxLength = HDC_LITE_ARG_MAX_LEN,
        .offset = offsetof(AtSdkStringArgs, option),
    },
};

/**
 * @brief Handles AT^HDC_LITE=<1|0> on the SDK AT port.
 * @param arg Parsed AtSdkStringArgs; option "1" or "0".
 * @return AT_SDK_RET_OK when the switch request was queued (the switch
 *         task prints a notice line when it takes effect); AT_SDK_RET_ERR
 *         on any other value (usage goes out via uapi_at_report).
 * @note Runs in the SDK RX-callback (interrupt) context: only records
 *       the request and releases the switch semaphore.
 */
static AtSdkRet HdcLiteSdkSet(const void *arg)
{
    const AtSdkStringArgs *args = (const AtSdkStringArgs *)arg;
    const char *option = (args != NULL) ? args->option : NULL;
    /* serial tools often append stray blanks around the value */
    while (option != NULL && *option == ' ') {
        option++;
    }
    if (option != NULL) {
        size_t len = strlen(option);
        while (len > 0 && option[len - 1] == ' ') {
            len--;
        }
        if (len != strlen(option)) {
            char trimmed[HDC_LITE_ARG_MAX_LEN + 1U];
            (void)memcpy(trimmed, option, len);
            trimmed[len] = '\0';
            option = trimmed;
        }
    }

    if (option != NULL && strcmp(option, "1") == 0) {
        if (AtHdcLiteSwitchRequest(1) != AT_OK) {
            return AT_SDK_RET_ERR;
        }
        return AT_SDK_RET_OK;
    }
    if (option != NULL && strcmp(option, "0") == 0) {
        if (AtChannelIsRunning() && AtHdcLiteSwitchRequest(0) != AT_OK) {
            return AT_SDK_RET_ERR;
        }
        return AT_SDK_RET_OK;
    }
    (void)uapi_at_report("usage: AT^HDC_LITE=1|0\r\n");
    return AT_SDK_RET_ERR;
}

/**
 * @brief Handles AT^HDC_LITE? on the SDK AT port.
 * @return Always AT_SDK_RET_OK (state goes out via uapi_at_report).
 * @note Reports which engine currently owns the port.
 */
static AtSdkRet HdcLiteSdkRead(void)
{
    (void)uapi_at_report((AtChannelIsRunning() != 0)
        ? "hdc_lite: self-developed AT active\r\n"
        : "hdc_lite: SDK AT active\r\n");
    return AT_SDK_RET_OK;
}

/* Writable (.data): the SDK AT framework fills fields in the registered
 * table at registration time — a .rodata table would be silently
 * ignored, leaving the command unknown (answers ERROR). */
static AtSdkCmdEntry g_hdcLiteSdkTable[] = {
    {
        "HDC_LITE",
        HDC_LITE_CMD_ID,
        0,
        g_hdcLiteSyntax,
        HdcLiteSdkRead,
        HdcLiteSdkSet,
        HdcLiteSdkRead,
        NULL,
    },
};

/**
 * @brief Weak application hook the bridge forwards to before registering
 *        HDC_LITE.
 * @return No return value.
 * @note Products that need their own AT commands implement this hook
 *       (strong or weak); the default below is a no-op so a product
 *       without extensions needs nothing at all. It replaces the
 *       application-level slot this file occupies with
 *       at_custom_cmd_register().
 */
__attribute__((weak)) void at_app_custom_cmd_register(void)
{
}

/**
 * @brief Strong implementation of the application's weak
 *        at_custom_cmd_register() hook (application main.c): forwards to
 *        the product's at_app_custom_cmd_register() first, then registers
 *        the HDC_LITE engine-switch command into the SDK AT framework
 *        and brings up the switch task.
 * @return No return value.
 * @note Called by the SDK during AT initialization (task context, not
 *       an interrupt); failures only log and do not block boot.
 *       Occupies the application hook slot — see the file header.
 */
void at_custom_cmd_register(void)
{
    /* Product extensions first, so the bridge never shadows them. */
    at_app_custom_cmd_register();

    osThreadAttr_t switchTaskAttr = {0};
    switchTaskAttr.name = "hdc_lite_sw";
    /* osPriorityLow is outside the LiteOS-M adapt range [Low3:High] and
     * makes osThreadNew fail; osPriorityNormal (24) is proven by the
     * at_cmd task. The switch task sleeps 99.9% of the time anyway. */
    switchTaskAttr.priority = osPriorityNormal;
    switchTaskAttr.stack_size = 1024U;

    g_switchSem = osSemaphoreNew(1U, 0U, NULL);
    if (g_switchSem == NULL) {
        return;
    }
    if (osThreadNew(HdcLiteSwitchTask, NULL, &switchTaskAttr) == NULL) {
        (void)osSemaphoreDelete(g_switchSem);
        g_switchSem = NULL;
        return;
    }
    if (uapi_at_cmd_table_register(g_hdcLiteSdkTable,
        (uint32_t)(sizeof(g_hdcLiteSdkTable) / sizeof(g_hdcLiteSdkTable[0])),
        (uint32_t)sizeof(AtSdkStringArgs)) == HDC_LITE_ERRCODE_SUCC) {
        g_hdcLiteSdkReady = 1;
        AT_LOG_INFO("hdc_lite: bridge ready, AT^HDC_LITE=1|0 switches engines");
    }
}
