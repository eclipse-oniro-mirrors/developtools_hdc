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
 * @file at_sdk_at_hi3863.c
 * @brief Registers hdc_lite AT commands into the WS63 SDK's own AT
 *        framework (board AT port UART0).
 *
 * The board exposes a single usable USB serial port already owned by
 * the SDK AT engine; registering the commands lets users issue the
 * 12 command forms below on that same port (mapping to the 9 table
 * entries: TASKALLOC / SETLOGPAUSE / HIDUMPER share one entry across
 * their parameter and query forms) with no extra UART or AT stack:
 *
 *   AT^HELP                      list all AT commands
 *   AT^VERSION                   device software version
 *   AT^MEMINFO                   total system RAM and free space (B/KB/MB)
 *   AT^CPUINFO                   per-task CPU usage
 *   AT^TASKALLOC[=<id>]          stack usage of one task by id (all tasks by default)
 *   AT^SETLOGPAUSE[?|=0|=1]      pause hiview log printing (=0 resumes)
 *   AT^TIME                      date and time
 *   AT^REBOOT                    reboot the device
 *   AT+HIDUMPER?                 whole-machine CPU, memory, per-task info
 *   AT+HIDUMPER=-dc              whole-machine CPU usage
 *   AT+HIDUMPER=-dm              whole-machine memory usage
 *   AT+HIDUMPER=-dt              all task information
 *
 * Note: the SDK AT parser accepts only "AT+NAME" / "AT^NAME" prefixes;
 * "AT NAME" (space separated) is rejected as a format error. Name
 * matching is prefix independent, so AT^XXX equals AT+XXX.
 *
 * Vendor command auto-bridging: the nine builtin commands are listed
 * manually in g_hdcLiteTable below; commands registered by
 * vendor/at_vendor_cmd.c are read at runtime from the in-house
 * registry, converted into SDK table entries and registered together
 * with the builtin table (see at_custom_cmd_register). New vendor
 * commands only touch at_vendor_cmd.c; this file and both channels
 * pick them up automatically.
 */

#include "at_command_lite.h"
#include "at_log.h"
#include "at_uart.h"

#include "cmsis_os2.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/*
 * Minimal ABI declarations needed to talk to the SDK AT framework.
 *
 * <at.h> is deliberately not included: it drags in securec/soc_osal
 * header paths that only exist in the SDK's own cmake, not in the
 * developtools GN include paths, so the include would fail to compile.
 * The structures below match at.h field by field (order, widths,
 * types), assuming the current product does not enable
 * CONFIG_AT_SUPPORT_QUERY (confirmed undefined in mconfig.h).
 */

/* SDK AT callback return type: 0 = success, -1 = failure. */
typedef int32_t AtSdkRet;

/*
 * One syntax element: describes the type, attributes and parse
 * destination of the Nth parameter of a command.
  */
typedef struct {
    uint32_t type : 4;       /**< Syntax element type: 1 = string (AT_SDK_SYNTAX_TYPE_STRING); 4 bits */
    uint32_t last : 1;       /**< Whether this is the last syntax entry: 1 = end; 1 bit */
    uint32_t attribute : 12; /**< Attribute bitmap: OR of AT_SDK_ATTR_*; 12 bits */
    uint32_t offset : 15;    /**< Byte offset of the parse result inside the parameter struct (see offsetof); 15 bits */
    union {
        struct {
            int32_t minVal;   /**< Lower bound for integer parameters (unused here) */
            int32_t maxVal;   /**< Upper bound for integer parameters (unused here) */
        } intRange;
        struct {
            uint32_t maxLength; /**< Max length of a string parameter in bytes */
        } string;
    } entry;                  /**< Value description selected by type; string uses .string */
} AtSdkSyntax;

/*
 * One command table entry: name, id, argument syntax and the four
 * operation callbacks of an AT command.
  */
typedef struct {
    const char *name;                  /**< Command name without the "AT+"/"AT^" prefix */
    const uint16_t cmdId;              /**< Command id, identification only, see AT_SDK_CMD_ID_* */
    const uint16_t attribute;          /**< Command-level attribute bitmap, 0 throughout this file */
    const AtSdkSyntax *syntax;         /**< Argument syntax table head; NULL means no arguments */
    AtSdkRet (*cmd)(void);             /**< No-argument execute callback, for "AT^NAME" */
    AtSdkRet (*set)(const void *arg);  /**< Argument execute callback, for "AT^NAME=...", arg is the parsed struct */
    AtSdkRet (*read)(void);            /**< Query callback, for "AT^NAME?"; NULL means unsupported */
    AtSdkRet (*test)(void);            /**< Test callback, for "AT^NAME=?"; NULL throughout this file */
} AtSdkCmdEntry;

/*
 * SDK AT framework interfaces (from the SDK's AT component):
 * - uapi_at_cmd_table_register: registers a command table; table is
 *   its head, len the entry count, structMaxSize the largest parameter
 *   struct in bytes (the framework copies parse results by this size).
 * - uapi_at_report: outputs one text line on the AT channel,
 *   equivalent to one AT response payload line.
 */
int32_t uapi_at_cmd_table_register(const AtSdkCmdEntry *table, uint32_t len, uint32_t structMaxSize);
void uapi_at_report(const char *str);

/*
 * Syntax type and attribute constants: values match the SDK's at.h /
 * at_config.h exactly, changing them breaks the ABI.
 *   AT_SDK_SYNTAX_TYPE_STRING  1      syntax type: string
 *   AT_SDK_ATTR_OPTIONAL       0x0002 the parameter may be omitted
 *   AT_SDK_ATTR_MAX_LENGTH     0x0020 enables maxLength validation, overlong arguments are rejected
 *   AT_SDK_ATTR_FIX_CASE       0x0080 the string is case-sensitive, no uppercasing during parsing
 *   AT_SDK_RET_OK              0      callback success, the framework answers OK
 *   AT_SDK_RET_ERR            -1      callback failure, the framework answers ERROR
 */
#define AT_SDK_SYNTAX_TYPE_STRING 1
#define AT_SDK_ATTR_OPTIONAL 0x0002
#define AT_SDK_ATTR_MAX_LENGTH 0x0020
#define AT_SDK_ATTR_FIX_CASE 0x0080
#define AT_SDK_RET_OK 0
#define AT_SDK_RET_ERR (-1)

/*
 * Command ids: identification only, 0x5A01..0x5A09, avoiding the range
 * occupied by SDK platform commands. In order: HELP / VERSION /
 * MEMINFO / CPUINFO / TASKALLOC / SETLOGPAUSE / TIME / REBOOT /
 * HIDUMPER.
 */
#define AT_SDK_CMD_ID_HELP 0x5A01
#define AT_SDK_CMD_ID_VERSION 0x5A02
#define AT_SDK_CMD_ID_MEMINFO 0x5A03
#define AT_SDK_CMD_ID_CPUINFO 0x5A04
#define AT_SDK_CMD_ID_TASKALLOC 0x5A05
#define AT_SDK_CMD_ID_SETLOGPAUSE 0x5A06
#define AT_SDK_CMD_ID_TIME 0x5A07
#define AT_SDK_CMD_ID_REBOOT 0x5A08
#define AT_SDK_CMD_ID_HIDUMPER 0x5A09

/*
 * Deferred reset: let "system will reboot" and the framework's OK go
 * out before the actual reset.
 * - AT_SDK_REBOOT_DELAY_MS: wait before reset in ms, 200, leaving
 *   margin for the serial answer;
 * - AT_SDK_REBOOT_TASK_NAME: reset task name, only to identify it in
 *   the task list;
 * - AT_SDK_REBOOT_TASK_STACK: reset task stack size in bytes, 2048.
 */
#define AT_SDK_REBOOT_DELAY_MS 200U
#define AT_SDK_REBOOT_TASK_NAME "at_reboot"
#define AT_SDK_REBOOT_TASK_STACK 2048U

/*
 * Max length of the single string argument in bytes; must hold
 * "-dc"/"-dm"/"-dt", the native-style HIDUMPER aliases ("--cpuusage"
 * is the longest at 10) plus the task id digits and "0"/"1".
 */
#define AT_SDK_OPTION_MAX_LEN 16U

/*
 * The SDK parser fills this struct: the first field is the parameter
 * bitmap (a framework convention, unread here), string arguments land
 * at the option pointer via the syntax offset.
 */
typedef struct {
    uint32_t paraMap;   /**< Parameter bitmap: one bit per present syntax argument, unused here */
    const char *option; /**< Parsed string argument; NULL when omitted, valid only during the callback */
} AtSdkStringArgs;

/*
 * Syntax table of the single optional string argument shared by
 * TASKALLOC / SETLOGPAUSE / HIDUMPER: at most AT_SDK_OPTION_MAX_LEN
 * (8) bytes, omittable, with MAX_LENGTH (length validation) and
 * FIX_CASE (kept verbatim, no uppercasing) declared, so lowercase
 * arguments like "-dc" or "on"/"off" reach the handler verbatim and
 * are compared with strcmp. The parse result is written into
 * AtSdkStringArgs.option at the syntax offset; last = 1 ends the
 * syntax.
 */
static const AtSdkSyntax g_optionSyntax[] = {
    {
        .type = AT_SDK_SYNTAX_TYPE_STRING,
        .last = 1,
        .attribute = AT_SDK_ATTR_OPTIONAL | AT_SDK_ATTR_MAX_LENGTH | AT_SDK_ATTR_FIX_CASE,
        .entry.string.maxLength = AT_SDK_OPTION_MAX_LEN,
        .offset = offsetof(AtSdkStringArgs, option),
    },
};

/**
 * @brief Sends one text line to the SDK AT channel as hdc_lite's
 *        output callback.
 * @param text Text to output, null-terminated; non-NULL guaranteed by
 *             the caller.
 * @return No return value.
 * @note Runs in the SDK's AT task context and calls uapi_at_report();
 *       serial sends may block the task, not callable in interrupts.
 */
static void SdkReport(const char *text)
{
    uapi_at_report(text);
}

/**
 * @brief Runs one hdc_lite command on the SDK AT channel, redirecting
 *        the command output there for the duration.
 * @param handler hdc_lite command handler; NULL fails immediately.
 * @param op Operator: '\0' no argument, '=' set, '?' query.
 * @param params Argument string (the part after "=..."/"?..."); NULL
 *               when absent.
 * @return AT_SDK_RET_OK when handler returns AT_OK; AT_SDK_RET_ERR on
 *         failure.
 * @note Side effect: sets the global output sink to SdkReport during
 *       the run and restores NULL right after, hence not reentrant;
 *       OK/ERROR is emitted by the SDK framework after the callback
 *       returns (at_proc_need_exit).
 */
static AtSdkRet SdkRun(int (*handler)(const AtCmdCtx *), char op, const char *params)
{
    AtCmdCtx ctx; /* Command context for the handler; op and params filled here */
    int ret;      /* Handler result: AT_OK or AT_ERROR */

    if (handler == NULL) {
        return AT_SDK_RET_ERR;
    }
    (void)memset(&ctx, 0, sizeof(ctx));
    ctx.op = op;
    ctx.params = params;
    AtUartSetSink(SdkReport);
    ret = handler(&ctx);
    AtUartSetSink(NULL);
    return (ret == AT_OK) ? AT_SDK_RET_OK : AT_SDK_RET_ERR;
}

/**
 * @brief Runs one no-argument command, a thin wrapper over SdkRun.
 * @param handler No-argument command handler, must not be NULL.
 * @return AT_SDK_RET_OK on success; AT_SDK_RET_ERR on failure.
 * @note Equivalent to SdkRun(handler, '\0', NULL); context and side
 *       effects as in SdkRun.
 */
static AtSdkRet SdkRunSimple(int (*handler)(const AtCmdCtx *))
{
    return SdkRun(handler, '\0', NULL);
}

/**
 * @brief Extracts the string argument from the framework-provided
 *        parameter struct.
 * @param arg The AtSdkStringArgs filled by the framework per syntax;
 *            NULL allowed.
 * @return The string argument pointer; NULL when arg is NULL (treated
 *         as no argument).
 * @note Pure read, no side effects; the pointer targets a framework
 *       internal buffer valid only during the callback, do not keep.
 */
static const char *SdkArgsOption(const void *arg)
{
    const AtSdkStringArgs *args = (const AtSdkStringArgs *)arg;
    return (args == NULL) ? NULL : args->option;
}

/**
 * @brief Handles AT^HELP / AT^HELP?: lists all command names.
 * @return AT_SDK_RET_OK on success (framework answers OK);
 *         AT_SDK_RET_ERR on failure (framework answers ERROR).
 * @note No arguments; responses go through uapi_at_report in the SDK
 *       AT task context.
 */
static AtSdkRet SdkHelp(void)
{
    return SdkRunSimple(AtCmdHelp);
}

/**
 * @brief Handles AT^VERSION / AT^VERSION?: outputs the device software version.
 * @return AT_SDK_RET_OK on success; AT_SDK_RET_ERR on failure.
 * @note No arguments; responses via uapi_at_report in the SDK AT task context.
 */
static AtSdkRet SdkVersion(void)
{
    return SdkRunSimple(AtCmdVersion);
}

/**
 * @brief Handles AT^MEMINFO / AT^MEMINFO?: total system memory and free space.
 * @return AT_SDK_RET_OK on success; AT_SDK_RET_ERR on failure.
 * @note No arguments; responses via uapi_at_report in the SDK AT task context.
 */
static AtSdkRet SdkMemInfo(void)
{
    return SdkRunSimple(AtCmdMemInfo);
}

/**
 * @brief Handles AT^CPUINFO / AT^CPUINFO?: per-task CPU usage.
 * @return AT_SDK_RET_OK on success; AT_SDK_RET_ERR on failure.
 * @note No arguments; responses via uapi_at_report in the SDK AT task context.
 */
static AtSdkRet SdkCpuInfo(void)
{
    return SdkRunSimple(AtCmdCpuInfo);
}

/**
 * @brief Handles AT^TIME / AT^TIME?: outputs date and time.
 * @return AT_SDK_RET_OK on success; AT_SDK_RET_ERR on failure.
 * @note No arguments; reads the system calendar, responses via
 *       uapi_at_report.
 */
static AtSdkRet SdkTime(void)
{
    return SdkRunSimple(AtCmdTime);
}

/**
 * @brief Handles AT^TASKALLOC (no argument): lists stack and memory
 *        usage of all tasks.
 * @return AT_SDK_RET_OK on success; AT_SDK_RET_ERR on failure.
 * @note No arguments; the handler treats it as "no task id given".
 */
static AtSdkRet SdkTaskAlloc(void)
{
    return SdkRunSimple(AtCmdTaskAlloc);
}

/**
 * @brief Handles AT^TASKALLOC=<id>: queries only the given task.
 * @param arg The AtSdkStringArgs filled by the SDK, option holding the
 *            task id digits; NULL allowed.
 * @return AT_SDK_RET_OK on success; AT_SDK_RET_ERR on failure.
 * @note A NULL option equals the no-argument form, listing all tasks.
 */
static AtSdkRet SdkSetTaskAlloc(const void *arg)
{
    return SdkRun(AtCmdTaskAlloc, '=', SdkArgsOption(arg));
}

/**
 * @brief Handles AT^SETLOGPAUSE (no argument): pauses hiview log printing.
 * @return AT_SDK_RET_OK on success; AT_SDK_RET_ERR on failure.
 * @note No arguments; the handler treats it as "pause" (equivalent to "=1").
 */
static AtSdkRet SdkLogPause(void)
{
    return SdkRunSimple(AtCmdSetLogPause);
}

/**
 * @brief Handles AT^SETLOGPAUSE?: queries the current pause state.
 * @return AT_SDK_RET_OK on success; AT_SDK_RET_ERR on failure.
 * @note Calls the handler with '?' — a read-only query of the pause
 *       flag, no level change.
 */
static AtSdkRet SdkQueryLogPause(void)
{
    return SdkRun(AtCmdSetLogPause, '?', NULL);
}

/**
 * @brief Handles AT^SETLOGPAUSE=1|0: pauses or resumes hiview log
 *        printing.
 * @param arg The AtSdkStringArgs filled by the SDK, option being
 *            "1"/"on" (pause) or "0"/"off" (resume); NULL allowed
 *            (then the handler treats it as an invalid argument).
 * @return AT_SDK_RET_OK on success; AT_SDK_RET_ERR on an invalid
 *         argument or a set failure.
 * @note Side effect: modifies the hilog output level (global state)
 *       for the whole device.
 */
static AtSdkRet SdkSetLogPause(const void *arg)
{
    return SdkRun(AtCmdSetLogPause, '=', SdkArgsOption(arg));
}

/**
 * @brief Handles AT+HIDUMPER / AT+HIDUMPER?: whole-machine CPU,
 *        memory and task overview.
 * @return AT_SDK_RET_OK on success; AT_SDK_RET_ERR on failure.
 * @note No arguments; responses via uapi_at_report in the SDK AT task
 *       context.
 */
static AtSdkRet SdkHidumper(void)
{
    return SdkRunSimple(AtCmdHidumper);
}

/**
 * @brief Handles AT+HIDUMPER=-dc|-dm|-dt: only the requested section.
 * @param arg The AtSdkStringArgs filled by the SDK, option being
 *            "-dc" (CPU), "-dm" (memory) or "-dt" (tasks); NULL
 *            allowed.
 * @return AT_SDK_RET_OK on success; AT_SDK_RET_ERR on an invalid
 *         argument or a failed query.
 * @note Arguments are compared with strcmp, case sensitive: "-dc"
 *       prints CPU, "-dm" memory, "-dt" tasks; a NULL option falls
 *       back to the default overview.
 */
static AtSdkRet SdkSetHidumper(const void *arg)
{
    return SdkRun(AtCmdHidumper, '=', SdkArgsOption(arg));
}

/**
 * @brief Entry of the AT^REBOOT reset task: waits then resets.
 * @param arg Task argument, unused (NULL passed).
 * @return No return value.
 * @note Created by SdkReboot; osDelays to let the serial answer
 *       finish, then calls AtDebugReboot() — normally never returns.
 */
static void SdkRebootTask(void *arg)
{
    (void)arg;
    (void)osDelay(AT_SDK_REBOOT_DELAY_MS);
    (void)AtDebugReboot();
}

/**
 * @brief Handles AT^REBOOT: answer first, then reset from a separate
 *        task after a delay.
 * @return AT_SDK_RET_OK once the reset task is created (the framework
 *         then answers OK); AT_SDK_RET_ERR when the task creation
 *         fails, in which case no reset happens.
 * @note Why answer OK before resetting: the SDK framework prints OK
 *       only after the handler returns, so resetting inline would
 *       truncate the answer. Hence only a notice is printed and an
 *       independent task (priority osPriorityLow3) is created to reset
 *       after AT_SDK_REBOOT_DELAY_MS. Side effect: task creation; the
 *       reset task stack comes from AT_SDK_REBOOT_TASK_STACK.
 */
static AtSdkRet SdkReboot(void)
{
    osThreadAttr_t attr; /* Reset task attributes: name, stack size, priority */

    AtUartSetSink(SdkReport);
    (void)AtRespPrintf("system will reboot");
    AtUartSetSink(NULL);

    (void)memset(&attr, 0, sizeof(attr));
    attr.name = AT_SDK_REBOOT_TASK_NAME;
    attr.stack_size = AT_SDK_REBOOT_TASK_STACK;
    /*
     * The SDK's osThreadNew accepts [osPriorityLow3, osPriorityHigh]
     * only; osPriorityLow is out of range.
      */
    attr.priority = osPriorityLow3;
    if (osThreadNew(SdkRebootTask, NULL, &attr) == NULL) {
        AT_LOG_ERROR("reboot task create failed");
        return AT_SDK_RET_ERR;
    }
    return AT_SDK_RET_OK;
}

/*
 * The command table registered into the SDK AT framework (9 entries),
 * each initialized field by field per AtSdkCmdEntry:
 *   name      command name without the "AT+"/"AT^" prefix (the parser
 *             strips it, both prefixes are equivalent)
 *   cmdId     command id, identification only
 *   attribute command-level attribute bitmap, 0 = mandatory, nothing special
 *   syntax    argument syntax table; NULL means no arguments
 *   cmd       no-argument callback: "AT^NAME"
 *   set       argument callback: "AT^NAME=...", arg being the
 *             AtSdkStringArgs parsed per syntax
 *   read      query callback: "AT^NAME?"; NULL means unsupported
 *   test      test callback: "AT^NAME=?"; NULL throughout, unsupported
 * Argument commands all parse their option via g_optionSyntax: at
 * most 8 bytes, omittable; when omitted the option is NULL and each
 * handler applies the default semantics (TASKALLOC lists all tasks).
 */
static const AtSdkCmdEntry g_hdcLiteTable[] = {
    /*
     * AT^HELP: list all commands; cmd and read point at the same
     * function, so the "?" form works too.
      */
    {
        "HELP",
        AT_SDK_CMD_ID_HELP,
        0,
        NULL,
        SdkHelp,
        NULL,
        SdkHelp,
        NULL,
    },
    /* AT^VERSION: device software version. */
    {
        "VERSION",
        AT_SDK_CMD_ID_VERSION,
        0,
        NULL,
        SdkVersion,
        NULL,
        SdkVersion,
        NULL,
    },
    /* AT^MEMINFO: total system memory and free space. */
    {
        "MEMINFO",
        AT_SDK_CMD_ID_MEMINFO,
        0,
        NULL,
        SdkMemInfo,
        NULL,
        SdkMemInfo,
        NULL,
    },
    /* AT^CPUINFO: per-task CPU usage. */
    {
        "CPUINFO",
        AT_SDK_CMD_ID_CPUINFO,
        0,
        NULL,
        SdkCpuInfo,
        NULL,
        SdkCpuInfo,
        NULL,
    },
    /* AT^TASKALLOC[=<id>] / AT^TASKALLOC?: all tasks or one task by id. */
    {
        "TASKALLOC",
        AT_SDK_CMD_ID_TASKALLOC,
        0,
        g_optionSyntax,
        SdkTaskAlloc,
        SdkSetTaskAlloc,
        SdkTaskAlloc,
        NULL,
    },
    /* AT^SETLOGPAUSE / =1|0 / ?: pause or resume hiview log printing. */
    {
        "SETLOGPAUSE",
        AT_SDK_CMD_ID_SETLOGPAUSE,
        0,
        g_optionSyntax,
        SdkLogPause,
        SdkSetLogPause,
        SdkQueryLogPause,
        NULL,
    },
    /* AT^TIME: date and time. */
    {
        "TIME",
        AT_SDK_CMD_ID_TIME,
        0,
        NULL,
        SdkTime,
        NULL,
        SdkTime,
        NULL,
    },
    /* AT^REBOOT: reboot; read is NULL, so "AT^REBOOT?" is unsupported. */
    {
        "REBOOT",
        AT_SDK_CMD_ID_REBOOT,
        0,
        NULL,
        SdkReboot,
        NULL,
        NULL,
        NULL,
    },
    /*
     * AT+HIDUMPER / =<-dc|-dm|-dt> / ?: whole-machine CPU, memory and
     * task info.
      */
    {
        "HIDUMPER",
        AT_SDK_CMD_ID_HIDUMPER,
        0,
        g_optionSyntax,
        SdkHidumper,
        SdkSetHidumper,
        SdkHidumper,
        NULL,
    },
};

/* ---------------------- Vendor command auto-bridging ---------------------- */

/*
 * The SDK callbacks carry no user context (cmd/set/read take no
 * caller identity or only the parse result), so multiple vendor
 * commands cannot share one bridge function; a macro therefore
 * generates three static wrappers per slot (no-argument / argument /
 * query), the slot number being the key linking wrappers and table
 * entries. Bridge path: SDK framework -> wrapper(slot) ->
 * SdkVendorRun -> SdkRun -> the vendor handler in the registry.
 */

/** Bridge slot cap: 3 vendor commands today, 5 spare for extension; one entry is about 40 bytes of RAM each. */
#define AT_SDK_VENDOR_SLOT_MAX 8
/** Bridge command id base, avoiding the builtin range 0x5A01..0x5A09. */
#define AT_SDK_VENDOR_CMD_ID_BASE 0x5A10
/** Max vendor argument length in bytes; wider than the builtin shared 8 to fit PING-style echo arguments. */
#define AT_SDK_VENDOR_OPT_MAX_LEN 32U

/**
 * Slot record: keeps only the in-house handler; names and the rest
 * are referenced from the merged table via the registry's own values.
 */
typedef struct {
    AtCmdHandler handler; /**< The in-house command handler for this slot. */
} AtSdkVendorSlot;

/* Slot table: wrappers index it by slot number to fetch the handler. */
static AtSdkVendorSlot g_vendorSlots[AT_SDK_VENDOR_SLOT_MAX];

/*
 * cmdId is a const member of AtSdkCmdEntry and can only be
 * initialized statically; the merged table needs runtime filling, so
 * a writable mirror type with identical field order and widths minus
 * the const is defined, cast back to the SDK's table pointer type at
 * registration time (both are ABI identical).
 */
typedef struct {
    const char *name;                  /**< Command name, same as AtSdkCmdEntry.name. */
    uint16_t cmdId;                    /**< Command id, same as AtSdkCmdEntry.cmdId (non-const). */
    uint16_t attribute;                /**< Command attribute bitmap, same as AtSdkCmdEntry.attribute. */
    const AtSdkSyntax *syntax;         /**< Argument syntax table, same as AtSdkCmdEntry.syntax. */
    AtSdkRet (*cmd)(void);             /**< No-argument callback, same as AtSdkCmdEntry.cmd. */
    AtSdkRet (*set)(const void *arg);  /**< Argument callback, same as AtSdkCmdEntry.set. */
    AtSdkRet (*read)(void);            /**< Query callback, same as AtSdkCmdEntry.read. */
    AtSdkRet (*test)(void);            /**< Test callback, same as AtSdkCmdEntry.test. */
} AtSdkCmdEntryWritable;

/*
 * Merged registration table (9 builtin + dynamic vendor appends):
 * filled at runtime, occupying RAM; the builtin part is copied from
 * g_hdcLiteTable, the vendor part generated in at_custom_cmd_register.
  */
static AtSdkCmdEntryWritable g_registerTable[sizeof(g_hdcLiteTable) / sizeof(g_hdcLiteTable[0]) +
                                             AT_SDK_VENDOR_SLOT_MAX];

/*
 * Vendor argument syntax: isomorphic to g_optionSyntax (optional,
 * case-preserving string) with only maxLength relaxed to 32 bytes;
 * does not affect g_optionSyntax used by the builtin commands.
  */
static const AtSdkSyntax g_vendorOptSyntax[] = {
    {
        .type = AT_SDK_SYNTAX_TYPE_STRING,
        .last = 1,
        .attribute = AT_SDK_ATTR_OPTIONAL | AT_SDK_ATTR_MAX_LENGTH | AT_SDK_ATTR_FIX_CASE,
        .entry.string.maxLength = AT_SDK_VENDOR_OPT_MAX_LEN,
        .offset = offsetof(AtSdkStringArgs, option),
    },
};

/**
 * @brief Run the vendor command of a slot, op semantics identical to
 *        the hand-written entries.
 * @param slot Slot number, valid range [0, AT_SDK_VENDOR_SLOT_MAX).
 * @param op Operator: '\0' no argument, '=' set, '?' query.
 * @param params Argument string after '='; NULL when absent.
 * @return AT_SDK_RET_OK / AT_SDK_RET_ERR, the bridged SdkRun result.
 * @note An unfilled slot (NULL handler) or an out-of-range number
 *       fails; should not happen after a normal registration.
 */
static AtSdkRet SdkVendorRun(uint32_t slot, char op, const char *params)
{
    if (slot >= AT_SDK_VENDOR_SLOT_MAX || g_vendorSlots[slot].handler == NULL) {
        return AT_SDK_RET_ERR;
    }
    return SdkRun(g_vendorSlots[slot].handler, op, params);
}

/*
 * Three wrappers per slot, binding the context-less SDK callbacks to
 * fixed slot numbers.
  */
#define AT_SDK_VENDOR_WRAPPER(n)                             \
    static AtSdkRet SdkVendorCmd##n(void)                    \
    {                                                        \
        return SdkVendorRun(n, '\0', NULL);                  \
    }                                                        \
    static AtSdkRet SdkVendorSet##n(const void *arg)         \
    {                                                        \
        return SdkVendorRun(n, '=', SdkArgsOption(arg));      \
    }                                                        \
    static AtSdkRet SdkVendorRead##n(void)                   \
    {                                                        \
        return SdkVendorRun(n, '?', NULL);                   \
    }
AT_SDK_VENDOR_WRAPPER(0)
AT_SDK_VENDOR_WRAPPER(1)
AT_SDK_VENDOR_WRAPPER(2)
AT_SDK_VENDOR_WRAPPER(3)
AT_SDK_VENDOR_WRAPPER(4)
AT_SDK_VENDOR_WRAPPER(5)
AT_SDK_VENDOR_WRAPPER(6)
AT_SDK_VENDOR_WRAPPER(7)

/*
 * Wrapper pointer tables: indexed by slot while building the merged
 * table; element count matches the slot cap.
  */
static AtSdkRet (*const g_vendorCmdFns[])(void) = {
    SdkVendorCmd0, SdkVendorCmd1, SdkVendorCmd2, SdkVendorCmd3,
    SdkVendorCmd4, SdkVendorCmd5, SdkVendorCmd6, SdkVendorCmd7,
};
static AtSdkRet (*const g_vendorSetFns[])(const void *) = {
    SdkVendorSet0, SdkVendorSet1, SdkVendorSet2, SdkVendorSet3,
    SdkVendorSet4, SdkVendorSet5, SdkVendorSet6, SdkVendorSet7,
};
static AtSdkRet (*const g_vendorReadFns[])(void) = {
    SdkVendorRead0, SdkVendorRead1, SdkVendorRead2, SdkVendorRead3,
    SdkVendorRead4, SdkVendorRead5, SdkVendorRead6, SdkVendorRead7,
};

/**
 * @brief Weak hook in the SDK main.c: registers the hdc_lite table
 *        into the board-level AT framework.
 * @param No parameters.
 * @return No return value.
 * @note Called by the SDK during AT initialization (task context, not
 *       an interrupt); failures only log and do not block boot.
 *       structMaxSize passes sizeof(AtSdkStringArgs) so the framework
 *       can copy parse results.
 *
 * Flow: ensure the in-house registry is initialized first (the order
 * between AtTaskEntry and this hook is not guaranteed; both sides
 * check and register inside the same scheduling-blocking critical
 * section because AtCmdRegister() fills a slot and bumps the count in
 * two steps — first arrival registers, the other skips), then merge
 * the 9 builtin commands with the registry entries not covered by the
 * manual table (i.e. vendor commands) and register the merged table
 * once.
 */
void at_custom_cmd_register(void)
{
    /*
     * Number of builtin commands: the static length of g_hdcLiteTable
     * (currently 9).
      */
    size_t builtinCount = sizeof(g_hdcLiteTable) / sizeof(g_hdcLiteTable[0]);
    /* Vendor commands appended so far. */
    uint32_t vendorCount = 0;
    /* Total entries in the registry (builtin + vendor). */
    size_t total = 0;
    int32_t ret;

    AtPortEnterCritical();
    if (AtCmdCount() == 0) {
        (void)AtCmdRegisterBuiltins();
        (void)AtVendorCmdRegister();
    }
    AtPortExitCritical();

    /* Step one: copy the builtin commands verbatim into the merged table. */
    (void)memcpy(g_registerTable, g_hdcLiteTable, sizeof(g_hdcLiteTable));

    /*
     * Step two: append vendor commands (skipping names already in the
     * manual table to avoid double registration).
      */
    total = AtCmdCount();
    for (size_t i = 0; i < total && vendorCount < AT_SDK_VENDOR_SLOT_MAX; i++) {
        /* Registry entry to add. */
        const AtCmdEntry *entry = AtCmdGetEntry(i);
        /* Builtin marker: skip names present in the manual table. */
        int isBuiltin = 0;

        if (entry == NULL) {
            continue;
        }
        for (size_t j = 0; j < builtinCount; j++) {
            if (strcmp(g_hdcLiteTable[j].name, entry->name) == 0) {
                isBuiltin = 1;
                break;
            }
        }
        if (isBuiltin) {
            continue;
        }
        g_vendorSlots[vendorCount].handler = entry->handler;

        /*
         * Merged entry: name reuses the registry string, cmdId is
         * assigned per slot, all three forms registered.
          */
        AtSdkCmdEntryWritable *v = &g_registerTable[builtinCount + vendorCount];
        (void)memset(v, 0, sizeof(*v));
        v->name = entry->name;
        v->cmdId = (uint16_t)(AT_SDK_VENDOR_CMD_ID_BASE + vendorCount);
        v->syntax = g_vendorOptSyntax;
        v->cmd = g_vendorCmdFns[vendorCount];
        v->set = g_vendorSetFns[vendorCount];
        v->read = g_vendorReadFns[vendorCount];
        vendorCount++;
    }

    ret = uapi_at_cmd_table_register((const AtSdkCmdEntry *)g_registerTable,
        (uint32_t)(builtinCount + vendorCount), (uint32_t)sizeof(AtSdkStringArgs));
    if (ret != AT_SDK_RET_OK) {
        AT_LOG_ERROR("register hdc_lite AT commands failed, ret=%d", (int)ret);
        return;
    }
    AT_LOG_INFO("hdc_lite AT commands registered: %u builtin + %u vendor",
        (unsigned)builtinCount, vendorCount);
}
