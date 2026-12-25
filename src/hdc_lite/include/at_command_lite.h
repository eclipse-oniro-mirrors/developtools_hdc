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
 * @file at_command_lite.h
 * @brief Public interface of the hdc_lite AT command module.
 *
 * This header is the vendor extension entry: implement one or more
 * AtCmdHandler functions and register them in AtVendorCmdRegister()
 * (vendor/at_vendor_cmd.c) via AtCmdRegister()/AtCmdRegisterTable().
 * Handlers output through AtRespPrintf()/AtRespText() and return AT_OK
 * or AT_ERROR; the dispatcher appends the trailing "OK"/"ERROR" marker.
 *
 * The lower half declares the port adaptation contract: boards provide
 * the UART port, AT task creation and debug data (device side:
 * vendor/hi3863; POSIX host side: src/at_port_posix.c).
 */

/* Header guard against repeated inclusion in one translation unit. */
#ifndef AT_COMMAND_LITE_H
#define AT_COMMAND_LITE_H

#include <stddef.h>
#include <stdint.h>

#include "at_cfg.h"

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

/** Operation success, value 0. */
#define AT_OK 0
/** Operation failure, value -1. */
#define AT_ERROR (-1)
/** Blank line: no response is sent, value -2. */
#define AT_ERR_EMPTY (-2)
/** Malformed command line, value -3. */
#define AT_ERR_SYNTAX (-3)
/** Line exceeds AT_CFG_LINE_MAX (256 bytes) and is dropped, value -4. */
#define AT_ERR_OVERFLOW (-4)
/** Command name not registered, value -5. */
#define AT_ERR_NOT_FOUND (-5)
/** Command table full (AT_CFG_CMD_MAX = 32), value -6. */
#define AT_ERR_FULL (-6)

/** Module version string, reported by AT^VERSION (also writable AT VERSION). */
#define AT_LITE_VERSION "1.1.0"

/**
 * @brief Context passed to command handlers.
 */
typedef struct {
    const char *name;   /**< Matched command name, without the "AT "/"AT^" prefix. */
    char op;            /**< Operator: '?' query, '=' set, '\0' plain execute. */
    const char *params; /**< Raw text after '='; NULL when absent. */
} AtCmdCtx;

/**
 * @brief Command handler signature.
 *
 * Handlers emit payload lines via AtRespPrintf()/AtRespText() and
 * return AT_OK or AT_ERROR; the dispatcher appends "\r\nOK" or
 * "\r\nERROR".
 */
typedef int (*AtCmdHandler)(const AtCmdCtx *ctx);

/**
 * @brief One registered AT command entry.
 */
typedef struct {
    const char *name;     /**< Command name, e.g. "VERSION" for AT^VERSION. */
    AtCmdHandler handler; /**< Execute function. */
    const char *help;     /**< One-line description shown by AT^HELP. */
} AtCmdEntry;

/**
 * @brief Register a single command into the global table.
 *
 * @param name Command name, e.g. "VERSION" for AT^VERSION; length must
 *             be within 1..AT_CFG_CMD_NAME_MAX-1.
 * @param handler Execute function, must not be NULL.
 * @param help One-line description shown by AT^HELP; NULL is treated
 *             as an empty string.
 * @return AT_OK on success; AT_ERR_FULL when the table is full;
 *         AT_ERROR on an invalid name/handler or a duplicate name.
 * @note The global table is a static array (capacity AT_CFG_CMD_MAX =
 *       32), not thread safe; register before receiving commands.
 */
int AtCmdRegister(const char *name, AtCmdHandler handler, const char *help);

/**
 * @brief Register commands in batch, stopping at the first failure.
 *
 * @param entries Entry array, must not be NULL (NULL returns AT_ERROR).
 * @param count Number of entries; 0 registers nothing and returns AT_OK.
 * @return AT_OK when all succeed; otherwise the failing entry's error
 *         code.
 * @note Successfully registered prefix entries are not rolled back.
 */
int AtCmdRegisterTable(const AtCmdEntry *entries, size_t count);

/** @brief Number of registered commands (builtin + vendor), 0..AT_CFG_CMD_MAX. */
size_t AtCmdCount(void);

/**
 * @brief Fetch one registered entry by index, for enumerations like AT^HELP.
 * @param index Entry index, valid range [0, AtCmdCount()).
 * @return Entry pointer; NULL when index is out of range.
 * @note Points into the internal static table; call after registration
 *       completes.
 */
const AtCmdEntry *AtCmdGetEntry(size_t index);

/**
 * @brief Parse and execute one command line.
 *
 * Recognized forms (case-insensitive): "AT", "AT NAME", "AT NAME?",
 * "AT NAME=PARAMS", plus the equivalent "AT+NAME[...]" spelling. The
 * response (including the trailing "OK"/"ERROR") goes out via the AT UART.
 *
 * @param line Received text line; modified in place (terminators
 *             inserted, shell-alias rewrites truncated at size).
 * @param size Capacity of the line buffer in bytes; the parser never
 *             writes beyond it. AT_CFG_LINE_MAX (the receive buffer
 *             size) is the recommended value.
 * @return AT_OK, AT_ERR_EMPTY (blank line), AT_ERR_SYNTAX,
 *         AT_ERR_NOT_FOUND or the handler's return value.
 * @note Called in the AT task context; blank lines produce no output,
 *       syntax errors and unknown commands answer "ERROR".
 */
int AtCmdExecute(char *line, size_t size);

/**
 * @brief Start the AT channel: bind the module RX callback on the port,
 *        purge stale bytes, let the main loop serve commands.
 * @return AT_OK on success; AT_ERROR when the port layer rejects the
 *         callback binding.
 * @note Coexistence builds only (SDK bridge compiled in); called by the
 *       bridge's switch task on AT^HDC_LITE=1. The port must already be
 *       initialized (the SDK AT engine did that at boot).
 */
int AtChannelStart(void);
/**
 * @brief Stop the AT channel: leave the port to the caller (the bridge
 *        re-binds the SDK RX stand-in first), purge stale bytes and
 *        return the main loop to standby.
 * @return Always AT_OK.
 * @note Coexistence builds only; called by the bridge's switch task on
 *       AT^HDC_LITE=0.
 */
int AtChannelStop(void);
/**
 * @brief Tell whether the AT channel is serving commands.
 * @return 1 running, 0 standby.
 * @note Non-bridge builds (takeover/host) always report 1.
 */
int AtChannelIsRunning(void);

/**
 * @brief Send one formatted response line, CRLF appended; lines longer
 *        than AT_CFG_TEXT_MAX (192 bytes) are truncated.
 * @param fmt printf-style format string, must not be NULL.
 * @param ... Variadic arguments for the format.
 * @return AT_OK when written; AT_ERROR on a vsnprintf or port write
 *         failure.
 * @note Uses a 192-byte on-stack buffer; runs in the AT task context.
 */
int AtRespPrintf(const char *fmt, ...);

/**
 * @brief Send a piece of response text verbatim, no CRLF appended.
 * @param text Null-terminated text, must not be NULL.
 * @return AT_OK when written; AT_ERROR on a port write failure.
 * @note Forwards to AtUartSend(); redirected to the sink when one is
 *       set via AtUartSetSink().
 */
int AtRespText(const char *text);

/**
 * @brief Snapshot of the system heap pool.
 */
typedef struct {
    uint32_t totalSize;   /**< Pool size in bytes. */
    uint32_t usedSize;    /**< Used bytes. */
    uint32_t freeSize;    /**< Free bytes. */
    uint32_t maxFreeNode; /**< Largest free node in bytes. */
    uint32_t usedNodeNum; /**< Number of used nodes. */
    uint32_t freeNodeNum; /**< Number of free nodes. */
    uint32_t waterLine;   /**< Usage waterline in bytes; 0 when unsupported. */
} AtMemInfo;

/** Task name buffer length in bytes (with '\0'), at most 15 characters. */
#define AT_TASK_NAME_MAX 16

/**
 * @brief Brief information of one task.
 */
typedef struct {
    uint32_t taskId;              /**< Task id, filled from kernel task info. */
    char name[AT_TASK_NAME_MAX];  /**< Task name, null-terminated. */
    uint16_t priority;            /**< Priority, the kernel value as is. */
    uint16_t status;              /**< Kernel task status bits, passed through. */
    uint32_t stackSize;           /**< Total stack in bytes. */
    uint32_t stackUsed;           /**< Current stack usage in bytes. */
    uint32_t stackPeak;           /**< Peak stack usage in bytes. */
    uint32_t stackPtr;            /**< Current SP of the task; 0 when the kernel
                                       does not expose it (needs KERNEL_TSK_LIMIT). */
    uint32_t topOfStack;          /**< Stack top address; 0 when not exposed. */
    uint32_t eventMask;           /**< Event mask of the task; 0 when not exposed. */
    uint32_t semPtr;              /**< Semaphore the task waits on; 0 when none. */
    uint8_t overflow;             /**< Stack overflow detected: 1 yes, 0 no. */
} AtTaskBrief;

/**
 * @brief CPU usage of one task.
 */
typedef struct {
    uint32_t taskId;              /**< Task id, filled from kernel task info. */
    char name[AT_TASK_NAME_MAX];  /**< Task name, null-terminated. */
    uint32_t percentX100;         /**< Usage in hundredths of a percent, 0..10000. */
} AtTaskCpuUsage;

/**
 * @brief CPU usage of one task over three history windows, aligned with
 *        the hidumper_lite native-style output (permille from the kernel).
 */
typedef struct {
    uint32_t taskId;              /**< Task id, filled from kernel task info. */
    char name[AT_TASK_NAME_MAX];  /**< Task name, null-terminated. */
    uint32_t usageAll;            /**< Since boot, permille 0..1000. */
    uint32_t usage10s;            /**< Last 10 seconds, permille 0..1000. */
    uint32_t usage1s;             /**< Last 1 second, permille 0..1000. */
} AtTaskCpuUsageX3;

/**
 * @brief Device clock date and time, reported by AT^TIME.
 */
typedef struct {
    uint16_t year;  /**< Full year, e.g. 2026. */
    uint8_t month;  /**< Month, 1..12. */
    uint8_t day;    /**< Day, 1..31. */
    uint8_t hour;   /**< Hour, 0..23. */
    uint8_t minute; /**< Minute, 0..59. */
    uint8_t second; /**< Second, 0..59. */
} AtDateTime;

/**
 * Port adaptation layer: debug data interfaces (device side on LOS_*
 * kernel interfaces, host side as stubs).
 */
/**
 * @brief Snapshot the system heap pool.
 * @param info Output structure, must not be NULL; field units as above.
 * @return AT_OK or AT_ERROR (NULL info or a kernel read failure).
 * @note Device side based on LOS_MemInfoGet / LOS_MemPoolSizeGet; host
 *       side is a stub.
 */
int AtDebugGetMemInfo(AtMemInfo *info);
/**
 * @brief Walk kernel tasks filling brief info.
 * @param tasks Output array, must not be NULL.
 * @param max Capacity of tasks, usually AT_CFG_TASK_LIST_MAX.
 * @param count Output of the actual count (0..max), must not be NULL.
 * @return AT_OK or AT_ERROR (any NULL pointer).
 * @note The device side probes task ids, skipping absent ones.
 */
int AtDebugGetTaskList(AtTaskBrief *tasks, size_t max, size_t *count);
/**
 * @brief Whole-machine CPU usage.
 * @param percentX100 Output usage in hundredths of a percent (0..10000);
 *                    must not be NULL.
 * @return AT_OK or AT_ERROR (NULL pointer or kernel read failure).
 * @note The kernel reports permille, converted here.
 */
int AtDebugGetSystemCpuUsage(uint32_t *percentX100);
/**
 * @brief Per-task CPU usage.
 * @param usages Output array, must not be NULL.
 * @param max Capacity of usages, internally also capped by
 *            AT_CFG_TASK_LIST_MAX.
 * @param count Output of the actual count, must not be NULL.
 * @return AT_OK or AT_ERROR (NULL pointer or kernel read failure).
 * @note Each percentX100 is in hundredths of a percent (0..10000).
 */
int AtDebugGetTaskCpuUsage(AtTaskCpuUsage *usages, size_t max, size_t *count);
/**
 * @brief Whole-machine CPU usage over three history windows, aligned with
 *        the hidumper_lite native-style output.
 * @param usageAll Output usage since boot, permille 0..1000; must not be NULL.
 * @param usage10s Output usage over the last 10 seconds, permille; must not be NULL.
 * @param usage1s Output usage over the last 1 second, permille; must not be NULL.
 * @return AT_OK or AT_ERROR (NULL pointer or kernel read failure).
 * @note Device side based on LOS_HistorySysCpuUsage with modes
 *       CPUP_ALL_TIME / CPUP_LAST_MULIT_RECORD / CPUP_LAST_ONE_RECORD.
 */
int AtDebugGetSystemCpuHistory(uint32_t *usageAll, uint32_t *usage10s, uint32_t *usage1s);
/**
 * @brief Per-task CPU usage over the same three history windows.
 * @param usages Output array, must not be NULL.
 * @param max Capacity of usages, internally also capped by
 *            AT_CFG_TASK_LIST_MAX.
 * @param count Output of the actual count, must not be NULL.
 * @return AT_OK or AT_ERROR (NULL pointer or kernel read failure).
 * @note Each window is permille 0..1000; entries are ordered by task id,
 *       skipping ids the kernel does not report, so the array can be
 *       merged with AtDebugGetTaskList() output by task id.
 */
int AtDebugGetTaskCpuUsageX3(AtTaskCpuUsageX3 *usages, size_t max, size_t *count);
/**
 * @brief Platform/SDK version string.
 * @param buf Output buffer, must not be NULL.
 * @param size Buffer size in bytes, must not be 0.
 * @return AT_OK or AT_ERROR; overlong content is truncated per
 *         snprintf rules with a guaranteed '\0'.
 * @note Device side output looks like "Hi3863(ws63v100) LiteOS <ver>".
 */
int AtDebugGetPlatformInfo(char *buf, size_t size);
/**
 * @brief Uptime since boot.
 * @param ms Output in milliseconds, must not be NULL.
 * @return AT_OK or AT_ERROR (NULL pointer or a zero tick frequency).
 * @note Derived from LOS_TickCountGet() and g_tickPerSecond.
 */
int AtDebugGetUptimeMs(uint64_t *ms);
/**
 * @brief Local calendar time of the device.
 * @param dt Output structure, must not be NULL; field ranges as above.
 * @return AT_OK or AT_ERROR (NULL pointer or a time source failure).
 * @note Device side uses gettimeofday64() / localtime64_r().
 */
int AtDebugGetDateTime(AtDateTime *dt);
/**
 * @brief Reboot the device immediately.
 * @return AT_OK means the request was initiated (normally never returns).
 * @note Device side calls the SDK's reboot_system(
 *       REBOOT_CAUSE_APPLICATION_SYSRESETREQ).
 */
int AtDebugReboot(void);
/**
 * @brief Pause or resume hilog output.
 * @param paused Non-zero pauses, 0 resumes.
 * @return AT_OK or AT_ERROR (hilog level set failure).
 * @note Pausing saves the previous level and raises it to FATAL;
 *       resuming restores it; setting the same state again is
 *       idempotent.
 */
int AtDebugSetLogPaused(int paused);
/**
 * @brief Tell whether logging is paused.
 * @return 1 paused, 0 not paused.
 * @note Read-only, no side effects.
 */
int AtDebugGetLogPaused(void);

/**
 * @brief AT task body signature.
 * @param arg Task argument passed by AtTaskSpawn(), currently NULL.
 * @return No return value.
 */
typedef void (*AtTaskBody)(void *arg);
/**
 * @brief Port adaptation layer: create the AT channel task.
 *
 * On liteos_m devices this creates a kernel task (osThreadNew); on the
 * POSIX host it runs body on the calling thread and returns after it
 * finishes.
 *
 * @param body Task main function, must not be NULL.
 * @return AT_OK on creation; AT_ERROR when AtTaskSpawn() fails.
 * @note Task name / stack size / priority come from at_cfg.h
 *       (AT_CFG_TASK_NAME / AT_CFG_TASK_STACK_SIZE /
 *       AT_CFG_TASK_PRIORITY).
 */
int AtTaskSpawn(AtTaskBody body);
/**
 * @brief Enter a short critical section that blocks task scheduling.
 * @return No return value.
 * @note Used to serialize the command-table registration between this
 *       task's startup and any other context calling the public
 *       registration APIs (AtCmdRegister/AtCmdRegisterTable), which
 *       run in different tasks with no guaranteed order (AtCmdRegister()
 *       writes a slot and bumps the count in two steps, an interleave
 *       would leave a NULL-name entry). Device side: LOS_TaskLock;
 *       host side: empty (single threaded). Must not be nested and
 *       the section must contain no blocking call.
 */
void AtPortEnterCritical(void);
/**
 * @brief Leave the critical section entered by AtPortEnterCritical().
 * @return No return value.
 */
void AtPortExitCritical(void);
/**
 * @brief Identity of the calling task, used to bind the response
 *        redirection sink to the task that installed it.
 * @return A non-zero task id on the device; always 0 on the host.
 * @note Device side: osThreadGetId; host side: constant 0 (single
 *       threaded build). The value only needs to be unique among the
 *       concurrently running AT-related tasks.
 */
uintptr_t AtPortTaskId(void);

/**
 * @brief Register builtin commands (HELP..HIDUMPER, RAMSTAT).
 * @return AT_OK when all succeed; otherwise the failing error code.
 * @note Internally registers the static table in at_cmd.c.
 */
int AtCmdRegisterBuiltins(void);

/**
 * @brief Vendor extension hook.
 *
 * Vendors implement their own command registration here
 * (AtCmdRegister()/AtCmdRegisterTable()); AtTaskInit() calls it after
 * the builtin commands. Reference: vendor/at_vendor_cmd.c, compiled in
 * only when the GN argument hdc_lite_feature_vendor is enabled.
 *
 * @return AT_OK on success; other values fail AtTaskInit().
 * @note When no vendor implementation is compiled in, the weak default
 *       in at_cmd.c answers AT_OK (registration becomes a no-op).
 */
int AtVendorCmdRegister(void);

/**
 * @brief One-shot initialization: register builtin and vendor commands,
 *        then initialize the AT UART.
 * @return AT_OK when everything succeeds; AT_ERROR on any failure.
 * @note Called inside the AT task so failure logs are visible after
 *       the scheduler starts.
 */
int AtTaskInit(void);

/**
 * @brief Create the receive/dispatch task.
 * @return AT_OK on creation; AT_ERROR when AtTaskSpawn() fails.
 * @note AtTaskInit() runs inside the task body so init failures can
 *       still log after the scheduler starts.
 */
int AtTaskStartup(void);

/*
 * Builtin command implementations: called by this module's dispatcher.
 * These functions emit payload lines only (format aligned with L1
 * hidumper_lite); OK/ERROR is the caller's job.
 */
/**
 * @brief Implements AT^HELP: lists all registered commands with a one-line description.
 * @param ctx Command context passed by the dispatcher, non-NULL; unused here.
 * @return Always AT_OK.
 * @note Payload lines only.
 */
int AtCmdHelp(const AtCmdCtx *ctx);
/**
 * @brief Implements AT^VERSION: SDK version, hdc_lite version and build time.
 * @param ctx Command context; unused here.
 * @return Always AT_OK.
 * @note Payload lines only.
 */
int AtCmdVersion(const AtCmdCtx *ctx);
/**
 * @brief Implements AT^MEMINFO: memory statistics in Byte / KB / MB.
 * @param ctx Command context; unused here.
 * @return AT_OK or AT_ERROR (memory read failure).
 * @note MB precise to one hundredth; payload lines only.
 */
int AtCmdMemInfo(const AtCmdCtx *ctx);
/**
 * @brief Implements AT^CPUINFO: whole-machine and per-task CPU usage.
 * @param ctx Command context; unused here.
 * @return AT_OK or AT_ERROR (CPU read failure).
 * @note Payload lines only.
 */
int AtCmdCpuInfo(const AtCmdCtx *ctx);
/**
 * @brief Implements AT^TASKALLOC: the task list, or one task by "=<id>".
 * @param ctx Command context; reads op and params, non-NULL.
 * @return AT_OK or AT_ERROR (bad arguments, read failure, unknown id).
 * @note Payload lines only.
 */
int AtCmdTaskAlloc(const AtCmdCtx *ctx);
/**
 * @brief Implements AT^SETLOGPAUSE: pause/resume hilog and echo the state.
 * @param ctx Command context; reads op and params, non-NULL.
 * @return AT_OK or AT_ERROR (bad arguments or a set failure).
 * @note Payload lines only.
 */
int AtCmdSetLogPause(const AtCmdCtx *ctx);
/**
 * @brief Implements AT^TIME: device date/time, falling back to uptime.
 * @param ctx Command context; unused here.
 * @return AT_OK or AT_ERROR (time read failure).
 * @note Payload lines only.
 */
int AtCmdTime(const AtCmdCtx *ctx);
/**
 * @brief Implements AT^REBOOT: sets the reboot-pending flag executed by
 *        the AT main loop after the response is out.
 * @param ctx Command context; unused here.
 * @return Always AT_OK.
 * @note Payload lines only, and writes the global g_rebootPending.
 */
int AtCmdReboot(const AtCmdCtx *ctx);
/**
 * @brief Implements AT^HIDUMPER: full dump, or one section via -dc/-dm/-dt.
 * @param ctx Command context; reads op and params, non-NULL.
 * @return AT_OK or AT_ERROR (section read failure or a bad argument).
 * @note Emits payload lines and section titles.
 */
int AtCmdHidumper(const AtCmdCtx *ctx);
/**
 * @brief Implements AT^RAMSTAT: toggle the per-command RAM delta line.
 * @param ctx Command context; op '=' takes "1"/"on" or "0"/"off",
 *            '?' or plain op echoes the current state.
 * @return AT_OK on a successful set or query; AT_ERROR on an invalid
 *         argument.
 * @note When enabled, AtCmdExecute samples the system pool used size
 *       before and after every command handler and emits one
 *       "+RAMSTAT: used A -> B (delta D)" payload line before the
 *       trailing OK, so the operator can watch per-command RAM
 *       behavior. Default off (keeps responses minimal).
 */
int AtCmdRamStat(const AtCmdCtx *ctx);
/**
 * @brief Implements AT^HDC_LITE, the runtime engine switch of the
 *        coexistence build.
 * @param ctx Command context; op '=' takes "1" (hand the port to this
 *            module's channel) or "0" (give it back to the SDK AT
 *            engine), '?' or a plain run queries the state.
 * @return AT_OK for queries and accepted switch requests; AT_ERROR on
 *         an invalid argument or when the coexistence bridge is absent.
 * @note The switch is asynchronous: the bridge's switch task performs
 *       the RX-callback handover shortly after this handler returns OK.
 *       Requires the SDK AT engine to be compiled in (always the case)
 *       must be compiled in); on takeover builds the bridge is absent
 *       and the channel runs from boot.
 */
int AtCmdHdcLite(const AtCmdCtx *ctx);
/**
 * @brief Tell whether the per-command RAM delta line is enabled.
 * @return 1 enabled (AtCmdExecute samples and emits +RAMSTAT lines),
 *         0 disabled.
 * @note Read by AtCmdExecute before each handler; the single writer is
 *       the AT task itself (the RAMSTAT command), no lock needed.
 */
int AtRamStatEnabled(void);

/*
 * Dump output functions: payload lines only (format aligned with L1
 * hidumper_lite), no OK/ERROR appended — the caller decides the
 * ending. Shared by the built-in single commands and HIDUMPER-style
 * summaries.
 */
/**
 * @brief Whole-machine CPU usage (one line).
 * @return AT_OK or AT_ERROR on a read failure.
 * @note Payload lines only.
 */
int AtDumpCpuSummary(void);
/**
 * @brief Memory summary in bytes (Unit: Byte + total/used/free/peek_size).
 * @return AT_OK or AT_ERROR on a read failure.
 * @note Payload lines only.
 */
int AtDumpMemSummary(void);
/**
 * @brief The task table (currently identical to AtDumpTaskDetail).
 * @return AT_OK or AT_ERROR on a read failure.
 * @note Payload lines only.
 */
int AtDumpTaskSummary(void);
/**
 * @brief CPU detail: whole-machine usage + per-task usage.
 * @return AT_OK or AT_ERROR when any section fails.
 * @note Payload lines only.
 */
int AtDumpCpuDetail(void);
/**
 * @brief Memory detail: byte summary + os_resource node info.
 * @return AT_OK or AT_ERROR on a read failure.
 * @note Payload lines only.
 */
int AtDumpMemDetail(void);
/**
 * @brief The task table (currently identical to AtDumpTaskSummary).
 * @return AT_OK or AT_ERROR on a read failure.
 * @note Payload lines only.
 */
int AtDumpTaskDetail(void);

/**
 * @brief Startup entry (SYS_RUN on liteos_m).
 * @return No return value.
 * @note Calls AtTaskStartup(); startup failures only log.
 */
void AtTaskEntry(void);

#ifdef __cplusplus
}
#endif // __cplusplus

#endif // AT_COMMAND_LITE_H
