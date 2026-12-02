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
 * @file at_cmd.c
 * @brief Builtin AT commands (CPU / memory / task / others) and the AT
 *        task entry: AtTaskInit() registers commands and initializes
 *        the UART, AtTaskEntry() is the SYS_RUN startup hook, and
 *        AtTaskMain() is the "read line — dispatch" main loop.
 *
 * Builtin command set:
 *   AT^HELP          list all registered commands
 *   AT^VERSION       device software version
 *   AT^MEMINFO       system RAM snapshot in B / KB / MB
 *   AT^CPUINFO       CPU usage of every task (and the whole machine)
 *   AT^TASKALLOC     task list; "=<id>" outputs only that task
 *   AT^SETLOGPAUSE   pause hilog printing; "=0" resumes, "?" queries
 *   AT^TIME          date and time (YYYY-MM-DD HH:MM:SS)
 *   AT^REBOOT        reboot the device
 *   AT+HIDUMPER[?|=-dc|-dm|-dt]  whole-machine dump (cpu/mem/task)
 *
 * The SDK AT parser accepts both "AT^NAME" and "AT+NAME" spellings.
 *
 * All debug data comes from the port adaptation layer (the AtDebug*
 * interfaces in at_command_lite.h); this file is kernel independent.
 */

#include "at_command_lite.h"
#include "at_parse.h"
#include "at_log.h"
#include "at_uart.h"

#include <stdlib.h>
#include <string.h>

#if defined(AT_CFG_TARGET_LITEOS_M)
#include "ohos_init.h"
#endif

/* Constants for data access and output, avoiding magic numbers. */
/* Max task id allowed by AT^TASKALLOC=<id>, 0xFFFF (65535). */
#define AT_TASK_ID_MAX       0xFFFFU
/* Platform info string buffer cap in bytes for AtDebugGetPlatformInfo(). */
#define AT_PLATFORM_NAME_MAX 96U
/* Time conversion: milliseconds per second. */
#define AT_MS_PER_SECOND     1000U
/* Time conversion: milliseconds per minute. */
#define AT_MS_PER_MINUTE     60000U
/* Time conversion: milliseconds per hour. */
#define AT_MS_PER_HOUR       3600000U
/* Time conversion: milliseconds per day, for splitting uptime into days. */
#define AT_MS_PER_DAY        86400000U
/* Wait time after "OK" before reboot, so the UART can drain the reply. */
#define AT_REBOOT_DRAIN_MS   100U

/* Unified notice when a data interface is unavailable. */
/* Text echoed when AtDebugGetMemInfo fails. */
#define AT_MSG_MEM_UNSUPPORTED  "mem info not supported"
/* Text echoed when AtDebugGetSystemCpuUsage / AtDebugGetTaskCpuUsage fail. */
#define AT_MSG_CPU_UNSUPPORTED  "cpu info not supported"
/* Text echoed when AtDebugGetTaskList fails. */
#define AT_MSG_TASK_UNSUPPORTED "task info not supported"

/*
 * Reboot pending flag: AtCmdReboot() sets 1 to request a reboot and
 * AtTaskMain() calls AtDebugReboot() about 100 ms after "OK" is out,
 * then clears it. Only these two functions touch it, initial 0.
  */
static int g_rebootPending = 0;

/*
 * HIDUMPER command name: shared by the command table entry and the
 * AT^HELP subcommand expansion, avoiding duplicated literals.
  */
#define AT_CMD_NAME_HIDUMPER "HIDUMPER"

/*
 * Builtin command table: all nine implementations are exported from
 * at_command_lite.h and reused directly by the board-level AT
 * framework adapter (vendor/hi3863/at_sdk_at_hi3863.c).
 * Each entry is: command name (without the "AT^"/"AT+" prefix),
 * handler function, one-line description for AT^HELP.
 * Read-only constant, registered as a whole by AtCmdRegisterBuiltins().
  */
static const AtCmdEntry g_builtinCmds[] = {
    {"HELP", AtCmdHelp, "list all AT commands"},
    {"VERSION", AtCmdVersion, "query device software version"},
    {"MEMINFO", AtCmdMemInfo, "query system RAM usage (B/KB/MB)"},
    {"CPUINFO", AtCmdCpuInfo, "query CPU usage of every task"},
    {"TASKALLOC", AtCmdTaskAlloc, "list tasks or query one task by ID (=<id>)"},
    {"SETLOGPAUSE", AtCmdSetLogPause, "pause hilog printing (=0 resumes)"},
    {"TIME", AtCmdTime, "show date and time"},
    {"REBOOT", AtCmdReboot, "reboot the device"},
    {AT_CMD_NAME_HIDUMPER, AtCmdHidumper, "dump cpu/mem/task (?|-dc|-dm|-dt)"},
};

/* ---------------- dump helpers: shared by single commands and HIDUMPER ---------------- */

/*
 * Section titles kept consistent with L1 hidumper_lite's DumpAllInfo(),
 * shared by the full dump and per-section dumps.
 */
/* sys info section title: SDK version / hdc_lite version / build time. */
#define AT_SYS_INFO_HEADER  "*********** sys info ***********"
/* cpu usage section title: whole-machine and per-task CPU usage. */
#define AT_CPU_USAGE_HEADER "*********** cpu usage ***********"
/* mem usage section title: heap summary or detail. */
#define AT_MEM_USAGE_HEADER "*********** mem usage ***********"
/* task info section title: the task table. */
#define AT_TASK_INFO_HEADER "*********** task info ***********"

/*
 * Native-style HIDUMPER output, aligned with hidumper_lite's mini
 * implementation: 21-star cpu/mem titles, cpu usage over three history
 * windows (since boot / last 10s / last 1s), a 7-field memory table and
 * a wide task table with the extended kernel columns.
 */
/* cpu section title of the native-style output. */
#define AT_CPU_INFO_HEADER "********************* cpu info *********************"
/* mem section title of the native-style output. */
#define AT_MEM_INFO_HEADER "********************* mem info *********************"
/* Full permille: 1000 means one busy core; above that prints N/A. */
#define AT_HD_FULL_PERMILLE 1000U

/*
 * Task table header and row format follow L1 hidumper_adapter_impl.c,
 * keeping only the columns WS63's TSK_INFO_S can provide.
 * Column names keep the upstream spelling (Satck*); output maps
 * one-to-one onto the AT_TASK_ROW_FMT placeholders.
  */
/* Header: TID / status / priority / stack size / current use / peak / overflow / task name. */
#define AT_TASK_COLUMNS \
    "TID  Status  Prio   StackSize  SatckCurrUsed   SatckPeakUsed   SatckOverFlow   taskName"
/*
 * Row format: %3d=TID, %6d=status, %4d=priority, 0x%08x=stack size in bytes,
 * 0x%08x=current stack use in bytes, 0x%08x=peak stack use in bytes,
 * %7d=overflow flag (0/1), %s=task name.
  */
#define AT_TASK_ROW_FMT \
    "%3d  %6d  %4d  0x%08x   0x%08x       0x%08x      %7d        %s"

/**
 * @brief Convert bytes into hundredths of an MB so small-memory
 *        devices do not all show as 0 MB.
 * @param bytes Byte count, range 0..UINT32_MAX.
 * @return The value in hundredths of an MB (e.g. 1.28 MB gives 128),
 *         rounded down.
 * @note Pure computation, no side effects; a 64-bit intermediate
 *       prevents bytes * 100 from overflowing on 32-bit.
 */
static uint32_t MemToMbX100(uint32_t bytes)
{
    return (uint32_t)(((uint64_t)bytes * 100U) / (1024U * 1024U));
}

/**
 * @brief Output one task row per AT_TASK_ROW_FMT (TID / status / priority / stack).
 * @param task Brief task info, must not be NULL; stack fields are in bytes.
 * @return No return value.
 * @note Runs in the AT task context, writes the AT UART (or the
 *       redirected sink) via AtRespPrintf() ignoring failures; the
 *       header and trailing OK/ERROR are the caller's business.
 */
static void DumpTaskRow(const AtTaskBrief *task)
{
    (void)AtRespPrintf(AT_TASK_ROW_FMT,
        (int)task->taskId, (int)task->status, (int)task->priority,
        (unsigned)task->stackSize, (unsigned)task->stackUsed,
        (unsigned)task->stackPeak, (int)task->overflow, task->name);
}

/**
 * @brief Output the byte-denominated memory block: "Unit: Byte" first,
 *        then one total/used/free/peek_size line.
 * @param info Memory info, must not be NULL, filled by AtDebugGetMemInfo().
 * @return No return value.
 * @note All four values are in bytes; peek_size corresponds to
 *       info->waterLine (usage waterline in bytes, 0 without
 *       statistics). "peek_size" keeps the existing spelling aligned
 *       with L1 hidumper. Payload lines only, no OK/ERROR.
 */
static void DumpMemByteBlock(const AtMemInfo *info)
{
    (void)AtRespPrintf("Unit: Byte");
    (void)AtRespPrintf("total=%u,used=%u,free=%u,peek_size=%u",
        (unsigned)info->totalSize, (unsigned)info->usedSize,
        (unsigned)info->freeSize, (unsigned)info->waterLine);
}

/**
 * @brief Output the memory summary: fetches data then prints the
 *        byte-denominated total/used/free/waterLine.
 * @return AT_OK when fetched and printed; on AtDebugGetMemInfo()
 *         failure prints "mem info not supported" and returns AT_ERROR.
 * @note info is a local AtMemInfo snapshot; payload lines only, no
 *       OK/ERROR.
 */
int AtDumpMemSummary(void)
{
    AtMemInfo info;
    if (AtDebugGetMemInfo(&info) != AT_OK) {
        (void)AtRespPrintf(AT_MSG_MEM_UNSUPPORTED);
        return AT_ERROR;
    }
    DumpMemByteBlock(&info);
    return AT_OK;
}

/**
 * @brief Output memory detail: byte summary plus the os_resource
 *        section (largest free node, used/free node counts).
 * @return AT_OK when fetched and printed; on AtDebugGetMemInfo()
 *         failure prints "mem info not supported" and returns AT_ERROR.
 * @note max_free_node is in bytes, used_nodes / free_nodes are counts,
 *       all from AtDebugGetMemInfo()'s AtMemInfo; payload lines only.
 */
int AtDumpMemDetail(void)
{
    AtMemInfo info;
    if (AtDebugGetMemInfo(&info) != AT_OK) {
        (void)AtRespPrintf(AT_MSG_MEM_UNSUPPORTED);
        return AT_ERROR;
    }
    DumpMemByteBlock(&info);
    (void)AtRespPrintf("os_resource:");
    (void)AtRespPrintf("max_free_node=%u,used_nodes=%u,free_nodes=%u",
        (unsigned)info.maxFreeNode, (unsigned)info.usedNodeNum,
        (unsigned)info.freeNodeNum);
    return AT_OK;
}

/**
 * @brief Output whole-machine CPU usage: fetches "hundredths of a
 *        percent" (0..10000) then prints it as xx.yy%.
 * @return AT_OK when fetched and printed; on AtDebugGetSystemCpuUsage()
 *         failure prints "cpu info not supported" and returns AT_ERROR.
 * @note percentX100 is local; integer part = /100, fraction = %100;
 *       payload lines only, no OK/ERROR.
 */
int AtDumpCpuSummary(void)
{
    uint32_t percentX100 = 0;
    if (AtDebugGetSystemCpuUsage(&percentX100) != AT_OK) {
        (void)AtRespPrintf(AT_MSG_CPU_UNSUPPORTED);
        return AT_ERROR;
    }
    (void)AtRespPrintf("Total CPU usage: %u.%02u%%",
        percentX100 / 100U, percentX100 % 100U);
    return AT_OK;
}

/**
 * @brief Print the TID / TaskName / Usage header then one CPU usage
 *        line per task.
 * @return AT_OK when fetched and printed; on AtDebugGetTaskCpuUsage()
 *         failure prints "cpu info not supported" and returns AT_ERROR.
 * @note usages is an on-stack array holding up to
 *      AT_CFG_TASK_LIST_MAX (32) entries; count is the actual number
 *      (0..AT_CFG_TASK_LIST_MAX). Usage formats from hundredths of a
 *      percent into xx.yy%.
 */
static int DumpCpuTaskRows(void)
{
    AtTaskCpuUsage usages[AT_CFG_TASK_LIST_MAX];
    size_t count = 0;
    if (AtDebugGetTaskCpuUsage(usages, AT_CFG_TASK_LIST_MAX, &count) != AT_OK) {
        (void)AtRespPrintf(AT_MSG_CPU_UNSUPPORTED);
        return AT_ERROR;
    }
    (void)AtRespPrintf("TID  TaskName          Usage");
    for (size_t i = 0; i < count; i++) {
        (void)AtRespPrintf("%3u  %-16s  %u.%02u%%", (unsigned)usages[i].taskId,
            usages[i].name, usages[i].percentX100 / 100U,
            usages[i].percentX100 % 100U);
    }
    return AT_OK;
}

/**
 * @brief Output CPU detail: whole-machine usage first, then per-task.
 * @return AT_OK when both sections print; any section failure returns
 *         its AT_ERROR.
 * @note ret keeps the whole-machine section's result; payload lines
 *       only, OK/ERROR is appended by the caller.
 */
int AtDumpCpuDetail(void)
{
    /* Whole-machine usage first, then per-task detail. */
    int ret = AtDumpCpuSummary();
    if (ret != AT_OK) {
        return ret;
    }
    return DumpCpuTaskRows();
}

/**
 * @brief Output the whole task table: header first, then one row per task.
 * @return AT_OK when fetched and printed; on AtDebugGetTaskList()
 *         failure prints "task info not supported" and returns AT_ERROR.
 * @note tasks is an on-stack array holding up to AT_CFG_TASK_LIST_MAX
 *       (32) entries; count is the actual number; row format in
 *       DumpTaskRow().
 */
static int DumpTaskTable(void)
{
    AtTaskBrief tasks[AT_CFG_TASK_LIST_MAX];
    size_t count = 0;
    if (AtDebugGetTaskList(tasks, AT_CFG_TASK_LIST_MAX, &count) != AT_OK) {
        (void)AtRespPrintf(AT_MSG_TASK_UNSUPPORTED);
        return AT_ERROR;
    }
    (void)AtRespPrintf(AT_TASK_COLUMNS);
    for (size_t i = 0; i < count; i++) {
        DumpTaskRow(&tasks[i]);
    }
    return AT_OK;
}

/**
 * @brief Output the task summary; currently identical to the detail,
 *        both printing the whole table.
 * @return Same as DumpTaskTable(): AT_OK or AT_ERROR.
 * @note Kept for alignment with L1 hidumper's Summary/Detail
 *       interfaces; payload lines only.
 */
int AtDumpTaskSummary(void)
{
    return DumpTaskTable();
}

/**
 * @brief Output the task detail; currently identical to the summary.
 * @return Same as DumpTaskTable(): AT_OK or AT_ERROR.
 * @note Kept for alignment with L1 hidumper's Summary/Detail
 *       interfaces; payload lines only.
 */
int AtDumpTaskDetail(void)
{
    return DumpTaskTable();
}

/* ------------------------------- Builtin command handlers ------------------------ */

/**
 * @brief Output the sys info section: SDK version, hdc_lite version, build time.
 * @return No return value.
 * @note Aligned with L1 hidumper_adapter_impl.c's DumpSysInfo();
 *       platform is an on-stack buffer of AT_PLATFORM_NAME_MAX (96)
 *       bytes; on an SDK version failure the whole line is skipped;
 *       the build time comes from __DATE__ / __TIME__. Payload lines only.
 */
static void DumpSysInfo(void)
{
    char platform[AT_PLATFORM_NAME_MAX];

    if (AtDebugGetPlatformInfo(platform, sizeof(platform)) == AT_OK) {
        (void)AtRespPrintf("SDK Version: %s", platform);
    }
    (void)AtRespPrintf("hdc_lite Version: " AT_LITE_VERSION);
    (void)AtRespPrintf("Build Time: %s %s", __DATE__, __TIME__);
}

/**
 * @brief Implements AT^HELP: prints "usage:" plus one line per
 *        registered command (builtin + vendor).
 * @param ctx Command context; unused here, any non-NULL value works.
 * @return Always AT_OK (even with no commands, "usage:" still prints).
 * @note count equals AtCmdCount(); entries are fetched one by one via
 *       AtCmdGetEntry() and printed as "AT^%-11s %s".
 */
int AtCmdHelp(const AtCmdCtx *ctx)
{
    size_t count = AtCmdCount();

    (void)ctx;
    (void)AtRespPrintf("usage:");
    for (size_t i = 0; i < count; i++) {
        const AtCmdEntry *entry = AtCmdGetEntry(i);
        (void)AtRespPrintf("AT^%-11s %s", entry->name, entry->help);
        /*
         * The three HIDUMPER argument forms are not separate entries;
         * expand them here so HELP covers the requirement list.
          */
        if (strcmp(entry->name, AT_CMD_NAME_HIDUMPER) == 0) {
            (void)AtRespPrintf("AT+HIDUMPER?      dump all: sys info, cpu, mem, task");
            (void)AtRespPrintf("AT+HIDUMPER=-dc   whole-machine CPU usage");
            (void)AtRespPrintf("AT+HIDUMPER=-dm   whole-machine memory usage");
            (void)AtRespPrintf("AT+HIDUMPER=-dt   all task information");
        }
    }
    return AT_OK;
}

/**
 * @brief Implements AT^VERSION: outputs the sys info section (SDK
 *        version / hdc_lite version / build time).
 * @param ctx Command context; unused here.
 * @return Always AT_OK.
 * @note Content printed by DumpSysInfo(); payload lines only.
 */
int AtCmdVersion(const AtCmdCtx *ctx)
{
    (void)ctx;
    DumpSysInfo();
    return AT_OK;
}

/**
 * @brief Implements AT^MEMINFO: total/used/free memory in Byte, KB and MB.
 * @param ctx Command context; unused here.
 * @return AT_OK when fetched and printed; on AtDebugGetMemInfo()
 *         failure prints "mem info not supported" and returns AT_ERROR.
 * @note info is an AtMemInfo snapshot (sizes in bytes, nodes in
 *       counts); totalMbX100 / usedMbX100 / freeMbX100 cache the three
 *       totals in "hundredths of an MB" (see MemToMbX100), used by the
 *       MB section printed like 1.28; the KB section is bytes divided
 *       by 1024. Payload lines only.
 */
int AtCmdMemInfo(const AtCmdCtx *ctx)
{
    /* Memory snapshot; field units per AtMemInfo. */
    AtMemInfo info;
    /*
     * The three totals in hundredths of an MB, from MemToMbX100(),
     * used by the MB section only.
      */
    uint32_t totalMbX100;
    uint32_t usedMbX100;
    uint32_t freeMbX100;

    (void)ctx;
    if (AtDebugGetMemInfo(&info) != AT_OK) {
        (void)AtRespPrintf(AT_MSG_MEM_UNSUPPORTED);
        return AT_ERROR;
    }
    totalMbX100 = MemToMbX100(info.totalSize);
    usedMbX100 = MemToMbX100(info.usedSize);
    freeMbX100 = MemToMbX100(info.freeSize);
    (void)AtRespPrintf("Unit: Byte");
    (void)AtRespPrintf("total=%u,used=%u,free=%u", (unsigned)info.totalSize,
        (unsigned)info.usedSize, (unsigned)info.freeSize);
    (void)AtRespPrintf("Unit: KB");
    (void)AtRespPrintf("total=%u,used=%u,free=%u", (unsigned)(info.totalSize / 1024U),
        (unsigned)(info.usedSize / 1024U), (unsigned)(info.freeSize / 1024U));
    (void)AtRespPrintf("Unit: MB");
    (void)AtRespPrintf("total=%u.%02u,used=%u.%02u,free=%u.%02u",
        (unsigned)(totalMbX100 / 100U), (unsigned)(totalMbX100 % 100U),
        (unsigned)(usedMbX100 / 100U), (unsigned)(usedMbX100 % 100U),
        (unsigned)(freeMbX100 / 100U), (unsigned)(freeMbX100 % 100U));
    return AT_OK;
}

/**
 * @brief Implements AT^CPUINFO: whole-machine CPU usage plus every task's.
 * @param ctx Command context; unused here.
 * @return AtDumpCpuDetail()'s result: AT_OK or AT_ERROR.
 * @note Reuses AtDumpCpuDetail() directly (requirement: CPU usage of
 *       every task); payload lines only.
 */
int AtCmdCpuInfo(const AtCmdCtx *ctx)
{
    (void)ctx;
    /* Whole-machine usage first, then per-task detail. */
    return AtDumpCpuDetail();
}

/**
 * @brief Implements AT^TASKALLOC=<id>: outputs only the stack usage
 *        row of the given task id.
 * @param param Raw parameter text after '=', expected to be a pure
 *              decimal digit string; must not be NULL.
 * @return AT_OK when found and printed; AT_ERROR on an invalid
 *         argument, a data read failure or an unknown id.
 * @note end verifies the whole string was consumed; id parses via
 *       strtoul, values above AT_TASK_ID_MAX (65535) are invalid
 *       ("4abc", empty strings and negatives all hit this). tasks /
 *       count are the on-stack fetch buffer and actual count; unknown
 *       ids print "task <id> not found". Header plus one payload row.
 */
static int DumpTaskById(const char *param)
{
    char *end = NULL;
    unsigned long id = strtoul(param, &end, 10);
    AtTaskBrief tasks[AT_CFG_TASK_LIST_MAX];
    size_t count = 0;

    if (end == param || *end != '\0' || id > AT_TASK_ID_MAX) {
        (void)AtRespPrintf("usage: AT^TASKALLOC=<id>");
        return AT_ERROR;
    }
    if (AtDebugGetTaskList(tasks, AT_CFG_TASK_LIST_MAX, &count) != AT_OK) {
        (void)AtRespPrintf(AT_MSG_TASK_UNSUPPORTED);
        return AT_ERROR;
    }
    for (size_t i = 0; i < count; i++) {
        if (tasks[i].taskId != (uint32_t)id) {
            continue;
        }
        (void)AtRespPrintf(AT_TASK_COLUMNS);
        DumpTaskRow(&tasks[i]);
        return AT_OK;
    }
    (void)AtRespPrintf("task %lu not found", id);
    return AT_ERROR;
}

/**
 * @brief Implements AT^TASKALLOC: with a non-empty "=<id>" outputs one
 *        task, otherwise the full table.
 * @param ctx Command context; when op is '=' and params is a non-empty
 *            string, the by-id query runs.
 * @return DumpTaskById()'s result for a single task, otherwise
 *         AtDumpTaskSummary()'s.
 * @note ctx is not NULL-checked, the dispatcher guarantees a valid
 *       pointer; payload lines only.
 */
int AtCmdTaskAlloc(const AtCmdCtx *ctx)
{
    if (ctx->op == '=' && ctx->params != NULL && ctx->params[0] != '\0') {
        return DumpTaskById(ctx->params);
    }
    return AtDumpTaskSummary();
}

/**
 * @brief Implements AT^SETLOGPAUSE: pause or resume hilog printing
 *        and echo the current state.
 * @param ctx Command context; op '=' takes "1"/"on" or "0"/"off" from
 *        params; op '\0' (plain execute) means pause; op '?' queries
 *        without changing state.
 * @return AT_OK on a successful set or query; AT_ERROR on an invalid
 *         argument or an AtDebugSetLogPaused() failure.
 * @note p aliases params (possibly NULL); paused is local, 1=paused,
 *       0=resumed; the trailing line always echoes
 *       "log paused=<0|1>, AT^SETLOGPAUSE=0 resumes".
 */
int AtCmdSetLogPause(const AtCmdCtx *ctx)
{
    if (ctx->op == '=') {
        /* p points at the raw text after '=', possibly NULL. */
        const char *p = ctx->params;
        /* Parse result: 1=pause, 0=resume. */
        int paused;
        if (p != NULL && (strcmp(p, "1") == 0 || strcmp(p, "on") == 0)) {
            paused = 1;
        } else if (p != NULL && (strcmp(p, "0") == 0 || strcmp(p, "off") == 0)) {
            paused = 0;
        } else {
            (void)AtRespPrintf("usage: AT^SETLOGPAUSE[=1|0]");
            return AT_ERROR;
        }
        if (AtDebugSetLogPaused(paused) != AT_OK) {
            AT_LOG_ERROR("set log pause failed, paused=%d", paused);
            return AT_ERROR;
        }
    } else if (ctx->op == '\0') {
        /* The command itself means "pause"; AT^SETLOGPAUSE? only queries. */
        if (AtDebugSetLogPaused(1) != AT_OK) {
            AT_LOG_ERROR("pause log failed");
            return AT_ERROR;
        }
    }
    (void)AtRespPrintf("log paused=%u, AT^SETLOGPAUSE=0 resumes",
        (unsigned)AtDebugGetLogPaused());
    return AT_OK;
}

/**
 * @brief Implements AT^TIME: prefers the device calendar time, falling
 *        back to the uptime.
 * @param ctx Command context; unused here.
 * @return AT_OK when printed; AT_ERROR with "time not supported" when
 *         neither the calendar time nor the uptime is available.
 * @note dt is the calendar snapshot, ms is local in milliseconds. The
 *       calendar path comes from AtDebugGetDateTime() printing
 *       YYYY-MM-DD HH:MM:SS; the fallback from AtDebugGetUptimeMs()
 *       prints as "days hh:mm:ss". Payload lines only.
 */
int AtCmdTime(const AtCmdCtx *ctx)
{
    /* Device calendar snapshot; field ranges per AtDateTime. */
    AtDateTime dt;
    /* Uptime in ms; used only when the calendar is unavailable. */
    uint64_t ms = 0;

    (void)ctx;
    if (AtDebugGetDateTime(&dt) == AT_OK) {
        (void)AtRespPrintf("%04u-%02u-%02u %02u:%02u:%02u",
            (unsigned)dt.year, (unsigned)dt.month, (unsigned)dt.day,
            (unsigned)dt.hour, (unsigned)dt.minute, (unsigned)dt.second);
        return AT_OK;
    }
    /* Fall back to the uptime when the device time is unavailable. */
    if (AtDebugGetUptimeMs(&ms) != AT_OK) {
        (void)AtRespPrintf("time not supported");
        return AT_ERROR;
    }
    (void)AtRespPrintf("uptime=%llu ms (%u d %02u:%02u:%02u)",
        (unsigned long long)ms, (unsigned)(ms / AT_MS_PER_DAY),
        (unsigned)((ms / AT_MS_PER_HOUR) % 24U), (unsigned)((ms / AT_MS_PER_MINUTE) % 60U),
        (unsigned)((ms / AT_MS_PER_SECOND) % 60U));
    return AT_OK;
}

/**
 * @brief Implements AT^REBOOT: echoes "system will reboot" and sets
 *        the reboot pending flag.
 * @param ctx Command context; unused here.
 * @return Always AT_OK (the actual reboot happens in AtTaskMain()
 *         after OK is out).
 * @note Writes the global g_rebootPending = 1 so the "OK" marker goes
 *       out before the reboot; no side effects beyond the serial output.
 */
int AtCmdReboot(const AtCmdCtx *ctx)
{
    (void)ctx;
    (void)AtRespPrintf("system will reboot");
    g_rebootPending = 1;
    return AT_OK;
}

/* ---------------- native-style HIDUMPER sections (hidumper_lite aligned) ------ */

/**
 * @brief One "label : x.y" CPU usage line of the native-style output.
 * @param item Fixed-width label ending right before " : ".
 * @param usage Permille from the kernel, 0..1000.
 * @return No return value.
 * @note Above AT_HD_FULL_PERMILLE prints "N/A" instead of a number,
 *       matching hidumper_lite's HidumperPrintCpup.
 */
static void DumpHidumperCpupLine(const char *item, uint32_t usage)
{
    if (usage > AT_HD_FULL_PERMILLE) {
        (void)AtRespPrintf("%s: N/A", item);
    } else {
        (void)AtRespPrintf("%s: %u.%u", item, usage / 10U, usage % 10U);
    }
}

/**
 * @brief Native-style CPU section: three whole-machine windows plus the
 *        per-task table over the same windows.
 * @return AT_OK on success; AT_ERROR when a data source fails (a notice
 *         line is printed first).
 * @note Output aligned with hidumper_lite: values are permille shown as
 *       one decimal digit.
 */
static int DumpHidumperCpuInfo(void)
{
    /* Whole-machine permille over the three windows. */
    uint32_t all;
    uint32_t s10;
    uint32_t s1;
    /* Per-task usage table, ordered by task id. */
    AtTaskCpuUsageX3 usages[AT_CFG_TASK_LIST_MAX];
    size_t count = 0;

    if (AtDebugGetSystemCpuHistory(&all, &s10, &s1) != AT_OK) {
        (void)AtRespPrintf(AT_MSG_CPU_UNSUPPORTED);
        return AT_ERROR;
    }
    (void)AtRespPrintf(AT_CPU_INFO_HEADER);
    DumpHidumperCpupLine("system cpu usage since boot     ", all);
    DumpHidumperCpupLine("system cpu usage since last 10s ", s10);
    DumpHidumperCpupLine("system cpu usage since last 1s  ", s1);
    if (AtDebugGetTaskCpuUsageX3(usages, AT_CFG_TASK_LIST_MAX, &count) != AT_OK) {
        (void)AtRespPrintf(AT_MSG_CPU_UNSUPPORTED);
        return AT_ERROR;
    }
    (void)AtRespPrintf(" TID  usage(all)  usage(10s)  usage(1s)  name");
    for (size_t i = 0; i < count; i++) {
        (void)AtRespPrintf("%4u  %6u.%u  %6u.%u  %6u.%u  %s",
            (unsigned)usages[i].taskId,
            usages[i].usageAll / 10U, usages[i].usageAll % 10U,
            usages[i].usage10s / 10U, usages[i].usage10s % 10U,
            usages[i].usage1s / 10U, usages[i].usage1s % 10U,
            usages[i].name);
    }
    return AT_OK;
}

/**
 * @brief Native-style memory section: 7-field table of the system pool.
 * @return AT_OK on success; AT_ERROR when AtDebugGetMemInfo() fails.
 * @note Column layout copied from hidumper_lite; waterLine comes from
 *       LOSCFG_MEM_TASK_STAT as before.
 */
static int DumpHidumperMemInfo(void)
{
    AtMemInfo info;

    if (AtDebugGetMemInfo(&info) != AT_OK) {
        (void)AtRespPrintf(AT_MSG_MEM_UNSUPPORTED);
        return AT_ERROR;
    }
    (void)AtRespPrintf(AT_MEM_INFO_HEADER);
    (void)AtRespPrintf("pool size  used size  free size  max free node  used node  free node  water line");
    (void)AtRespPrintf("%-9u  %-9u  %-9u  %-13u  %-9u  %-9u  %-9u",
        (unsigned)info.totalSize, (unsigned)info.usedSize,
        (unsigned)info.freeSize, (unsigned)info.maxFreeNode,
        (unsigned)info.usedNodeNum, (unsigned)info.freeNodeNum,
        (unsigned)info.waterLine);
    return AT_OK;
}

/**
 * @brief Native-style task section: wide table with SP / stack top /
 *        event mask / semaphore and per-window CPU columns.
 * @return AT_OK on success; AT_ERROR when a data source fails.
 * @note The task list and the CPU table are probed with the same id
 *       order, so cpu[i].taskId matches tasks[i].taskId; a defensive
 *       lookup keeps the row correct even if that ever drifts.
 */
static int DumpHidumperTaskInfo(void)
{
    AtTaskBrief tasks[AT_CFG_TASK_LIST_MAX];
    AtTaskCpuUsageX3 cpus[AT_CFG_TASK_LIST_MAX];
    size_t taskCount = 0;
    size_t cpuCount = 0;
    /* Shared zero row for tasks without a CPU sample. */
    static const AtTaskCpuUsageX3 zeroCpu;

    if (AtDebugGetTaskList(tasks, AT_CFG_TASK_LIST_MAX, &taskCount) != AT_OK) {
        (void)AtRespPrintf(AT_MSG_TASK_UNSUPPORTED);
        return AT_ERROR;
    }
    if (AtDebugGetTaskCpuUsageX3(cpus, AT_CFG_TASK_LIST_MAX, &cpuCount) != AT_OK) {
        (void)AtRespPrintf(AT_MSG_CPU_UNSUPPORTED);
        return AT_ERROR;
    }
    (void)AtRespPrintf(AT_TASK_INFO_HEADER);
    (void)AtRespPrintf("TID  priority status  stackSize  stackCurUsed  stackPeakUsed  SP         "
                       "TopOfStack  eventMask  semPtr       CPUUSE(all)  CPUUSE(10s)  CPUUSE(1s)  name");
    for (size_t i = 0; i < taskCount; i++) {
        /* CPU columns of this task, zeroed when no matching entry. */
        const AtTaskCpuUsageX3 *cpu = &zeroCpu;

        for (size_t j = 0; j < cpuCount; j++) {
            if (cpus[j].taskId == tasks[i].taskId) {
                cpu = &cpus[j];
                break;
            }
        }
        (void)AtRespPrintf("%-4u %-8u 0x%-6x %-9u  %-12u  %-12u  0x%-8x  0x%-9x  0x%-8x  0x%-10x  "
                           "%3u.%u      %3u.%u      %3u.%u    %s",
            (unsigned)tasks[i].taskId, (unsigned)tasks[i].priority,
            (unsigned)tasks[i].status, (unsigned)tasks[i].stackSize,
            (unsigned)tasks[i].stackUsed, (unsigned)tasks[i].stackPeak,
            (unsigned)tasks[i].stackPtr, (unsigned)tasks[i].topOfStack,
            (unsigned)tasks[i].eventMask, (unsigned)tasks[i].semPtr,
            cpu->usageAll / 10U, cpu->usageAll % 10U,
            cpu->usage10s / 10U, cpu->usage10s % 10U,
            cpu->usage1s / 10U, cpu->usage1s % 10U,
            tasks[i].name);
    }
    return AT_OK;
}

/**
 * @brief Native-style usage text, mirroring hidumper_lite's help.
 * @return No return value.
 */
static void DumpHidumperUsage(void)
{
    (void)AtRespPrintf("Usage:");
    (void)AtRespPrintf("    AT+HIDUMPER?          dump cpu, memory and all tasks info.");
    (void)AtRespPrintf("or:");
    (void)AtRespPrintf("    AT+HIDUMPER=-dc       dump the cpu info.");
    (void)AtRespPrintf("    AT+HIDUMPER=-dm       dump the memory info.");
    (void)AtRespPrintf("    AT+HIDUMPER=-dt       dump all the tasks info.");
    (void)AtRespPrintf("    AT+HIDUMPER=-h        help text for the tool.");
    (void)AtRespPrintf("    hidumper -p           dump all the tasks info.");
    (void)AtRespPrintf("    hidumper --cpuusage   dump the cpu info.");
    (void)AtRespPrintf("    hidumper --mem        dump the memory info.");
}

/**
 * @brief Implements AT^HIDUMPER: whole-machine dump, or one section
 *        via -dc / -dm / -dt, output aligned with hidumper_lite.
 * @param ctx Command context; with op '=' and a non-empty parameter the
 *        -dc/-dm/-dt section is selected, otherwise the full dump.
 * @return AT_OK on success; AT_ERROR when a section fails or the
 *         argument is unrecognized (usage printed).
 * @note sub points at the subparameter, NULL when op is not '='; the
 *       full dump order matches hidumper_lite: cpu -> mem -> task.
 */
int AtCmdHidumper(const AtCmdCtx *ctx)
{
    /* Subparameter like "-dc"/"-dm"/"-dt"; NULL when op is not '='. */
    const char *sub = (ctx->op == '=') ? ctx->params : NULL;

    /*
     * Native-style aliases (hidumper on small and standard systems):
     * -p == -dt (task info), --cpuusage == -dc, --mem == -dm. Mapped
     * before matching so both channels (board AT framework and
     * self-built UART) accept them.
     */
    if (sub != NULL) {
        if (strcmp(sub, "-p") == 0) {
            sub = "-dt";
        } else if (strcmp(sub, "--cpuusage") == 0) {
            sub = "-dc";
        } else if (strcmp(sub, "--mem") == 0) {
            sub = "-dm";
        }
    }

    if (sub == NULL || sub[0] == '\0' || ctx->op == '?') {
        /* Full dump, ordered like hidumper_lite: cpu -> mem -> task. */
        int ret = DumpHidumperCpuInfo();
        if (ret != AT_OK) {
            return ret;
        }
        ret = DumpHidumperMemInfo();
        if (ret != AT_OK) {
            return ret;
        }
        return DumpHidumperTaskInfo();
    }
    if (strcmp(sub, "-h") == 0 || strcmp(sub, "--help") == 0) {
        DumpHidumperUsage();
        return AT_OK;
    }
    if (strcmp(sub, "-dc") == 0) {
        return DumpHidumperCpuInfo();
    }
    if (strcmp(sub, "-dm") == 0) {
        return DumpHidumperMemInfo();
    }
    if (strcmp(sub, "-dt") == 0) {
        return DumpHidumperTaskInfo();
    }
    /* Unknown option: full usage text plus ERROR, as hidumper_lite does. */
    DumpHidumperUsage();
    return AT_ERROR;
}

/* ------------------------------- Startup entry and main loop ---------------------- */

/**
 * @brief Register the whole builtin table g_builtinCmds into the global
 *        command table.
 * @return AT_OK when all succeed; otherwise the failing error code
 *         from AtCmdRegisterTable() (e.g. AT_ERR_FULL).
 * @note The array length comes from sizeof (currently 9); registration
 *       must finish before commands are received.
 */
int AtCmdRegisterBuiltins(void)
{
    return AtCmdRegisterTable(g_builtinCmds, sizeof(g_builtinCmds) / sizeof(g_builtinCmds[0]));
}

/**
 * @brief One-shot initialization: log backend -> builtin commands ->
 *        vendor commands -> AT UART.
 * @return AT_OK when everything succeeds; any failure logs an error
 *         and returns AT_ERROR.
 * @note Called inside the AT task (scheduler running) so failure logs
 *       are visible; serial parameters come from AT_CFG_UART_PORT /
 *       AT_CFG_UART_BAUD in at_cfg.h; AtLogInit() is re-callable.
 */
int AtTaskInit(void)
{
    AtLogInit();
    /* Shell-style bare-command aliases (hidumper set + vendor ones). */
    AtParseInit();
    /*
     * Registration gate: the startup order between the board-level SDK
     * AT hook (at_custom_cmd_register in at_sdk_at_hi3863.c) and this
     * task is not guaranteed. AtCmdRegister() fills a slot and bumps
     * the count in two steps, so the empty-check alone cannot stop the
     * two tasks from interleaving (a tick interrupt may switch tasks
     * between the check and the last registration on liteos_m). Both
     * sides therefore check and register inside the same critical
     * section, which blocks scheduling: whoever arrives first
     * registers, the other observes a non-empty table and skips. The
     * section contains no blocking call.
      */
    AtPortEnterCritical();
    if (AtCmdCount() == 0) {
        if (AtCmdRegisterBuiltins() != AT_OK) {
            AtPortExitCritical();
            AT_LOG_ERROR("register builtin commands failed");
            return AT_ERROR;
        }
        if (AtVendorCmdRegister() != AT_OK) {
            AtPortExitCritical();
            AT_LOG_ERROR("register vendor commands failed");
            return AT_ERROR;
        }
    }
    AtPortExitCritical();
#if AT_CFG_TRANSPORT == AT_CFG_TRANSPORT_UART
    if (AtUartInit() != AT_OK) {
        AT_LOG_ERROR("uart init failed");
        return AT_ERROR;
    }
    AT_LOG_INFO("hdc_lite: uart ready, port=%u baud=%u", AT_CFG_UART_PORT, AT_CFG_UART_BAUD);
#else
#error "unsupported AT transport: only AT_CFG_TRANSPORT_UART is implemented"
#endif
    return AT_OK;
}

/**
 * @brief AT task body: after initializing the log and the channel it
 *        enters the "read line -> parse & execute -> handle reboot"
 *        endless loop.
 * @param arg Task argument, unused.
 * @return No return value; the loop breaks on a fatal UART receive
 *         error and the task ends.
 * @note Runs in its own AT task context; line is the on-stack receive
 *       buffer (AT_CFG_LINE_MAX = 256 bytes). AtUartRecvLine() returns
 *       AT_ERR_EMPTY to continue idle polling and AT_ERR_OVERFLOW to
 *       answer "ERROR" and drop the line; any other non-AT_OK is
 *       fatal. Received lines go to AtCmdExecute() which answers
 *       OK/ERROR; when g_rebootPending is set it first waits 100 ms
 *       for the serial output to drain before calling AtDebugReboot().
 */
static void AtTaskMain(void *arg)
{
    /*
     * Line receive buffer holding one command without '\r', up to
     * AT_CFG_LINE_MAX (256) bytes.
      */
    char line[AT_CFG_LINE_MAX];
    (void)arg;
    /*
     * Log backend and session init happen inside the task: the
     * scheduler is already running so nothing gets lost. AtLogInit()
     * is called by AtTaskInit(); only the level is set here.
      */
    AtLogSetLevel(AT_CFG_LOG_LEVEL);
    if (AtTaskInit() != AT_OK) {
        AT_LOG_ERROR("hdc_lite: init failed, AT unavailable");
        return;
    }
    AT_LOG_INFO("hdc_lite: AT task running");
    for (;;) {
        int ret = AtUartRecvLine(line, sizeof(line), AT_CFG_RECV_TIMEOUT_MS);
        if (ret == AT_ERR_EMPTY) {
            continue;
        }
        if (ret == AT_ERR_OVERFLOW) {
            AT_LOG_WARN("line overflow, discarded");
            (void)AtUartSend("ERROR\r\n");
            continue;
        }
        if (ret != AT_OK) {
            AT_LOG_ERROR("recv fatal error, exit loop");
            break;
        }
        AT_LOG_DEBUG("recv: %s", line);
        (void)AtCmdExecute(line);
        if (g_rebootPending) {
            /*
             * Wait for the "OK" marker to leave the UART before
             * rebooting, so the reply is not cut in half.
              */
            AtUartPortIdle(AT_REBOOT_DRAIN_MS);
            g_rebootPending = 0;
            if (AtDebugReboot() != AT_OK) {
                AT_LOG_ERROR("reboot not supported");
            }
        }
    }
}

/**
 * @brief Create the AT receive task (no initialization here).
 * @return AT_OK on creation; AtTaskSpawn() failure logs an error and
 *         returns AT_ERROR.
 * @note Only spawns the task: initialization happens inside
 *       AtTaskMain() so failures are visible once the scheduler runs.
 */
int AtTaskStartup(void)
{
    /*
     * Spawning only: init runs inside AtTaskMain under the scheduler,
     * so failure logs are visible.
      */
    if (AtTaskSpawn(AtTaskMain) != AT_OK) {
        AT_LOG_ERROR("spawn AT task failed");
        return AT_ERROR;
    }
    return AT_OK;
}

/**
 * @brief Startup entry (SYS_RUN on liteos_m): calls AtTaskStartup() to
 *        create the AT task.
 * @return No return value.
 * @note Runs during system startup (after the scheduler starts);
 *       failures only log, nothing propagates upward.
 */
void AtTaskEntry(void)
{
    if (AtTaskStartup() != AT_OK) {
        AT_LOG_ERROR("hdc_lite: AT task start failed");
    }
}

#if defined(AT_CFG_TARGET_LITEOS_M)
SYS_RUN(AtTaskEntry);
#endif
