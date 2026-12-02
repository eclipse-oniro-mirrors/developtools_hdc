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
 * @file at_debug_hi3863.c
 * @brief Debug data adaptation for Hi3863 (ws63v100, LiteOS v208.5.0).
 *
 * Maps the AtDebug* adaptation layer onto the ws63 SDK kernel interfaces:
 * - Heap: LOS_MemPoolSizeGet / LOS_MemTotalUsedGet / LOS_MemInfoGet
 *         (los_memory.h, system pool OS_SYS_MEM_ADDR, stat fields uw*)
 * - Tasks: LOS_TaskInfoGet(id, TSK_INFO_S)               (los_task.h)
 * - CPU: LOS_AllCpuUsage(num, CPUP_INFO_S, mode, flag=1)
 *         (los_cpup.h, usage in permille [0,1000]; flag=1 returns one
 *          entry per task)
 * - Time: LOS_TickCountGet() / g_tickPerSecond            (los_tick.h);
 *         calendar time via gettimeofday64() + localtime64_r()
 * - Reset: reboot_system(REBOOT_CAUSE_APPLICATION_SYSRESETREQ)
 * - Logs: HiLogSetLogLevel on hilog_lite (the implementation rejects
 *         HILOG_LV_MAX, so HILOG_LV_FATAL masks lower levels)
 */

#include "at_command_lite.h"

#include "los_config.h"
#include "los_cpup.h"
#include "los_memory.h"
#include "los_task.h"
#include "los_tick.h"
#include "non_os_reboot.h"
#include "hiview_log.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

/** Upper bound of task ids probed by AtDebugGetTaskList: 0 .. this value - 1. */
#define AT_DEBUG_TASK_ID_MAX 64

/** CPU usage is expressed in permille, 1000 meaning one full core. */
#define AT_CPU_FULL_PERMILLE 1000U

/** Idle task name prefix: these tasks are skipped when summing whole-machine usage. */
#define AT_CPU_IDLE_PREFIX "Idle"

/**
 * @brief Read totals, used, free and node statistics of the system memory pool.
 * @param info Output structure, must not be NULL; length fields are in bytes.
 * @return AT_OK on success; AT_ERROR when info is NULL or LOS_MemInfoGet fails.
 * @note Runs in the caller context (AT task), reads kernel pool state
 *       only, no side effects. Without LOSCFG_MEM_TASK_STAT defined,
 *       waterLine stays at the memset zero.
 */
int AtDebugGetMemInfo(AtMemInfo *info)
{
    LOS_MEM_POOL_STATUS status; /* kernel pool statistics snapshot: bytes or node counts */

    if (info == NULL) {
        return AT_ERROR;
    }
    (void)memset(&status, 0, sizeof(status));
    if (LOS_MemInfoGet(OS_SYS_MEM_ADDR, &status) != LOS_OK) {
        return AT_ERROR;
    }
    (void)memset(info, 0, sizeof(*info));
    info->totalSize = LOS_MemPoolSizeGet(OS_SYS_MEM_ADDR);
    info->usedSize = LOS_MemTotalUsedGet(OS_SYS_MEM_ADDR);
    info->freeSize = (info->totalSize > info->usedSize) ?
        (info->totalSize - info->usedSize) : 0;
    info->maxFreeNode = status.uwMaxFreeNodeSize;
    info->usedNodeNum = status.uwUsedNodeNum;
    info->freeNodeNum = status.uwFreeNodeNum;
    /*
     * uwUsageWaterLine exists only when LOSCFG_MEM_TASK_STAT is defined;
     * report 0 per the AtMemInfo contract otherwise.
      */
#ifdef LOSCFG_MEM_TASK_STAT
    info->waterLine = status.uwUsageWaterLine;
#endif
    return AT_OK;
}

/**
 * @brief Condensed copy of the kernel TSK_INFO_S into AtTaskBrief.
 * @param brief Output structure, must not be NULL (caller guaranteed).
 * @param info Kernel task info, must not be NULL (caller guaranteed).
 * @return No return value.
 * @note Plain memory copy: the task name is truncated to
 *       AT_TASK_NAME_MAX - 1 bytes and always null-terminated; the
 *       kernel bOvf becomes 0/1 in overflow; no side effects.
 */
static void AtDebugFillTaskBrief(AtTaskBrief *brief, const TSK_INFO_S *info)
{
    (void)memset(brief, 0, sizeof(*brief));
    brief->taskId = info->uwTaskID;
    (void)strncpy(brief->name, info->acName, AT_TASK_NAME_MAX - 1);
    brief->name[AT_TASK_NAME_MAX - 1] = '\0';
    brief->priority = info->usTaskPrio;
    brief->status = info->usTaskStatus;
    brief->stackSize = info->uwStackSize;
    brief->stackUsed = info->uwCurrUsed;
    brief->stackPeak = info->uwPeakUsed;
#ifdef KERNEL_TSK_LIMIT
    /*
     * Extended fields exist only with KERNEL_TSK_LIMIT; otherwise the
     * memset above leaves them 0 per the AtTaskBrief contract.
     */
    brief->stackPtr = (uint32_t)info->uwSP;
    brief->topOfStack = (uint32_t)info->uwTopOfStack;
    brief->eventMask = info->uwEventMask;
    brief->semPtr = (uint32_t)(UINTPTR)info->pTaskSem;
#endif
    brief->overflow = (info->bOvf != FALSE) ? 1 : 0;
}

/**
 * @brief Walk task ids collecting brief info for up to max tasks.
 * @param tasks Output array with capacity max; must not be NULL.
 * @param max Capacity of tasks in elements; 0 writes nothing.
 * @param count Output of the actual number collected; must not be NULL.
 * @return AT_OK on success; AT_ERROR when tasks or count is NULL.
 * @note Probes ids 0 .. AT_DEBUG_TASK_ID_MAX - 1, skipping those where
 *       LOS_TaskInfoGet fails (no such id); tasks with ids at or above
 *       the bound never appear in the result.
 */
int AtDebugGetTaskList(AtTaskBrief *tasks, size_t max, size_t *count)
{
    if (tasks == NULL || count == NULL) {
        return AT_ERROR;
    }
    *count = 0;
    for (UINT32 id = 0; id < AT_DEBUG_TASK_ID_MAX && *count < max; id++) {
        TSK_INFO_S info; /* kernel snapshot of one task */
        (void)memset(&info, 0, sizeof(info));
        if (LOS_TaskInfoGet(id, &info) != LOS_OK) {
            continue;
        }
        AtDebugFillTaskBrief(&tasks[*count], &info);
        (*count)++;
    }
    return AT_OK;
}

/*
 * LOS_AllCpuUsage(flag != 0) returns per-task usage (permille) indexed
 * by task id; flag == 0 returns hardware interrupt usage, which is not
 * the whole-machine CPU usage.
 */

/**
 * @brief Read CPU usage of all tasks, stored indexed by task id.
 * @param infos Output array of exactly AT_DEBUG_TASK_ID_MAX entries; must not be NULL.
 * @return AT_OK on success; AT_ERROR when LOS_AllCpuUsage fails.
 * @note flag 1 asks for one entry per task; mode CPUP_LAST_ONE_RECORD
 *       statistics over the last second. The array is zeroed first;
 *       indices map one-to-one to task ids, so the caller indexes with
 *       the same id to get that task's value.
 */
static int AtDebugReadTaskCpuRows(CPUP_INFO_S *infos)
{
    (void)memset(infos, 0, sizeof(CPUP_INFO_S) * AT_DEBUG_TASK_ID_MAX);
    return (LOS_AllCpuUsage(AT_DEBUG_TASK_ID_MAX, infos, CPUP_LAST_ONE_RECORD, 1) == LOS_OK) ?
        AT_OK : AT_ERROR;
}

/**
 * @brief Compute whole-machine CPU usage: sum of all non-Idle tasks.
 * @param percentX100 Output usage in hundredths of a percent (0..10000,
 *                    10000 being 100%); must not be NULL.
 * @return AT_OK on success; AT_ERROR when percentX100 is NULL or the
 *         per-task read fails.
 * @note Approach: sum per-task permille skipping names starting with
 *       "Idle" (including Idle the sum is ~1000 per mille), clamp at
 *       1000, then multiply by 10 into 0..10000. Reads kernel
 *       statistics only, runs in the AT task context, no side effects.
 */
int AtDebugGetSystemCpuUsage(uint32_t *percentX100)
{
    CPUP_INFO_S infos[AT_DEBUG_TASK_ID_MAX]; /* per-task usage in permille */
    uint32_t busy = 0;                       /* accumulator of non-Idle usage, permille */

    if (percentX100 == NULL) {
        return AT_ERROR;
    }
    if (AtDebugReadTaskCpuRows(infos) != AT_OK) {
        return AT_ERROR;
    }
    /*
     * Whole-machine usage = sum over non-Idle tasks (including Idle the
     * total is ~1000 permille).
      */
    for (UINT32 id = 0; id < AT_DEBUG_TASK_ID_MAX; id++) {
        TSK_INFO_S info; /* kernel snapshot of one task */
        (void)memset(&info, 0, sizeof(info));
        if (LOS_TaskInfoGet(id, &info) != LOS_OK) {
            continue;
        }
        if (strncmp(info.acName, AT_CPU_IDLE_PREFIX, sizeof(AT_CPU_IDLE_PREFIX) - 1) == 0) {
            continue;
        }
        busy += infos[id].uwUsage;
    }
    if (busy > AT_CPU_FULL_PERMILLE) {
        busy = AT_CPU_FULL_PERMILLE;
    }
    /* Convert permille into hundredths of a percent (0..10000). */
    *percentX100 = busy * 10U;
    return AT_OK;
}

/**
 * @brief Report the system memory pool range for raw memory dumps.
 * @param base Output pool base address, must not be NULL.
 * @param size Output pool size in bytes, must not be NULL.
 * @return AT_OK on success; AT_ERROR on NULL pointers.
 * @note Callers validate a requested dump range against this to avoid
 *       bus faults from wild addresses; addresses outside the pool
 *       (peripheral space and other regions) are rejected.
 */
int AtDebugGetRamRange(uintptr_t *base, uint32_t *size)
{
    if (base == NULL || size == NULL) {
        return AT_ERROR;
    }
    *base = (uintptr_t)OS_SYS_MEM_ADDR;
    *size = LOS_MemPoolSizeGet(OS_SYS_MEM_ADDR);
    return AT_OK;
}

/**
 * @brief Collect per-task (Idle included) CPU usage for AT^CPUINFO output.
 * @param usages Output array with capacity max; must not be NULL.
 * @param max Capacity of usages in elements.
 * @param count Output of the actual entries written; must not be NULL.
 * @return AT_OK on success; AT_ERROR on NULL pointers or a per-task
 *         read failure.
 * @note The entry count is capped at min(max, AT_CFG_TASK_LIST_MAX);
 *       abnormal values above 1000 permille are skipped; output is
 *       permille times 10 (0..10000).
 */
int AtDebugGetTaskCpuUsage(AtTaskCpuUsage *usages, size_t max, size_t *count)
{
    CPUP_INFO_S infos[AT_DEBUG_TASK_ID_MAX]; /* per-task usage in permille */
    size_t limit;                            /* max entries emitted this round */

    if (usages == NULL || count == NULL) {
        return AT_ERROR;
    }
    if (AtDebugReadTaskCpuRows(infos) != AT_OK) {
        return AT_ERROR;
    }
    limit = (max < AT_CFG_TASK_LIST_MAX) ? max : AT_CFG_TASK_LIST_MAX;
    *count = 0;
    for (UINT32 id = 0; id < AT_DEBUG_TASK_ID_MAX && *count < limit; id++) {
        TSK_INFO_S info; /* kernel snapshot of one task */
        (void)memset(&info, 0, sizeof(info));
        if (LOS_TaskInfoGet(id, &info) != LOS_OK) {
            continue;
        }
        if (infos[id].uwUsage > AT_CPU_FULL_PERMILLE) {
            continue;
        }
        (void)memset(&usages[*count], 0, sizeof(usages[*count]));
        usages[*count].taskId = id;
        usages[*count].percentX100 = infos[id].uwUsage * 10U;
        (void)strncpy(usages[*count].name, info.acName, AT_TASK_NAME_MAX - 1);
        (*count)++;
    }
    return AT_OK;
}

/**
 * @brief Whole-machine CPU usage over three history windows.
 * @param usageAll Output since boot, permille 0..1000; must not be NULL.
 * @param usage10s Output over the last 10 seconds, permille; must not be NULL.
 * @param usage1s Output over the last 1 second, permille; must not be NULL.
 * @return AT_OK on success; AT_ERROR on NULL pointers.
 * @note One call per window of LOS_HistorySysCpuUsage, mirroring the
 *       hidumper_lite native-style output. Reads kernel statistics only.
 */
int AtDebugGetSystemCpuHistory(uint32_t *usageAll, uint32_t *usage10s, uint32_t *usage1s)
{
    if (usageAll == NULL || usage10s == NULL || usage1s == NULL) {
        return AT_ERROR;
    }
    *usageAll = LOS_HistorySysCpuUsage(CPUP_ALL_TIME);
    *usage10s = LOS_HistorySysCpuUsage(CPUP_LAST_MULIT_RECORD);
    *usage1s = LOS_HistorySysCpuUsage(CPUP_LAST_ONE_RECORD);
    return AT_OK;
}

/**
 * @brief Per-task CPU usage over three history windows.
 * @param usages Output array with capacity max; must not be NULL.
 * @param max Capacity of usages in elements.
 * @param count Output of the actual entries written; must not be NULL.
 * @return AT_OK on success; AT_ERROR on NULL pointers.
 * @note Probes ids exactly like AtDebugGetTaskList() (same order, same
 *       skips), so callers may merge the two arrays by index or task id.
 *       Values are raw permille from LOS_HistoryTaskCpuUsage.
 */
int AtDebugGetTaskCpuUsageX3(AtTaskCpuUsageX3 *usages, size_t max, size_t *count)
{
    size_t limit;

    if (usages == NULL || count == NULL) {
        return AT_ERROR;
    }
    limit = (max < AT_CFG_TASK_LIST_MAX) ? max : AT_CFG_TASK_LIST_MAX;
    *count = 0;
    for (UINT32 id = 0; id < AT_DEBUG_TASK_ID_MAX && *count < limit; id++) {
        TSK_INFO_S info; /* kernel snapshot of one task */
        (void)memset(&info, 0, sizeof(info));
        if (LOS_TaskInfoGet(id, &info) != LOS_OK) {
            continue;
        }
        (void)memset(&usages[*count], 0, sizeof(usages[*count]));
        usages[*count].taskId = id;
        usages[*count].usageAll = LOS_HistoryTaskCpuUsage(id, CPUP_ALL_TIME);
        usages[*count].usage10s = LOS_HistoryTaskCpuUsage(id, CPUP_LAST_MULIT_RECORD);
        usages[*count].usage1s = LOS_HistoryTaskCpuUsage(id, CPUP_LAST_ONE_RECORD);
        (void)strncpy(usages[*count].name, info.acName, AT_TASK_NAME_MAX - 1);
        (*count)++;
    }
    return AT_OK;
}

/**
 * @brief Produce the platform identification string (chip + kernel version).
 * @param buf Output buffer, must not be NULL.
 * @param size Buffer size in bytes; 0 returns an error.
 * @return AT_OK on success; AT_ERROR on invalid arguments or an
 *         snprintf encoding failure.
 * @note Uses snprintf: overlong output is truncated with a guaranteed
 *       '\0'; no side effects.
 */
int AtDebugGetPlatformInfo(char *buf, size_t size)
{
    if (buf == NULL || size == 0) {
        return AT_ERROR;
    }
    /*
     * n is the formatted length: positive on success, zero or negative
     * on an encoding failure.
      */
    int n = snprintf(buf, size, "Hi3863(ws63v100) LiteOS %s",
        HW_LITEOS_KERNEL_VERSION_STRING);
    return (n > 0) ? AT_OK : AT_ERROR;
}

/**
 * @brief Read the system uptime.
 * @param ms Output in milliseconds; must not be NULL.
 * @return AT_OK on success; AT_ERROR when ms is NULL or g_tickPerSecond
 *         is 0 (clock not initialized).
 * @note Converted as ticks * 1000 / g_tickPerSecond with millisecond
 *       integer truncation; no side effects.
 */
int AtDebugGetUptimeMs(uint64_t *ms)
{
    if (ms == NULL || g_tickPerSecond == 0) {
        return AT_ERROR;
    }
    *ms = (uint64_t)LOS_TickCountGet() * 1000U / (uint64_t)g_tickPerSecond;
    return AT_OK;
}

/*
 * LiteOS 64-bit time interfaces (time64.h) are not on the GN include
 * path; declared here by ABI instead of pulling in the whole SDK kernel
 * header tree.
 */
typedef struct {
    int64_t tvSec;  /**< Seconds since 1970-01-01 00:00:00 UTC */
    int64_t tvUsec; /**< Microseconds */
} AtDebugTimeval64;

/* SDK 64-bit time interfaces: same parameter semantics as POSIX gettimeofday / localtime_r. */
extern int gettimeofday64(AtDebugTimeval64 *tv, void *timezone);
extern struct tm *localtime64_r(const int64_t *time, struct tm *result);

/**
 * @brief Read the local calendar time.
 * @param dt Output year/month/day/hour/minute/second; must not be NULL.
 * @return AT_OK on success; AT_ERROR on NULL arguments, a time read
 *         failure or a local time conversion failure.
 * @note gettimeofday64 fetches the seconds, localtime64_r splits them;
 *       the month is 1-based and the year already has 1900 added on
 *       output. Runs in the AT task context, no side effects.
 */
int AtDebugGetDateTime(AtDateTime *dt)
{
    AtDebugTimeval64 tv;  /* current time: seconds + microseconds */
    struct tm local;      /* split local time result */

    if (dt == NULL) {
        return AT_ERROR;
    }
    (void)memset(&tv, 0, sizeof(tv));
    (void)memset(&local, 0, sizeof(local));
    if (gettimeofday64(&tv, NULL) != 0) {
        return AT_ERROR;
    }
    if (localtime64_r(&tv.tvSec, &local) == NULL) {
        return AT_ERROR;
    }
    dt->year = (uint16_t)(local.tm_year + 1900);
    dt->month = (uint8_t)(local.tm_mon + 1);
    dt->day = (uint8_t)local.tm_mday;
    dt->hour = (uint8_t)local.tm_hour;
    dt->minute = (uint8_t)local.tm_min;
    dt->second = (uint8_t)local.tm_sec;
    return AT_OK;
}

/**
 * @brief Trigger a system reset immediately.
 * @param No parameters.
 * @return Always AT_OK; a normal reset never returns, the value is
 *         reachable only if the reset does not take effect at once.
 * @note Calls the SDK reboot_system with the reset cause recorded as an
 *       application-initiated reset
 *       (REBOOT_CAUSE_APPLICATION_SYSRESETREQ); the side effect is a
 *       whole-machine reboot.
 */
int AtDebugReboot(void)
{
    reboot_system(REBOOT_CAUSE_APPLICATION_SYSRESETREQ);
    return AT_OK;
}

/* Log pause flag: 1 = paused, 0 = normal; written by AtDebugSetLogPaused, read by AtDebugGetLogPaused. */
static int g_logPaused = 0;
/* hilog level before pausing, written back on resume; saved once when g_logPaused goes 0 -> 1. */
static uint8_t g_savedLevel = HILOG_LV_DEBUG;

/**
 * @brief Pause or resume hilog output.
 * @param paused Non-zero pauses (raises the level to FATAL), 0 restores
 *               the saved pre-pause level.
 * @return AT_OK on success; AT_ERROR when HiLogSetLogLevel is rejected.
 * @note Side effects: modifies g_logPaused / g_savedLevel and the
 *       system-wide log level; pausing twice does not overwrite the
 *       saved level and resuming while not paused is a no-op. Only
 *       FATAL-level logs are emitted while paused.
 */
int AtDebugSetLogPaused(int paused)
{
    if (paused != 0) {
        if (!g_logPaused) {
            g_savedLevel = (uint8_t)HiLogGetLogLevel();
            g_logPaused = 1;
        }
        /*
         * hilog_lite's HiLogSetLogLevel accepts [HILOG_LV_DEBUG,
         * HILOG_LV_MAX) only; HILOG_LV_MAX is rejected with FALSE.
         * Raising the level to FATAL equivalently masks all hilog
         * output below FATAL.
         */
        return (HiLogSetLogLevel(HILOG_LV_FATAL) == TRUE) ? AT_OK : AT_ERROR;
    }
    if (!g_logPaused) {
        return AT_OK;
    }
    g_logPaused = 0;
    return (HiLogSetLogLevel(g_savedLevel) == TRUE) ? AT_OK : AT_ERROR;
}

/**
 * @brief Tell whether log output is paused.
 * @param No parameters.
 * @return 1 when paused, 0 for normal output.
 * @note Reads the global g_logPaused only; runs in the AT task context
 *       and is safe to read in an interrupt.
 */
int AtDebugGetLogPaused(void)
{
    return g_logPaused;
}
