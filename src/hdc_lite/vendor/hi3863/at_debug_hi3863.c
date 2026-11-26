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
 * @brief Hi3863（ws63v100，LiteOS v208.5.0）的调试数据适配实现。
 *
 * 把 AtDebug* 适配层映射到 ws63 SDK 的内核接口：
 * - 堆：LOS_MemPoolSizeGet / LOS_MemTotalUsedGet / LOS_MemInfoGet
 *       （los_memory.h，系统内存池 OS_SYS_MEM_ADDR，统计字段为 uw* 前缀）
 * - 任务：LOS_TaskInfoGet(id, TSK_INFO_S)              （los_task.h）
 * - CPU：LOS_AllCpuUsage(num, CPUP_INFO_S, mode, flag=1)
 *       （los_cpup.h，占用率为千分比 [0,1000]；flag=1 表示按任务逐条返回）
 * - 时间：LOS_TickCountGet() / g_tickPerSecond          （los_tick.h）
 *       日历时间用 gettimeofday64() + localtime64_r()
 * - 复位：reboot_system(REBOOT_CAUSE_APPLICATION_SYSRESETREQ)
 * - 日志：在 hilog_lite 上调用 HiLogSetLogLevel（该实现拒绝 HILOG_LV_MAX，
 *       所以用 HILOG_LV_FATAL 屏蔽更低级别的输出）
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

/** AtDebugGetTaskList 探测任务 ID 的上限：从 0 查到该值 - 1。 */
#define AT_DEBUG_TASK_ID_MAX 64

/** CPU 占用率以千分比表示，1000 表示占满一个核。 */
#define AT_CPU_FULL_PERMILLE 1000U

/** Idle 任务名的前缀：统计整机占用时需要跳过这些任务。 */
#define AT_CPU_IDLE_PREFIX "Idle"

/**
 * @brief 读取系统内存池的总量、已用量、空闲量与节点统计。
 * @param info 输出结构体，不允许为 NULL；长度类字段单位均为字节。
 * @return AT_OK 成功；AT_ERROR 表示 info 为 NULL 或 LOS_MemInfoGet 失败。
 * @note 运行在调用者上下文（AT 任务），只读内核内存池状态，无副作用。
 *       未定义 LOSCFG_MEM_TASK_STAT 时 waterLine 保持 memset 后的 0。
 */
int AtDebugGetMemInfo(AtMemInfo *info)
{
    LOS_MEM_POOL_STATUS status; /* 内核内存池统计快照：字节数或节点个数 */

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
    /* uwUsageWaterLine 只有在定义 LOSCFG_MEM_TASK_STAT 时才存在；
     * 未开启时按 AtMemInfo 的约定上报 0。 */
#ifdef LOSCFG_MEM_TASK_STAT
    info->waterLine = status.uwUsageWaterLine;
#endif
    return AT_OK;
}

/**
 * @brief 把内核的 TSK_INFO_S 精简拷贝到 AtTaskBrief。
 * @param brief 输出结构体，不允许为 NULL（由调用方保证）。
 * @param info 内核任务信息，不允许为 NULL（由调用方保证）。
 * @return 无返回值。
 * @note 纯内存拷贝：任务名截断到 AT_TASK_NAME_MAX - 1 字节并强制补 '\0'；
 *       内核的 bOvf 转成 0/1 存入 overflow；无副作用。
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
    brief->overflow = (info->bOvf != FALSE) ? 1 : 0;
}

/**
 * @brief 遍历任务 ID，收集最多 max 个任务的基本信息。
 * @param tasks 输出数组，容量由 max 指定；不允许为 NULL。
 * @param max tasks 的容量（元素个数），可为 0，此时不写任何元素。
 * @param count 输出实际收集到的任务个数；不允许为 NULL。
 * @return AT_OK 成功；AT_ERROR 表示 tasks 或 count 为 NULL。
 * @note 按 ID 从 0 查到 AT_DEBUG_TASK_ID_MAX - 1，LOS_TaskInfoGet 失败
 *       （该 ID 不存在）时跳过；因此 ID 大于等于该上限的任务不会出现在结果中。
 */
int AtDebugGetTaskList(AtTaskBrief *tasks, size_t max, size_t *count)
{
    if (tasks == NULL || count == NULL) {
        return AT_ERROR;
    }
    *count = 0;
    for (UINT32 id = 0; id < AT_DEBUG_TASK_ID_MAX && *count < max; id++) {
        TSK_INFO_S info; /* 单个任务的内核信息快照 */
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
 * LOS_AllCpuUsage(flag != 0) 按 task ID 顺序返回每个任务的占用率（千分比）；
 * flag == 0 返回的是硬件中断占用率，不能当整机 CPU 使用率。
 */

/**
 * @brief 读取全部任务的 CPU 占用，结果按 task ID 作下标存放。
 * @param infos 输出数组，长度必须为 AT_DEBUG_TASK_ID_MAX 项；不允许为 NULL。
 * @return AT_OK 成功；AT_ERROR 表示 LOS_AllCpuUsage 调用失败。
 * @note flag 传 1 表示按任务逐条返回；mode 取 CPUP_LAST_ONE_RECORD，即统计
 *       最近 1 秒的占用率。写入前先将整个数组清零；数组下标与 task ID 一一
 *       对应，调用方用同一个 id 索引即可取到该任务的数值。
 */
static int AtDebugReadTaskCpuRows(CPUP_INFO_S *infos)
{
    (void)memset(infos, 0, sizeof(CPUP_INFO_S) * AT_DEBUG_TASK_ID_MAX);
    return (LOS_AllCpuUsage(AT_DEBUG_TASK_ID_MAX, infos, CPUP_LAST_ONE_RECORD, 1) == LOS_OK) ?
        AT_OK : AT_ERROR;
}

/**
 * @brief 计算整机 CPU 占用率：汇总所有非 Idle 任务的占用。
 * @param percentX100 输出占用率，单位为百分之一的百分比（0..10000，10000 即 100%）；
 *                    不允许为 NULL。
 * @return AT_OK 成功；AT_ERROR 表示 percentX100 为 NULL 或读取任务占用失败。
 * @note 做法：取各任务千分比占用，跳过名字以 "Idle" 开头的任务后求和
 *       （含 Idle 时各任务之和约等于 1000‰），超过 1000‰ 时截断，再乘 10 换算成
 *       0..10000。只读内核统计，运行在 AT 任务上下文，无副作用。
 */
int AtDebugGetSystemCpuUsage(uint32_t *percentX100)
{
    CPUP_INFO_S infos[AT_DEBUG_TASK_ID_MAX]; /* 各任务占用率，单位：千分比 */
    uint32_t busy = 0;                       /* 非 Idle 任务占用率累加，单位：千分比 */

    if (percentX100 == NULL) {
        return AT_ERROR;
    }
    if (AtDebugReadTaskCpuRows(infos) != AT_OK) {
        return AT_ERROR;
    }
    /* 整机占用 = 所有非 Idle 任务占用之和（各任务之和 ≈ 1000‰，含 Idle）。 */
    for (UINT32 id = 0; id < AT_DEBUG_TASK_ID_MAX; id++) {
        TSK_INFO_S info; /* 单个任务的内核信息快照 */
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
    /* 千分比换算成百分之一百分比（0..10000）。 */
    *percentX100 = busy * 10U;
    return AT_OK;
}

/**
 * @brief 收集每个任务（含 Idle）的 CPU 占用，供 AT^CPUINFO 输出。
 * @param usages 输出数组，容量为 max 项；不允许为 NULL。
 * @param max usages 的容量（元素个数）。
 * @param count 输出实际写入的条数；不允许为 NULL。
 * @return AT_OK 成功；AT_ERROR 表示指针为空或读取任务占用失败。
 * @note 条数上限取 max 与 AT_CFG_TASK_LIST_MAX 的较小值；占用率超过 1000‰ 的
 *       异常数值被跳过；输出值为千分比乘 10（0..10000）。
 */
int AtDebugGetTaskCpuUsage(AtTaskCpuUsage *usages, size_t max, size_t *count)
{
    CPUP_INFO_S infos[AT_DEBUG_TASK_ID_MAX]; /* 各任务占用率，单位：千分比 */
    size_t limit;                            /* 本次最多输出的任务条数 */

    if (usages == NULL || count == NULL) {
        return AT_ERROR;
    }
    if (AtDebugReadTaskCpuRows(infos) != AT_OK) {
        return AT_ERROR;
    }
    limit = (max < AT_CFG_TASK_LIST_MAX) ? max : AT_CFG_TASK_LIST_MAX;
    *count = 0;
    for (UINT32 id = 0; id < AT_DEBUG_TASK_ID_MAX && *count < limit; id++) {
        TSK_INFO_S info; /* 单个任务的内核信息快照 */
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
 * @brief 输出平台标识字符串（芯片型号 + 内核版本）。
 * @param buf 输出缓冲区，不允许为 NULL。
 * @param size 缓冲区大小，单位：字节；为 0 时返回错误。
 * @return AT_OK 成功；AT_ERROR 参数非法或 snprintf 编码失败。
 * @note 使用 snprintf，超长时自动截断并保证 '\0' 结尾；无副作用。
 */
int AtDebugGetPlatformInfo(char *buf, size_t size)
{
    if (buf == NULL || size == 0) {
        return AT_ERROR;
    }
    /* n 为格式化结果长度：大于 0 表示成功，小于等于 0 表示编码失败 */
    int n = snprintf(buf, size, "Hi3863(ws63v100) LiteOS %s",
        HW_LITEOS_KERNEL_VERSION_STRING);
    return (n > 0) ? AT_OK : AT_ERROR;
}

/**
 * @brief 读取系统运行时长。
 * @param ms 输出毫秒数；不允许为 NULL。
 * @return AT_OK 成功；AT_ERROR 表示 ms 为 NULL 或 g_tickPerSecond 为 0（时钟未初始化）。
 * @note 按 tick 数 * 1000 / g_tickPerSecond 换算，存在毫秒级整数截断；无副作用。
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
 * LiteOS 的 64 位时间接口（time64.h）不在 GN 的头文件搜索路径里，
 * 这里按 ABI 声明，避免引入整棵 SDK kernel 头。
 */
typedef struct {
    int64_t tvSec;  /**< 秒部分，自 1970-01-01 00:00:00 UTC 起算 */
    int64_t tvUsec; /**< 微秒部分 */
} AtDebugTimeval64;

/* SDK 提供的 64 位时间接口：参数语义与 POSIX 的 gettimeofday / localtime_r 相同。 */
extern int gettimeofday64(AtDebugTimeval64 *tv, void *timezone);
extern struct tm *localtime64_r(const int64_t *time, struct tm *result);

/**
 * @brief 读取本地日历时间。
 * @param dt 输出年月日时分秒；不允许为 NULL。
 * @return AT_OK 成功；AT_ERROR 表示参数为空、取时间失败或本地时间转换失败。
 * @note 先 gettimeofday64 取秒数，再 localtime64_r 转本地时间；输出时月份
 *       从 1 开始、年份已加 1900。运行在 AT 任务上下文，无副作用。
 */
int AtDebugGetDateTime(AtDateTime *dt)
{
    AtDebugTimeval64 tv;  /* 当前时间：秒 + 微秒 */
    struct tm local;      /* 本地时间分解结果 */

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
 * @brief 立即触发系统复位。
 * @param 无参数。
 * @return 恒为 AT_OK；正常复位后不会返回，返回值仅在复位未立即生效时可达。
 * @note 调用 SDK 的 reboot_system，复位原因记为应用主动复位
 *       （REBOOT_CAUSE_APPLICATION_SYSRESETREQ）；副作用是整机重启。
 */
int AtDebugReboot(void)
{
    reboot_system(REBOOT_CAUSE_APPLICATION_SYSRESETREQ);
    return AT_OK;
}

/* 日志暂停标志：1 = 已暂停，0 = 正常输出；由 AtDebugSetLogPaused 写，AtDebugGetLogPaused 读。 */
static int g_logPaused = 0;
/* 暂停前的 hilog 级别，恢复时回写；仅在 g_logPaused 由 0 变 1 时保存一次。 */
static uint8_t g_savedLevel = HILOG_LV_DEBUG;

/**
 * @brief 暂停或恢复 hilog 输出。
 * @param paused 非 0 表示暂停（把级别抬到 FATAL），0 表示恢复暂停前的级别。
 * @return AT_OK 成功；AT_ERROR 表示 HiLogSetLogLevel 被实现拒绝。
 * @note 副作用：修改全局 g_logPaused / g_savedLevel 与整机日志级别；重复暂停不会
 *       覆盖已保存的级别，未暂停时执行恢复为空操作。暂停期间仅 FATAL 级别日志仍输出。
 */
int AtDebugSetLogPaused(int paused)
{
    if (paused != 0) {
        if (!g_logPaused) {
            g_savedLevel = (uint8_t)HiLogGetLogLevel();
            g_logPaused = 1;
        }
        /*
         * hilog_lite 的 HiLogSetLogLevel 只接受 [HILOG_LV_DEBUG, HILOG_LV_MAX)，
         * 传 HILOG_LV_MAX 会被判为非法并返回 FALSE。这里把级别抬到 FATAL，
         * 等效屏蔽 FATAL 以下的全部 hilog 输出。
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
 * @brief 查询日志是否处于暂停状态。
 * @param 无参数。
 * @return 1 表示已暂停，0 表示正常输出。
 * @note 只读全局 g_logPaused；运行在 AT 任务上下文，可在中断中安全读取。
 */
int AtDebugGetLogPaused(void)
{
    return g_logPaused;
}
