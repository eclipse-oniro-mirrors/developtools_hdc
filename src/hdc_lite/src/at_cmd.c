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
 * @brief 内置 AT 命令（CPU / 内存 / 任务 / 其它）与 AT 任务入口的实现：
 *        AtTaskInit() 完成命令注册与串口初始化，AtTaskEntry() 是 SYS_RUN
 *        启动钩子，AtTaskMain() 是“收行—分发”主循环。
 *
 * 内置命令集：
 *   AT^HELP          列出所有已注册命令
 *   AT^VERSION       设备软件版本
 *   AT^MEMINFO       系统 RAM 快照，按 B / KB / MB 三种单位输出
 *   AT^CPUINFO       每个任务（以及整机）的 CPU 占用
 *   AT^TASKALLOC     任务列表；带 "=<id>" 时只输出指定 ID 的任务
 *   AT^SETLOGPAUSE   暂停 hilog 打印；"=0" 恢复，"?" 查询
 *   AT^TIME          日期与时间（YYYY-MM-DD HH:MM:SS）
 *   AT^REBOOT        重启设备
 *   AT+HIDUMPER[?|=-dc|-dm|-dt]  整机 dump（cpu/mem/task）
 *
 * SDK 的 AT 解析器同时接受 "AT^NAME" 与 "AT+NAME" 两种写法。
 *
 * 所有调试数据都来自端口适配层（at_command_lite.h 中的 AtDebug* 接口），
 * 本文件不依赖具体内核。
 */

#include <stdlib.h>
#include <string.h>

#include "at_command_lite.h"
#include "at_log.h"
#include "at_uart.h"

#if defined(AT_CFG_TARGET_LITEOS_M)
#include "ohos_init.h"
#endif

/* 取数与输出用到的常量，避免魔鬼数字。 */
/* AT^TASKALLOC=<id> 允许的最大任务 ID，取值 0xFFFF（即 65535）。 */
#define AT_TASK_ID_MAX       0xFFFFU
/* 平台信息字符串缓冲区长度上限，单位字节，供 AtDebugGetPlatformInfo() 使用。 */
#define AT_PLATFORM_NAME_MAX 96U
/* 时间换算常量：1 秒的毫秒数，单位 ms。 */
#define AT_MS_PER_SECOND     1000U
/* 时间换算常量：1 分钟的毫秒数，单位 ms。 */
#define AT_MS_PER_MINUTE     60000U
/* 时间换算常量：1 小时的毫秒数，单位 ms。 */
#define AT_MS_PER_HOUR       3600000U
/* 时间换算常量：1 天的毫秒数，单位 ms，用于把 uptime 拆成“天”。 */
#define AT_MS_PER_DAY        86400000U

/* 取数接口不可用时的统一提示文本。 */
/* 内存取数接口（AtDebugGetMemInfo）失败时回显的内容。 */
#define AT_MSG_MEM_UNSUPPORTED  "mem info not supported"
/* CPU 取数接口（AtDebugGetSystemCpuUsage / AtDebugGetTaskCpuUsage）失败时回显的内容。 */
#define AT_MSG_CPU_UNSUPPORTED  "cpu info not supported"
/* 任务取数接口（AtDebugGetTaskList）失败时回显的内容。 */
#define AT_MSG_TASK_UNSUPPORTED "task info not supported"

/* 重启挂起标志：AtCmdReboot() 置 1 表示有重启请求，AtTaskMain() 在 "OK" 发出且
 * 延时 100 ms 后调用 AtDebugReboot() 并清零。仅这两个函数读写，初值 0（不重启）。 */
static int g_rebootPending = 0;

/* HIDUMPER 命令名：命令表项与 AT^HELP 的子命令展开处共用，避免重复字面量。 */
#define AT_CMD_NAME_HIDUMPER "HIDUMPER"

/* 内置命令表：九条内置命令的实现都在 at_command_lite.h 中导出，板级 AT 框架适配层
 * （vendor/hi3863/at_sdk_at_hi3863.c）直接复用同一份实现。
 * 每个表项依次为：命令名（不含 "AT^"/"AT+" 前缀）、处理函数、AT^HELP 显示的一行说明。
 * 该数组为只读常量，由 AtCmdRegisterBuiltins() 按数组顺序整表注册。 */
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

/* ---------------- dump 辅助函数：单条命令与 HIDUMPER 共用 ---------------- */

/* 段落标题与 L1 hidumper_lite 的 DumpAllInfo() 保持一致，整机 dump 与单段 dump 共用。 */
/* sys info 段落标题：SDK 版本 / hdc_lite 版本 / 编译时间。 */
#define AT_SYS_INFO_HEADER  "*********** sys info ***********"
/* cpu usage 段落标题：整机与逐任务 CPU 占用。 */
#define AT_CPU_USAGE_HEADER "*********** cpu usage ***********"
/* mem usage 段落标题：堆内存汇总或明细。 */
#define AT_MEM_USAGE_HEADER "*********** mem usage ***********"
/* task info 段落标题：任务表。 */
#define AT_TASK_INFO_HEADER "*********** task info ***********"

/* 任务表列头与数据行格式照 L1 hidumper_adapter_impl.c，只保留 WS63 的 TSK_INFO_S 能取到的列。
 * 列名沿用上游拼写（Satck*），输出内容与 AT_TASK_ROW_FMT 的占位符一一对应。 */
/* 列头文本：TID / 状态 / 优先级 / 栈大小 / 栈当前用量 / 栈峰值 / 溢出 / 任务名。 */
#define AT_TASK_COLUMNS \
    "TID  Status  Prio   StackSize  SatckCurrUsed   SatckPeakUsed   SatckOverFlow   taskName"
/* 数据行格式：%3d=TID，%6d=状态，%4d=优先级，0x%08x=栈大小（字节），
 * 0x%08x=栈当前用量（字节），0x%08x=栈峰值（字节），%7d=溢出标志（0/1），%s=任务名。 */
#define AT_TASK_ROW_FMT \
    "%3d  %6d  %4d  0x%08x   0x%08x       0x%08x      %7d        %s"

/**
 * @brief 把字节数换算成“百分之一 MB”的整数，避免小内存设备全部显示为 0 MB。
 * @param bytes 字节数，取值范围 0..UINT32_MAX。
 * @return 百分之一 MB 的数值（例如 1.28 MB 返回 128），向下取整。
 * @note 纯计算，无副作用；内部使用 64 位中间量，防止 bytes * 100 在 32 位上溢出。
 */
static uint32_t MemToMbX100(uint32_t bytes)
{
    return (uint32_t)(((uint64_t)bytes * 100U) / (1024U * 1024U));
}

/**
 * @brief 按 AT_TASK_ROW_FMT 输出单个任务的一行（TID / 状态 / 优先级 / 栈信息）。
 * @param task 任务简要信息，不能为 NULL；栈相关字段的单位均为字节。
 * @return 无返回值。
 * @note 在 AT 任务上下文运行，经 AtRespPrintf() 直接写 AT 串口（或重定向 sink），
 *       写失败时忽略返回值；列头与结尾的 OK/ERROR 由调用方负责。
 */
static void DumpTaskRow(const AtTaskBrief *task)
{
    (void)AtRespPrintf(AT_TASK_ROW_FMT,
        (int)task->taskId, (int)task->status, (int)task->priority,
        (unsigned)task->stackSize, (unsigned)task->stackUsed,
        (unsigned)task->stackPeak, (int)task->overflow, task->name);
}

/**
 * @brief 输出字节口径的内存块：先打印 "Unit: Byte"，再打印 total/used/free/peek_size 一行。
 * @param info 内存信息，不能为 NULL，由 AtDebugGetMemInfo() 填入。
 * @return 无返回值。
 * @note 四个数值的单位均为字节；peek_size 对应 info->waterLine（内存使用水位线，字节，
 *       不支持统计时为 0）。"peek_size" 为与 L1 hidumper 对齐的既有输出拼写。
 *       只打印负载行，不追加 OK/ERROR。
 */
static void DumpMemByteBlock(const AtMemInfo *info)
{
    (void)AtRespPrintf("Unit: Byte");
    (void)AtRespPrintf("total=%u,used=%u,free=%u,peek_size=%u",
        (unsigned)info->totalSize, (unsigned)info->usedSize,
        (unsigned)info->freeSize, (unsigned)info->waterLine);
}

/**
 * @brief 输出系统内存汇总：取数后打印字节口径的 total/used/free/waterLine。
 * @return AT_OK：取数并输出成功；AtDebugGetMemInfo() 失败时打印
 *         "mem info not supported" 并返回 AT_ERROR。
 * @note 局部变量 info 为 AtMemInfo 快照，各字段单位见结构体定义；
 *       只输出负载行，不追加 OK/ERROR。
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
 * @brief 输出内存明细：字节口径汇总 + os_resource 段（最大空闲节点、已用/空闲节点数）。
 * @return AT_OK：取数并输出成功；AtDebugGetMemInfo() 失败时打印
 *         "mem info not supported" 并返回 AT_ERROR。
 * @note max_free_node 单位为字节，used_nodes / free_nodes 单位为个，均来自
 *       AtDebugGetMemInfo() 的 AtMemInfo；只输出负载行。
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
 * @brief 输出整机 CPU 占用：取“百分之一百分比”（0..10000）后打印为 xx.yy%。
 * @return AT_OK：取数并输出成功；AtDebugGetSystemCpuUsage() 失败时打印
 *         "cpu info not supported" 并返回 AT_ERROR。
 * @note percentX100 为局部变量，整数部分 = /100、小数部分 = %100；
 *       只输出负载行，不追加 OK/ERROR。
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
 * @brief 打印 TID / TaskName / Usage 列头，再逐个任务输出 CPU 占用行。
 * @return AT_OK：取数并输出成功；AtDebugGetTaskCpuUsage() 失败时打印
 *         "cpu info not supported" 并返回 AT_ERROR。
 * @note usages 为栈上数组，最多容纳 AT_CFG_TASK_LIST_MAX（32）条；count 为实际任务数
 *       （0..AT_CFG_TASK_LIST_MAX）。Usage 由百分之一百分比格式化为 xx.yy%。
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
 * @brief 输出 CPU 明细：先整机占用，再逐任务占用明细。
 * @return AT_OK：两段都输出成功；任一段取数失败时返回对应的 AT_ERROR。
 * @note ret 为局部变量，保存整机段的返回值；本函数只输出负载行，
 *       OK/ERROR 由调用方追加。
 */
int AtDumpCpuDetail(void)
{
    /* 先输出整机占用，再输出每个任务的占用明细。 */
    int ret = AtDumpCpuSummary();
    if (ret != AT_OK) {
        return ret;
    }
    return DumpCpuTaskRows();
}

/**
 * @brief 输出整张任务表：先列头，再逐行输出每个任务。
 * @return AT_OK：取数并输出成功；AtDebugGetTaskList() 失败时打印
 *         "task info not supported" 并返回 AT_ERROR。
 * @note tasks 为栈上数组，最多容纳 AT_CFG_TASK_LIST_MAX（32）条；count 为实际条数
 *       （0..AT_CFG_TASK_LIST_MAX）；每行格式见 DumpTaskRow()。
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
 * @brief 输出任务汇总；当前实现与明细相同，都是整张任务表。
 * @return 同 DumpTaskTable()：AT_OK 或 AT_ERROR。
 * @note 为对齐 L1 hidumper 的 Summary/Detail 接口而保留；只输出负载行。
 */
int AtDumpTaskSummary(void)
{
    return DumpTaskTable();
}

/**
 * @brief 输出任务明细；当前实现与汇总相同，都是整张任务表。
 * @return 同 DumpTaskTable()：AT_OK 或 AT_ERROR。
 * @note 为对齐 L1 hidumper 的 Summary/Detail 接口而保留；只输出负载行。
 */
int AtDumpTaskDetail(void)
{
    return DumpTaskTable();
}

/* ------------------------------- 内置命令处理函数 ------------------------ */

/**
 * @brief 输出系统信息段：SDK 版本、hdc_lite 版本、编译时间。
 * @return 无返回值。
 * @note 与 L1 hidumper_adapter_impl.c 的 DumpSysInfo() 对齐；platform 为栈上缓冲区，
 *       长度 AT_PLATFORM_NAME_MAX（96 字节），SDK 版本取数失败时该行整行省略；
 *       编译时间取自 __DATE__ / __TIME__ 宏。只输出负载行。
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
 * @brief 实现 AT^HELP：打印 "usage:" 及所有已注册命令（内置 + 厂商）的用法行。
 * @param ctx 命令上下文；本命令不使用，可为任意非 NULL 值。
 * @return 固定返回 AT_OK（没有命令时也只打印 "usage:"）。
 * @note count 为局部变量，等于 AtCmdCount() 返回的已注册命令数；
 *       逐条用 AtCmdGetEntry() 取表项，按 "AT^%-11s %s" 输出。
 */
int AtCmdHelp(const AtCmdCtx *ctx)
{
    size_t count = AtCmdCount();

    (void)ctx;
    (void)AtRespPrintf("usage:");
    for (size_t i = 0; i < count; i++) {
        const AtCmdEntry *entry = AtCmdGetEntry(i);
        (void)AtRespPrintf("AT^%-11s %s", entry->name, entry->help);
        /* HIDUMPER 的三种参数形式不是独立表项，在此展开，保证 HELP 覆盖需求清单。 */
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
 * @brief 实现 AT^VERSION：输出系统信息段（SDK 版本 / hdc_lite 版本 / 编译时间）。
 * @param ctx 命令上下文；未使用，可为任意值。
 * @return 固定返回 AT_OK。
 * @note 实际内容由 DumpSysInfo() 打印；只输出负载行。
 */
int AtCmdVersion(const AtCmdCtx *ctx)
{
    (void)ctx;
    DumpSysInfo();
    return AT_OK;
}

/**
 * @brief 实现 AT^MEMINFO：按 Byte、KB、MB 三种单位输出内存 total/used/free。
 * @param ctx 命令上下文；未使用，可为任意值。
 * @return AT_OK：取数并输出成功；AtDebugGetMemInfo() 失败时打印
 *         "mem info not supported" 并返回 AT_ERROR。
 * @note info 为 AtMemInfo 快照（大小为字节，节点数为个）；totalMbX100 / usedMbX100 /
 *       freeMbX100 为局部变量，分别缓存三种总量的“百分之一 MB”值（见 MemToMbX100），
 *       MB 行输出形如 1.28；KB 行由字节整除 1024 得到。只输出负载行。
 */
int AtCmdMemInfo(const AtCmdCtx *ctx)
{
    /* 内存快照，各字段单位见 AtMemInfo。 */
    AtMemInfo info;
    /* 三个总量的“百分之一 MB”缓存，由 MemToMbX100() 换算，仅用于 MB 段输出。 */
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
 * @brief 实现 AT^CPUINFO：输出整机 CPU 占用和每个任务的占用。
 * @param ctx 命令上下文；未使用，可为任意值。
 * @return AtDumpCpuDetail() 的返回值：AT_OK 或 AT_ERROR。
 * @note 直接复用 AtDumpCpuDetail()（需求：查看各个 task 的 CPU 占用信息）；
 *       只输出负载行。
 */
int AtCmdCpuInfo(const AtCmdCtx *ctx)
{
    (void)ctx;
    /* 整机占用，随后是每个 task 的占用明细。 */
    return AtDumpCpuDetail();
}

/**
 * @brief 实现 AT^TASKALLOC=<id>：只输出指定任务 ID 的那一行栈占用信息。
 * @param param '=' 之后的原始参数文本，要求为纯十进制数字串；不能为 NULL。
 * @return AT_OK：找到并输出；参数非法、取数失败或 ID 不存在时返回 AT_ERROR。
 * @note end 用于校验整串是否都被消费；id 由 strtoul 解析，超过 AT_TASK_ID_MAX（65535）
 *       视为非法（"4abc"、空串、负数都会命中）。tasks / count 为栈上取数缓冲与实际条数；
 *       找不到时打印 "task <id> not found"。只输出列头与一行负载。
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
 * @brief 实现 AT^TASKALLOC：带非空 "=<id>" 时输出单个任务，否则输出完整任务表。
 * @param ctx 命令上下文；op 为 '=' 且 params 为非空字符串时按 ID 查询。
 * @return 单任务时返回 DumpTaskById() 的结果，否则返回 AtDumpTaskSummary() 的结果。
 * @note ctx 未做 NULL 校验，由分发器保证传入有效指针；只输出负载行。
 */
int AtCmdTaskAlloc(const AtCmdCtx *ctx)
{
    if (ctx->op == '=' && ctx->params != NULL && ctx->params[0] != '\0') {
        return DumpTaskById(ctx->params);
    }
    return AtDumpTaskSummary();
}

/**
 * @brief 实现 AT^SETLOGPAUSE：暂停或恢复 hilog 打印，并回显当前状态。
 * @param ctx 命令上下文；op 为 '=' 时从 params 取 "1"/"on" 或 "0"/"off"；
 *        op 为 '\0'（纯执行）表示暂停；op 为 '?' 只查询，不改变状态。
 * @return AT_OK：设置或查询成功；参数非法或 AtDebugSetLogPaused() 失败时返回 AT_ERROR。
 * @note p 为 params 的别名（可能为 NULL）；paused 为局部变量，1=暂停、0=恢复；
 *       结尾固定回显 "log paused=<0|1>, AT^SETLOGPAUSE=0 resumes"。
 */
int AtCmdSetLogPause(const AtCmdCtx *ctx)
{
    if (ctx->op == '=') {
        /* p 指向 '=' 之后的原始参数，可能为 NULL。 */
        const char *p = ctx->params;
        /* 解析结果：1=暂停，0=恢复。 */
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
        /* 命令语义即"暂停"；AT^SETLOGPAUSE? 只查询不改变状态。 */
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
 * @brief 实现 AT^TIME：优先输出设备日历时间，不可用时退化为开机运行时长。
 * @param ctx 命令上下文；未使用，可为任意值。
 * @return AT_OK：输出成功；日历时间与运行时长都取不到时打印 "time not supported"
 *         并返回 AT_ERROR。
 * @note dt 为日历时间快照，ms 为局部变量（单位 ms）。日历路径来自 AtDebugGetDateTime()，
 *       输出 YYYY-MM-DD HH:MM:SS；退化路径来自 AtDebugGetUptimeMs()，按“天 时:分:秒”输出。
 *       只输出负载行。
 */
int AtCmdTime(const AtCmdCtx *ctx)
{
    /* 设备日历时间快照，各字段取值范围见 AtDateTime。 */
    AtDateTime dt;
    /* 运行时长，单位 ms；仅在日历时间不可用时使用。 */
    uint64_t ms = 0;

    (void)ctx;
    if (AtDebugGetDateTime(&dt) == AT_OK) {
        (void)AtRespPrintf("%04u-%02u-%02u %02u:%02u:%02u",
            (unsigned)dt.year, (unsigned)dt.month, (unsigned)dt.day,
            (unsigned)dt.hour, (unsigned)dt.minute, (unsigned)dt.second);
        return AT_OK;
    }
    /* 设备时间不可用时退回运行时长。 */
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
 * @brief 实现 AT^REBOOT：回显 "system will reboot" 并置重启挂起标志。
 * @param ctx 命令上下文；未使用，可为任意值。
 * @return 固定返回 AT_OK（真正重启由 AtTaskMain() 在 OK 发出后执行）。
 * @note 写全局变量 g_rebootPending = 1，保证 "OK" 标记先于重启发出；
 *       除串口输出外无其它副作用。
 */
int AtCmdReboot(const AtCmdCtx *ctx)
{
    (void)ctx;
    (void)AtRespPrintf("system will reboot");
    g_rebootPending = 1;
    return AT_OK;
}

/**
 * @brief 实现 AT^HIDUMPER：整机 dump，或按 -dc / -dm / -dt 输出单个段落。
 * @param ctx 命令上下文；op 为 '=' 且子参数非空时按 -dc/-dm/-dt 选择段落，否则整机 dump。
 * @return AT_OK：输出成功；段落取数失败返回 AT_ERROR；子参数无法识别时打印用法并返回 AT_ERROR。
 * @note sub 为指向子参数的指针（op 不为 '=' 时为 NULL）；ret 为局部变量，保存各段落返回值。
 *       整机顺序与 L1 DumpAllInfo() 一致：sys info → cpu usage → mem usage → task info；
 *       -dc = CPU 明细、-dm = 内存明细、-dt = 任务明细。
 */
int AtCmdHidumper(const AtCmdCtx *ctx)
{
    /* 子参数：形如 "-dc"/"-dm"/"-dt"，非 '=' 操作时为 NULL。 */
    const char *sub = (ctx->op == '=') ? ctx->params : NULL;
    /* 各段落的执行结果。 */
    int ret;

    if (sub == NULL || sub[0] == '\0' || ctx->op == '?') {
        /* 与 L1 DumpAllInfo() 一致：sys info → cpu usage → mem usage → task info。 */
        (void)AtRespPrintf(AT_SYS_INFO_HEADER);
        DumpSysInfo();
        (void)AtRespPrintf(AT_CPU_USAGE_HEADER);
        ret = AtDumpCpuDetail();
        if (ret != AT_OK) {
            return ret;
        }
        (void)AtRespPrintf(AT_MEM_USAGE_HEADER);
        ret = AtDumpMemSummary();
        if (ret != AT_OK) {
            return ret;
        }
        (void)AtRespPrintf(AT_TASK_INFO_HEADER);
        return AtDumpTaskDetail();
    }
    /* -dc/-dm/-dt 参数风格与 hidumper_lite（L0/L1 组件）一致。 */
    if (strcmp(sub, "-dc") == 0) {
        (void)AtRespPrintf(AT_CPU_USAGE_HEADER);
        return AtDumpCpuDetail();
    }
    if (strcmp(sub, "-dm") == 0) {
        (void)AtRespPrintf(AT_MEM_USAGE_HEADER);
        return AtDumpMemDetail();
    }
    if (strcmp(sub, "-dt") == 0) {
        (void)AtRespPrintf(AT_TASK_INFO_HEADER);
        return AtDumpTaskDetail();
    }
    (void)AtRespPrintf("usage: AT+HIDUMPER[?|=-dc|-dm|-dt]");
    return AT_ERROR;
}

/* ------------------------------- 启动入口与主循环 ---------------------- */

/**
 * @brief 把内置命令表 g_builtinCmds 整表注册到全局命令表。
 * @return 全部成功返回 AT_OK；否则返回 AtCmdRegisterTable() 的失败错误码（如 AT_ERR_FULL）。
 * @note 数组长度由 sizeof 计算（当前 9 条），须在开始收命令前完成注册。
 */
int AtCmdRegisterBuiltins(void)
{
    return AtCmdRegisterTable(g_builtinCmds, sizeof(g_builtinCmds) / sizeof(g_builtinCmds[0]));
}

/**
 * @brief 一次性初始化：日志后端 → 内置命令 → 厂商命令 → AT 串口。
 * @return 全部成功返回 AT_OK；任一步失败打印错误日志并返回 AT_ERROR。
 * @note 在 AT 任务体内调用（调度器已启动），失败日志可正常输出；串口参数取自
 *       at_cfg.h 的 AT_CFG_UART_PORT / AT_CFG_UART_BAUD；AtLogInit() 可重复调用。
 */
int AtTaskInit(void)
{
    AtLogInit();
    /* 注册门禁：板级 SDK AT 钩子（at_sdk_at_hi3863.c 的 at_custom_cmd_register）
     * 与本任务的启动顺序不保证，两边都先判空再注册（注册非幂等，重名会失败）。
     * 先到者完成注册，后到者跳过；注册过程无阻塞调用，单核上不会被打断。 */
    if (AtCmdCount() == 0) {
        if (AtCmdRegisterBuiltins() != AT_OK) {
            AT_LOG_ERROR("register builtin commands failed");
            return AT_ERROR;
        }
        if (AtVendorCmdRegister() != AT_OK) {
            AT_LOG_ERROR("register vendor commands failed");
            return AT_ERROR;
        }
    }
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
 * @brief AT 任务主体：初始化日志与通道后，进入“收行 → 解析执行 → 处理重启”死循环。
 * @param arg 任务入参，未使用。
 * @return 无返回值；串口接收发生致命错误时跳出循环，任务随之结束。
 * @note 运行在独立的 AT 任务上下文；line 为栈上收行缓冲（AT_CFG_LINE_MAX = 256 字节）。
 *       AtUartRecvLine() 返回 AT_ERR_EMPTY 时空轮询继续，AT_ERR_OVERFLOW 时回 "ERROR" 丢弃，
 *       其它非 AT_OK 视为致命错误。收到命令行后交给 AtCmdExecute() 解析并回 OK/ERROR；
 *       g_rebootPending 置位时先延时 100 ms 让串口发送队列排空，再调用 AtDebugReboot()。
 */
static void AtTaskMain(void *arg)
{
    /* 收行缓冲区：存放去掉 '\r' 后的一行命令，最多 AT_CFG_LINE_MAX（256）字节。 */
    char line[AT_CFG_LINE_MAX];
    (void)arg;
    /* 日志后端与会话初始化都放在任务体内完成：此时调度器已启动，输出不会丢。
     * AtLogInit() 由 AtTaskInit() 统一调用，此处只需先设置日志级别。 */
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
            /* 等 "OK" 标记从串口发完再重启，避免重启把回复截断。 */
            AtUartPortIdle(100);
            g_rebootPending = 0;
            if (AtDebugReboot() != AT_OK) {
                AT_LOG_ERROR("reboot not supported");
            }
        }
    }
}

/**
 * @brief 创建 AT 收命令任务（此处不做初始化）。
 * @return AT_OK：任务创建成功；AtTaskSpawn() 失败时打印错误日志并返回 AT_ERROR。
 * @note 只负责建任务：初始化放在 AtTaskMain() 内，失败日志才能在调度器启动后可见。
 */
int AtTaskStartup(void)
{
    /* 只负责建任务：初始化由 AtTaskMain 在调度器内完成，失败日志才可见。 */
    if (AtTaskSpawn(AtTaskMain) != AT_OK) {
        AT_LOG_ERROR("spawn AT task failed");
        return AT_ERROR;
    }
    return AT_OK;
}

/**
 * @brief 启动入口（liteos_m 上由 SYS_RUN 调用）：调用 AtTaskStartup() 创建 AT 任务。
 * @return 无返回值。
 * @note 在系统启动阶段（调度器启动后）执行；启动失败只打印错误日志，不向上返回。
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
