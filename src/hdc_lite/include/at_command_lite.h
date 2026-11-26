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
 * @brief hdc_lite AT 命令模块的公共接口。
 *
 * 本头文件是厂商扩展入口：实现一个或多个 AtCmdHandler 函数，并在
 * AtVendorCmdRegister()（vendor/at_vendor_cmd.c）中用 AtCmdRegister()/
 * AtCmdRegisterTable() 注册。处理函数通过 AtRespPrintf()/AtRespText() 输出数据，
 * 返回 AT_OK 或 AT_ERROR；分发器负责追加结尾的 "OK"/"ERROR" 标记。
 *
 * 文件下半部分声明端口适配层契约：由各板级实现提供 UART 端口、AT 任务创建
 * 与调试数据（设备侧：vendor/hi3863；POSIX 主机侧：src/at_port_posix.c）。
 */

/* 头文件保护宏，防止同一编译单元重复包含本文件。 */
#ifndef AT_COMMAND_LITE_H
#define AT_COMMAND_LITE_H

#include <stddef.h>
#include <stdint.h>

#include "at_cfg.h"

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus 结束

/** 操作成功，值为 0。 */
#define AT_OK 0
/** 操作失败，值为 -1。 */
#define AT_ERROR (-1)
/** 空行：不发送任何响应，值为 -2。 */
#define AT_ERR_EMPTY (-2)
/** 命令行格式错误，值为 -3。 */
#define AT_ERR_SYNTAX (-3)
/** 命令行超过 AT_CFG_LINE_MAX（256 字节）被丢弃，值为 -4。 */
#define AT_ERR_OVERFLOW (-4)
/** 命令名未注册，值为 -5。 */
#define AT_ERR_NOT_FOUND (-5)
/** 命令表已满（AT_CFG_CMD_MAX = 32），值为 -6。 */
#define AT_ERR_FULL (-6)

/** 模块版本号字符串，由 AT^VERSION（也可写作 AT VERSION）上报。 */
#define AT_LITE_VERSION "1.1.0"

/**
 * @brief 传给命令处理函数的上下文。
 */
typedef struct {
    const char *name;   /**< 匹配到的命令名，不含 "AT "/"AT^" 前缀。 */
    char op;            /**< 操作符：'?' 查询、'=' 设置、'\0' 纯执行。 */
    const char *params; /**< '=' 之后的原始文本；没有时为 NULL。 */
} AtCmdCtx;

/**
 * @brief 命令处理函数签名。
 *
 * 处理函数用 AtRespPrintf()/AtRespText() 输出负载行，返回 AT_OK 或 AT_ERROR，
 * 由分发器追加 "\r\nOK" 或 "\r\nERROR"。
 */
typedef int (*AtCmdHandler)(const AtCmdCtx *ctx);

/**
 * @brief 一条已注册的 AT 命令表项。
 */
typedef struct {
    const char *name;     /**< 命令名，如 "VERSION" 对应 AT^VERSION。 */
    AtCmdHandler handler; /**< 执行函数。 */
    const char *help;     /**< 一行说明，由 AT^HELP 显示。 */
} AtCmdEntry;

/**
 * @brief 注册单条命令到全局命令表。
 *
 * @param name 命令名，如 "VERSION" 对应 AT^VERSION；长度须在 1..AT_CFG_CMD_NAME_MAX-1。
 * @param handler 执行函数，不能为 NULL。
 * @param help 一行说明，由 AT^HELP 显示；传 NULL 时按空串处理。
 * @return 成功返回 AT_OK；表满返回 AT_ERR_FULL；name/handler 非法或命令重名返回 AT_ERROR。
 * @note 全局命令表为静态数组（容量 AT_CFG_CMD_MAX = 32），非线程安全，须在收命令前注册。
 */
int AtCmdRegister(const char *name, AtCmdHandler handler, const char *help);

/**
 * @brief 批量注册命令，遇到第一条失败即停止并返回该错误码。
 *
 * @param entries 命令表项数组，不能为 NULL（为 NULL 返回 AT_ERROR）。
 * @param count 表项个数，为 0 时不注册任何命令并直接返回 AT_OK。
 * @return 全部成功返回 AT_OK；否则返回失败项对应的错误码。
 * @note 已成功注册的前缀项不会回滚。
 */
int AtCmdRegisterTable(const AtCmdEntry *entries, size_t count);

/** @brief 返回当前已注册的命令条数（内置 + 厂商），取值 0..AT_CFG_CMD_MAX。 */
size_t AtCmdCount(void);

/**
 * @brief 按序号取一条已注册表项，供 AT^HELP 等枚举使用。
 * @param index 序号，有效范围 [0, AtCmdCount())。
 * @return 表项指针；index 越界时返回 NULL。
 * @note 返回的是内部静态表的指针，命令注册完成后才调用。
 */
const AtCmdEntry *AtCmdGetEntry(size_t index);

/**
 * @brief 解析并执行一行命令。
 *
 * 识别形式（大小写不敏感）："AT"、"AT NAME"、"AT NAME?"、"AT NAME=PARAMS"，
 * 以及等价的 "AT+NAME[...]" 写法。响应（含结尾 "OK"/"ERROR" 标记）经 AT UART 发出。
 *
 * @param line 收到的一行文本；解析器会原地修改（插入结束符）。
 * @return AT_OK、AT_ERR_EMPTY（空行）、AT_ERR_SYNTAX、AT_ERR_NOT_FOUND 或处理函数返回值。
 * @note 在 AT 任务上下文调用；空行不产生任何输出，语法错误与未知命令回 "ERROR"。
 */
int AtCmdExecute(char *line);

/**
 * @brief 发送一行格式化响应，自动追加 CRLF；单行超过 AT_CFG_TEXT_MAX（192 字节）时截断。
 * @param fmt printf 风格格式串，不能为 NULL。
 * @param ... 格式串对应的可变参数。
 * @return 写入成功返回 AT_OK；vsnprintf 失败或串口写失败返回 AT_ERROR。
 * @note 内部使用栈上 192 字节缓冲；在 AT 任务上下文调用。
 */
int AtRespPrintf(const char *fmt, ...);

/**
 * @brief 原样发送一段响应文本，不追加 CRLF。
 * @param text 以 '\0' 结尾的文本，不能为 NULL。
 * @return 写入成功返回 AT_OK；串口写失败返回 AT_ERROR。
 * @note 直接转调 AtUartSend()；若已通过 AtUartSetSink() 重定向，则改由 sink 输出。
 */
int AtRespText(const char *text);

/**
 * @brief 系统堆内存池快照。
 */
typedef struct {
    uint32_t totalSize;   /**< 内存池总大小，单位字节。 */
    uint32_t usedSize;    /**< 已使用字节数。 */
    uint32_t freeSize;    /**< 空闲字节数。 */
    uint32_t maxFreeNode; /**< 最大空闲节点大小，单位字节。 */
    uint32_t usedNodeNum; /**< 已使用节点个数。 */
    uint32_t freeNodeNum; /**< 空闲节点个数。 */
    uint32_t waterLine;   /**< 内存使用水位线，单位字节；不支持统计时为 0。 */
} AtMemInfo;

/** 任务名缓冲区长度（字节，含结尾 '\0'），实际最多存 15 个字符。 */
#define AT_TASK_NAME_MAX 16

/**
 * @brief 单个任务的简要信息。
 */
typedef struct {
    uint32_t taskId;              /**< 任务 ID，由内核任务信息原样填入。 */
    char name[AT_TASK_NAME_MAX];  /**< 任务名，以 '\0' 结尾。 */
    uint16_t priority;            /**< 任务优先级，内核优先级数值原值。 */
    uint16_t status;              /**< 内核任务状态位，原样透传。 */
    uint32_t stackSize;           /**< 栈总大小，单位字节。 */
    uint32_t stackUsed;           /**< 当前栈用量，单位字节。 */
    uint32_t stackPeak;           /**< 栈使用峰值，单位字节。 */
    uint8_t overflow;             /**< 是否检测到栈溢出：1 表示溢出，0 表示无。 */
} AtTaskBrief;

/**
 * @brief 单个任务的 CPU 占用率。
 */
typedef struct {
    uint32_t taskId;              /**< 任务 ID，由内核任务信息原样填入。 */
    char name[AT_TASK_NAME_MAX];  /**< 任务名，以 '\0' 结尾。 */
    uint32_t percentX100;         /**< 占用率，单位百分之一百分比，取值 0..10000。 */
} AtTaskCpuUsage;

/**
 * @brief 设备时钟的日期时间，由 AT^TIME 上报。
 */
typedef struct {
    uint16_t year;  /**< 完整年份，如 2026。 */
    uint8_t month;  /**< 月份，取值 1..12。 */
    uint8_t day;    /**< 日，取值 1..31。 */
    uint8_t hour;   /**< 时，取值 0..23。 */
    uint8_t minute; /**< 分，取值 0..59。 */
    uint8_t second; /**< 秒，取值 0..59。 */
} AtDateTime;

/**
 * @brief 端口适配层：调试数据取数接口（设备侧基于 LOS_* 内核接口，主机侧为桩实现）。
 */
/**
 * @brief 取系统堆内存池快照。
 * @param info 输出结构，不能为 NULL；成功时字段单位见 AtMemInfo。
 * @return AT_OK 或 AT_ERROR（info 为空或内核取数失败）。
 * @note 设备侧基于 LOS_MemInfoGet / LOS_MemPoolSizeGet，主机侧为桩实现。
 */
int AtDebugGetMemInfo(AtMemInfo *info);
/**
 * @brief 遍历内核任务，填入任务的简要信息。
 * @param tasks 输出数组，不能为 NULL。
 * @param max tasks 的容量（条），一般传 AT_CFG_TASK_LIST_MAX。
 * @param count 输出实际条数（0..max），不能为 NULL。
 * @return AT_OK 或 AT_ERROR（任一指针为空）。
 * @note 设备侧逐个探测任务 ID，不存在的 ID 被跳过。
 */
int AtDebugGetTaskList(AtTaskBrief *tasks, size_t max, size_t *count);
/**
 * @brief 取整机 CPU 占用率（各非 Idle 任务占用之和）。
 * @param percentX100 输出占用率，单位百分之一百分比，取值 0..10000；不能为 NULL。
 * @return AT_OK 或 AT_ERROR（指针为空或内核取数失败）。
 * @note 内核以千分比返回，此处已换算为百分之一百分比。
 */
int AtDebugGetSystemCpuUsage(uint32_t *percentX100);
/**
 * @brief 取每个任务的 CPU 占用率。
 * @param usages 输出数组，不能为 NULL。
 * @param max usages 的容量（条），内部还会被 AT_CFG_TASK_LIST_MAX 限制。
 * @param count 输出实际条数，不能为 NULL。
 * @return AT_OK 或 AT_ERROR（指针为空或内核取数失败）。
 * @note 每项 percentX100 单位为百分之一百分比（0..10000）。
 */
int AtDebugGetTaskCpuUsage(AtTaskCpuUsage *usages, size_t max, size_t *count);
/**
 * @brief 取平台/SDK 版本字符串。
 * @param buf 输出缓冲区，不能为 NULL。
 * @param size 缓冲区字节数，不能为 0。
 * @return AT_OK 或 AT_ERROR；内容超长时按 snprintf 规则截断并保证以 '\0' 结尾。
 * @note 设备侧输出形如 "Hi3863(ws63v100) LiteOS <版本>"。
 */
int AtDebugGetPlatformInfo(char *buf, size_t size);
/**
 * @brief 取开机以来的运行时长。
 * @param ms 输出毫秒数，不能为 NULL。
 * @return AT_OK 或 AT_ERROR（指针为空或系统节拍频率为 0）。
 * @note 由 LOS_TickCountGet() 与 g_tickPerSecond 换算得到。
 */
int AtDebugGetUptimeMs(uint64_t *ms);
/**
 * @brief 取设备本地日历时间。
 * @param dt 输出结构，不能为 NULL；字段范围见 AtDateTime。
 * @return AT_OK 或 AT_ERROR（指针为空或底层时间接口失败）。
 * @note 设备侧使用 gettimeofday64() / localtime64_r()。
 */
int AtDebugGetDateTime(AtDateTime *dt);
/**
 * @brief 立即重启设备。
 * @return AT_OK 表示重启请求已发起（正常情况不返回）。
 * @note 设备侧调用 SDK 的 reboot_system(REBOOT_CAUSE_APPLICATION_SYSRESETREQ)。
 */
int AtDebugReboot(void);
/**
 * @brief 暂停或恢复 hilog 打印。
 * @param paused 非 0 表示暂停，0 表示恢复。
 * @return AT_OK 或 AT_ERROR（hilog 级别设置失败）。
 * @note 暂停时保存原级别并抬到 FATAL，恢复时还原；重复设置同一状态是幂等的。
 */
int AtDebugSetLogPaused(int paused);
/**
 * @brief 查询日志是否处于暂停状态。
 * @return 1 表示暂停，0 表示未暂停。
 * @note 只读，无副作用。
 */
int AtDebugGetLogPaused(void);

/**
 * @brief AT 任务主体签名。
 * @param arg 任务入参，由 AtTaskSpawn() 传入，当前实现传 NULL。
 * @return 无返回值。
 */
typedef void (*AtTaskBody)(void *arg);
/**
 * @brief 端口适配层：创建 AT 通道任务。
 *
 * 在 liteos_m 设备上创建内核任务（osThreadNew）；在 POSIX 主机上直接在调用线程
 * 执行 body 并等其结束后返回。
 *
 * @param body 任务主体函数，不能为 NULL。
 * @return AT_OK 或 AT_ERROR（任务创建失败）。
 * @note 任务名 / 栈大小 / 优先级取自 at_cfg.h 的 AT_CFG_TASK_NAME /
 *       AT_CFG_TASK_STACK_SIZE / AT_CFG_TASK_PRIORITY。
 */
int AtTaskSpawn(AtTaskBody body);

/**
 * @brief 注册内置命令（HELP..HIDUMPER）。
 * @return 全部成功返回 AT_OK；否则返回失败项的错误码。
 * @note 内部调用 AtCmdRegisterTable() 注册 at_cmd.c 中的静态命令表。
 */
int AtCmdRegisterBuiltins(void);

/**
 * @brief 厂商扩展钩子。
 *
 * 厂商在此实现自己的命令注册（AtCmdRegister()/AtCmdRegisterTable()）；该函数由
 * AtTaskInit() 在内置命令之后调用。参考实现：vendor/at_vendor_cmd.c。
 *
 * @return AT_OK 表示注册成功；其它值将使 AtTaskInit() 失败。
 * @note 未提供厂商实现时需返回 AT_OK。
 */
int AtVendorCmdRegister(void);

/**
 * @brief 一次性初始化：注册内置与厂商命令，再初始化 AT 串口。
 * @return 全部成功返回 AT_OK；任一步失败返回 AT_ERROR。
 * @note 在 AT 任务体内调用，失败日志在调度器启动后可输出。
 */
int AtTaskInit(void);

/**
 * @brief 创建收命令/分发任务。
 * @return 创建成功返回 AT_OK；AtTaskSpawn() 失败返回 AT_ERROR。
 * @note AtTaskInit() 在任务体内执行，这样初始化失败也能在调度器启动后打印日志。
 */
int AtTaskStartup(void);

/*
 * 内置命令实现：既由本模块的 AT 分发器调用，也由板级 AT 框架适配层复用
 * （如 vendor/hi3863/at_sdk_at_hi3863.c）。
 * 这些函数只输出负载行（格式对齐 L1 hidumper_lite），OK/ERROR 由调用方负责输出。
 */
/**
 * @brief 实现 AT^HELP：列出所有已注册命令及其一行说明。
 * @param ctx 命令上下文，由分发器传入，不能为 NULL；本命令不使用。
 * @return 固定返回 AT_OK。
 * @note 只输出负载行。
 */
int AtCmdHelp(const AtCmdCtx *ctx);
/**
 * @brief 实现 AT^VERSION：输出 SDK 版本、hdc_lite 版本与编译时间。
 * @param ctx 命令上下文，由分发器传入；本命令不使用。
 * @return 固定返回 AT_OK。
 * @note 只输出负载行。
 */
int AtCmdVersion(const AtCmdCtx *ctx);
/**
 * @brief 实现 AT^MEMINFO：按 Byte / KB / MB 三种单位输出内存统计。
 * @param ctx 命令上下文，由分发器传入；本命令不使用。
 * @return AT_OK 或 AT_ERROR（内存取数失败）。
 * @note MB 精确到百分之一 MB；只输出负载行。
 */
int AtCmdMemInfo(const AtCmdCtx *ctx);
/**
 * @brief 实现 AT^CPUINFO：输出整机与逐任务的 CPU 占用。
 * @param ctx 命令上下文，由分发器传入；本命令不使用。
 * @return AT_OK 或 AT_ERROR（CPU 取数失败）。
 * @note 只输出负载行。
 */
int AtCmdCpuInfo(const AtCmdCtx *ctx);
/**
 * @brief 实现 AT^TASKALLOC：输出任务列表，或按 "=<id>" 查询单个任务。
 * @param ctx 命令上下文；读取 op 与 params，不能为 NULL。
 * @return AT_OK 或 AT_ERROR（参数非法、取数失败或 ID 不存在）。
 * @note 只输出负载行。
 */
int AtCmdTaskAlloc(const AtCmdCtx *ctx);
/**
 * @brief 实现 AT^SETLOGPAUSE：暂停或恢复 hilog 打印并回显状态。
 * @param ctx 命令上下文；读取 op 与 params，不能为 NULL。
 * @return AT_OK 或 AT_ERROR（参数非法或设置失败）。
 * @note 只输出负载行。
 */
int AtCmdSetLogPause(const AtCmdCtx *ctx);
/**
 * @brief 实现 AT^TIME：输出设备日期时间，不可用时退化为运行时长。
 * @param ctx 命令上下文，由分发器传入；本命令不使用。
 * @return AT_OK 或 AT_ERROR（时间取数失败）。
 * @note 只输出负载行。
 */
int AtCmdTime(const AtCmdCtx *ctx);
/**
 * @brief 实现 AT^REBOOT：置重启挂起标志，由 AT 主循环在响应发出后执行重启。
 * @param ctx 命令上下文，由分发器传入；本命令不使用。
 * @return 固定返回 AT_OK。
 * @note 只输出负载行，并写全局变量 g_rebootPending。
 */
int AtCmdReboot(const AtCmdCtx *ctx);
/**
 * @brief 实现 AT^HIDUMPER：整机 dump，或按 -dc / -dm / -dt 输出单段。
 * @param ctx 命令上下文；读取 op 与 params，不能为 NULL。
 * @return AT_OK 或 AT_ERROR（段落取数失败或子参数非法）。
 * @note 输出负载行及各段标题。
 */
int AtCmdHidumper(const AtCmdCtx *ctx);

/*
 * dump 输出函数：只打印负载行（格式对齐 L1 hidumper_lite），不追加 OK/ERROR，
 * 由调用方决定如何收尾。同时被自研分发器和板级 AT 框架适配层复用。
 */
/**
 * @brief 输出整机 CPU 占用（一行）。
 * @return AT_OK 或取数失败时的 AT_ERROR。
 * @note 只输出负载行。
 */
int AtDumpCpuSummary(void);
/**
 * @brief 输出内存字节口径汇总（Unit: Byte + total/used/free/peek_size）。
 * @return AT_OK 或取数失败时的 AT_ERROR。
 * @note 只输出负载行。
 */
int AtDumpMemSummary(void);
/**
 * @brief 输出任务表（当前与 AtDumpTaskDetail 相同）。
 * @return AT_OK 或取数失败时的 AT_ERROR。
 * @note 只输出负载行。
 */
int AtDumpTaskSummary(void);
/**
 * @brief 输出 CPU 明细：整机占用 + 逐任务占用。
 * @return AT_OK 或任一段取数失败时的 AT_ERROR。
 * @note 只输出负载行。
 */
int AtDumpCpuDetail(void);
/**
 * @brief 输出内存明细：字节汇总 + os_resource 节点信息。
 * @return AT_OK 或取数失败时的 AT_ERROR。
 * @note 只输出负载行。
 */
int AtDumpMemDetail(void);
/**
 * @brief 输出任务表（当前与 AtDumpTaskSummary 相同）。
 * @return AT_OK 或取数失败时的 AT_ERROR。
 * @note 只输出负载行。
 */
int AtDumpTaskDetail(void);

/**
 * @brief 启动入口（liteos_m 上由 SYS_RUN 调用）。
 * @return 无返回值。
 * @note 内部调用 AtTaskStartup()，启动失败只打印错误日志。
 */
void AtTaskEntry(void);

#ifdef __cplusplus
}
#endif // __cplusplus 结束

#endif // AT_COMMAND_LITE_H 结束
