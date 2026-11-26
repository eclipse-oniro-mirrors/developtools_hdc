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
 * @brief 把 hdc_lite 的 AT 命令注册进 WS63 SDK 自带的 AT 框架（板级 AT 口 UART0）。
 *
 * 板子只有一路可用的 USB 串口，SDK 的 AT 引擎已经占用它；把命令注册进去，
 * 用户即可在同一个口上直接下发下面 12 种命令形式（对应命令表 9 个表项：
 * TASKALLOC / SETLOGPAUSE / HIDUMPER 的带参与查询形式共用同一表项），
 * 无需额外的 UART 与 AT 栈：
 *
 *   AT^HELP                      展示所有 AT 命令名称
 *   AT^VERSION                   设备软件版本号
 *   AT^MEMINFO                   系统总 RAM 与剩余空间（B/KB/MB）
 *   AT^CPUINFO                   各 task 的 CPU 占用
 *   AT^TASKALLOC[=<id>]          指定 taskID 的内存占用（缺省列出全部）
 *   AT^SETLOGPAUSE[?|=0|=1]      暂停 hiviewlog 日志打印（=0 恢复）
 *   AT^TIME                      年月日时分秒
 *   AT^REBOOT                    系统重启
 *   AT+HIDUMPER?                 整机 CPU、整机内存、每个 task 的信息
 *   AT+HIDUMPER=-dc              整机 CPU 占用
 *   AT+HIDUMPER=-dm              整机内存占用
 *   AT+HIDUMPER=-dt              所有 task 信息
 *
 * 注意：SDK 的 AT 解析器只接受 "AT+NAME" / "AT^NAME" 前缀，"AT NAME"（空格）
 * 会被判为格式错误。命令名匹配与前缀无关，因此 AT^XXX 与 AT+XXX 等价。
 *
 * 厂商命令自动桥接：内置 9 条命令在下面的 g_hdcLiteTable 手工登记；
 * vendor/at_vendor_cmd.c 注册的厂商命令在运行期从自研注册表读出，
 * 生成 SDK 表项后与内置表合并成一张表一次注册（见 at_custom_cmd_register）。
 * 厂商新增命令只改 at_vendor_cmd.c，本文件与两条通道均自动生效。
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "cmsis_os2.h"

#include "at_command_lite.h"
#include "at_log.h"
#include "at_uart.h"

/*
 * 与 SDK AT 框架对接所需的最小 ABI 声明。
 *
 * 不直接包含 <at.h>：它连带引入 securec/soc_osal 等一整套头文件路径，而这些
 * 路径只存在于 SDK 自己的 cmake 中，不在 developtools 的 GN include 路径里，
 * 直接包含会编译失败。下列结构体与 at.h 逐字段一致（字段顺序、位宽、类型均
 * 相同），前提是当前产品未开启 CONFIG_AT_SUPPORT_QUERY（已由 mconfig.h 确认
 * 未定义）。
 */

/* SDK AT 回调返回值类型：0 = 成功，-1 = 失败。 */
typedef int32_t AtSdkRet;

/* 单个参数语法元素：描述命令中第 N 个参数的类型、属性与解析结果落点。 */
typedef struct {
    uint32_t type : 4;       /**< 语法元素类型：1 = 字符串（AT_SDK_SYNTAX_TYPE_STRING）；4 bit */
    uint32_t last : 1;       /**< 是否为语法表最后一项：1 = 结束；1 bit */
    uint32_t attribute : 12; /**< 属性位图：AT_SDK_ATTR_* 的按位或；12 bit */
    uint32_t offset : 15;    /**< 解析结果在参数结构体中的字节偏移（见 offsetof）；15 bit */
    union {
        struct {
            int32_t minVal;   /**< 整数参数的取值下限（本文件未使用整数语法） */
            int32_t maxVal;   /**< 整数参数的取值上限（本文件未使用整数语法） */
        } intRange;
        struct {
            uint32_t maxLength; /**< 字符串参数的最大长度，单位：字节 */
        } string;
    } entry;                  /**< 按 type 选择生效的取值描述，字符串类型用 string */
} AtSdkSyntax;

/* 命令表项：描述一条 AT 命令的名字、ID、参数语法与四个操作回调。 */
typedef struct {
    const char *name;                  /**< 命令名，不含 "AT+"/"AT^" 前缀 */
    const uint16_t cmdId;              /**< 命令 ID，仅作标识，取值见 AT_SDK_CMD_ID_* */
    const uint16_t attribute;          /**< 命令级属性位图，本文件全部填 0 */
    const AtSdkSyntax *syntax;         /**< 参数语法表首地址；NULL 表示不接受参数 */
    AtSdkRet (*cmd)(void);             /**< 无参执行回调，对应 "AT^NAME" */
    AtSdkRet (*set)(const void *arg);  /**< 带参执行回调，对应 "AT^NAME=..."，arg 为解析结果结构体 */
    AtSdkRet (*read)(void);            /**< 查询回调，对应 "AT^NAME?"；NULL 表示不支持查询 */
    AtSdkRet (*test)(void);            /**< 测试回调，对应 "AT^NAME=?"；本文件全部为 NULL */
} AtSdkCmdEntry;

/*
 * SDK AT 框架接口（由 SDK 的 AT 组件提供）：
 * - uapi_at_cmd_table_register：注册命令表；table 为表首地址，len 为表项数，
 *   structMaxSize 为带参命令参数结构体的最大字节数（框架按此尺寸拷贝解析结果）。
 * - uapi_at_report：向 AT 通道输出一行文本，相当于一条 AT 应答负载。
 */
int32_t uapi_at_cmd_table_register(const AtSdkCmdEntry *table, uint32_t len, uint32_t structMaxSize);
void uapi_at_report(const char *str);

/*
 * 语法类型与属性常量：取值与 SDK 的 at.h / at_config.h 保持一致，改动会破坏 ABI。
 *   AT_SDK_SYNTAX_TYPE_STRING  1      语法类型：字符串
 *   AT_SDK_ATTR_OPTIONAL       0x0002 该参数可省略
 *   AT_SDK_ATTR_MAX_LENGTH     0x0020 启用 maxLength 长度校验，超长即判参数错误
 *   AT_SDK_ATTR_FIX_CASE       0x0080 标识字符串允许大小写混合，解析时不做大写转换
 *   AT_SDK_RET_OK              0       回调成功，框架向串口回 OK
 *   AT_SDK_RET_ERR            -1       回调失败，框架向串口回 ERROR
 */
#define AT_SDK_SYNTAX_TYPE_STRING 1
#define AT_SDK_ATTR_OPTIONAL 0x0002
#define AT_SDK_ATTR_MAX_LENGTH 0x0020
#define AT_SDK_ATTR_FIX_CASE 0x0080
#define AT_SDK_RET_OK 0
#define AT_SDK_RET_ERR (-1)

/*
 * 命令 ID：仅用于标识命令，取值 0x5A01..0x5A09，避开 SDK 平台命令的占用区间。
 * 依次对应 HELP / VERSION / MEMINFO / CPUINFO / TASKALLOC /
 * SETLOGPAUSE / TIME / REBOOT / HIDUMPER。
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
 * 延时复位参数：先把 "system will reboot" 与框架的 OK 送完，再真正复位。
 * - AT_SDK_REBOOT_DELAY_MS：复位前等待时间，单位 ms，取值 200，为串口送出应答留出余量；
 * - AT_SDK_REBOOT_TASK_NAME：复位任务名，仅用于在任务列表中识别该任务；
 * - AT_SDK_REBOOT_TASK_STACK：复位任务栈大小，单位字节，取值 2048。
 */
#define AT_SDK_REBOOT_DELAY_MS 200U
#define AT_SDK_REBOOT_TASK_NAME "at_reboot"
#define AT_SDK_REBOOT_TASK_STACK 2048U

/* 单字符串参数的最大长度，单位：字节；需容纳 "-dc"/"-dm"/"-dt"、taskID 数字串与 "0"/"1"。 */
#define AT_SDK_OPTION_MAX_LEN 8U

/*
 * SDK 解析器把参数填入该结构：首字段是参数位图（框架约定，本文件不读取），
 * 字符串类参数通过 syntax 的 offset 写到 option 指针。
 */
typedef struct {
    uint32_t paraMap;   /**< 参数位图：每一位对应一个语法参数是否出现，本文件未使用 */
    const char *option; /**< 解析出的字符串参数；参数省略时为 NULL，仅在回调期间有效 */
} AtSdkStringArgs;

/*
 * 单字符串可选参数的语法表，供 TASKALLOC / SETLOGPAUSE / HIDUMPER 三条命令共用。
 * 语义：最长 AT_SDK_OPTION_MAX_LEN（8）字节、允许省略，并声明了 MAX_LENGTH
 * （长度校验）与 FIX_CASE（保持原样，不做大写转换）两个属性；因此 "-dc"、
 * "on"/"off" 等小写参数能原样到达 handler，由 handler 用 strcmp 逐字比较。
 * 解析结果按 offset 写入 AtSdkStringArgs.option；表项 last = 1 表示语法结束。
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
 * @brief 把一行文本送到 SDK AT 通道，作为 hdc_lite 的输出回调使用。
 * @param text 待输出文本，须以 '\0' 结尾；不允许为 NULL（由调用方保证）。
 * @return 无返回值。
 * @note 运行在 SDK 的 AT 任务上下文，内部调用 uapi_at_report() 写串口；
 *       串口发送可能阻塞当前任务，不可在中断中调用。
 */
static void SdkReport(const char *text)
{
    uapi_at_report(text);
}

/**
 * @brief 在 SDK AT 通道上执行一个 hdc_lite 命令，把命令负载重定向到 AT 通道。
 * @param handler hdc_lite 命令处理函数；为 NULL 时直接返回失败。
 * @param op 操作符：'\0' 表示无参数，'=' 表示带参，'?' 表示查询。
 * @param params 参数字符串（"=..."/"?..." 之后的部分）；无参数时传 NULL。
 * @return AT_SDK_RET_OK 表示 handler 返回 AT_OK；AT_SDK_RET_ERR 表示失败。
 * @note 副作用：执行期间把全局输出 sink 设为 SdkReport，执行完立即恢复为 NULL，
 *       因此不可重入；OK/ERROR 由 SDK 框架在回调返回后统一处理（at_proc_need_exit）。
 */
static AtSdkRet SdkRun(int (*handler)(const AtCmdCtx *), char op, const char *params)
{
    AtCmdCtx ctx; /* 传给 handler 的命令上下文：op 与 params 由本函数填写 */
    int ret;      /* handler 返回值：AT_OK 或 AT_ERROR */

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
 * @brief 执行一条无参数命令，是 SdkRun 的简化封装。
 * @param handler 无参数命令处理函数，不允许为 NULL。
 * @return AT_SDK_RET_OK 成功；AT_SDK_RET_ERR 失败。
 * @note 等价于 SdkRun(handler, '\0', NULL)，上下文与副作用同 SdkRun。
 */
static AtSdkRet SdkRunSimple(int (*handler)(const AtCmdCtx *))
{
    return SdkRun(handler, '\0', NULL);
}

/**
 * @brief 从框架传入的参数结构体中取出字符串参数。
 * @param arg SDK 按 syntax 填好的 AtSdkStringArgs 指针；允许为 NULL。
 * @return 字符串参数指针；arg 为 NULL 时返回 NULL（视作未带参数）。
 * @note 纯读取，无副作用；返回的指针指向框架内部缓冲，仅在回调期间有效，不应保存。
 */
static const char *SdkArgsOption(const void *arg)
{
    const AtSdkStringArgs *args = (const AtSdkStringArgs *)arg;
    return (args == NULL) ? NULL : args->option;
}

/**
 * @brief 处理 AT^HELP / AT^HELP?：列出全部命令名。
 * @return AT_SDK_RET_OK 成功（框架回 OK）；AT_SDK_RET_ERR 失败（框架回 ERROR）。
 * @note 无参数；响应经 uapi_at_report 输出，运行在 SDK AT 任务上下文。
 */
static AtSdkRet SdkHelp(void)
{
    return SdkRunSimple(AtCmdHelp);
}

/**
 * @brief 处理 AT^VERSION / AT^VERSION?：输出设备软件版本号。
 * @return AT_SDK_RET_OK 成功；AT_SDK_RET_ERR 失败。
 * @note 无参数；响应经 uapi_at_report 输出，运行在 SDK AT 任务上下文。
 */
static AtSdkRet SdkVersion(void)
{
    return SdkRunSimple(AtCmdVersion);
}

/**
 * @brief 处理 AT^MEMINFO / AT^MEMINFO?：输出系统总内存与剩余空间。
 * @return AT_SDK_RET_OK 成功；AT_SDK_RET_ERR 失败。
 * @note 无参数；响应经 uapi_at_report 输出，运行在 SDK AT 任务上下文。
 */
static AtSdkRet SdkMemInfo(void)
{
    return SdkRunSimple(AtCmdMemInfo);
}

/**
 * @brief 处理 AT^CPUINFO / AT^CPUINFO?：输出各任务的 CPU 占用。
 * @return AT_SDK_RET_OK 成功；AT_SDK_RET_ERR 失败。
 * @note 无参数；响应经 uapi_at_report 输出，运行在 SDK AT 任务上下文。
 */
static AtSdkRet SdkCpuInfo(void)
{
    return SdkRunSimple(AtCmdCpuInfo);
}

/**
 * @brief 处理 AT^TIME / AT^TIME?：输出年月日时分秒。
 * @return AT_SDK_RET_OK 成功；AT_SDK_RET_ERR 失败。
 * @note 无参数；读取系统日历时间，响应经 uapi_at_report 输出。
 */
static AtSdkRet SdkTime(void)
{
    return SdkRunSimple(AtCmdTime);
}

/**
 * @brief 处理 AT^TASKALLOC（无参数形式）：列出全部任务的栈与内存占用。
 * @return AT_SDK_RET_OK 成功；AT_SDK_RET_ERR 失败。
 * @note 无参数；handler 内部按“未指定 taskID”处理。
 */
static AtSdkRet SdkTaskAlloc(void)
{
    return SdkRunSimple(AtCmdTaskAlloc);
}

/**
 * @brief 处理 AT^TASKALLOC=<id>：只查询指定 taskID 的占用。
 * @param arg SDK 填充的 AtSdkStringArgs，option 为 taskID 数字串；允许为 NULL。
 * @return AT_SDK_RET_OK 成功；AT_SDK_RET_ERR 失败。
 * @note option 为 NULL 时等价于无参数形式，由 handler 列出全部任务。
 */
static AtSdkRet SdkSetTaskAlloc(const void *arg)
{
    return SdkRun(AtCmdTaskAlloc, '=', SdkArgsOption(arg));
}

/**
 * @brief 处理 AT^SETLOGPAUSE（无参数形式）：暂停 hiviewlog 日志打印。
 * @return AT_SDK_RET_OK 成功；AT_SDK_RET_ERR 失败。
 * @note 无参数；handler 内部按“暂停”处理（与 "=1" 等效）。
 */
static AtSdkRet SdkLogPause(void)
{
    return SdkRunSimple(AtCmdSetLogPause);
}

/**
 * @brief 处理 AT^SETLOGPAUSE?：查询当前是否处于日志暂停状态。
 * @return AT_SDK_RET_OK 成功；AT_SDK_RET_ERR 失败。
 * @note 以 '?' 调用 handler，只读全局暂停标志，不改日志级别。
 */
static AtSdkRet SdkQueryLogPause(void)
{
    return SdkRun(AtCmdSetLogPause, '?', NULL);
}

/**
 * @brief 处理 AT^SETLOGPAUSE=1|0：暂停或恢复 hiviewlog 日志打印。
 * @param arg SDK 填充的 AtSdkStringArgs，option 为 "1"/"on"（暂停）或 "0"/"off"（恢复）；
 *            允许为 NULL（此时 handler 按参数非法处理）。
 * @return AT_SDK_RET_OK 成功；AT_SDK_RET_ERR 参数非法或设置失败。
 * @note 副作用：修改 hilog 输出级别（全局状态），影响整机日志输出。
 */
static AtSdkRet SdkSetLogPause(const void *arg)
{
    return SdkRun(AtCmdSetLogPause, '=', SdkArgsOption(arg));
}

/**
 * @brief 处理 AT+HIDUMPER / AT+HIDUMPER?：输出整机 CPU、内存与任务概览。
 * @return AT_SDK_RET_OK 成功；AT_SDK_RET_ERR 失败。
 * @note 无参数；响应经 uapi_at_report 输出，运行在 SDK AT 任务上下文。
 */
static AtSdkRet SdkHidumper(void)
{
    return SdkRunSimple(AtCmdHidumper);
}

/**
 * @brief 处理 AT+HIDUMPER=-dc|-dm|-dt：只输出指定类型的整机信息。
 * @param arg SDK 填充的 AtSdkStringArgs，option 为 "-dc"（CPU）、"-dm"（内存）
 *            或 "-dt"（任务）；允许为 NULL。
 * @return AT_SDK_RET_OK 成功；AT_SDK_RET_ERR 参数非法或查询失败。
 * @note 参数由 handler 用 strcmp 逐字比较（区分大小写）："-dc" 输出 CPU、
 *       "-dm" 输出内存、"-dt" 输出任务；option 为 NULL 时按缺省概览处理。
 */
static AtSdkRet SdkSetHidumper(const void *arg)
{
    return SdkRun(AtCmdHidumper, '=', SdkArgsOption(arg));
}

/**
 * @brief AT^REBOOT 的复位任务入口：延时后执行系统复位。
 * @param arg 任务参数，未使用（传 NULL）。
 * @return 无返回值。
 * @note 由 SdkReboot 创建的任务执行；调用 osDelay 让出 CPU 等待串口送完应答，
 *       随后调用 AtDebugReboot() 复位，正常情况下不返回。
 */
static void SdkRebootTask(void *arg)
{
    (void)arg;
    (void)osDelay(AT_SDK_REBOOT_DELAY_MS);
    (void)AtDebugReboot();
}

/**
 * @brief 处理 AT^REBOOT：先回应答，再由独立任务延时复位。
 * @return AT_SDK_RET_OK 已成功创建复位任务（框架随后回 OK）；
 *         AT_SDK_RET_ERR 复位任务创建失败，且不会复位。
 * @note 为什么先回 OK 再复位：handler 返回后 SDK 框架才会输出 OK，若在此直接
 *       复位，串口输出会被截断、用户看到的是半截应答。因此这里只打印提示并创建
 *       独立任务（优先级 osPriorityLow3），由该任务延时 AT_SDK_REBOOT_DELAY_MS
 *       后复位。副作用：创建任务；复位任务栈取自 AT_SDK_REBOOT_TASK_STACK。
 */
static AtSdkRet SdkReboot(void)
{
    osThreadAttr_t attr; /* 复位任务属性：名称、栈大小、优先级 */

    AtUartSetSink(SdkReport);
    (void)AtRespPrintf("system will reboot");
    AtUartSetSink(NULL);

    (void)memset(&attr, 0, sizeof(attr));
    attr.name = AT_SDK_REBOOT_TASK_NAME;
    attr.stack_size = AT_SDK_REBOOT_TASK_STACK;
    /* SDK 的 osThreadNew 只接受 [osPriorityLow3, osPriorityHigh]，osPriorityLow 越界。 */
    attr.priority = osPriorityLow3;
    if (osThreadNew(SdkRebootTask, NULL, &attr) == NULL) {
        AT_LOG_ERROR("reboot task create failed");
        return AT_SDK_RET_ERR;
    }
    return AT_SDK_RET_OK;
}

/*
 * 注册到 SDK AT 框架的命令表（9 条），每条按 AtSdkCmdEntry 的字段顺序逐项初始化：
 *   name      命令名，不含 "AT+"/"AT^" 前缀（前缀由解析器剥离，两种前缀等价）
 *   cmdId     命令 ID，仅作标识
 *   attribute 命令级属性位图，0 表示必选、无特殊行为
 *   syntax    参数语法表；NULL 表示不接受参数
 *   cmd       无参回调："AT^NAME"
 *   set       带参回调："AT^NAME=..."，arg 为按 syntax 解析好的 AtSdkStringArgs
 *   read      查询回调："AT^NAME?"；NULL 表示不支持查询
 *   test      测试回调："AT^NAME=?"；本表全部为 NULL，即不支持
 * 带参命令的 option 一律按 g_optionSyntax 解析：最长 8 字节、可省略；
 * 省略时 option 为 NULL，由各 handler 按缺省语义处理（如 TASKALLOC 列出全部任务）。
 */
static const AtSdkCmdEntry g_hdcLiteTable[] = {
    /* AT^HELP：列出全部命令名；cmd 与 read 指向同一函数，故 "?" 形式同样可用。 */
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
    /* AT^VERSION：输出设备软件版本号。 */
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
    /* AT^MEMINFO：输出系统总内存与剩余空间。 */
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
    /* AT^CPUINFO：输出各任务的 CPU 占用。 */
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
    /* AT^TASKALLOC[=<id>] / AT^TASKALLOC?：列出全部任务或查询指定 taskID 的内存占用。 */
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
    /* AT^SETLOGPAUSE / =1|0 / ?：暂停或恢复 hiviewlog 日志打印。 */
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
    /* AT^TIME：输出年月日时分秒。 */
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
    /* AT^REBOOT：系统重启；read 为 NULL，即不支持 "AT^REBOOT?" 查询。 */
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
    /* AT+HIDUMPER / =<-dc|-dm|-dt> / ?：整机 CPU、内存与任务信息。 */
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

/* ---------------------- 厂商命令自动桥接 ---------------------- */

/*
 * SDK 回调没有用户上下文（cmd/set/read 均不带参数或只带解析结果），
 * 多条厂商命令无法共用一个桥接函数，因此用宏为每个槽位生成三个静态
 * wrapper（分别对应无参 / 带参 / 查询形式），槽位号即 wrapper 与表项的
 * 关联键。桥接路径：SDK 框架 → wrapper(槽位) → SdkVendorRun → SdkRun →
 * 自研注册表里的厂商 handler。
 */

/** 厂商桥接槽位上限：当前厂商命令 3 条，留 5 条扩展余量；每槽一个表项约 40 字节 RAM。 */
#define AT_SDK_VENDOR_SLOT_MAX 8
/** 厂商桥接命令 ID 基址：避开内置命令占用的 0x5A01..0x5A09。 */
#define AT_SDK_VENDOR_CMD_ID_BASE 0x5A10
/** 厂商命令参数最大长度（字节）：比内置共用的 8 字节宽，容纳 PING 一类回显参数。 */
#define AT_SDK_VENDOR_OPT_MAX_LEN 32U

/** 槽位记录：只存自研命令处理函数，命令名等由合并表项引用注册表原值。 */
typedef struct {
    AtCmdHandler handler; /**< 该槽位对应的自研命令处理函数。 */
} AtSdkVendorSlot;

/* 槽位表：wrapper 按槽位号索引到此取 handler。 */
static AtSdkVendorSlot g_vendorSlots[AT_SDK_VENDOR_SLOT_MAX];

/*
 * AtSdkCmdEntry 的 cmdId 是 const 成员，只能静态初始化；合并表需要运行期
 * 填写，因此定义一个字段顺序与位宽完全一致、仅去掉 const 的可写镜像类型，
 * 注册时按 SDK 的表指针类型强转（两者 ABI 一致）。
 */
typedef struct {
    const char *name;                  /**< 命令名，同 AtSdkCmdEntry.name。 */
    uint16_t cmdId;                    /**< 命令 ID，同 AtSdkCmdEntry.cmdId（非 const）。 */
    uint16_t attribute;                /**< 命令级属性位图，同 AtSdkCmdEntry.attribute。 */
    const AtSdkSyntax *syntax;         /**< 参数语法表，同 AtSdkCmdEntry.syntax。 */
    AtSdkRet (*cmd)(void);             /**< 无参回调，同 AtSdkCmdEntry.cmd。 */
    AtSdkRet (*set)(const void *arg);  /**< 带参回调，同 AtSdkCmdEntry.set。 */
    AtSdkRet (*read)(void);            /**< 查询回调，同 AtSdkCmdEntry.read。 */
    AtSdkRet (*test)(void);            /**< 测试回调，同 AtSdkCmdEntry.test。 */
} AtSdkCmdEntryWritable;

/* 合并注册表（内置 9 条 + 厂商动态追加）：运行期填写，占用 RAM；
 * 内置部分从 g_hdcLiteTable 拷贝，厂商部分在 at_custom_cmd_register 中生成。 */
static AtSdkCmdEntryWritable g_registerTable[sizeof(g_hdcLiteTable) / sizeof(g_hdcLiteTable[0]) +
                                             AT_SDK_VENDOR_SLOT_MAX];

/* 厂商命令参数语法：与 g_optionSyntax 同构（可选、保大小写的字符串），
 * 仅 maxLength 放宽到 32 字节；不影响内置命令使用的 g_optionSyntax。 */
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
 * @brief 按槽位执行厂商命令，op 语义与手工表项一致。
 * @param slot 槽位号，有效范围 [0, AT_SDK_VENDOR_SLOT_MAX)。
 * @param op 操作符：'\0' 无参、'=' 带参、'?' 查询。
 * @param params '=' 之后的参数串；无参数时为 NULL。
 * @return AT_SDK_RET_OK / AT_SDK_RET_ERR，透传 SdkRun 的桥接结果。
 * @note 槽位未填充（handler 为 NULL）或越界时返回失败，不应在正常注册流程后发生。
 */
static AtSdkRet SdkVendorRun(uint32_t slot, char op, const char *params)
{
    if (slot >= AT_SDK_VENDOR_SLOT_MAX || g_vendorSlots[slot].handler == NULL) {
        return AT_SDK_RET_ERR;
    }
    return SdkRun(g_vendorSlots[slot].handler, op, params);
}

/* 每槽位生成三个 wrapper：把无上下文的 SDK 回调绑定到固定槽位。 */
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

/* wrapper 指针表：生成合并表项时按槽位取用，元素个数与槽位上限一致。 */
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
 * @brief SDK main.c 中的弱钩子实现：把 hdc_lite 命令表注册到板级 AT 框架。
 * @param 无参数。
 * @return 无返回值。
 * @note 由 SDK 在 AT 初始化阶段调用（任务上下文，非中断）；失败只打印错误日志，
 *       不阻塞启动。structMaxSize 传 AtSdkStringArgs 的大小，供框架拷贝解析结果。
 *
 * 流程：先确保自研注册表已初始化（AtTaskEntry 与本钩子的启动顺序不保证，
 * 表为空时在此补注册；两处注册路径都有 AtCmdCount() == 0 门禁，先到者注册、
 * 后到者跳过，注册过程无阻塞调用，单核上不会被调度打断），再把内置 9 条与
 * 注册表中未被手工表覆盖的命令（即厂商命令）合并成一张表一次注册。
 */
void at_custom_cmd_register(void)
{
    /* 内置命令条数：g_hdcLiteTable 的静态长度（当前 9）。 */
    size_t builtinCount = sizeof(g_hdcLiteTable) / sizeof(g_hdcLiteTable[0]);
    /* 已追加的厂商命令条数。 */
    uint32_t vendorCount = 0;
    /* 自研注册表总条数（内置 + 厂商）。 */
    size_t total = 0;
    int32_t ret;

    if (AtCmdCount() == 0) {
        (void)AtCmdRegisterBuiltins();
        (void)AtVendorCmdRegister();
    }

    /* 第一步：内置命令原样拷入合并表。 */
    (void)memcpy(g_registerTable, g_hdcLiteTable, sizeof(g_hdcLiteTable));

    /* 第二步：追加厂商命令（跳过与手工表重名的内置命令，防重复注册）。 */
    total = AtCmdCount();
    for (size_t i = 0; i < total && vendorCount < AT_SDK_VENDOR_SLOT_MAX; i++) {
        /* 待登记的自研表项。 */
        const AtCmdEntry *entry = AtCmdGetEntry(i);
        /* 内置命令标记：名字出现在手工表中则跳过。 */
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

        /* 合并表项：name 复用注册表字符串，cmdId 按槽位分配，三种形式全注册。 */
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
