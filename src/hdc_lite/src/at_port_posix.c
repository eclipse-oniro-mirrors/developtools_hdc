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
 * @file at_port_posix.c
 * @brief hdc_lite 适配层的 POSIX 主机侧实现，供主机构建与测试使用（无真实硬件）。
 *
 * 提供：
 * - 基于 termios 的 UART 端口适配层（可接 pty 或真实 COM 设备）；
 * - AtDebug* 调试数据桩，使每条命令在没有内核时也能返回应答；
 * - 在调用线程运行循环的 AtTaskSpawn，以及程序入口 main()。
 */

#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE /* 启用 cfmakeraw、CLOCK_MONOTONIC 等特性，配合 -std=c99 */
#endif

#include "at_command_lite.h"
#include "at_uart.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

/* ------------------------------- UART 端口 -------------------------------- */

/** 默认串口设备节点路径，可被 -d 选项覆盖（见 main()）。 */
#define AT_PORTIX_DEV_DEFAULT "/dev/ttyUSB0"
/** 预留的空闲轮询间隔（毫秒）；当前文件内未被引用，仅作配置占位。 */
#define AT_PORTIX_IDLE_MS 100

/* 主机侧串口文件描述符：-1 表示未打开。
 * 由 AtUartPortInit() 写、AtUartPortReadByte/Write/Deinit() 读；非线程安全。 */
static int g_portFd = -1;
/* 主机侧串口设备节点路径缓冲：初值为 AT_PORTIX_DEV_DEFAULT。
 * 由 AtUartPortSetDevice() 写、AtUartPortInit() 读；长度固定 128 字节。 */
static char g_portDev[128] = AT_PORTIX_DEV_DEFAULT;

/**
 * @brief 设置主机侧串口设备路径。
 *
 * @param dev 设备节点路径，如 "/dev/ttyUSB0"；为 NULL、空串或长度达到
 *            g_portDev 容量时不修改，保持原值。
 * @return 无返回值。
 * @note 仅主机侧有意义，由 main() 的 -d 选项调用；只写全局 g_portDev，
 *       必须在 AtUartPortInit() 之前调用才生效。
 */
void AtUartPortSetDevice(const char *dev)
{
    if (dev != NULL && strlen(dev) > 0 && strlen(dev) < sizeof(g_portDev)) {
        (void)strncpy(g_portDev, dev, sizeof(g_portDev) - 1);
        g_portDev[sizeof(g_portDev) - 1] = '\0';
    }
}

/**
 * @brief 将整数波特率转换为 termios 的 speed_t 常量。
 *
 * @param baud 波特率，单位 bit/s，支持 9600~921600 的常用档位。
 * @return 对应的 speed_t 常量（如 B115200）；不支持的值回退为 B115200。
 * @note 静态函数，仅被 AtUartPortInit() 调用；不打开任何设备，不修改全局状态。
 */
static speed_t AtPortixBaudToSpeed(unsigned int baud)
{
    switch (baud) {
        case 9600:
            return B9600;
        case 19200:
            return B19200;
        case 38400:
            return B38400;
        case 57600:
            return B57600;
        case 115200:
            return B115200;
        case 230400:
            return B230400;
        case 460800:
            return B460800;
        case 921600:
            return B921600;
        default:
            return B115200;
    }
}

/**
 * @brief 按参数打开并配置主机侧串口（termios）。
 *
 * @param config 串口参数，不允许为 NULL；port 字段在主机侧无意义，实际使用 g_portDev。
 * @return AT_OK 表示成功；AT_ERROR 表示参数非法、打开设备或 termios 配置失败。
 * @note 主机侧仅有一个端口，路径由 -d 选择；重复调用会先关闭旧句柄 g_portFd 再
 *       重新打开。配置为 raw 模式（数据位/停止位/校验位按 config），VMIN=0、
 *       VTIME=1，使单次 read 最多阻塞 100 ms，保持循环响应及时。
 */
int AtUartPortInit(const AtUartConfig *config)
{
    if (config == NULL) {
        return AT_ERROR;
    }
    /* 主机侧只有一个端口；设备路径由 -d 选项指定（见 g_portDev）。 */
    if (g_portFd >= 0) {
        (void)close(g_portFd);
        g_portFd = -1;
    }
    /* 新建的串口文件描述符，配置成功后保存到 g_portFd。 */
    int fd = open(g_portDev, O_RDWR | O_NOCTTY);
    if (fd < 0) {
        return AT_ERROR;
    }
    /* termios 配置结构体：先读取当前值，再在其上修改。 */
    struct termios tio;
    if (tcgetattr(fd, &tio) != 0) {
        (void)close(fd);
        return AT_ERROR;
    }
    (void)cfmakeraw(&tio);
    (void)cfsetispeed(&tio, AtPortixBaudToSpeed(config->baudRate));
    (void)cfsetospeed(&tio, AtPortixBaudToSpeed(config->baudRate));
    tio.c_cflag &= ~(tcflag_t)(CSIZE | CSTOPB | PARENB | PARODD);
    switch (config->dataBits) {
        case 5:
            tio.c_cflag |= CS5;
            break;
        case 6:
            tio.c_cflag |= CS6;
            break;
        case 7:
            tio.c_cflag |= CS7;
            break;
        case 8:
        default:
            tio.c_cflag |= CS8;
            break;
    }
    if (config->stopBits == 2) {
        tio.c_cflag |= CSTOPB;
    }
    if (config->parity == AT_UART_PARITY_EVEN) {
        tio.c_cflag |= PARENB;
    } else if (config->parity == AT_UART_PARITY_ODD) {
        tio.c_cflag |= PARENB | PARODD;
    }
    tio.c_cc[VMIN] = 0;
    tio.c_cc[VTIME] = 1; /* 单次 read 最多阻塞 100 ms，保持接收循环响应及时 */
    if (tcsetattr(fd, TCSANOW, &tio) != 0) {
        (void)close(fd);
        return AT_ERROR;
    }
    g_portFd = fd;
    return AT_OK;
}

/**
 * @brief 从已打开的端口读取一个字节。
 *
 * @param byte 输出参数，接收读到的字节，不允许为 NULL。
 * @return 1 表示读到 1 字节；0 表示当前无数据（含 n==0、EAGAIN、EINTR）；-1 表示
 *         参数非法、端口未打开或 read 发生致命错误。
 * @note 受 VTIME=1 控制，无数据时最多阻塞 100 ms 后返回 0；被 AtUartRecvLine() 轮询。
 */
int AtUartPortReadByte(uint8_t *byte)
{
    if (byte == NULL || g_portFd < 0) {
        return -1;
    }
    ssize_t n = read(g_portFd, byte, 1);
    if (n == 1) {
        return 1;
    }
    if (n == 0 || errno == EAGAIN || errno == EINTR) {
        return 0;
    }
    return -1;
}

/**
 * @brief 向端口写出原始字节，内部循环处理短写直到全部写完或出错。
 *
 * @param data 数据起始地址，不允许为 NULL。
 * @param len  字节数。
 * @return AT_OK 表示全部写出；AT_ERROR 表示参数非法、端口未打开或 write 失败
 *         （EAGAIN/EINTR 之外的错误）。
 * @note 被 AtUartSendData() 调用；对 EAGAIN/EINTR 自动重试，不写日志。
 */
int AtUartPortWrite(const uint8_t *data, size_t len)
{
    if (data == NULL || g_portFd < 0) {
        return AT_ERROR;
    }
    /* 已成功写出的字节数，从 0 累加到 len。 */
    size_t done = 0;
    while (done < len) {
        ssize_t n = write(g_portFd, data + done, len - done);
        if (n <= 0) {
            if (n < 0 && (errno == EAGAIN || errno == EINTR)) {
                continue;
            }
            return AT_ERROR;
        }
        done += (size_t)n;
    }
    return AT_OK;
}

/**
 * @brief 按指定毫秒数让出 CPU（主机侧用 nanosleep 实现）。
 *
 * @param ms 等待时长，单位 ms；0 时仍会发起一次 nanosleep（可能立即返回）。
 * @return 无返回值。
 * @note 被 AtUartRecvLine() 在无数据时调用，避免忙等；第二个参数传 NULL，
 *       被信号中断时不保留剩余时间。
 */
void AtUartPortIdle(int ms)
{
    /* nanosleep 的入参：tv_sec 秒 + tv_nsec 纳秒。 */
    struct timespec ts = {ms / 1000, (long)(ms % 1000) * 1000000L};
    (void)nanosleep(&ts, NULL);
}

/**
 * @brief 关闭主机侧端口句柄。
 *
 * @return 无返回值。
 * @note 将全局 g_portFd 置 -1；未初始化（g_portFd < 0）时调用无副作用。
 */
void AtUartPortDeinit(void)
{
    if (g_portFd >= 0) {
        (void)close(g_portFd);
        g_portFd = -1;
    }
}

/* ------------------------------- 调试数据桩 ------------------------------- */

/**
 * @brief 取主机启动后的单调时钟毫秒数。
 *
 * @return 自系统启动以来的毫秒数，单位 ms。
 * @note 静态函数，仅被 AtDebugGetUptimeMs() 调用；基于 CLOCK_MONOTONIC，
 *       不受系统时间回拨影响。
 */
static uint64_t AtPortixUpMs(void)
{
    struct timespec ts;
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000U + (uint64_t)ts.tv_nsec / 1000000U;
}

/**
 * @brief 取内存信息（主机侧桩：固定模拟值，不访问真实内核）。
 *
 * @param info 输出参数，不允许为 NULL；写入 totalSize=256 KiB、usedSize=96 KiB、
 *             freeSize=160 KiB、maxFreeNode=120 KiB 等模拟值。
 * @return AT_OK 表示成功；AT_ERROR 表示 info 为 NULL。
 * @note 主机侧无真实内核，返回编译期常量，仅供主机联调与测试；设备侧实现见
 *       vendor/hi3863/at_debug_hi3863.c。
 */
int AtDebugGetMemInfo(AtMemInfo *info)
{
    if (info == NULL) {
        return AT_ERROR;
    }
    (void)memset(info, 0, sizeof(*info));
    info->totalSize = 256 * 1024;
    info->usedSize = 96 * 1024;
    info->freeSize = info->totalSize - info->usedSize;
    info->maxFreeNode = 120 * 1024;
    info->usedNodeNum = 1024;
    info->freeNodeNum = 256;
    info->waterLine = 128 * 1024;
    return AT_OK;
}

/**
 * @brief 取任务列表（主机侧桩：4 条固定模拟任务）。
 *
 * @param tasks 输出数组，不允许为 NULL。
 * @param max   可写入的最大条目数。
 * @param count 输出参数，不允许为 NULL，返回实际写入条目数（≤max 且 ≤4）。
 * @return AT_OK 表示成功；AT_ERROR 表示 tasks 或 count 为 NULL。
 * @note 始终填充模拟任务名 "at_cmd"/"idle"/"hilog_svc"/"app_main"，taskId 为下标，
 *       优先级 24 起、栈使用量按 index 递增，仅供主机联调。
 */
int AtDebugGetTaskList(AtTaskBrief *tasks, size_t max, size_t *count)
{
    if (tasks == NULL || count == NULL) {
        return AT_ERROR;
    }
    /* 固定的 4 个模拟任务名；仅用于主机侧测试。 */
    static const char *names[] = {"at_cmd", "idle", "hilog_svc", "app_main"};
    *count = 0;
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]) && *count < max; i++) {
        AtTaskBrief *brief = &tasks[*count];
        (void)memset(brief, 0, sizeof(*brief));
        brief->taskId = (uint32_t)i;
        (void)strncpy(brief->name, names[i], AT_TASK_NAME_MAX - 1);
        brief->priority = (uint16_t)(24 + i);
        brief->status = 0x1;
        brief->stackSize = 4096;
        brief->stackUsed = 256 * (uint32_t)(i + 1);
        brief->stackPeak = 512 * (uint32_t)(i + 1);
        brief->overflow = 0;
        (*count)++;
    }
    return AT_OK;
}

/**
 * @brief 取整机 CPU 使用率（主机侧桩：固定 23.45%）。
 *
 * @param percentX100 输出参数，不允许为 NULL；写入 2345（单位 0.01%，即 23.45%）。
 * @return AT_OK 表示成功；AT_ERROR 表示参数为 NULL。
 */
int AtDebugGetSystemCpuUsage(uint32_t *percentX100)
{
    if (percentX100 == NULL) {
        return AT_ERROR;
    }
    *percentX100 = 2345; /* 固定 2345，即 23.45% */
    return AT_OK;
}

/**
 * @brief 取各任务 CPU 使用率（主机侧桩：5 条固定模拟值）。
 *
 * @param usages 输出数组，不允许为 NULL。
 * @param max    可写入的最大条目数。
 * @param count  输出参数，不允许为 NULL，返回实际写入条目数（≤max 且 ≤5）。
 * @return AT_OK 表示成功；AT_ERROR 表示参数为 NULL。
 * @note 任务名循环取自 4 个固定名字（下标对 4 取模），percentX100 取自编译期常量
 *       数组，仅供主机联调。
 */
int AtDebugGetTaskCpuUsage(AtTaskCpuUsage *usages, size_t max, size_t *count)
{
    if (usages == NULL || count == NULL) {
        return AT_ERROR;
    }
    /* 固定的 4 个模拟任务名；perTask 有 5 个值，超出名字时循环复用。 */
    static const char *names[] = {"at_cmd", "idle", "hilog_svc", "app_main"};
    /* 每个任务的 CPU 使用率（单位 0.01%），模拟值。 */
    static const uint32_t perTask[] = {2345, 1200, 35, 120, 432};
    *count = 0;
    for (size_t i = 0; i < sizeof(perTask) / sizeof(perTask[0]) && *count < max; i++) {
        usages[*count].taskId = (uint32_t)i;
        (void)strncpy(usages[*count].name, names[i % (sizeof(names) / sizeof(names[0]))],
            AT_TASK_NAME_MAX - 1);
        usages[*count].name[AT_TASK_NAME_MAX - 1] = '\0';
        usages[*count].percentX100 = perTask[i];
        (*count)++;
    }
    return AT_OK;
}

/**
 * @brief 取平台信息字符串（主机侧桩：固定标识串）。
 *
 * @param buf  输出缓冲区，不允许为 NULL。
 * @param size 缓冲区字节数，必须大于 0。
 * @return AT_OK 表示成功；AT_ERROR 表示参数非法。
 * @note 写入固定串 "posix-host stub (hdc_lite test)"，主机专用标识。
 */
int AtDebugGetPlatformInfo(char *buf, size_t size)
{
    if (buf == NULL || size == 0) {
        return AT_ERROR;
    }
    (void)snprintf(buf, size, "posix-host stub (hdc_lite test)");
    return AT_OK;
}

/**
 * @brief 取系统运行时长（主机侧：真实单调时钟，非固定桩）。
 *
 * @param ms 输出参数，不允许为 NULL，写入自启动以来的毫秒数。
 * @return AT_OK 表示成功；AT_ERROR 表示参数为 NULL。
 * @note 调用 AtPortixUpMs() 取真实值，不像其它桩返回固定值。
 */
int AtDebugGetUptimeMs(uint64_t *ms)
{
    if (ms == NULL) {
        return AT_ERROR;
    }
    *ms = AtPortixUpMs();
    return AT_OK;
}

/**
 * @brief 取主机当前日期时间（本地时区，非 UTC）。
 *
 * @param dt 输出参数，不允许为 NULL。
 * @return AT_OK 表示成功；AT_ERROR 表示 dt 为 NULL 或 time()/localtime_r() 失败。
 * @note 使用本地时间；年份为完整年份（tm_year + 1900），月份为 1~12。
 */
int AtDebugGetDateTime(AtDateTime *dt)
{
    /* 当前 UTC 秒级时间戳。 */
    time_t now;
    /* 按本地时区分解后的年月日时分秒。 */
    struct tm local;

    if (dt == NULL) {
        return AT_ERROR;
    }
    now = time(NULL);
    if (now == (time_t)-1 || localtime_r(&now, &local) == NULL) {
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
 * @brief 模拟重启（主机侧桩：仅打印提示，不真正重启）。
 *
 * @return 始终返回 AT_OK。
 * @note 只向 stdout 打印一行提示，不执行系统重启；仅供主机联调。
 */
int AtDebugReboot(void)
{
    (void)printf("[hdc_lite] reboot simulated\n");
    return AT_OK;
}

/* 日志暂停标志（主机侧桩）：仅记录状态，不真正停止日志输出。
 * 由 AtDebugSetLogPaused() 写、AtDebugGetLogPaused() 读；初值 0 表示未暂停。 */
static int g_logPaused = 0;

/**
 * @brief 设置日志暂停标志（主机侧桩）。
 *
 * @param paused 非 0 表示暂停，0 表示恢复。
 * @return 始终返回 AT_OK。
 * @note 仅写全局 g_logPaused，不影响 AT_LOG_* 的实际输出（与设备侧通过
 *       HiLogSetLogLevel 控制 hilog 的行为不同）。
 */
int AtDebugSetLogPaused(int paused)
{
    g_logPaused = paused;
    return AT_OK;
}

/**
 * @brief 读取日志暂停标志（主机侧桩）。
 *
 * @return 当前暂停状态：1 表示暂停，0 表示未暂停。
 * @note 直接返回全局 g_logPaused；不做真实的日志开关。
 */
int AtDebugGetLogPaused(void)
{
    return g_logPaused;
}

/* ------------------------------- 任务创建与主函数 --------------------------- */

/**
 * @brief 启动 AT 通道任务（主机侧桩：在调用线程直接运行任务体）。
 *
 * @param body 任务体函数指针，不允许为 NULL；参数固定传 NULL。
 * @return AT_OK 表示成功（body 返回后）；AT_ERROR 表示 body 为 NULL。
 * @note 主机侧不创建新线程，直接在当前线程执行 body(NULL)，因此 main() 会阻塞
 *       直到任务循环退出；设备侧（见 at_port_hi3863.c）才会 osThreadNew 建任务。
 */
int AtTaskSpawn(AtTaskBody body)
{
    if (body == NULL) {
        return AT_ERROR;
    }
    body(NULL); /* 在调用线程上运行任务循环，阻塞到循环退出 */
    return AT_OK;
}

/**
 * @brief 打印主机程序的命令行用法到 stderr。
 *
 * @param prog 程序名（argv[0]），显示在用法提示中。
 * @return 无返回值。
 * @note 静态函数，由 main() 在 -h 或参数错误时调用；不修改全局状态。
 */
static void AtPortixUsage(const char *prog)
{
    (void)fprintf(stderr,
        "Usage: %s [-d dev] [-b baud] [-h] [-v]\n"
        "  -d dev   COM device node, default %s\n"
        "  -b baud  baud rate, default %u\n"
        "  -h       show this help\n"
        "  -v       show version\n",
        prog, AT_PORTIX_DEV_DEFAULT, AT_CFG_UART_BAUD);
}

/**
 * @brief 主机侧 hdc_lite 入口：解析参数、覆盖 UART 配置并启动 AT 任务。
 *
 * @param argc 参数个数。
 * @param argv 参数数组，支持 -d dev（设备节点）、-b baud（波特率）、-h（帮助）、
 *             -v（版本）。
 * @return 0 表示正常返回；1 表示参数错误或 AtTaskStartup() 失败。
 * @note 未传 -b 时 baud 为 0，AtUartOverride() 不覆盖，实际使用 AT_CFG_UART_BAUD
 *       （115200）。AtTaskStartup() 在主机侧于当前线程运行任务循环，循环退出后
 *       才会执行后续的 "COM ready" 打印与 AtUartDeinit() 收尾。
 */
int main(int argc, const char *argv[])
{
    /* -d 选项指定的设备节点路径；未指定时为 NULL，保持默认设备。 */
    const char *dev = NULL;
    /* -b 选项指定的波特率；0 表示未指定，由 AtUartOverride() 保持默认。 */
    unsigned int baud = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-d") == 0 && i + 1 < argc) {
            dev = argv[++i];
        } else if (strcmp(argv[i], "-b") == 0 && i + 1 < argc) {
            baud = (unsigned int)atoi(argv[++i]);
        } else if (strcmp(argv[i], "-h") == 0) {
            AtPortixUsage(argv[0]);
            return 0;
        } else if (strcmp(argv[i], "-v") == 0) {
            (void)fprintf(stderr, "hdc_lite " AT_LITE_VERSION "\n");
            return 0;
        } else {
            (void)fprintf(stderr, "unknown or incomplete option: %s\n", argv[i]);
            AtPortixUsage(argv[0]);
            return 1;
        }
    }

    if (dev != NULL) {
        AtUartPortSetDevice(dev);
    }
    AtUartConfig cfg;
    (void)memset(&cfg, 0, sizeof(cfg));
    cfg.port = AT_UART_PORT_KEEP;
    cfg.baudRate = baud;
    AtUartOverride(&cfg);
    if (AtTaskStartup() != AT_OK) {
        (void)printf("[hdc_lite][error] init failed, dev=%s baud=%u\n",
            g_portDev, baud);
        return 1;
    }
    (void)printf("[hdc_lite] COM ready, dev=%s baud=%u\n", g_portDev, baud);
    AtUartDeinit();
    return 0;
}
