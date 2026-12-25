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
 * @brief POSIX host implementation of the hdc_lite adaptation layer,
 *        for host builds and testing (no real hardware).
 *
 * Provides:
 * - a termios-based UART port layer (attachable to a pty or a real COM device);
 * - AtDebug* stubs so every command still answers without a kernel;
 * - AtTaskSpawn that runs the loop on the calling thread, plus main().
 */

#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE /* enables cfmakeraw, CLOCK_MONOTONIC etc., together with -std=c99 */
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

/* ------------------------------- UART port -------------------------------- */

/** Default serial device node path, overridable via the -d option (see main()). */
#define AT_PORTIX_DEV_DEFAULT "/dev/ttyUSB0"
/** Reserved idle polling interval in ms; unreferenced in this file, kept as a config placeholder. */
#define AT_PORTIX_IDLE_MS 100

/*
 * Host-side serial file descriptor: -1 means not open.
 * Written by AtUartPortInit(), read by AtUartPortReadByte/Write/Deinit(); not thread safe.
  */
static int g_portFd = -1;
/*
 * Host-side serial device node buffer: initialized to AT_PORTIX_DEV_DEFAULT.
 * Written by AtUartPortSetDevice(), read by AtUartPortInit(); fixed 128 bytes.
  */
static char g_portDev[128] = AT_PORTIX_DEV_DEFAULT;

/**
 * @brief Set the host-side serial device path.
 *
 * @param dev Device node path, e.g. "/dev/ttyUSB0"; NULL, an empty
 *            string or a length reaching the g_portDev capacity leaves
 *            the current value untouched.
 * @return No return value.
 * @note Host-only, called by main() for the -d option; only writes the
 *       global g_portDev and must be called before AtUartPortInit().
 */
void AtUartPortSetDevice(const char *dev)
{
    if (dev != NULL && strlen(dev) > 0 && strlen(dev) < sizeof(g_portDev)) {
        (void)strncpy(g_portDev, dev, sizeof(g_portDev) - 1);
        g_portDev[sizeof(g_portDev) - 1] = '\0';
    }
}

/**
 * @brief Convert an integer baud rate to a termios speed_t constant.
 *
 * @param baud Baud rate in bit/s, common values 9600..921600.
 * @return The matching speed_t constant (e.g. B115200); unsupported
 *         values fall back to B115200.
 * @note Static, called by AtUartPortInit() only; opens no device and
 *       touches no global state.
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
 * @brief Open and configure the host-side serial port (termios).
 *
 * @param config Serial parameters, must not be NULL; the port field is
 *               meaningless on the host, g_portDev is used instead.
 * @return AT_OK on success; AT_ERROR on invalid arguments, an open or
 *         termios configuration failure.
 * @note The host has a single port selected via -d; repeated calls
 *       close the old g_portFd before reopening. Configured in raw
 *       mode (data/stop/parity bits from config) with VMIN=0 and
 *       VTIME=1, so a single read blocks at most 100 ms keeping the
 *       loop responsive.
 */
int AtUartPortInit(const AtUartConfig *config)
{
    if (config == NULL) {
        return AT_ERROR;
    }
    /*
     * The host owns a single port; the device path comes from the -d
     * option (see g_portDev).
      */
    if (g_portFd >= 0) {
        (void)close(g_portFd);
        g_portFd = -1;
    }
    /* Fresh serial file descriptor, stored into g_portFd on success. */
    int fd = open(g_portDev, O_RDWR | O_NOCTTY);
    if (fd < 0) {
        return AT_ERROR;
    }
    /* termios configuration: read the current values first, then edit. */
    struct termios tio;
    if (tcgetattr(fd, &tio) != 0) {
        (void)close(fd);
        return AT_ERROR;
    }
    (void)cfmakeraw(&tio); /* returns void, nothing to check */
    speed_t speed = AtPortixBaudToSpeed(config->baudRate);
    if (cfsetispeed(&tio, speed) != 0 || cfsetospeed(&tio, speed) != 0) {
        (void)close(fd);
        return AT_ERROR;
    }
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
    tio.c_cc[VTIME] = 1; /* a single read blocks at most 100 ms, keeping the receive loop responsive */
    if (tcsetattr(fd, TCSANOW, &tio) != 0) {
        (void)close(fd);
        return AT_ERROR;
    }
    g_portFd = fd;
    return AT_OK;
}

/**
 * @brief Read one byte from the opened port.
 *
 * @param byte Output receiving the byte, must not be NULL.
 * @return 1 when one byte was read; 0 when no data right now (n==0,
 *         EAGAIN, EINTR included); -1 on invalid arguments, a closed
 *         port or a fatal read error.
 * @note Bounded by VTIME=1: at most 100 ms of blocking before
 *       returning 0; polled by AtUartRecvLine().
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
 * @brief Write raw bytes to the port, looping over short writes until
 *        complete or failed.
 *
 * @param data Start of the data, must not be NULL.
 * @param len  Number of bytes.
 * @return AT_OK when fully written; AT_ERROR on invalid arguments, a
 *         closed port or a write failure (other than EAGAIN/EINTR).
 * @note Called by AtUartSendData(); retries EAGAIN/EINTR
 *       automatically, no logging.
 */
int AtUartPortWrite(const uint8_t *data, size_t len)
{
    if (data == NULL || g_portFd < 0) {
        return AT_ERROR;
    }
    /* Bytes successfully written, accumulated from 0 up to len. */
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
 * @brief Yield the CPU for the given milliseconds (nanosleep on the host).
 *
 * @param ms Wait in ms; 0 still issues one nanosleep (which may return
 *           immediately).
 * @return No return value.
 * @note Called by AtUartRecvLine() when out of data to avoid busy
 *       waiting; the second argument is NULL so an interrupted sleep
 *       does not resume the remainder.
 */
void AtUartPortIdle(int ms)
{
    /* nanosleep input: tv_sec seconds + tv_nsec nanoseconds. */
    struct timespec ts = {ms / 1000, (long)(ms % 1000) * 1000000L};
    (void)nanosleep(&ts, NULL);
}

/**
 * @brief Close the host-side port handle.
 *
 * @return No return value.
 * @note Resets the global g_portFd to -1; a no-op when uninitialized
 *       (g_portFd < 0).
 */
void AtUartPortDeinit(void)
{
    if (g_portFd >= 0) {
        (void)close(g_portFd);
        g_portFd = -1;
    }
}

/**
 * @brief Bind the receive callback on the port (host stub).
 *
 * @param cb Callback to register; NULL binds the port layer's own
 *           receive callback.
 * @return Always AT_OK.
 * @note The host has no RX interrupt: reads are termios-poll, so the
 *       callback pointer is only recorded for symmetry. The engine
 *       switch still works because data flows through the poll path.
 */
int AtUartPortBindRx(AtUartRxIsr cb)
{
    (void)cb;
    return AT_OK;
}

/**
 * @brief Drop everything buffered on the receive path (host stub).
 *
 * @return Always AT_OK.
 * @note Calls tcflush(TCIFLUSH) on the open fd so stale bytes never
 *       leak across an engine switch.
 */
int AtUartPortPurgeRx(void)
{
    if (g_portFd >= 0) {
        (void)tcflush(g_portFd, TCIFLUSH);
    }
    return AT_OK;
}

/* ------------------------------- Debug data stubs ------------------------------- */

/**
 * @brief Monotonic milliseconds since host start.
 *
 * @return Milliseconds since system boot.
 * @note Static, called by AtDebugGetUptimeMs() only; based on
 *       CLOCK_MONOTONIC, unaffected by wall-clock jumps.
 */
static uint64_t AtPortixUpMs(void)
{
    struct timespec ts;
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000U + (uint64_t)ts.tv_nsec / 1000000U;
}

/**
 * @brief Get memory info (host stub: fixed simulated values, no real kernel).
 *
 * @param info Output, must not be NULL; filled with totalSize=256 KiB,
 *             usedSize=96 KiB, freeSize=160 KiB, maxFreeNode=120 KiB
 *             and other simulated values.
 * @return AT_OK on success; AT_ERROR when info is NULL.
 * @note The host has no real kernel, so compile-time constants are
 *       returned for host-side bring-up and tests only; the device
 *       implementation is vendor/hi3863/at_debug_hi3863.c.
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
 * @brief Get the task list (host stub: 4 fixed simulated tasks).
 *
 * @param tasks Output array, must not be NULL.
 * @param max   Maximum entries writable.
 * @param count Output, must not be NULL, receives the actual count
 *              (<= max and <= 4).
 * @return AT_OK on success; AT_ERROR when tasks or count is NULL.
 * @note Always fills the simulated names "at_cmd"/"idle"/"hilog_svc"/
 *       "app_main" with index task ids, priorities from 24 and stack
 *       usage growing with the index; host bring-up only.
 */
int AtDebugGetTaskList(AtTaskBrief *tasks, size_t max, size_t *count)
{
    if (tasks == NULL || count == NULL) {
        return AT_ERROR;
    }
    /* The 4 fixed simulated task names; host-side testing only. */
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
        brief->stackPtr = 0xa30b20U + (uint32_t)i * 0x40U;
        brief->topOfStack = 0xa30490U + (uint32_t)i * 0x40U;
        brief->eventMask = (uint32_t)i;
        brief->semPtr = (i == 1) ? 0xa143f4U : 0;
        brief->overflow = 0;
        (*count)++;
    }
    return AT_OK;
}

/**
 * @brief Get whole-machine CPU usage (host stub: fixed 23.45%).
 *
 * @param percentX100 Output, must not be NULL; receives 2345 (unit
 *                    0.01%, i.e. 23.45%).
 * @return AT_OK on success; AT_ERROR when the argument is NULL.
 */
int AtDebugGetSystemCpuUsage(uint32_t *percentX100)
{
    if (percentX100 == NULL) {
        return AT_ERROR;
    }
    *percentX100 = 2345; /* fixed 2345, i.e. 23.45% */
    return AT_OK;
}

/**
 * @brief Get per-task CPU usage (host stub: 5 fixed simulated values).
 *
 * @param usages Output array, must not be NULL.
 * @param max    Maximum entries writable.
 * @param count  Output, must not be NULL, receives the actual count
 *               (<= max and <= 5).
 * @return AT_OK on success; AT_ERROR on NULL arguments.
 * @note Task names cycle over 4 fixed names (index modulo 4),
 *       percentX100 comes from a compile-time constant array; host
 *       bring-up only.
 */
int AtDebugGetTaskCpuUsage(AtTaskCpuUsage *usages, size_t max, size_t *count)
{
    if (usages == NULL || count == NULL) {
        return AT_ERROR;
    }
    /*
     * The 4 fixed simulated task names; perTask has 5 values, names
     * wrap around past the end.
      */
    static const char *names[] = {"at_cmd", "idle", "hilog_svc", "app_main"};
    /* Per-task CPU usage (unit 0.01%), simulated. */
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
 * @brief Whole-machine CPU usage over three windows (host stub).
 *
 * @param usageAll Output since boot, permille; must not be NULL.
 * @param usage10s Output over the last 10 seconds, permille; must not be NULL.
 * @param usage1s Output over the last 1 second, permille; must not be NULL.
 * @return AT_OK on success; AT_ERROR on NULL arguments.
 * @note Fixed simulated permille values for host bring-up.
 */
int AtDebugGetSystemCpuHistory(uint32_t *usageAll, uint32_t *usage10s, uint32_t *usage1s)
{
    if (usageAll == NULL || usage10s == NULL || usage1s == NULL) {
        return AT_ERROR;
    }
    *usageAll = 40;
    *usage10s = 87;
    *usage1s = 520;
    return AT_OK;
}

/**
 * @brief Per-task CPU usage over three windows (host stub).
 *
 * @param usages Output array, must not be NULL.
 * @param max    Maximum entries writable.
 * @param count  Output of the actual count; must not be NULL.
 * @return AT_OK on success; AT_ERROR on NULL arguments.
 * @note Fixed simulated permille triples, host bring-up only.
 */
int AtDebugGetTaskCpuUsageX3(AtTaskCpuUsageX3 *usages, size_t max, size_t *count)
{
    if (usages == NULL || count == NULL) {
        return AT_ERROR;
    }
    static const char *names[] = {"at_cmd", "idle", "hilog_svc", "app_main"};
    /* Per-task permille over (all, 10s, 1s), simulated. */
    static const uint32_t perTask[4][3] = {
        {40, 87, 520}, {996, 1000, 1000}, {30, 10, 0}, {120, 90, 60},
    };
    *count = 0;
    for (size_t i = 0; i < sizeof(perTask) / sizeof(perTask[0]) && *count < max; i++) {
        usages[*count].taskId = (uint32_t)i;
        (void)strncpy(usages[*count].name, names[i], AT_TASK_NAME_MAX - 1);
        usages[*count].name[AT_TASK_NAME_MAX - 1] = '\0';
        usages[*count].usageAll = perTask[i][0];
        usages[*count].usage10s = perTask[i][1];
        usages[*count].usage1s = perTask[i][2];
        (*count)++;
    }
    return AT_OK;
}

/**
 * @brief Get the platform info string (host stub: fixed identifier).
 *
 * @param buf  Output buffer, must not be NULL.
 * @param size Buffer size in bytes, must be greater than 0.
 * @return AT_OK on success; AT_ERROR on invalid arguments.
 * @note Writes the fixed host-only string "posix-host stub (hdc_lite test)".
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
 * @brief Get the system uptime (host: real monotonic clock, not a fixed stub).
 *
 * @param ms Output, must not be NULL, receives milliseconds since start.
 * @return AT_OK on success; AT_ERROR when the argument is NULL.
 * @note Calls AtPortixUpMs() for the real value, unlike the other
 *       stubs returning constants.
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
 * @brief Get the host date and time (local timezone, not UTC).
 *
 * @param dt Output, must not be NULL.
 * @return AT_OK on success; AT_ERROR when dt is NULL or time()/
 *         localtime_r() fails.
 * @note Uses local time; the year is complete (tm_year + 1900) and
 *       the month is 1..12.
 */
int AtDebugGetDateTime(AtDateTime *dt)
{
    /* Current UTC timestamp in seconds. */
    time_t now;
    /* Year/month/day/hour/minute/second split in the local timezone. */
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
 * @brief Simulated reboot (host stub: prints a notice, does not reboot).
 *
 * @return Always AT_OK.
 * @note Only prints one line to stdout; host bring-up only.
 */
int AtDebugReboot(void)
{
    (void)printf("[hdc_lite] reboot simulated\n");
    return AT_OK;
}

/*
 * Log pause flag (host stub): records the state only, does not really
 * stop log output. Written by AtDebugSetLogPaused(), read by
 * AtDebugGetLogPaused(); initial 0 means not paused.
  */
static int g_logPaused = 0;

/**
 * @brief Set the log pause flag (host stub).
 *
 * @param paused Non-zero pauses, 0 resumes.
 * @return Always AT_OK.
 * @note Only writes the global g_logPaused; AT_LOG_* output is
 *       unaffected (unlike the device side, which steers hilog via
 *       HiLogSetLogLevel).
 */
int AtDebugSetLogPaused(int paused)
{
    g_logPaused = paused;
    return AT_OK;
}

/**
 * @brief Read the log pause flag (host stub).
 *
 * @return Current state: 1 paused, 0 not paused.
 * @note Returns the global g_logPaused directly; no real log switch.
 */
int AtDebugGetLogPaused(void)
{
    return g_logPaused;
}

/* ------------------------------- Task spawn and main --------------------------- */

/**
 * @brief Start the AT channel task (host stub: runs the body on the calling thread).
 *
 * @param body Task body function pointer, must not be NULL; the
 *             argument is always NULL.
 * @return AT_OK on success (after body returns); AT_ERROR when body is NULL.
 * @note The host spawns no thread and runs body(NULL) on the current
 *       thread, so main() blocks until the task loop exits; the device
 *       side (at_port_hi3863.c) creates a real task with osThreadNew.
 */
int AtTaskSpawn(AtTaskBody body)
{
    if (body == NULL) {
        return AT_ERROR;
    }
    body(NULL); /* run the task loop on the calling thread, blocking until it exits */
    return AT_OK;
}

/**
 * @brief Host stub of the critical section: the host build is single
 *        threaded, nothing to protect.
 * @return No return value.
 */
void AtPortEnterCritical(void)
{
}

/**
 * @brief Host stub of the critical section exit.
 * @return No return value.
 */
void AtPortExitCritical(void)
{
}

/**
 * @brief Host stub of the task identity: always 0.
 * @return Constant 0; the single-threaded host has one implicit task,
 *         which also makes a sink installed by the host itself stay
 *         effective.
 */
uintptr_t AtPortTaskId(void)
{
    return 0;
}

/*
 * Host stub of the hidumper_lite shell entry: the real implementation
 * lives in the hidumper_mini component (device builds only). The host
 * test binary has no such component, so this stub keeps the delegation
 * in AtCmdHidumper linkage-resolvable and echoes the delegation over
 * the AT channel (AtRespText), matching the device where hidumper_lite
 * printf()s to the console that IS the AT port.
 */
int OH_Hidumper_StartCmd(int argc, const char *args[], char **out)
{
    (void)out;
    char line[AT_CFG_TEXT_MAX];
    (void)snprintf(line, sizeof(line),
        "[hdc_lite] hidumper_lite StartCmd stub, argc=%d\n", argc);
    (void)AtRespText(line);
    for (int i = 0; i < argc; i++) {
        (void)snprintf(line, sizeof(line), "  arg[%d]=%s\n", i,
            (args[i] != NULL) ? args[i] : "(null)");
        (void)AtRespText(line);
    }
    return 0;
}

/**
 * @brief Print the host program usage to stderr.
 *
 * @param prog Program name (argv[0]) shown in the usage text.
 * @return No return value.
 * @note Static, called by main() for -h or on an option error; touches
 *       no global state.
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
 * @brief Host-side hdc_lite entry: parses options, overrides the UART
 *        config and starts the AT task.
 *
 * @param argc Argument count.
 * @param argv Argument array, supporting -d dev (device node), -b baud
 *             (baud rate), -h (help) and -v (version).
 * @return 0 on a normal return; 1 on an option error or an
 *         AtTaskStartup() failure.
 * @note Without -b the baud stays 0, AtUartOverride() skips it and
 *       AT_CFG_UART_BAUD (115200) applies. AtTaskStartup() runs the
 *       task loop on the current thread on the host; the "COM ready"
 *       print and the AtUartDeinit() teardown happen only after the
 *       loop exits.
 */
int main(int argc, const char *argv[])
{
    /* Device node path from -d; NULL when absent, keeping the default. */
    const char *dev = NULL;
    /* Baud rate from -b; 0 means absent, AtUartOverride() keeps the default. */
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
