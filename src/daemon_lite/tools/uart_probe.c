/*
 * uart_probe - L1 board UART capability probe (daemon_lite round-8 bring-up).
 *
 * Why: hispark_taurus (Hi3516DV300, PL011) DT binds only apb_pclk for the uart
 * nodes, so dmesg reports "base_baud = 0" and tcsetattr baud programming may
 * silently fall back or produce a broken divisor. The board busybox has no
 * stty. For each gear (115200 / 921600 / 1500000) this tool checks:
 *   1. ioctl(TIOCGSERIAL).baud_base - 0 means the driver has no baud clock;
 *   2. tcsetattr + tcgetattr round-trip - termios layer only (can "match"
 *      while the hardware divisor is still broken);
 *   3. TX->RX loopback echo (short the pins, or attach a host at the same
 *      rate) - the only hardware-level proof. -n skips it.
 *
 * Usage:   uart_probe [node] [-n]     (default node /dev/ttyAMA1)
 * Exit:    0 all requested checks ran; 1 usage/open/serial-ioctl failure.
 *
 * Build (from the source root, static, push to the board; verified):
 *   SR=out/hispark_taurus/ipcamera_hispark_taurus_linux/sysroot
 *   ML=$SR/usr/lib/arm-linux-ohos/a7_softfp_neon-vfpv4
 *   prebuilts/clang/ohos/linux-x86_64/llvm/bin/clang \
 *     --target=arm-linux-ohos -mfloat-abi=softfp -static -O2 \
 *     --sysroot=$SR -B$ML -L$ML -o uart_probe \
 *     developtools/hdc/src/daemon_lite/tools/uart_probe.c
 * Host syntax check: cc -Wall -Wextra -o /tmp/uart_probe <this file>
 */
#define _GNU_SOURCE /* B1500000 and friends outside the POSIX set */

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

#include <linux/serial.h> /* struct serial_struct */
#include <sys/ioctl.h>    /* TIOCGSERIAL */

struct gear {
    speed_t code;
    int rate;
};
static const struct gear gears[] = {
    { B115200, 115200 },
    { B921600, 921600 },
    { B1500000, 1500000 },
};

static int speed_to_rate(speed_t s)
{
    for (size_t i = 0; i < sizeof(gears) / sizeof(gears[0]); ++i) {
        if (gears[i].code == s) {
            return gears[i].rate;
        }
    }
    return -1;
}

static void show_serial_info(int fd)
{
    struct serial_struct ser;
    memset(&ser, 0, sizeof(ser));
    if (ioctl(fd, TIOCGSERIAL, &ser) != 0) {
        printf("  TIOCGSERIAL     : FAIL (%s)\n", strerror(errno));
        return;
    }
    printf("  TIOCGSERIAL     : baud_base=%u custom_divisor=%u type=%u flags=0x%x\n",
           ser.baud_base, ser.custom_divisor, ser.type, ser.flags);
    if (ser.baud_base == 0) {
        printf("    -> baud_base=0: the driver has NO baud clock (DT lacks uartclk).\n"
               "       A tcgetattr MATCH below proves nothing about hardware; trust\n"
               "       the loopback echo, and expect high gears to misbehave.\n");
    }
}

/* Echo test: send a pattern, read it back with a 0.5s timeout. */
static void loopback_echo(int fd, int rate)
{
    static const char pattern[] = "hdcd-lite-uart-probe-0123456789";
    const size_t len = sizeof(pattern) - 1;
    char buf[64];
    ssize_t n = write(fd, pattern, len);
    if (n < 0) {
        printf("  loopback  %6d: write FAIL (%s)\n", rate, strerror(errno));
        return;
    }
    tcdrain(fd);
    memset(buf, 0, sizeof(buf));
    ssize_t got = read(fd, buf, sizeof(buf) - 1); /* VMIN=0/VTIME=5 */
    if (got < 0) {
        printf("  loopback  %6d: read FAIL (%s)\n", rate, strerror(errno));
    } else if (got == 0) {
        printf("  loopback  %6d: no echo (TX/RX not shorted, no peer?)\n", rate);
    } else if (got == n && memcmp(buf, pattern, len) == 0) {
        printf("  loopback  %6d: ECHO OK (%zd bytes intact)\n", rate, got);
    } else {
        printf("  loopback  %6d: ECHO CORRUPT (%zd bytes: '%s')\n", rate, got, buf);
    }
    tcflush(fd, TCIOFLUSH);
}

static void probe_gear(int fd, int rate, speed_t code, int doLoopback)
{
    struct termios tio;
    if (tcgetattr(fd, &tio) != 0) {
        printf("  gear      %6d: tcgetattr FAIL (%s)\n", rate, strerror(errno));
        return;
    }
    cfmakeraw(&tio);
    tio.c_cflag |= CS8 | CLOCAL | CREAD; /* 8 data bits, ignore modem lines */
    tio.c_cflag &= ~(PARENB | CSTOPB);   /* parity off, 1 stop bit */
    tio.c_cc[VMIN] = 0;
    tio.c_cc[VTIME] = 5; /* loopback read timeout: 0.5s */
    if (cfsetispeed(&tio, code) != 0 || cfsetospeed(&tio, code) != 0) {
        printf("  gear      %6d: cfsetspeed FAIL (%s)\n", rate, strerror(errno));
        return;
    }
    if (tcsetattr(fd, TCSANOW, &tio) != 0) {
        printf("  gear      %6d: tcsetattr FAIL (%s)\n", rate, strerror(errno));
        return;
    }
    struct termios back;
    if (tcgetattr(fd, &back) != 0) {
        printf("  gear      %6d: readback tcgetattr FAIL (%s)\n", rate, strerror(errno));
        return;
    }
    int gotRate = speed_to_rate(cfgetospeed(&back));
    if (gotRate == rate) {
        printf("  gear      %6d: tcsetattr OK, read-back MATCH (c_cflag=0x%x)\n", rate, back.c_cflag);
    } else if (gotRate > 0) {
        printf("  gear      %6d: SILENT FALLBACK -> read-back %d (c_cflag=0x%x)\n", rate, gotRate,
               back.c_cflag);
    } else {
        printf("  gear      %6d: read-back UNKNOWN code 0x%lx (c_cflag=0x%x)\n", rate,
               (unsigned long)cfgetospeed(&back), back.c_cflag);
    }
    if (doLoopback) {
        loopback_echo(fd, rate);
    }
}

int main(int argc, char *argv[])
{
    const char *node = "/dev/ttyAMA1";
    int doLoopback = 1;
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "-n") == 0) {
            doLoopback = 0;
        } else {
            node = argv[i];
        }
    }

    /* open like hdcd does: O_RDWR|O_NOCTTY|O_NDELAY, then back to blocking */
    int fd = open(node, O_RDWR | O_NOCTTY | O_NDELAY);
    if (fd < 0) {
        fprintf(stderr, "uart_probe: open %s FAIL: %s\n", node, strerror(errno));
        return 1;
    }
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    int flags = fcntl(fd, F_GETFL);
    flags &= ~O_NONBLOCK;
    fcntl(fd, F_SETFL, flags);

    printf("uart_probe: node=%s loopback=%s\n", node, doLoopback ? "on" : "off");
    show_serial_info(fd);

    struct termios saved;
    int haveSaved = (tcgetattr(fd, &saved) == 0);

    for (size_t i = 0; i < sizeof(gears) / sizeof(gears[0]); ++i) {
        probe_gear(fd, gears[i].rate, gears[i].code, doLoopback);
    }

    if (haveSaved) {
        tcsetattr(fd, TCSANOW, &saved);
    }
    tcflush(fd, TCIOFLUSH);
    close(fd);
    printf("uart_probe: done (with a shorted TX/RX, 'ECHO OK' at a gear proves the\n"
           "hardware divisor really works at that rate)\n");
    return 0;
}
