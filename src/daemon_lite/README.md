# daemon_lite (Lightweight hdcd for small Systems) Usage Guide

## Introduction

daemon_lite (hdcd) is the hdc device-side daemon provided for the LinuxOS lightweight system (small). The device side supports three connection channels: USB / UART / TCP.

## Directory Layout

```
daemon_lite/
├── BUILD.gn                # OHOS build target hdcd_lite (hdc_lite_os selects the adapter)
├── CMakeLists.txt          # Standalone Linux build (for development / syntax verification; supports small|mini)
├── hdc_lite.gni            # Feature build switches (declare_args)
├── adapter/                # OS adaptation layer
│   ├── include/            # Pure abstract interfaces, with no dependency on any OS header files
│   ├── small               # Linux kernel implementation (FFS USB, tty UART, etc.)
├── daemon_*.cpp/h, main.cpp, shell.cpp   # Business layer: includes only adapter/include/hdc_*.h
└── utils_lite/             # Common library
```

## 1. Three Macro Switches and Three Channels

daemon_lite supports **three connection channels: USB / TCP / UART**. The USB channel is always compiled and needs no switch;
the TCP and UART channels are controlled by the following three macro switches (`hdc_lite_os` is a platform selection parameter and is not a channel switch).

### 1.1 Three Macro Switches

| Macro switch (GN argument) | Channel controlled | How to enable | Notes and companion parameters |
|---|---|---|---|
| `hdc_lite_support_tcp` | TCP | Pass `=true` at build time | Network channel; the listening port is controlled by the device property `persist.hdc.port` (0 / not configured = random port) |
| `hdc_lite_support_encrypt_tcp` | TCP (TLS encryption) | Pass `=true` at build time | **`hdc_lite_support_tcp` must be enabled first**; the product side must also enable `mbedtls_enable_ssl_srv=true` (encryption stack mbedtls 3.6.x) |
| `hdc_lite_support_uart` | UART | Pass `=true` at build time | Serial channel with no third-party dependencies; companion arguments `hdc_lite_uart_node` (serial port node, **do not use the console node**) and `hdc_lite_uart_baudrate` (**host side must match the device**; recommended baud rate: 115200) |

### 1.2 Typical Build Configurations

```bash
** Configuration 1: USB-only (default, smallest ROM footprint) — no switches passed
./build.py --product-name <product_name>

** Configuration 2: USB + TCP (TLS encryption)
./build.py --product-name <product_name> \
  --gn-args hdc_lite_support_tcp=true hdc_lite_support_encrypt_tcp=true

** Configuration 3: USB + UART (serial debugging)
./build.py --product-name <product_name> \
  --gn-args hdc_lite_support_uart=true hdc_lite_uart_node=/dev/ttyAMA1 \
            hdc_lite_uart_baudrate=115200
```

### 1.3 How to Use the Three Channels

| Channel | Device side | Host side |
|---|---|---|
| USB (available by default) | Enabled at compile time (FFS USB); no configuration needed | After connecting over USB, run `hdc list targets` to view the device; for USB permissions on Linux hosts, see `developtools/hdc/README_zh.md` |
| TCP | Listened on by the daemon once enabled at compile time; it is recommended to fix the port with `persist.hdc.port` for easier reconnection | Once the network is reachable, connect with: `hdc tconn 192.168.0.100:10178` (add `-remove` to disconnect); after connecting, all commands work exactly the same as over the USB channel |
| UART | The node (e.g. hispark_taurus uses ttyAMA1; ttyAMA0 is the console and cannot be used) and baud rate are configured at compile time | Connect the serial cable to the UART debugging node, and open the serial port on the host at the **same baud rate** (with the companion serial access tool); subsequent commands work exactly the same as over the USB channel |

**Channel mode control**: By default, "all compiled-in channels are started" (what you compile is what you get); at runtime this can be
overridden via `/etc/hdc_lite/param.cfg`: `persist.hdc.mode=usb|tcp|uart|all`.
The `hdc tmode` commands of the standard system do not apply to small-system devices.

## 2. Common Commands (File Transfer / shell / App Installation and Uninstallation)

When multiple devices are connected, use `hdc -t <device_id>` to specify the target device (query the device id with `hdc list targets`).

### 2.1 File Transfer

```bash
hdc file send E:\a.txt /data/local/tmp/a.txt    # Push a file from the host to the device
hdc file recv /data/local/tmp/a.txt ./a.txt     # Pull a file from the device to the host
```

- `/data/local/tmp` is the commonly used temporary directory; before pushing to other paths, confirm that the partition is writable.
- Small-system devices have limited storage resources; check the remaining space before transferring large files.

### 2.2 shell

```bash
hdc shell                # Enter the interactive command line on the device
hdc shell ls -l /bin     # Run a single command on the device
```

The interactive shell on the device side runs in a separate pty child process, where device-side tools such as toybox can all be executed.

### 2.3 App Installation / Uninstallation

```bash
hdc install E:\xxx.hap             # Install an app (add -r to overwrite an existing installation)
hdc uninstall com.example.xxx      # Uninstall an app
```

| Host command | Equivalent device-side command (assembled and executed by the daemon through bm) |
|---|---|
| `hdc install xxx.hap` | `bm install -p xxx.hap` |
| `hdc install -r xxx.hap` | `bm install -r -p xxx.hap` |
| `hdc uninstall com.example.xxx` | `bm uninstall -n com.example.xxx` |

You can also run it directly on the device side: `hdc shell bm install -p /data/local/tmp/xxx.hap`.

### 2.4 Features Removed from the Small System

Port forwarding (`hdc fport` / `hdc rport`), JDWP debugging (`hdc jpid`), statistics reporting,
command event reporting, and other such capabilities have been removed.

## 3. Usage Notes

1. The host side uses the standard hdc tool (see `developtools/hdc/README_zh.md` for how to obtain it), and it must be kept matched with the
   source code version on the device side (`hdc -v` shows the version).
2. When `hdc list targets` shows no device, troubleshoot in the same way as for the standard system (connection, driver, versions on both ends, whether the daemon
   is running). Refer to the "Usage Issue Self-Check Guide" section and the FAQ in the standard-system README.
3. Channel mode switching (usb/tcp/uart) is governed by `/etc/hdc_lite/param.cfg`; `hdc tmode` does not apply.
