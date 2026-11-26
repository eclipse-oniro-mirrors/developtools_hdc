# daemon_lite（small 系统轻量级 hdcd）使用说明

## 简介

daemon_lite (hdcd) 是为 LinuxOS 轻量系统 (small) 提供的 hdc 设备端守护进程，设备端支持 USB / UART / TCP 三种通道连接。

## 目录

```
daemon_lite/
├── BUILD.gn                # OHOS 构建目标 hdcd_lite（hdc_lite_os 选择 adapter）
├── CMakeLists.txt          # Linux 独立构建（开发/语法验证用，支持 small|mini）
├── hdc_lite.gni            # feature 编译开关（declare_args）
├── adapter/                # OS 适配层
│   ├── include/            # 纯抽象接口，不含任何 OS 头文件依赖
│   ├── small               # Linux 内核实现（FFS USB、tty UART、等）
├── daemon_*.cpp/h、main.cpp、shell.cpp   # 业务层：只 include adapter/include/hdc_*.h
└── utils_lite/             # 公共库
```

## 1、三个宏开关与三种通道

daemon_lite 支持 **USB / TCP / UART 三种连接通道**。USB 通道始终编译、无需开关；
TCP 与 UART 通道由以下三个宏开关控制（`hdc_lite_os` 为平台选择参数，不属于通道开关）。

### 1.1 三个宏开关

| 宏开关（GN 参数） | 控制的通道 | 开启方法 | 说明与配套参数 |
|---|---|---|---|
| `hdc_lite_support_tcp` | TCP | 编译传参 `=true` | 网络通道；监听端口由设备属性 `persist.hdc.port` 控制（0/未配置 = 随机端口） |
| `hdc_lite_support_encrypt_tcp` | TCP（TLS 加密） | 编译传参 `=true` | **必须先开启 `hdc_lite_support_tcp`**；产品侧需同步开启 `mbedtls_enable_ssl_srv=true`（加密栈 mbedtls 3.6.x） |
| `hdc_lite_support_uart` | UART | 编译传参 `=true` | 串口通道，无三方依赖；配套 `hdc_lite_uart_node`（串口节点，**勿用 console 节点**）与 `hdc_lite_uart_baudrate`（**host 侧必须与设备一致**；推荐波特率: 115200） |

### 1.2 典型编译形态

```bash
** 形态一：USB-only（默认，最小 ROM 占用）—— 不传任何开关
./build.py --product-name <产品名>

** 形态二：USB + TCP（TLS 加密）
./build.py --product-name <产品名> \
  --gn-args hdc_lite_support_tcp=true hdc_lite_support_encrypt_tcp=true

** 形态三：USB + UART（串口调试）
./build.py --product-name <产品名> \
  --gn-args hdc_lite_support_uart=true hdc_lite_uart_node=/dev/ttyAMA1 \
            hdc_lite_uart_baudrate=115200
```

### 1.3 三种通道如何使用

| 通道 | 设备侧 | host 侧 |
|---|---|---|
| USB（默认可用） | 编译即启用（FFS USB），无需配置 | USB 连接后 `hdc list targets` 查看设备；Linux 主机 USB 权限见 `developtools/hdc/README_zh.md` |
| TCP | 编译开启后随 daemon 监听；建议用 `persist.hdc.port` 固定端口便于复连 | 网络可达后连接：`hdc tconn 192.168.0.100:10178`（断开加 `-remove`）；连接后所有命令与 USB 通道用法完全一致 |
| UART | 编译配置节点（如 hispark_taurus 用 ttyAMA1，ttyAMA0 为 console 不可用）与波特率 | 串口线连接 UART 调试节点，host 端以**相同波特率**打开串口（配套串口接入工具），后续命令与 USB 通道用法完全一致 |

**通道模式控制**：默认"编译进的通道全部启动"（编译即所得）；运行时可用
`/etc/hdc_lite/param.cfg` 覆盖：`persist.hdc.mode=usb|tcp|uart|all`。
标准系统的 `hdc tmode` 系列命令在小型系统设备上不适用。

## 2、常用命令（文件传输 / shell / 应用安装卸载）

多设备连接时用 `hdc -t <设备id>` 指定目标设备（设备 id 由 `hdc list targets` 查询）。

### 2.1 文件传输

```bash
hdc file send E:\a.txt /data/local/tmp/a.txt    # 从 host 推送文件到设备
hdc file recv /data/local/tmp/a.txt ./a.txt     # 从设备拉取文件到 host
```

- `/data/local/tmp` 为常用临时目录；推送到该目录之外的路径前，请确认分区可写。
- 小型系统设备存储资源有限，大文件传输请评估余量。

### 2.2 shell

```bash
hdc shell                # 进入设备交互式命令行
hdc shell ls -l /bin     # 单次执行设备侧命令
```

设备侧交互 shell 运行于独立 pty 子进程，toybox 等设备侧工具均可在其中执行。

### 2.3 应用安装 / 卸载

```bash
hdc install E:\xxx.hap             # 安装应用（加 -r 为覆盖安装）
hdc uninstall com.example.xxx      # 卸载应用
```

| host 命令 | 设备侧等价命令（daemon 拼装执行 bm） |
|---|---|
| `hdc install xxx.hap` | `bm install -p xxx.hap` |
| `hdc install -r xxx.hap` | `bm install -r -p xxx.hap` |
| `hdc uninstall com.example.xxx` | `bm uninstall -n com.example.xxx` |

也可在设备侧直接执行：`hdc shell bm install -p /data/local/tmp/xxx.hap`。

### 2.4 小型系统已裁剪的功能

端口转发（`hdc fport` / `hdc rport`）、JDWP 调试（`hdc jpid`）、统计上报与
命令事件上报等能力已裁剪。

## 3、使用注意

1. host 端使用标准 hdc 工具（获取方式见 `developtools/hdc/README_zh.md`），并与设备端
   源码版本保持配套（`hdc -v` 查看版本）。
2. `hdc list targets` 无设备时的排查思路与标准系统一致（连接、驱动、两端版本、daemon
   是否启动），可参考标准系统 README《使用问题自查说明》与 FAQ。
3. 通道模式切换（usb/tcp/uart）以 `/etc/hdc_lite/param.cfg` 为准，`hdc tmode` 不适用。
