# daemon_lite（mini/small 系统轻量级 hdcd）

从标准系统 HDCD（`src/daemon` + `src/common`）移植裁剪而来的 mini/small 系统
（轻量/小型系统）守护进程，目标资源约束：RAM < 3MB（峰值 < 5MB）、ROM < 500KB。

> **libuv 已剥离**：事件循环/IO/FS/线程全部运行在 `utils_lite/posix_io.{h,cpp}`（POSIX 执行层），
> Linux 侧构建不再链接 libuv，详见 `LIBUV_POSIX_REPLACEMENT.md`。

## 轮次报告

每轮工作输出一份报告，命名 `第NN轮_内容总结.md`，全部归档于本目录；
轮次↔报告映射与编号见 **《第0轮_工作报告总索引.md》**（第1~5轮沿用早期英文报告名）。

## 目录结构（OS 差异经 adapter 适配层屏蔽，业务层无感知）

```
daemon_lite/
├── BUILD.gn                # OHOS 构建目标 hdcd_lite（hdc_lite_os 选择 adapter）
├── CMakeLists.txt          # Linux 独立构建（开发/语法验证用，支持 small|mini）
├── hdc_lite.gni            # feature 编译开关（declare_args）
├── adapter/                # OS 适配层（设计文档 4.1/4.3）
│   ├── include/            # 纯抽象接口，不含任何 OS 头文件依赖
│   │   ├── hdc_usb.h       #   USB 通道服务（句柄式工厂 + 生命周期/会话通知）
│   │   ├── hdc_uart.h      #   UART 通道服务（同上）
│   │   ├── hdc_property.h  #   系统属性读取/写入/重启（替代原 SystemDepend）
│   │   ├── hdc_log.h       #   日志最终输出发射（HiLog/dlog/printf 后端）
│   │   ├── hdc_memory.h    #   内存分配钩子（业务 memory_pool 走此接口）
│   │   ├── hdc_shell.h     #   交互 shell 子进程创建（pty/fork 细节在适配层）
│   │   └── hdc_app.h       #   应用安装/卸载包管理器命令构建（bm 等）
│   ├── small/              # Linux 内核实现（FFS USB、tty UART、HiLog、bm 等）
│   └── mini/               # LiteOS 内核实现（本轮桩：属性默认值/printf/不支持项，
│                           #   HDF USB/串口、dlog、LOS 堆等绑定随 LiteOS 移植轮交付）
├── daemon_*.cpp/h、main.cpp、shell.cpp   # 业务层：只 include adapter/include/hdc_*.h
└── utils_lite/             # 公共库（自 src/common 移植裁剪；log/memory/property 已接适配层）
```

依赖方向：`业务层（根目录 + utils_lite）→ adapter/include`，`adapter/{small,mini} 实现 →
adapter/include + 业务类型`。业务代码不得 include 适配层实现头。

## 本轮架构迁移内容

| 原 daemon_lite 根目录文件 | 去向 |
|---|---|
| daemon_usb.cpp/h、usb_ffs.h | adapter/small/hdc_usb_small.cpp + 工厂（UsbServCreate 等） |
| daemon_uart.cpp/h | adapter/small/hdc_uart_small.cpp + 工厂（UartServCreate 等） |
| system_depend.cpp/h | adapter/include/hdc_property.h + small/mini 两实现 |
| shell.cpp 的 spawn 机制（CreateSubProcessPTY/ThreadFork/ShellFork/ChildForkDo/SetSelinuxLabel） | adapter/small/hdc_shell_small.cpp（ShellSpawnPty） |
| daemon_app.cpp 的 bm 命令拼装 | adapter/small/hdc_app_small.cpp（AppInstallCmd/AppUninstallCmd） |
| base.cpp 的 HiLog 发射 | adapter/small/hdc_log_small.cpp（LogOutput） |
| memory_pool 的 malloc/free | adapter/small|mini 的 MemAlloc/MemFree |

业务层对应改造：daemon.cpp 以 `Adapter::UsbServ*/UartServ*` 句柄 API 管理 USB/UART 通道
（不再 include daemon_usb.h/daemon_uart.h）；全部 38 处 `SystemDepend::*` 调用迁移为
`Adapter::PropertyGet/PropertySet/PropertyGetUint/DeviceReboot`。

## 裁剪范围（第一轮，详见 HDC_LITE_TRIM_REPORT.md）

JDWP、端口转发、统计上报、命令事件上报（含 shell 历史/server 命令日志）、
从模式（转发/日志/JDWP/升级）、蓝牙-桥接链路封装、libbegetutil/libcutils 依赖。
设计文档所述"蓝牙链路封装"在本代码基线的对应物为 bridge（HDC_EMULATOR），仓库无蓝牙代码。

## feature 编译开关（hdc_lite.gni）

| GN 参数 | 宏/效果 | 默认 |
|---|---|---|
| `hdc_lite_os` | 选择 adapter/small 或 adapter/mini 源文件 + `HDC_LITE_OS_SMALL/MINI` | `"small"` |
| （无宏） | USB 通道始终编译（经 adapter 工厂创建） | ON |
| `hdc_lite_support_tcp` | `HDC_SUPPORT_TCP`：tcp.cpp/daemon_tcp.cpp | OFF |
| `hdc_lite_support_encrypt_tcp` | `HDC_SUPPORT_ENCRYPT_TCP`：ssl 文件（加密栈为 third_party/mbedtls，见 `MBEDTLS_MIGRATION.md`；产品侧需同步开 `mbedtls_enable_ssl_srv=true`） | ON |
| `hdc_lite_support_uart` | `HDC_SUPPORT_UART`：uart.cpp + adapter 串口实现（无三方依赖） | OFF |
| `hdc_lite_uart_node` | `HDC_LITE_UART_NODE`：串口设备节点（hispark_taurus 用 ttyAMA1，ttyAMA0 为 console） | `"/dev/ttyAMA1"` |
| `hdc_lite_uart_baudrate` | `HDC_LITE_UART_BAUDRATE`：串口波特率（host 侧需匹配；1500000 为 baud_base 零误差档，第 9 轮真机实测） | `1500000` |
| `hdc_lite_uv_thread_size` | `SIZE_THREAD_POOL` | 2 |

固定定义：`HARMONY_PROJECT`、`HDC_NO_ACCOUNT`、`HDC_HILOG`、`MEMORY_POOL_ENABLE`、
`USE_CONFIG_UV_THREADS`。
永不定义：`HDC_EMULATOR`、`UPDATER_MODE`、`HDC_STATISTIC_REPORT_ENABLE`、
`HDC_SUPPORT_REPORT_COMMAND_EVENT`、`JS_JDWP_CONNECT`、`HDC_SUPPORT_FLASHD`、
`HDC_SUPPORT_ENCRYPT_PRIVATE_KEY`。

## 与标准系统版本（src/daemon、src/common）的关系

- `src/daemon`、`src/common` 未做任何修改（标准系统版本零侵入）。
- `utils_lite/define.h、define_enum.h、define_plus.h、serial_struct*.h、log.h、common.h`
  为标准系统版本原样拷贝，保证与 host 端协议（枚举值/命令字）完全兼容。
- **有意偏差（第 10 轮）**：`main.cpp` 默认模式为"编译进的通道全部启动"（标准系统版本为
  USB-only + 参数服务切换；mini/small 系统无参数服务配套，编译即所得）。运行时仍可用
  `/etc/hdc_lite/param.cfg`（`persist.hdc.mode=uart|usb|all|tcp`）覆盖。
- 跨版本维护：标准系统 common/daemon 变更同步至 daemon_lite 时，以裁剪清单 + adapter 分层为过滤条件。

## 已知边界与后续工作

0. 产品构建已接线：独立部件 `hdc_lite`（bundle.json）+ vendor 组件表注册，small Linux
   产品（ipcamera_hispark_taurus_linux）单编 `hdcd_lite` 通过（USB-only 与 TCP+TLS 两形态）。
   接线细节、断点修复清单与 TLS 开启配方见 `BUILD_WIRING.md`。etc/（init/FFS/param）与
   fs.yml 打包、镜像级全量编译仍待后续轮。
1. `utils_lite/uart.cpp`（HdcUARTBase 共享基类）仍含 termios 设备配置：属 UART 可选特性
   （默认关闭，mini 构建不编译它），其设备 IO 下沉随 UART 真机适配轮处理。
2. `utils_lite/async_cmd.cpp` 的 ThreadFork/ChildProcessExecute（一次性命令 fork/exec）仍为
   POSIX 实现：随 LiteOS 移植轮评估适配层化。
3. libuv 已替换为 posix_io（见 `LIBUV_POSIX_REPLACEMENT.md`）；宿主机分支
   （HDC_HOST/_WIN32/HOST_*/FEATURE_HOST_LOG_COMPRESS）已整体移除，host 路径由
   标准系统版本 src/common 所有，daemon_lite 永不定义这些宏。
4. adapter/mini 的 USB/UART/Shell 为"不支持"桩：HDF USBDDK、串口驱动、shell task 绑定随
   LiteOS 移植轮交付；mini 真机还需 posix_io 的 LiteOS 实现（poll 等价物）。
5. OpenSSL 已替换为 third_party/mbedtls 3.6.x（见 `MBEDTLS_MIGRATION.md`）；auth.cpp /
   connect_validation.cpp 的 HDC_HOST 死分支随该轮移除，host 路径由标准系统版本 src/common 所有。
6. etc/（hdcd.cfg、hdc.para 等 init/param 配置）的 mini/small 形态：通道启停由编译宏 + 启动参数决定。
