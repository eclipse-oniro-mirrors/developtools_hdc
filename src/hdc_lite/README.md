# hdc_lite

基于 AT 命令的轻量级设备调测通道（`@ohos/hdc_lite`，developtools 子系统，位于
`developtools/hdc/src/hdc_lite`，适配 mini 系统）。

面向无 shell、无网络能力的 liteos_m 设备（如 Hi3863/ws63 NearLink DK），通过 COM 口（UART）
提供 CPU、内存、任务、日志控制等基础调测能力；提供 AT 命令注册接口，支持厂商按需扩展；
支持 Feature 化编译，**默认关闭**。

与本目录上一层的标准 hdc（`developtools/hdc` 组件，仅标准系统）相互独立：
mini 产品只编译 `hdc_lite` 组件，标准系统产品只编译 `hdc` 组件，互不影响。

## 设计分层

```
┌──────────────────────────────────────────────────────┐
│  AtTask Entry（at_cmd.c：任务入口/初始化/主循环）        │  内置命令：CPU/MEM/TASK/Other
├──────────────────────────────────────────────────────┤
│  AtCmd Recv（at_uart.c：串口数据接收/行组装/发送）        │  平台无关层
│  AtCmd Parse（at_parse.c：命令解析）                    │
│  AtCmd Register and Dispatch（at_dispatch.c：注册/分发）│
├──────────────────────────────────────────────────────┤
│  端口适配（include/ 下的接口契约，按平台二选一）          │  平台适配层
│  设备：vendor/hi3863（UART 驱动适配 + LOS_* 调测数据）    │
│  主机：src/at_port_posix.c（termios + 模拟数据）         │
├──────────────────────────────────────────────────────┤
│  HDF/IoT UART 驱动（iot_uart HAL）+ LiteOS 内核接口      │  底层
└──────────────────────────────────────────────────────┘
```

设备侧启动流程：`SYS_RUN(AtTaskEntry)` → 注册内置/厂商命令 → UART 初始化
（UART_BUS_2，115200-8-N-1）→ `osThreadNew(at_cmd)` 任务轮询串口 → 解析分发 → 回写响应。

## 目录结构

```
developtools/hdc/src/hdc_lite/
├── bundle.json                 # 组件描述（组件 hdc_lite，feature: developtools_hdc_lite_feature_at）
├── include/                    # 对外接口与配置
│   ├── at_command_lite.h       # 模块公共 API：命令注册/分发、响应输出、厂商扩展接口、端口适配契约
│   ├── at_log.h                # 日志接口：复用 hdc 日志约定（级别宏/运行期门控）
│   ├── at_parse.h              # 命令行解析接口
│   ├── at_uart.h               # 串口通道接口 + AtUartConfig 参数结构 + 端口适配契约
│   └── at_cfg.h                # 编译期配置：缓冲区/任务参数/UART 参数默认值/日志开关
├── src/                        # 核心实现（平台无关）与构建配置
│   ├── BUILD.gn                # Feature 化编译入口（developtools_hdc_lite_feature_at，默认关闭）
│   ├── at_parse.c              # AtCmd Parse：大小写不敏感，支持 "AT NAME"/"AT+NAME"、?/=、空白容错
│   ├── at_dispatch.c           # AtCmd Register and Dispatch：命令表（上限 32）、大小写不敏感匹配
│   ├── at_cmd.c                # 内置命令 + AtTaskEntry/AtTaskStartup/接收主循环
│   ├── at_log.c                # 日志实现：级别门控 + hilog_lite 模块注册 / 主机打印
│   ├── at_uart.c               # AtCmd Recv：行组装（超长丢弃）、原始发送
│   └── at_port_posix.c         # 主机端口：termios 串口 + 模拟调测数据 + main()
├── vendor/
│   ├── at_vendor_cmd.c         # 厂商自定义命令（扩展示例：AT PING / AT DEVINFO）
│   └── hi3863/                 # Hi3863（ws63v100）适配
│       ├── at_port_hi3863.c    # UART 适配（IoT HAL：IoTUartInit/Read/Write）+ 任务创建
│       └── at_debug_hi3863.c   # 调测数据适配（LOS_MemPoolSizeGet/LOS_MemTotalUsedGet/
│                               #   LOS_MemInfoGet/LOS_TaskInfoGet/LOS_AllCpuUsage/
│                               #   LOS_TickCountGet/reboot_system/HiLogSetLogLevel）
└── test/                       # 测试与验证
    ├── TEST_GUIDE.md           # 上板测试流程（环境/前置/自动化/人工核验/排查表）
    ├── device_test.py          # 上板自动化（pyserial 20 项用例，PASS/FAIL 汇总）
    ├── host_verify.py          # 主机回归（pty 模拟 COM 口，18 项，无需硬件）
    ├── host_pty_test.py        # 主机冒烟测试
    └── VERIFICATION_REPORT.md  # 验证记录
```

## AT 命令使用说明

### 语法格式

命令大小写不敏感（`at meminfo` 与 `AT MEMINFO` 等价），空格分隔与 `+` 分隔两种写法等价：

| 形式 | 语法 | 示例 | 说明 |
|---|---|---|---|
| 连通性测试 | `AT` | `AT` | 不带参数，仅测试链路 |
| 执行 | `AT <NAME>` | `AT MEMINFO` | 执行命令 |
| 查询 | `AT <NAME>?` | `AT SETLOGPAUSE?` | 查询当前状态 |
| 设置 | `AT <NAME>=<参数>` | `AT SETLOGPAUSE=1` | `=` 后为原始参数串，可含空格 |

书写规则：

- 行尾必须跟换行符（`\r\n` 或 `\n`），否则等待超时后才按残行处理；
- 命令名前后及 `?`/`=` 周围的空白会被容错（`"  AT MEMINFO  "`、`"AT HIDUMPER ?"` 均可）；
- 空行不回复；超长行（≥256 字节）整行丢弃并回 `ERROR`，通道不受影响。

### 响应格式约定

- 数据行以 `+<命令名>: ` 为前缀，每行以 `\r\n` 结尾；
- 最后一行固定为 `OK`（成功）或 `ERROR`（失败），作为一帧响应的结束标志；
- 返回 `ERROR` 的场景：命令未注册（如 `AT XXX`）、语法错误（如 `HELLO`、`AT NAME 多余参数`）、
  参数非法（如 `AT SETLOGPAUSE=2`）、命令不支持（如内核未开启 CPU 统计时 `AT CPUINFO`）；
- 通道不回显收到的命令；一条命令对应一帧响应。

### 交互规则

1. **逐条交互**：发送一条 → 等待收到 `OK`/`ERROR` → 再发送下一条（无帧定界符，禁止连续突发写入）；
2. 等待超时建议 ≥2 秒（`AT HIDUMPER=` 数据量较大）；超时后应重新同步（发 `AT` 确认 `OK`）；
3. `AT REBOOT` 特殊：回复 `OK` 后设备立即重启，重启期间串口无响应，需等待重新上线。

### 命令一览

| 命令 | 功能 | 数据来源（设备侧） |
|---|---|---|
| `AT HELP` | 展示所有已注册 AT 命令名称与用途 | 命令注册表 |
| `AT VERSION` | 设备软件版本号（模块版本/平台/编译时间） | `HW_LITEOS_KERNEL_VERSION_STRING` |
| `AT MEMINFO` | 当前系统总体 RAM（total/used/free） | `LOS_MemPoolSizeGet` / `LOS_MemTotalUsedGet` |
| `AT CPUINFO` | 系统 CPU 占用率 | `LOS_AllCpuUsage`（index 0） |
| `AT TASKALLOC` | 任务列表与栈使用（id/名称/优先级/栈） | `LOS_TaskInfoGet` |
| `AT SETLOGPAUSE=1\|0`（或 `?`） | 暂停/恢复日志打印 | `HiLogSetLogLevel`（HILOG_LV_MAX 屏蔽全部输出） |
| `AT TIME` | 系统运行时长 | `LOS_TickCountGet` / `g_tickPerSecond` |
| `AT REBOOT` | 重启设备（回 OK 后重启） | `reboot_system(REBOOT_CAUSE_APPLICATION_SYSRESETREQ)` |
| `AT HIDUMPER=` | 整机信息：CPU、内存、Task | 三类汇总 |
| `AT HIDUMPER=-dc` | CPU 明细（整机 + 各任务占用） | `LOS_AllCpuUsage`（flag=1） |
| `AT HIDUMPER=-dm` | 内存明细（含最大空闲块/节点数/水位线） | `LOS_MemInfoGet` / `LOS_MemPoolSizeGet` / `LOS_MemTotalUsedGet` |
| `AT HIDUMPER=-dt` | Task 明细（状态/栈峰值/溢出标记） | `LOS_TaskInfoGet` |
| `AT HELLO`（厂商示例） | 问候测试命令（`=名字` 定制、`?` 查调用计数） | vendor/at_vendor_cmd.c |
| `AT PING=xxx`（厂商示例） | 原样回显参数 | vendor/at_vendor_cmd.c |
| `AT DEVINFO`（厂商示例） | 板级/平台信息 | vendor/at_vendor_cmd.c |

### 命令详解与示例

以下报文示例中 `→` 为 PC 发送、`←` 为设备回复（示例数据为模拟值，真机返回真实内核数据）。

#### AT HELP — 列出所有命令

```text
→ AT HELP
← +HELP: count=12
← +HELP: AT HELP list all AT commands
← +HELP: AT VERSION query device software version
← +HELP: AT MEMINFO query system RAM usage
← +HELP: AT CPUINFO query system CPU usage
← +HELP: AT TASKALLOC list tasks with stack usage
← +HELP: AT SETLOGPAUSE pause/resume log printing (=1|=0)
← +HELP: AT TIME query system uptime
← +HELP: AT REBOOT reboot the device
← +HELP: AT HIDUMPER dump cpu/mem/task (-dc|-dm|-dt)
← +HELP: AT HELLO vendor test command (=name|? call count)
← +HELP: AT PING echo back the parameters
← +HELP: AT DEVINFO show board/platform information
← OK
```

`count` 为已注册命令总数；后续每行一条命令及其用途说明。厂商注册的命令自动出现在列表中。

#### AT VERSION — 设备软件版本

```text
→ AT VERSION
← +VERSION: hdc_lite=1.1.0
← +VERSION: platform=Hi3863(ws63v100) LiteOS v208.5.0-rc
← +VERSION: build=Nov 19 2026 16:06:32
← OK
```

`hdc_lite` 模块版本、`platform` 板型与内核版本、`build` 固件编译时间。

#### AT MEMINFO — 系统内存水位

```text
→ AT MEMINFO
← +MEMINFO: total=262144 used=98304 free=163840
← OK
```

字段单位为字节：`total` 内存池总大小、`used` 已用、`free` 空闲。需要更详细的
最大空闲块/节点数/水位线时使用 `AT HIDUMPER=-dm`。

#### AT CPUINFO — 系统 CPU 占用率

```text
→ AT CPUINFO
← +CPUINFO: usage=23.45%
← OK
```

最近一个采样周期（约 1 秒）的整机占用率。需要各任务占用明细时使用 `AT HIDUMPER=-dc`。

#### AT TASKALLOC — 任务列表与栈使用

```text
→ AT TASKALLOC
← +TASKALLOC: count=4
← +TASKALLOC: id=0 name=at_cmd prio=24 stack=256/4096
← +TASKALLOC: id=1 name=idle prio=25 stack=512/4096
← OK
```

`count` 任务总数；每行：`id` 任务号、`name` 任务名、`prio` 优先级、
`stack=当前使用/栈大小`（字节）。栈水位异常（接近栈大小）时优先排查该任务。
需要任务状态位/栈峰值/溢出标记时使用 `AT HIDUMPER=-dt`。

#### AT SETLOGPAUSE — 日志打印控制

```text
→ AT SETLOGPAUSE=1            # 暂停日志输出
← +SETLOGPAUSE: paused=1 (usage: AT SETLOGPAUSE=1|0)
← OK

→ AT SETLOGPAUSE?             # 查询当前状态
← +SETLOGPAUSE: paused=1 (usage: AT SETLOGPAUSE=1|0)
← OK

→ AT SETLOGPAUSE=0            # 恢复日志输出
← +SETLOGPAUSE: paused=0 (usage: AT SETLOGPAUSE=1|0)
← OK
```

参数仅接受 `1`/`on`（暂停）与 `0`/`off`（恢复），其它值回 `ERROR`；
不带参数等同查询。暂停期间 hilog_lite 全部级别日志被屏蔽，恢复后还原原级别。
注意：AT 通道自身的响应不受影响，始终正常回复。

#### AT TIME — 系统运行时长

```text
→ AT TIME
← +TIME: uptime=89481312 ms (1 d 00:51:21)
← OK
```

开机以来的运行时长：毫秒值与 `天 时:分:秒` 格式化值，可用于判断设备是否发生过重启。

#### AT REBOOT — 重启设备

```text
→ AT REBOOT
← +REBOOT: system will reboot
← OK
（设备随后立即重启，串口短暂无响应）
```

收到 `OK` 后设备即执行软复位；上位机应在重启后重新建立会话（发 `AT` 确认 `OK`）。

#### AT HIDUMPER — 整机信息与分项明细

```text
→ AT HIDUMPER=                # 整机汇总（"?" 旧拼写已废除，一律用 "="）
← +HIDUMPER: cpu usage
← +CPUINFO: usage=23.45%
← +HIDUMPER: mem usage
← +MEMINFO: total=262144 used=98304 free=163840
← +HIDUMPER: task info
← +TASKALLOC: count=4
← +TASKALLOC: id=0 name=at_cmd prio=24 stack=256/4096
← OK

→ AT HIDUMPER=-dc             # CPU 明细（id=0 为整机，其余为各任务）
← +HIDUMPER: cpu id=0 usage=23.45%
← +HIDUMPER: cpu id=1 usage=12.00%
← OK

→ AT HIDUMPER=-dm             # 内存明细
← +HIDUMPER: mem total=262144 used=98304 free=163840
← +HIDUMPER: mem maxFree=122880 usedNodes=1024 freeNodes=256 waterline=131072
← OK

→ AT HIDUMPER=-dt             # 任务明细
← +HIDUMPER: task count=4
← +HIDUMPER: task id=0 name=at_cmd prio=24 status=0x1 stack=256/4096 peak=512
← +HIDUMPER: task id=1 name=idle prio=25 status=0x1 stack=512/4096 peak=1024 ovf
← OK
```

**与 hidumper / hidumper_lite 的兼容性**：`-dc/-dm/-dt` 参数风格取自 hidumper_lite（轻量/小型系统
通用组件，`base/hiviewdfx/hidumper_lite`，其 Usage 即 `hidumper -dc/-dm/-dt`），整机汇总的
段落顺序（cpu usage → mem usage → task info）与标题措辞也与其一致：

| AT 命令 | 对应 hidumper_lite（轻量/小型系统） | 对应 hidumper（标准系统，语义映射） | 数据一致性 |
|---|---|---|---|
| `AT HIDUMPER`（无参数，同 `?`） | `hidumper`（无参整机三段） | — | 三段分别等于下列单项命令 |
| `AT HIDUMPER=-dc` | `hidumper -dc` | `hidumper --cpuusage` | `id=0` 行 = `AT CPUINFO` 数值 |
| `AT HIDUMPER=-dm` | `hidumper -dm` | `hidumper --mem` | 首行 = `AT MEMINFO` 数值 |
| `AT HIDUMPER=-dt` | `hidumper -dt` | `hidumper -p`（进程/线程） | `count` 与行数据 = `AT TASKALLOC` 超集 |

分项命令与 HIDUMPER 分项输出**同源同值**（同一适配层函数、同一次采样）：`AT CPUINFO` 的
占用率即 `-dc` 中 `id=0` 行；`AT MEMINFO` 的 total/used/free 即 `-dm` 首行；`AT TASKALLOC`
的 count/任务行是 `-dt` 的子集。差异仅两点：AT 侧响应行带 `+命令名:` 前缀与 `OK`/`ERROR`
帧尾（机器解析友好）；命令名大小写不敏感（hidumper_lite 的 strcmp 区分大小写，AT 侧更宽松）。

#### HIDUMPER 参数别名（原生 hidumper 风格）

`AT^HIDUMPER` 额外接受 hidumper 工具（小型/标准系统组件）的原生风格
参数别名，与缩写形式等价（两条通道——SDK AT 口 UART0 与自研 UART
通道——均支持）：

| 命令 | 等价缩写 | 功能 |
|---|---|---|
| `AT^HIDUMPER=-p` | `AT^HIDUMPER=-dt` | 所有 task 信息 |
| `AT^HIDUMPER=--cpuusage` | `AT^HIDUMPER=-dc` | 整机 CPU 占用 |
| `AT^HIDUMPER=--mem` | `AT^HIDUMPER=-dm` | 整机内存占用 |

自研 UART 通道还接受 hidumper_lite 同款 shell 风格裸命令（不带 AT 前缀，
选项的 `-`/`--`/多减号前缀均剥除后匹配，大小写不敏感；SDK AT 口 UART0
仍只认 AT 前缀）：

| 裸命令 | 等价形式 | 功能 |
|---|---|---|
| `hidumper -p` | `AT^HIDUMPER=-dt` | 所有 task 信息 |
| `hidumper --cpuusage` | `AT^HIDUMPER=-dc` | 整机 CPU 占用 |
| `hidumper --mem` | `AT^HIDUMPER=-dm` | 整机内存占用 |
| `hidumper`（无参） | `AT^HIDUMPER=` | cpu→mem→task 三段汇总 |
| `hidumper -h` / `--help` | `AT^HIDUMPER=-h` | 使用说明 |
| 未知选项（如 `-123`） | — | Usage + ERROR |

#### AT HELLO — 厂商测试命令（扩展接口示例）

```text
→ AT HELLO                 # 默认问候
← +HELLO: hello hdc_lite
← OK

→ AT HELLO=world           # = 定制问候对象（参数可含空格）
← +HELLO: hello world
← OK

→ AT HELLO?                # 查询累计调用次数
← +HELLO: called=3
← OK
```

演示厂商命令的三种形式与自持状态（静态调用计数）；实现见 `vendor/at_vendor_cmd.c`
的 `CmdHello`，是新增厂商命令的参考模板。

字段说明：

- `-dc`：`id=0` 为整机占用，其余为各任务占用（百分比）；
- `-dm`：`maxFree` 最大空闲块（判断碎片化：远小于 `free` 说明碎片严重）、
  `usedNodes`/`freeNodes` 内存块节点数、`waterline` 历史使用水位线
  （仅内核开启 `LOSCFG_MEM_TASK_STAT` 时非 0）；
- `-dt`：`status` 内核任务状态位、`stack=当前/栈大小`、`peak` 栈使用峰值、
  `ovf` 栈溢出标记（出现即任务栈不足，需排查）；
- 非法参数回用法提示 + `ERROR`：

  ```text
  → AT HIDUMPER=-dx
  ← +HIDUMPER: usage=AT HIDUMPER[?|=-dc|-dm|-dt]
  ← ERROR
  ```

### 串口工具使用

PC 侧使用任意串口工具（串口助手 / minicom / SecureCRT / pyserial），参数与设备
`at_cfg.h` 配置一致（默认 115200-8-N-1），连接设备的 AT 串口（ws63 默认 UART_BUS_2）：

- 发送内容为命令文本 + 回车换行（多数工具"发送新行"选项即附加 `\r\n`）；
- 逐条发送，看到 `OK`/`ERROR` 后再发下一条；
- minicom / SecureCRT 等交互式工具直接输入命令回车即可。

pyserial 脚本示例：

```python
import serial, time

ser = serial.Serial("/dev/ttyUSB0", 115200, timeout=2)  # Windows: "COM3"

def send_at(cmd, timeout=2.0):
    ser.reset_input_buffer()
    ser.write((cmd + "\r\n").encode())
    deadline, buf = time.time() + timeout, b""
    while time.time() < deadline:
        line = ser.readline()
        buf += line
        if buf.rstrip().endswith(b"OK") or buf.rstrip().endswith(b"ERROR"):
            break
    return buf.decode(errors="replace").strip()

print(send_at("AT"))              # -> OK
print(send_at("AT MEMINFO"))      # -> +MEMINFO: ... \r\nOK
print(send_at("AT HIDUMPER="))    # -> 三段整机信息 \r\nOK
```

典型调测流程：上电后先 `AT` 确认链路 → `AT VERSION` 核对固件 → `AT HIDUMPER=`
获取整机快照 → `AT HIDUMPER=-dc/-dm/-dt` 定位 CPU/内存/任务异常 → `AT SETLOGPAUSE=1`
静默日志抓取干净输出 → `AT REBOOT` 复位复测。

## 命令扩展接口（厂商扩展）

在 `vendor/at_vendor_cmd.c`（或新增 vendor 源文件）中按以下模板扩展，无需改动其它代码：

```c
#include "at_command_lite.h"

static int CmdLed(const AtCmdCtx *ctx)
{
    int on = (ctx->params != NULL && strcmp(ctx->params, "on") == 0);
    /* ... 厂商硬件操作 ... */
    (void)AtRespPrintf("+LED: %d", on);
    return AT_OK;
}

static const AtCmdEntry g_vendorCmds[] = {
    {"LED", CmdLed, "control vendor led (=on|=off)"},
};

int AtVendorCmdRegister(void)
{
    return AtCmdRegisterTable(g_vendorCmds, sizeof(g_vendorCmds) / sizeof(g_vendorCmds[0]));
}
```

新增源文件加入 `src/BUILD.gn` 的 `_at_common_sources` 即可；注册的命令自动出现在 `AT HELP`。

## UART 参数化配置

不同厂商/板型的 UART 口配置存在差异，UART 参数结构化在 `AtUartConfig`
（`include/at_uart.h`），默认值集中在 `include/at_cfg.h`，厂商只需改配置、不需改代码：

```c
typedef struct {
    uint32_t port;       /* UART 端口号 */
    uint32_t baudRate;   /* 波特率 */
    uint8_t  dataBits;   /* 数据位：5..8 */
    uint8_t  stopBits;   /* 停止位：1 或 2 */
    AtUartParity parity; /* 校验位：NONE=0 / ODD=1 / EVEN=2 */
} AtUartConfig;
```

| 参数 | at_cfg.h 默认值 | 说明 |
|---|---|---|
| 端口号 | `AT_CFG_UART_PORT 2` | ws63：UART0=SDK AT 通道、UART1=日志、UART2=空闲（默认，避免冲突） |
| 波特率 | `AT_CFG_UART_BAUD 115200` | |
| 数据位 | `AT_CFG_UART_DATA_BITS 8` | 5/6/7/8 |
| 停止位 | `AT_CFG_UART_STOP_BITS 1` | 1/2 |
| 校验位 | `AT_CFG_UART_PARITY`（NONE） | NONE/ODD/EVEN |

三层配置方式（优先级从高到低）：

1. **产品 GN 开关**：产品 config.json 的 features 覆盖（0 = 跟随默认；port 为 0 的板型
   请改 at_cfg.h）：

   ```json
   { "component": "developtools_hdc_lite", "features": [
       "developtools_hdc_lite_feature_at = true",
       "developtools_hdc_lite_feature_uart_port = 3",
       "developtools_hdc_lite_feature_uart_baud = 921600" ] }
   ```

2. **编译命令行 define**：`AT_CFG_UART_*` 均带 `#ifndef` 保护，可 `-DAT_CFG_UART_PORT=3` 覆盖。
3. **at_cfg.h 默认值**：直接编辑上述宏，适配板型默认行为。

运行期还提供 `AtUartOverride(const AtUartConfig *cfg)`（初始化前调用，非默认字段生效，
port 用 `AT_UART_PORT_KEEP` 表示保持），主机测试脚本经 `-b` 选项使用它覆盖波特率。
参数在 `AtUartInit()` 时传入端口适配层（vendor/hi3863 映射为 IoT UART HAL 属性，
主机映射为 termios），厂商移植只需实现 `AtUartPortInit` 对参数的映射。

## 日志

模块日志统一复用 hdc 的日志约定（`developtools/hdc` 的 `HDC_LOG_*` / `WRITE_LOG` 体系），接口见
`include/at_log.h`、实现 `src/at_log.c`：

| 项目 | hdc（标准系统） | hdc_lite（本模块） |
|---|---|---|
| 级别宏 | `HDC_LOG_DEBUG/INFO/WARN/ERROR/FATAL` | `AT_LOG_DEBUG/INFO/WARN/ERROR/FATAL` |
| 级别序 | `HdcLogLevel`（OFF=0…DEBUG=4，数值越大越详细） | `AtLogLevel`（OFF=0…DEBUG=5，中间插入 ERROR=2） |
| 运行期门控 | `Base::IsLoggable` + `g_logLevel`（默认 INFO） | `AtLogIsLoggable` + `AtLogSetLevel`（默认 INFO） |
| 设备侧输出 | hilog（domain 0xD002D13，tag HDC_LOG） | hilog_lite（模块 `HDC_LITE`，OEM 自定义号 32） |
| 主机侧输出 | `[级别][时间]file:line 消息`（PrintLogEx） | `[级别][file:line] 消息`（stdout，精简去时间/线程号） |

说明：

- 设备侧日志经 hilog_lite 输出，与 `AT SETLOGPAUSE` 走**同一日志通道**：暂停日志时
  本模块输出一并被屏蔽，恢复后还原；
- 级别用法：`DEBUG` 记收发跟踪（`recv:`/`exec:`），`WARN` 记未知命令/超长行，
  `ERROR` 记初始化/串口致命错误，`INFO` 记启动与 UART 配置；
- 默认级别由 `at_cfg.h` 的 `AT_CFG_LOG_LEVEL`（默认 `AT_LOG_INFO`）决定，带 `#ifndef`
  保护，可在编译命令行/GN defines 覆盖（如 `-DAT_CFG_LOG_LEVEL=5` 打开 DEBUG 跟踪），
  运行期可调 `AtLogSetLevel()`。

## Feature 化编译与独立编译（默认关闭）

编译开关为 GN 参数 `developtools_hdc_lite_feature_at`，默认 `false`；关闭时组件编译为空，不占 ROM/RAM。
产品在其 `config.json` 中按需打开，例如 `vendor/hihope/nearlink_dk_3863/config.json`：

```json
{ "component": "developtools_hdc_lite", "features": [ "developtools_hdc_lite_feature_at = true" ] }
```

AT 与标准 hdc 的独立编译：

| 场景 | 开关/操作 |
|---|---|
| mini 产品只编译 AT | 产品 config.json 含 `hdc_lite` 组件并打开 `developtools_hdc_lite_feature_at`（不含 `hdc` 组件） |
| 标准系统产品只编译 hdc | 产品 config.json 含 `hdc` 组件（标准 hdc 只在标准系统编译，mini 不会构建它） |
| 单独编译 AT 模块目标 | `hb build -T //developtools/hdc/src/hdc_lite/src:hdc_lite` |
| 主机侧单独验证 AT 逻辑 | 直接 gcc 编译（见下文"主机侧验证"），不依赖 OH 构建环境 |

两类产品互不影响：`hdc_lite`（AT 通道）与 `hdc`（标准调试守护）是两个独立组件，
各自由产品 config.json 决定是否纳入编译。

## 编译与真机使用

```bash
# 初次需要下载预编译工具链
./build/prebuilts_download.sh

# 编译 nearlink_dk_3863 镜像（hdc_lite feature 已在该产品配置中打开）
./build.sh --product-name nearlink_dk_3863 --jobs 6
```

本组件已集成进 ws63-liteos-app 镜像（`libs_url/ws63/cmake/ohos.cmake` 的 COMPONENT_LIST 与
`build/config/target_config/ws63/config.py` 的 ram_component 均含 `at_core`）。若修改 SDK 侧
构建文件后增量编译未生效，先删除
`out/nearlink_dk_3863/nearlink_dk_3863/obj/device/soc/hisilicon/ws63v100/sdk/run_sdk_build_build_ext_components.txt`
再重跑 build.sh（该文件是 SDK 构建动作的 ninja 输出标记）。

固件烧录后，PC 串口工具连接 **UART_BUS_2**（115200-8-N-1，UART0 为 SDK AT 通道、
UART1 为日志输出），逐条发送命令并等待 `OK`/`ERROR`。命令语法、逐条命令的报文示例与
pyserial 脚本见上文 [AT 命令使用说明](#at-命令使用说明)：

```text
AT           -> OK                        # 连通性
AT VERSION   -> +VERSION: ...  \r\n OK    # 核对固件版本
AT HIDUMPER= -> mem/cpu/task 三段信息 \r\n OK   # 整机快照
```

## 主机侧验证（无需硬件）

```bash
# 用 GN 构建主机可执行文件（目标名 at_core），或直接 gcc：
gcc -std=c99 -Wall -Wextra -pedantic \
    -I developtools/hdc/src/hdc_lite/include \
    -o /tmp/at_core \
    developtools/hdc/src/hdc_lite/src/at_parse.c \
    developtools/hdc/src/hdc_lite/src/at_dispatch.c \
    developtools/hdc/src/hdc_lite/src/at_cmd.c \
    developtools/hdc/src/hdc_lite/src/at_uart.c \
    developtools/hdc/src/hdc_lite/src/at_port_posix.c \
    developtools/hdc/src/hdc_lite/vendor/at_vendor_cmd.c -lpthread

# 完整用例（18 项）与冒烟测试
python3 developtools/hdc/src/hdc_lite/test/host_verify.py /tmp/at_core
python3 developtools/hdc/src/hdc_lite/test/host_pty_test.py /tmp/at_core
```

主机实现使用 pty 模拟 COM 口（`-d` 指定设备节点，`-b` 指定波特率）并返回模拟调测数据，
仅验证链路与解析逻辑；真实内核数据由 `vendor/hi3863/at_debug_hi3863.c` 在设备上提供。

上板测试（烧录后真机验证）的完整流程、自动化脚本（`test/device_test.py`，20 项用例）、
人工核验项与排查表见 [`test/TEST_GUIDE.md`](test/TEST_GUIDE.md)。

## 已知特性与限制

1. **响应无帧定界符**：回复以 `\r\n` 分行、`OK`/`ERROR` 结尾；主机侧应"发送→等待回复→再发送"
   逐条交互，勿连续突发写入。
2. **单字节轮询读**：ws63 `IoTUartRead` 为全有全无式阻塞读，适配层按单字节轮询（10ms 空闲让出 CPU）。
3. **水位线依赖内核配置**：`ATMemInfo.waterLine` 仅在内核开启 `LOSCFG_MEM_TASK_STAT` 时有效，否则为 0。
4. **SETLOGPAUSE 作用于 hilog_lite**：暂停 = 将日志级别临时置为 `HILOG_LV_MAX`（屏蔽全部级别），
   恢复时还原原级别；本模块自身日志（at_log，模块 `HDC_LITE`）也经该通道输出，暂停时一并屏蔽。
   模块运行期日志级别另受 `at_cfg.h` 的 `AT_CFG_LOG_LEVEL`（默认 INFO）与 `AtLogSetLevel()` 控制。
5. 设备侧镜像编译依赖海思 ws63 SDK 构建环境（riscv 工具链），主机侧验证不依赖该环境。
