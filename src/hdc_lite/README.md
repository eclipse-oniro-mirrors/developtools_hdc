# hdc_lite

基于 AT 命令的轻量级设备调测通道（`@ohos/hdc_lite`，developtools 子系统，位于
`developtools/hdc/src/hdc_lite`，适配 mini 系统）。

面向无 shell、无网络能力的 liteos_m 设备（如 Hi3863/ws63 NearLink DK），通过 COM 口（UART）
提供 CPU、内存、任务、日志控制等基础调测能力；提供 AT 命令注册接口，支持厂商按需扩展；
支持 Feature 化编译，**默认关闭**。

与本目录上一层的标准 hdc（`developtools/hdc` 组件，仅标准系统）相互独立：
mini 产品经 `hdc` 组件的 `hdc_lite` 子目标编译本模块，标准系统产品编译
`hdc` 组件的标准目标，互不影响。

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

设备侧启动流程：`SYS_RUN(AtTaskEntry)` → 注册内置命令 → 通道进入待命态
（UART_BUS_0，115200-8-N-1，上电归 SDK 原生 AT 引擎，`AT^HDC_LITE=1` 后由本模块接管）
→ `osThreadNew(at_cmd)` 任务轮询串口 → 解析分发 → 回写响应。

> **AT 模块切换说明**：两套 AT 引擎以宏隔离共存于固件（SDK 原生引擎 + 本模块），
> **上电默认 SDK 原生 AT 引擎持口**（命令带回显）。运行时用 `AT^HDC_LITE` 切换归属：
> `AT^HDC_LITE=1` 自研接管（无回显）、`=0` 归还 SDK（恢复回显）、`?` 查询当前引擎；
> 重启后回到 SDK 默认形态。切换为异步：先回 `OK`，通知行随后输出。
> 详见下文 [AT HDC_LITE — 运行时引擎切换](#at-hdc_lite--运行时引擎切换双通道共存)。

## 目录结构

```
developtools/hdc/src/hdc_lite/
├── include/                    # 对外接口与配置
│   ├── at_command_lite.h       # 模块公共 API：命令注册/分发、响应输出、厂商扩展接口、端口适配契约
│   ├── at_log.h                # 日志接口：复用 hdc 日志约定（级别宏/运行期门控）
│   ├── at_parse.h              # 命令行解析接口
│   ├── at_uart.h               # 串口通道接口 + AtUartConfig 参数结构 + 端口适配契约
│   └── at_cfg.h                # 编译期配置：缓冲区/任务参数/UART 参数默认值/日志开关
├── src/                        # 核心实现（平台无关）与构建配置
│   ├── BUILD.gn                # Feature 化编译入口（hdc_lite_feature_at，默认关闭）
│   ├── at_parse.c              # AtCmd Parse：大小写不敏感，支持 "AT NAME"/"AT+NAME"、?/=、空白容错
│   ├── at_dispatch.c           # AtCmd Register and Dispatch：命令表（上限 32）、大小写不敏感匹配
│   ├── at_cmd.c                # 内置命令 + AtTaskEntry/AtTaskStartup/接收主循环
│   ├── at_log.c                # 日志实现：级别门控 + 控制台直出（设备 printf 到调试串口 / 主机 stdout）
│   ├── at_uart.c               # AtCmd Recv：行组装（超长丢弃）、原始发送
│   └── at_port_posix.c         # 主机端口：termios 串口 + 模拟调测数据 + main()
├── vendor/
│   └── hi3863/                 # Hi3863（ws63v100）适配
│       ├── at_port_hi3863.c    # UART 适配（IoT HAL 初始化 + RX 中断 512B 环形缓冲）+ 任务创建
│       └── at_debug_hi3863.c   # 调测数据适配（LOS_MemPoolSizeGet/LOS_MemTotalUsedGet/
│                               #   LOS_MemInfoGet/LOS_TaskInfoGet/LOS_AllCpuUsage/
│                               #   LOS_TickCountGet/reboot_system/HiLogSetLogLevel）
└── test/                       # 测试与验证
    ├── TEST_GUIDE.md           # 上板测试流程（环境/前置/自动化/人工核验/排查表）
    ├── device_test.py          # 上板自动化（pyserial 用例，PASS/FAIL 汇总）
    ├── host_verify.py          # 主机回归（pty 模拟 COM 口，无需硬件）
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
- 命令名前后及 `?`/`=` 周围的空白会被容错（`"  AT MEMINFO  "`、`"AT MEMINFO ?"` 均可）；
- **例外**：`AT HIDUMPER` 的 `?` 查询拼写已废除，整机汇总一律用 `AT HIDUMPER=`
  （`=` 后留空），发 `AT HIDUMPER?` 会得到用法提示 + `ERROR`；
- 空行不回复；超长行（≥256 字节）整行丢弃并回 `ERROR`，通道不受影响。

### 响应格式约定

- 响应数据行为实现的原生格式（厂商命令带 `+<命令名>: ` 前缀；内置命令为直读
  LiteOS 内核 / hidumper_lite 的原生风格，如 `Unit: Byte`、`total=...,used=...,free=...`、
  `usage:` 列表、`***** cpu info *****` 分段标题），每行以 `\r\n` 结尾；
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
| `AT VERSION` | 设备软件版本号（平台/模块版本/编译时间） | `AtDebugGetPlatformInfo`（SDK 版本串） |
| `AT MEMINFO` | 当前系统总体 RAM（Byte/KB/MB 三段） | `LOS_MemPoolSizeGet` / `LOS_MemInfoGet` |
| `AT CPUINFO` | 整机 CPU 占用率 + 各任务占用表 | `LOS_HistorySysCpuUsage` / `LOS_AllCpuUsage` |
| `AT TASKALLOC` | 任务列表与栈使用（`=<id>` 单查） | `LOS_TaskInfoGet` |
| `AT SETLOGPAUSE=1\|0`（无参=暂停、`?`=查询） | 暂停/恢复日志打印 | `HiLogSetLogLevel`（置为 HILOG_LV_FATAL） |
| `AT TIME` | 当前日期与时间（不可用时降级为运行时长） | `LOS_TickCountGet` / `localtime_r` |
| `AT REBOOT` | 重启设备（回 OK 后重启） | `reboot_system(REBOOT_CAUSE_APPLICATION_SYSRESETREQ)` |
| `AT HIDUMPER=` | 整机信息：cpu→mem→task 三段汇总 | 委托 `hidumper_lite`（`OH_Hidumper_StartCmd`） |
| `AT HIDUMPER=-dc` | CPU 明细（三窗口 + 各任务占用） | 同上（`hidumper -dc` 原生格式） |
| `AT HIDUMPER=-dm` | 内存明细（含最大空闲块/节点数/水位线） | 同上（`hidumper -dm` 原生格式） |
| `AT HIDUMPER=-dt` | Task 明细（状态/栈峰值/SP/事件掩码等 14 列） | 同上（`hidumper -dt` 原生格式） |
| `AT RAMSTAT=1\|0`（`?` 查询） | 开关每条命令执行前后的 RAM 增量统计行 | `LOS_MemInfoGet`（执行前后采样） |
| `AT HDC_LITE=1\|0`（`?` 查询） | 运行时引擎切换：=1 自研接管、=0 归还 SDK AT | RX 回调切换（宏隔离，无需编译开关） |

> 固件默认只含内置命令，HELP 列内置条目。厂商命令通过扩展接口自行添加（见下文
> [命令扩展接口](#命令扩展接口厂商扩展)），默认不编入任何厂商示例。

### 命令详解与示例

以下报文示例中 `→` 为 PC 发送、`←` 为设备回复（示例数据为真机实测值，不同固件/运行状态数值会有差异）。

#### AT HELP — 列出所有命令

```text
→ AT HELP
← usage:
← AT^HELP        list all AT commands
← AT^VERSION     query device software version
← AT^MEMINFO     query system RAM usage (B/KB/MB)
← AT^CPUINFO     query CPU usage of every task
← AT^TASKALLOC   list tasks or query one task by ID (=<id>)
← AT^SETLOGPAUSE pause hilog printing (=0 resumes)
← AT^TIME        show date and time
← AT^REBOOT      reboot the device
← AT^HIDUMPER    dump cpu/mem/task (=-dc|-dm|-dt)
← AT+HIDUMPER=      dump all: cpu, mem, task
← AT+HIDUMPER=-dc   whole-machine CPU usage
← AT+HIDUMPER=-dm   whole-machine memory usage
← AT+HIDUMPER=-dt   all task information
← AT^RAMSTAT     toggle per-command RAM delta line (=1|0, ? query)
← AT^HDC_LITE    switch AT engine (=1 self | =0 SDK, ? status)
← OK
```

`usage:` 后每行一条命令及其用途说明：内置 11 条命令（10 原有 + AT^HDC_LITE，无厂商示例；示例代码已移除，扩展接口见下文[命令扩展接口](#命令扩展接口厂商扩展)）。厂商注册的命令自动出现在列表中。

#### AT VERSION — 设备软件版本

```text
→ AT VERSION
← SDK Version: Hi3863(ws63v100) LiteOS 5.5.0
← hdc_lite Version: 1.1.0
← Build Time: Dec  4 2026 10:19:33
← OK
```

`SDK Version` 板型与内核版本、`hdc_lite Version` 模块版本、`Build Time` 固件编译时间。

#### AT MEMINFO — 系统内存水位

```text
→ AT MEMINFO
← Unit: Byte
← total=350336,used=123328,free=227008
← Unit: KB
← total=342,used=120,free=221
← Unit: MB
← total=0.33,used=0.11,free=0.21
← OK
```

按字节、KB、MB（定点换算，无浮点）三段输出内存池 total/used/free。
需要更详细的最大空闲块/节点数/水位线时使用 `AT HIDUMPER=-dm`。

#### AT CPUINFO — 系统 CPU 占用率

```text
→ AT CPUINFO
← Total CPU usage: 0.00%
← TID  TaskName          Usage
←   1  Swt_Task          0.00%
←   2  IdleCore000       100.00%
←   3  dfx_msg           0.00%
←   ...（每任务一行，最多 32 行）
← OK
```

首行为整机占用率；随后为各任务占用表（`TID`、任务名、百分比）。
需要三窗口（整机/10s/1s）明细时使用 `AT HIDUMPER=-dc`。

#### AT TASKALLOC — 任务列表与栈使用

```text
→ AT TASKALLOC
← TID  Status  Prio   StackSize  SatckCurrUsed   SatckPeakUsed   SatckOverFlow   taskName
←   1       2     0  0x00000800   0x00000170       0x00000488            0        Swt_Task
←   2       4    31  0x00000400   0x00000250       0x00000284            0        IdleCore000
←   ...（每任务一行，最多 32 行）
← OK

→ AT TASKALLOC=1               # 按任务号单查
← TID  Status  Prio   StackSize  SatckCurrUsed   SatckPeakUsed   SatckOverFlow   taskName
←   1       2     0  0x00000800   0x00000170       0x00000488            0        Swt_Task
← OK
```

表头列名沿用内核 `TSK_INFO_S` 的原始拼写（`Satck*` 为上游拼写，保持一致）：
`Status` 内核任务状态位、`StackSize/StackCurrUsed/StackPeakUsed` 均为字节
（十六进制显示）、`SatckOverFlow` 栈溢出标记（非 0 需排查）。查不存在的任务号
回 `task <id> not found` + `ERROR`。需要任务 SP/事件掩码等更全字段时使用
`AT HIDUMPER=-dt`。

#### AT SETLOGPAUSE — 日志打印控制

```text
→ AT SETLOGPAUSE=1            # 暂停日志输出
← Set log level: 5
← log paused=1, AT^SETLOGPAUSE=0 resumes
← OK

→ AT SETLOGPAUSE?             # 查询当前状态（不发日志控制调用）
← log paused=1, AT^SETLOGPAUSE=0 resumes
← OK

→ AT SETLOGPAUSE=0            # 恢复日志输出
← Set log level: 1
← log paused=0, AT^SETLOGPAUSE=0 resumes
← OK
```

参数仅接受 `1`/`on`（暂停）与 `0`/`off`（恢复），其它值（如 `=2`）回
`usage: AT^SETLOGPAUSE[=1|0]` + `ERROR`；**不带参数等同 `=1`（暂停）**，
`?` 仅查询。暂停 = 日志级别临时置为 `HILOG_LV_FATAL`（FATAL 以下全部
被屏蔽，FATAL 及以上仍输出），恢复后还原原级别。
注意：AT 通道自身的响应不受影响，始终正常回复。

#### AT TIME — 当前日期与时间

```text
→ AT TIME
← 1970-01-01 00:00:37
← OK
```

优先输出设备日历时间 `YYYY-MM-DD HH:MM:SS`（无 RTC 的板子上从开机起算，
如示例所示）；日历不可用时降级输出 `uptime=<毫秒> (<天> <时:分:秒>)` 运行时长。

#### AT REBOOT — 重启设备

```text
→ AT REBOOT
← system will reboot
← OK
（设备随后立即重启，串口短暂无响应）
```

收到 `OK` 后设备即执行软复位；上位机应在重启后重新建立会话（发 `AT` 确认 `OK`）。

#### AT RAMSTAT — 每命令 RAM 增量统计

```text
→ AT RAMSTAT=1                # 开启
← ram stat enabled, AT^RAMSTAT[=1|0]
← OK

→ AT MEMINFO                  # 开启后每条命令追加一行 +RAMSTAT
← Unit: Byte
← ...
← +RAMSTAT: used 123328 -> 123328 (delta +0)
← OK

→ AT RAMSTAT?                 # 查询开关状态
← ram stat enabled, AT^RAMSTAT[=1|0]
← +RAMSTAT: used 123328 -> 123328 (delta +0)
← OK

→ AT RAMSTAT=0                # 关闭
← ram stat disabled, AT^RAMSTAT[=1|0]
← +RAMSTAT: used 123328 -> 123328 (delta +0)
← OK
```

开启后，分发器在每条命令执行前后各采样一次系统内存池 `used`，追加
`+RAMSTAT: used <前> -> <后> (delta <增量>)` 一行，用于观察单条命令的
堆内存行为（`delta` 持续为正是泄漏信号）。开关状态为本模块内全局标志。

#### AT HDC_LITE — 运行时引擎切换（双通道共存）

上电默认 **SDK 原生 AT 引擎** 在端口上工作（SDK AT 引擎始终编入）；本模块的通道
处于待命态，不碰串口。通过该命令在两个引擎之间运行时切换：

```text
→ AT^HDC_LITE=1                # SDK 口发送：自研 AT 接管端口
← OK
（稍候片刻，自研命令集全部可用：AT+HELP / AT+MEMINFO / hidumper -p ...）

→ AT+HDC_LITE=0                # 自研口发送：归还 SDK 原生 AT
← OK
（SDK 原生命令恢复可用）

→ AT^HDC_LITE?                 # 查询当前引擎
← hdc_lite: running (bridge ready)
← OK
```

- `=1`：SDK RX 回调被本模块回调覆盖（每口一个回调指针，后注册覆盖前注册），
  自研命令集全部生效；切换为异步，接受请求即回 `OK`，稍后输出一条
  `hdc_lite: self-developed AT active` 通知；
- `=0`：重新注册 SDK 回调替身（回显 + 转发引擎），自研通道回到待命；
- 接管期间**输入无回显**（SDK 回调自带回显，自研通道没有），端口上仍有系统日志混流；
- 本模块编入即具备该命令（SDK AT 引擎始终在固件中，无需额外配置）。

#### AT HIDUMPER — 整机信息与分项明细（委托 hidumper_lite）

本组命令委托 `base/hiviewdfx/hidumper_lite` 组件执行，输出为该组件的
原生格式（`***** xxx info *****` 分段标题），本模块仅追加 `OK`/`ERROR` 帧尾：

```text
→ AT HIDUMPER=                # 整机汇总（"?" 旧拼写已废除，一律用 "="）
← ********************* cpu info *********************
← system cpu usage since boot     : 0.5
← system cpu usage since last 10s : 0.3
← system cpu usage since last 1s  : 0.0
←  TID  usage(all)  usage(10s)  usage(1s)  name
←    1       0.0       0.0       0.0  Swt_Task
←    2      99.5      99.7     100.0  IdleCore000
←    ...（每任务一行）
← ********************* mem info *********************
← pool size  used size  free size  max free node  used node  free node  water line
← 350336     123328     226724     214764         150        6          0
← ********************* task info *********************
← TID  priority status  stackSize  stackCurUsed  stackPeakUsed  SP         TopOfStack  eventMask  semPtr       CPUUSE(all)  CPUUSE(10s)  CPUUSE(1s)  name
← 1    0        0x2      2048       368           1160          0xa324f0    0xa31e60     0x0         0x0             0.0        0.0        0.0    Swt_Task
← ...（每任务一行，14 列）
← OK

→ AT HIDUMPER=-dc             # 仅 cpu info 段
→ AT HIDUMPER=-dm             # 仅 mem info 段
→ AT HIDUMPER=-dt             # 仅 task info 段（14 列，含 SP/TopOfStack/事件掩码/信号量）

→ AT HIDUMPER=-h              # 用法说明（回 OK）
← Usage:
←     AT+HIDUMPER=          dump cpu, memory and all tasks info.
← or:
←     AT+HIDUMPER=-dc       dump the cpu info.
←     ...

→ AT HIDUMPER=-df             # 故障日志（本板卡无数据源，显式降级）
← fault log dump: no data source on this platform
← ERROR

→ AT HIDUMPER=-dx             # 未知参数：hidumper_lite 打印 Usage 后回 ERROR
← Usage:
←     ...
← ERROR

→ AT HIDUMPER?                # "?" 旧拼写已废除
← usage: AT+HIDUMPER= (dump all) or AT+HIDUMPER=-dc|-dm|-dt|-h
← ERROR
```

**与 hidumper / hidumper_lite 的兼容性**：`-dc/-dm/-dt` 参数风格取自 hidumper_lite（轻量/小型系统
通用组件，`base/hiviewdfx/hidumper_lite`，其 Usage 即 `hidumper -dc/-dm/-dt`）：

| AT 命令 | 对应 hidumper_lite（轻量/小型系统） | 对应 hidumper（标准系统，语义映射） |
|---|---|---|
| `AT HIDUMPER=`（无参数或空 `=`） | `hidumper`（无参整机三段） | — |
| `AT HIDUMPER=-dc` | `hidumper -dc` | `hidumper --cpuusage` |
| `AT HIDUMPER=-dm` | `hidumper -dm` | `hidumper --mem` |
| `AT HIDUMPER=-dt` | `hidumper -dt` | `hidumper -p`（进程/线程） |

`AT CPUINFO` / `AT MEMINFO` / `AT TASKALLOC` 与 HIDUMPER 分项输出的**数据同源**
（均来自 LiteOS 内核统计接口，数值含义一致），但**输出格式不同**：前者为本模块
直读内核的自有格式（`Total CPU usage: ...` / `Unit: Byte` / `TID Status Prio ...`），
后者为 hidumper_lite 组件的原生格式（`***** xxx info *****` 分段）。命令名均
大小写不敏感（hidumper_lite 的 strcmp 区分大小写，AT 侧更宽松）。

#### HIDUMPER 参数别名（原生 hidumper 风格）

`AT^HIDUMPER` 额外接受 hidumper 工具（小型/标准系统组件）的原生风格
参数别名，与缩写形式等价：

| 命令 | 等价缩写 | 功能 |
|---|---|---|
| `AT^HIDUMPER=-p` | `AT^HIDUMPER=-dt` | 所有 task 信息 |
| `AT^HIDUMPER=--cpuusage` | `AT^HIDUMPER=-dc` | 整机 CPU 占用 |
| `AT^HIDUMPER=--mem` | `AT^HIDUMPER=-dm` | 整机内存占用 |

自研 UART 通道还接受 hidumper_lite 同款 shell 风格裸命令（不带 AT 前缀，
选项的 `-`/`--`/多减号前缀均剥除后匹配，大小写不敏感）：

| 裸命令 | 等价形式 | 功能 |
|---|---|---|
| `hidumper -p` | `AT^HIDUMPER=-dt` | 所有 task 信息 |
| `hidumper --cpuusage` | `AT^HIDUMPER=-dc` | 整机 CPU 占用 |
| `hidumper --mem` | `AT^HIDUMPER=-dm` | 整机内存占用 |
| `hidumper` / `hidumper=` | `AT^HIDUMPER=` | cpu→mem→task 三段汇总 |
| `hidumper -h` / `hidumper help` | `AT^HIDUMPER=-h` | 使用说明 |
| `hidumper?` 等粘连/未知拼写 | — | Usage + ERROR |

字段说明：

- `-dm`（hidumper_lite 格式）：`max free node` 最大空闲块（判断碎片化：远小于
  `free size` 说明碎片严重）、`used/free node` 内存块节点数、`water line` 历史使用
  水位线（仅内核开启 `LOSCFG_MEM_TASK_STAT` 时非 0）；
- `-dt`（hidumper_lite 格式）：`status` 内核任务状态位、`stackSize/stackCurUsed/
  stackPeakUsed` 字节、`SP/TopOfStack` 当前栈指针与栈顶、`eventMask/semPtr`
  事件掩码与等待的信号量、`CPUUSE(all/10s/1s)` 三窗口占用、栈溢出通过内核
  overflow 标记体现；
- 非法参数回用法提示 + `ERROR`（见上文 `-dx` / `AT HIDUMPER?` 示例）。
### 串口工具使用

PC 侧使用任意串口工具（串口助手 / minicom / SecureCRT / pyserial），参数与设备
`at_cfg.h` 配置一致（默认 115200-8-N-1），连接设备的 AT 串口（ws63 默认
UART_BUS_0；上电为 SDK 原生 AT 引擎，发 `AT^HDC_LITE=1` 后由本模块接管）：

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
print(send_at("AT MEMINFO"))      # -> Unit: Byte ... 三段内存数据 \r\nOK
print(send_at("AT HIDUMPER="))    # -> cpu/mem/task 三段整机信息 \r\nOK
```

典型调测流程：上电后先 `AT` 确认链路 → `AT VERSION` 核对固件 → `AT HIDUMPER=`
获取整机快照 → `AT HIDUMPER=-dc/-dm/-dt` 定位 CPU/内存/任务异常 → `AT SETLOGPAUSE=1`
静默日志抓取干净输出 → `AT REBOOT` 复位复测。

## 命令扩展接口（厂商扩展）

新增一个 vendor 源文件并按以下模板实现 `AtVendorCmdRegister()`，无需改动其它代码。
组件默认不编入任何厂商示例：未提供强符号时，`AtVendorCmdRegister()` 走 at_cmd.c 的
weak 空默认，注册自动成为空操作（HELP 只列内置命令）。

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

新增源文件加入 `src/BUILD.gn` 即可；注册的命令自动出现在 `AT HELP`。
厂商命令建议沿用 `+<命令名>: ` 数据行前缀（与内置命令一致）。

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
| 端口号 | `AT_CFG_UART_PORT 0` | ws63 默认接管 UART_BUS_0（SDK AT 引擎共存恒编入，AT^HDC_LITE 运行时切换归属） |
| 波特率 | `AT_CFG_UART_BAUD 115200` | |
| 数据位 | `AT_CFG_UART_DATA_BITS 8` | 5/6/7/8 |
| 停止位 | `AT_CFG_UART_STOP_BITS 1` | 1/2 |
| 校验位 | `AT_CFG_UART_PARITY`（NONE） | NONE/ODD/EVEN |

**引擎切换**：共存为唯一形态（无需任何编译开关），SDK 原生 AT 引擎与本模块共用端口，
运行时用 `AT^HDC_LITE=1/0` 切换（见上文命令详解）；`hdc_lite_feature_uart_port=2`
可把自研通道固定改挂 UART_BUS_2（外接线，与 SDK 引擎物理分离）。

三层配置方式（优先级从高到低）：

1. **产品 GN 开关**：产品 config.json 的 features 覆盖（0 = 跟随默认；port 为 0 的板型
   请改 at_cfg.h）：

   ```json
   { "component": "hdc", "features": [
       "hdc_lite_feature_at = true",
       "hdc_lite_feature_uart_port = 3",
       "hdc_lite_feature_uart_baud = 921600" ] }
   ```

2. **编译命令行 define**：`AT_CFG_UART_*` 均带 `#ifndef` 保护，可 `-DAT_CFG_UART_PORT=3` 覆盖。
3. **at_cfg.h 默认值**：直接编辑上述宏，适配板型默认行为。

运行期还提供 `AtUartOverride(const AtUartConfig *cfg)`（初始化前调用，非默认字段生效，
port 用 `AT_UART_PORT_KEEP` 表示保持），主机测试脚本经 `-b` 选项使用它覆盖波特率。
参数在 `AtUartInit()` 时传入端口适配层（vendor/hi3863 映射为 IoT UART HAL 属性，
主机映射为 termios），厂商移植只需实现 `AtUartPortInit` 对参数的映射。

## 日志

模块日志复用 hdc 的日志约定（级别宏命名、级别序、运行期门控语义），接口见
`include/at_log.h`、实现 `src/at_log.c`：

| 项目 | hdc（标准系统） | hdc_lite（本模块） |
|---|---|---|
| 级别宏 | `HDC_LOG_DEBUG/INFO/WARN/ERROR/FATAL` | `AT_LOG_DEBUG/INFO/WARN/ERROR/FATAL` |
| 级别序 | `HdcLogLevel`（OFF=0…DEBUG=4，数值越大越详细） | `AtLogLevel`（OFF=0…DEBUG=5，另有 ALL=6） |
| 运行期门控 | `Base::IsLoggable` + `g_logLevel`（默认 INFO） | `AtLogIsLoggable` + `AtLogSetLevel`（默认 INFO） |
| 设备侧输出 | hilog（domain 0xD002D13，tag HDC_LOG） | printf 直出调试串口（不使用 hilog） |
| 主机侧输出 | `[级别][时间]file:line 消息`（PrintLogEx） | `[级别][file:line] 消息`（stdout，精简去时间/线程号） |

说明：

- **输出通道**：本模块日志为 `printf` 直出控制台（设备侧即调试串口，与启动日志
  同口），不经过 hilog_lite——mini 系统的 hilog_lite 模块表固定为内置模块、
  自定义模块无法注册，故不使用 hilog；
- **与 SETLOGPAUSE 的关系**：`AT SETLOGPAUSE` 只调整 hilog_lite 的级别门，
  对 `printf` 直出的日志（含本模块与内核的 `[SYS INFO]` 周期打印）无效，
  本模块日志不受其影响；
- 级别用法：`DEBUG` 记收发跟踪（`recv:`/`exec:`），`WARN` 记未知命令/超长行，
  `ERROR` 记初始化/串口致命错误，`INFO` 记启动与 UART 配置；
- 默认级别由 `at_cfg.h` 的 `AT_CFG_LOG_LEVEL`（默认 `AT_LOG_INFO`）决定，带 `#ifndef`
  保护，可在编译命令行/GN defines 覆盖（如 `-DAT_CFG_LOG_LEVEL=5` 打开 DEBUG 跟踪），
  运行期可调 `AtLogSetLevel()`。

## Feature 化编译与独立编译（默认关闭）

编译开关为 GN 参数 `hdc_lite_feature_at`，默认 `false`；关闭时组件编译为空，不占 ROM/RAM。
产品在其 `config.json` 中按需打开，例如 `vendor/hihope/nearlink_dk_3863/config.json`：

```json
{ "component": "hdc", "features": [ "hdc_lite_feature_at = true" ] }
```

AT 与标准 hdc 的独立编译：

| 场景 | 开关/操作 |
|---|---|
| mini 产品只编译 AT | 产品 config.json 含 `hdc` 组件并打开 `hdc_lite_feature_at`（标准 hdc 目标在 mini 下不构建） |
| 标准系统产品只编译 hdc | 产品 config.json 含 `hdc` 组件（标准 hdc 只在标准系统编译，mini 不会构建它） |
| 单独编译 AT 模块目标 | `hb build -T //developtools/hdc/src/hdc_lite/src:hdc_lite` |
| 主机侧单独验证 AT 逻辑 | 直接 gcc 编译（见下文"主机侧验证"），不依赖 OH 构建环境 |

两类产品互不影响：`hdc_lite`（AT 通道，作为 `hdc` 部件的 mini 子目标按 feature 挂载）
与 `hdc`（标准调试守护）互不干扰，各自由产品 config.json 决定是否纳入编译。

## 从旧版迁移（破坏性变更）

本版把所有 liteos_m 产品的通道启动方式统一改为**双引擎共存**：
**上电时 UART0 归 SDK 原生 AT 引擎，本模块进入待机**，需要先在 SDK 口发
`AT^HDC_LITE=1` 才能使用自研命令集；`AT^HDC_LITE=0` 归还 SDK 引擎。

| 项 | 旧版（本 PR 之前） | 本版 |
|---|---|---|
| 上电 UART0 归属 | hdc_lite 立即接管 | **SDK 原生 AT 引擎** |
| 使用自研命令 | 上电即可发 | **先发 `AT^HDC_LITE=1`** |
| 关闭 SDK 引擎的开关 | `enable_product_config_patch=true` | **开关已删除**，SDK 引擎恒编入 |
| 厂商示例命令开关 | `hdc_lite_feature_vendor=true` | **开关已删除**，示例代码已移除 |

### 存量自动化迁移步骤

若已有脚本/产测工具假设"上电即可对 UART0 发自研命令"，按下面改：

1. **上电后先发一次 `AT^HDC_LITE=1`**，等 `OK` 与
   `hdc_lite: self-developed AT active` 通知行；
2. 再发原有的自研命令序列；
3. 需要恢复 SDK 引擎时发 `AT^HDC_LITE=0`（也可用 `AT^HDC_LITE?` 查询当前引擎）。

```text
# 迁移前的自动化脚本                # 迁移后
send("AT VERSION")                  send("AT^HDC_LITE=1")
                                    wait("OK")
                                    send("AT VERSION")
```

> 注意：`AT^HDC_LITE=1` 本身注册在 SDK AT 框架里，所以**必须由 SDK 引擎响应**；
> 若上电时本模块已接管（理论上不会），该命令反而不可用。

### 行处理契约同步变更（无结束符不再执行）

为了能让主循环每 100ms 轮询一次引擎切换标志（`AT_CFG_RECV_TIMEOUT_MS` 由 `-1`
改为 `100`），行组装的对外行为也变了：

| 项 | 旧版 | 本版 |
|---|---|---|
| 收到无 `\n` 的部分行 | 超时后**当作完整命令执行** | **不执行**，部分文本留在模块缓冲 |
| 下一次调用 | 丢弃 | 从断点继续拼接，直到收到 `\n` |
| 无结束符的发送方 | 能拿到应答 | **未补发 `\n` 前不会产生应答** |

即：**只有以 `\n` 结尾的完整行才会被解析执行**。主机工具必须发 `\r\n`（或至少
`\n`）；只发 `\r` 的工具会看到命令被缓存但不响应。

```text
# 旧版（超时执行）              # 本版（仅完整行执行）
send("AT VERSION")              send("AT VERSION\r\n")
-> 超时后仍返回 SDK Version     -> 立即返回 SDK Version + OK
```

## 编译与真机使用

```bash
# 初次需要下载预编译工具链
./build/prebuilts_download.sh

# 编译 nearlink_dk_3863 镜像——双引擎共存（唯一形态，无需编译开关）：
#   上电 SDK 原生 AT 在端口工作，AT^HDC_LITE=1 切换到自研命令集
./build.sh --product-name nearlink_dk_3863 --no-prebuilt-sdk --jobs 6
# 改动 GN 配置后需清理 SDK 缓存（见下文提示）再重编
```

本组件已集成进 ws63-liteos-app 镜像（`ohos.cmake` 的 COMPONENT_LIST 与
`config.py` 的 ram_component 均含 `at_core`）。两点实践提示：

- **切换 GN 配置后需清 SDK 缓存**：改动 `hdc_lite_feature_uart_port` 等 GN 参数后，
  先删除 `device/soc/hisilicon/ws63v100/sdk/output`
  目录再重编，否则 SDK 侧 mconfig 缓存会残留旧宏（如 AT_COMMAND）导致配置不生效；
- 增量编译未生效时，还可删除
  `out/nearlink_dk_3863/nearlink_dk_3863/obj/device/soc/hisilicon/ws63v100/sdk/run_sdk_build_build_ext_components.txt`
  再重跑 build.sh（该文件是 SDK 构建动作的 ninja 输出标记）。

固件烧录后，PC 串口工具连接 **UART_BUS_0**（115200-8-N-1，上电为 SDK 原生 AT
引擎，`AT^HDC_LITE=1` 后由本模块接管；UART1 为日志输出），
逐条发送命令并等待 `OK`/`ERROR`。命令语法、逐条命令的报文示例与
pyserial 脚本见上文 [AT 命令使用说明](#at-命令使用说明)：

```text
AT            -> OK                              # 连通性
AT VERSION    -> SDK Version: ... \r\n OK        # 核对固件版本
AT HIDUMPER=  -> cpu/mem/task 三段信息 \r\n OK   # 整机快照
```

## 主机侧验证（无需硬件）

```bash
# 用 GN 构建主机可执行文件（目标名 at_core），或直接 gcc：
gcc -std=c99 -Wall -Wextra -pedantic \
    -I developtools/hdc/src/hdc_lite/include \
    -I base/hiviewdfx/hidumper_lite/mini/interfaces/native/kits \
    -o /tmp/at_core \
    developtools/hdc/src/hdc_lite/src/at_parse.c \
    developtools/hdc/src/hdc_lite/src/at_dispatch.c \
    developtools/hdc/src/hdc_lite/src/at_cmd.c \
    developtools/hdc/src/hdc_lite/src/at_uart.c \
    developtools/hdc/src/hdc_lite/src/at_log.c \
    developtools/hdc/src/hdc_lite/src/at_port_posix.c -lpthread

# 完整用例（18 项）与冒烟测试
python3 developtools/hdc/src/hdc_lite/test/host_verify.py /tmp/at_core
python3 developtools/hdc/src/hdc_lite/test/host_pty_test.py /tmp/at_core
```

主机实现使用 pty 模拟 COM 口（`-d` 指定设备节点，`-b` 指定波特率）并返回模拟调测数据，
仅验证链路与解析逻辑；真实内核数据由 `vendor/hi3863/at_debug_hi3863.c` 在设备上提供。

上板测试（烧录后真机验证）的完整流程、自动化脚本（`test/device_test.py`）、
人工核验项与排查表见 [`test/TEST_GUIDE.md`](test/TEST_GUIDE.md)。

## 已知特性与限制

1. **响应无帧定界符**：回复以 `\r\n` 分行、`OK`/`ERROR` 结尾；主机侧应"发送→等待回复→再发送"
   逐条交互，勿连续突发写入。
2. **接收为中断驱动**：ws63 `IoTUartRead` 为全有全无式阻塞读，故接收改用 UART RX
   中断 + 512B 静态环形缓冲，AT 任务逐字节消费、无数据时 10ms 让出 CPU。
3. **水位线依赖内核配置**：`AtMemInfo.waterLine` 仅在内核开启 `LOSCFG_MEM_TASK_STAT` 时有效，否则为 0。
4. **SETLOGPAUSE 仅作用于 hilog_lite**：暂停 = 将日志级别临时置为 `HILOG_LV_FATAL`
   （hilog_lite 拒绝 `HILOG_LV_MAX`，故以 FATAL 等效屏蔽 FATAL 以下全部级别，
   FATAL 及以上仍会输出），恢复时还原原级别。本模块自身日志为 `printf` 直出，
   **不受 SETLOGPAUSE 影响**；运行期日志级别另受 `at_cfg.h` 的
   `AT_CFG_LOG_LEVEL`（默认 INFO）与 `AtLogSetLevel()` 控制。
5. **HIDUMPER `?` 拼写已废除**：整机汇总用 `AT HIDUMPER=`（或裸命令 `hidumper` / `hidumper=`），
   发 `AT HIDUMPER?` / `hidumper?` 回用法提示 + `ERROR`。
6. **AT^HDC_LITE 切换特性**：共存形态恒可用（无需任何编译开关）；切换异步（接受请求即回
   OK，稍后输出通知行）；自研接管期间输入无回显、端口仍有系统日志混流。
7. 设备侧镜像编译依赖海思 ws63 SDK 构建环境（riscv 工具链），主机侧验证不依赖该环境。
