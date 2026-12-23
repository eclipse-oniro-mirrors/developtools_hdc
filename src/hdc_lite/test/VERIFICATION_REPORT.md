# hdc_lite AT 命令模块验证报告（v1.1.0 重构版）

> 日期：2026-11-19 发布；2026-12-04 随评审整改全量重跑 | 范围：主机侧全链路
> （pty 模拟 COM 口）+ 镜像编译 + 真机矩阵 | 硬件：nearlink_dk_3863（Hi3863/ws63）

## 1. 验证对象

按新分层设计重构后的 C 实现：
- 分层：AtTask Entry（at_cmd.c）→ AtCmd Recv（at_uart.c）→ AtCmd Parse（at_parse.c）
  → AtCmd Register and Dispatch（at_dispatch.c）；命令集 CPU/MEM/TASK/Other + 厂商扩展。
- 平台适配：设备 vendor/hi3863（IoT UART HAL + LOS_*），主机 src/at_port_posix.c（termios + stub）。
- Feature 化编译：`hdc_lite_feature_at`，默认关闭，产品 config.json 显式打开。
- HIDUMPER 命令族委托 `hiviewdfx/hidumper_lite`（`OH_Hidumper_StartCmd`），
  输出为该组件原生格式；内置命令为直读 LiteOS 内核的原生格式（响应协议详见
  README「响应格式约定」，厂商命令保留 `+<命令名>: ` 前缀）。

## 2. 主机侧验证结果（18/18 PASS）

构建：`gcc -std=c99 -Wall -Wextra -pedantic`（零告警），含 `at_log.c` 与
`hidumper_lite/mini/interfaces/native/kits` 包含路径（见 README「主机侧验证」）。

> 注：2026-11-19 的 18/18 PASS 对应 `+<命令名>:` 旧响应协议版本，已被本次
> 重构（HIDUMPER 委托 + 原生格式响应）取代；下表为 2026-12-04 按**当前代码**
> 重跑的结果，期望值与 `host_verify.py` 当前断言一致。

| 编号 | 用例 | 结果 |
|---|---|---|
| V01 | 连通性：`AT` → `OK` | PASS |
| V02 | 执行式：`AT VERSION` → `SDK Version:/hdc_lite Version:/Build Time:` + `OK` | PASS |
| V03 | 查询式：`AT SETLOGPAUSE?` → `log paused=0` + `OK` | PASS |
| V04 | 设置式：`AT SETLOGPAUSE=1` → `log paused=1`，`=0` 恢复 | PASS |
| V05 | 命令集：MEMINFO 三段 / CPUINFO 表 / TASKALLOC 表 / HELP（`usage:` + 条目）均返回数据 + `OK` | PASS |
| V06 | 未知命令：`AT XXX` → `ERROR` | PASS |
| V07 | 非 AT 前缀：`HELLO` → `ERROR` | PASS |
| V08 | 空行：无回复，通道存活（后续 `AT` 正常） | PASS |
| V09 | 空白容错：`"  AT MEMINFO  "` 去除首尾空白后正常应答 | PASS |
| V10 | 连续交互：5 条命令逐条发送-应答，顺序与内容正确 | PASS |
| V11 | 超长行（300 字符）：整行丢弃并回 `ERROR`，通道存活 | PASS |
| V12 | 大小写不敏感：`at meminfo` 与 `AT+MEMINFO` 均应答 | PASS |
| V13 | 二进制乱码（0x00/0xFF/0xFE）：容错不崩溃，通道存活 | PASS |
| V14 | 非法端口：`-d /dev/nonexistent` → 初始化失败日志，退出码 1 | PASS |
| V15 | HIDUMPER：`=`/`-dm`/`-dc`/`-dt` 委托应答；`-df` 拒答 + `ERROR`；`?` 回 usage + `ERROR` | PASS |
| V16 | 厂商命令：HELLO 问候/计数、DEVINFO 平台信息（`+<命令名>:` 前缀；未编译自动跳过） | PASS |
| V17 | `AT TIME` 输出日历时间 `YYYY-MM-DD HH:MM:SS` | PASS |
| V18 | 兼容形式：`AT+VERSION` 与 `AT VERSION` 等价 | PASS |

冒烟测试 `host_pty_test.py`：全部命令均收到回复，PASS。

## 3. 设备侧（liteos_m / Hi3863）

- 适配层 `vendor/hi3863` 按 ws63 SDK 内核 API 实现（LOS_MemPoolSizeGet/LOS_MemTotalUsedGet/
  LOS_MemInfoGet、LOS_TaskInfoGet、LOS_AllCpuUsage、LOS_TickCountGet、reboot_system、
  HiLogSetLogLevel），交叉编译零报错。
- 镜像编译（`./build.sh --product-name nearlink_dk_3863 --jobs 6`）通过，产出 `libat_core.a`，
  并**已验证链接进最终镜像**（ws63-liteos-app）：
  - SDK 侧集成点：`sdk/build/config/target_config/ws63/config.py`（ram_component 加 `at_core`）
    与 `sdk/libs_url/ws63/cmake/ohos.cmake`（COMPONENT_LIST 加 `at_core`，whole-archive 链接）。
  - map 验证：`ws63-liteos-app.map` 含 138 处 `libat_core` 引用；`AtTaskEntry`/`AtCmdExecute`/
    `AtParseLine` 等符号已分配地址；`SYS_RUN(AtTaskEntry)` 的 InitCall 条目位于保留段
    `.zinitcall.run2.init`（0x356ea0，来源 `libat_core.a(at_cmd.o)`），开机由启动流程调用。
  - 固件包已再生：`output/ws63/fwpkg/ws63-liteos-app/ws63-liteos-app_all.fwpkg`（1.49MB）。
  - 注意：SDK 侧文件改动后需删除
    `out/.../obj/device/soc/hisilicon/ws63v100/sdk/run_sdk_build_build_ext_components.txt`
    才会重跑 SDK 构建（仅删 stamp 无效）。
- 真机交互指引：PC 连 **UART_BUS_0**（115200-8-N-1；SDK 原生 AT 引擎编入、
  本模块待机，上电先由 SDK 引擎响应）。先发 `AT^HDC_LITE=1` 切到本模块，
  再逐条发送 `AT` → `AT VERSION` → `AT HIDUMPER=` → `AT REBOOT`，
  验收各命令返回真实内核数据 + `OK`，未知命令 `ERROR`。

## 4. 已知特性与限制

同 README「已知特性与限制」：逐条交互、单字节轮询读、水位线依赖 `LOSCFG_MEM_TASK_STAT`、
SETLOGPAUSE 作用于 hilog_lite、模块自身日志由 `AT_CFG_LOG_LEVEL` 控制（默认 INFO，即默认输出）。

## 评审修复回归验证（2026-11-27）

针对社区评审意见完成的修复与回归记录：

1. 注册竞态（AtTaskInit 与当时的 SDK 桥接钩子两侧；该桥接文件已在后续接入方式收敛中移除）：检查+注册
   整体进入 AtPortEnterCritical/ExitCritical 临界区（设备侧
   LOS_TaskLock），开机注册日志 `9 builtin + 3 vendor` 正常出现。
2. 响应 sink 串道：sink 绑定到安装任务（AtPortTaskId），双通道
   并发时各通道应答不再串道。
3. AtRespPrintf CRLF 边界：内容上限改为 sizeof(line)-3，任何长度
   均保证完整 "\r\n" 行结束符；host_pty_test.py 新增 190/191/255
   字节回显用例（190/191 输出 payload\r\nOK\r\n，255 整行超限
   回 ERROR），全部通过。
4. vendor 板级选择（hdc_lite_vendor GN 参数）、at_stub.c 版权头
   统一、at_dispatch.c 重复 include 清理、include 顺序对齐编码
   规范、bundle.json 末尾补换行、全仓多行块注释统一为仓内基线
   格式（首行 `/*`、末行 ` */` 独立成行）。

验证环境：nearlink_dk_3863 全量构建通过，固件 AT 符号齐全；
主机侧 gcc -Wall -Wextra -pedantic 零告警，pty 冒烟与边界用例
全部通过。


## 测试脚本与实现一致性整改（2026-12-04）

针对评审指出"测试脚本断言为旧版 `+<命令名>:` 协议、VERIFICATION_REPORT
18/18 PASS 为过期证据"的整改记录：

1. **`test/host_verify.py`**：按当前实现重写全部期望串——V02/V18 版本输出
   改为 `SDK Version:` 三行；V03/V04 改为 `log paused=<0|1>`；V05/V09/V10/V12
   改为 `Unit: Byte`/`Total CPU usage:`/内核任务表头/HELP `usage:`+13 条；
   V15 重写为委托语义（`=`/`-dm`/`-dc`/`-dt` 走 `OH_Hidumper_StartCmd` 主机桩
   回显，`-df` 回无数据源 + `ERROR`，`?` 废除拼写回 usage + `ERROR`）；
   V17 改为日历时间正则；主机 hidumper 桩输出通道由进程 stdout 修正为
   AT 通道（`AtRespText`），初始化失败时进程以非零码退出（V14）。
2. **`test/device_test.py`**：T03/T04/T05/T06/T07/T08/T09/T10/T11/T15/T19
   同步为真机实测格式；T15 补充 `AT HIDUMPER?` 与 `-dx`（Usage + `ERROR`）
   拒绝用例；T19 一致性校验改为"数据同源"口径（MEMINFO total == `-dm`
   pool size、任务表含 at_cmd、CPU 两端均有汇总）。
3. **重跑结果**：主机侧 `gcc` 零告警构建 + `host_verify.py` **18/18 PASS**
   （2026-12-04，当前代码版本）+ `host_pty_test.py` 冒烟 PASS；设备侧
   2026-12-03 真机 29 条命令矩阵（含 RAMSTAT、`hidumper -h`、`-df`、
   粘连/未知命令拒绝、REBOOT 复位回环）全部通过，实测记录见 PR 讨论
   与 `hdc_lite_design.md` 1.3 节资源实测。
4. **注册锁纪律统一（2026-12-04 第二批）**：`AtShellAliasRegister()`
   删除函数内部加解锁，改为与 `AtCmdRegister()` 相同的调用方持锁纪律
   （`AtPortEnterCritical` 契约不可嵌套，内层解锁会提前释放外层临界区、
   重新打开注册竞态）；`AtParseInit()` 移入 `AtTaskInit()` 已有的注册门
   临界区（重复参数被去重拒绝，幂等）；`at_parse.h` 契约注释同步。修复后
   主机侧重编零告警 + `host_verify.py` 18/18 PASS + 冒烟 PASS，
   nearlink_dk_3863 全量构建通过（09:10 烧录包）。
5. **解析接口容量显式化 + 别名限长（2026-12-04 第二批）**：`AtParseLine()`
   增加 `size` 参数（三处别名重写 snprintf 以调用方真实容量截断，不再假设
   `AT_CFG_LINE_MAX`），`AtCmdExecute()` 同步携带并转发容量；`AtShellAliasRegister()`
   注册时限长 `atLine < AT_CFG_LINE_MAX` 且非空；两个公共头契约注明容量语义。
   主机 18/18 PASS + 冒烟 PASS，nearlink_dk_3863 构建通过（09:23 烧录包）。
   （另：`osDelay` tick 换算修复亦在本批，见 git 记录。）
6. **AT^HDC_LITE 运行时引擎切换（共存固件）**：默认上电 SDK AT 引擎在
   端口工作、本模块通道待命（`AT_CFG_CHANNEL_AUTOSTART=0`，由 BUILD.gn
   在共存配置下注入）；`AT^HDC_LITE=1` 经最小桥（`at_sdk_bridge.c`，仅注册
   HDC_LITE 一条命令）异步切换到自研通道，`=0` 经 SDK RX 回调替身归还；
   `AtUartRecvLine()` 支持部分行跨调用保持（有限超时不丢输入），端口层新增
   `AtUartPortBindRx/PurgeRx`。接管线：UART2=GPIO7(RXD)/GPIO8(TXD)（海思
   IO MUX 文档核对）。主机双模式回归 18/18。
