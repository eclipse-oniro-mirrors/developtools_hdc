# hdc_lite AT 命令模块验证报告（v1.1.0 重构版）

> 日期：2026-11-19 | 范围：主机侧全链路（pty 模拟 COM 口）+ 镜像编译 | 硬件：未上板

## 1. 验证对象

按新分层设计重构后的 C 实现：
- 分层：AtTask Entry（at_cmd.c）→ AtCmd Recv（at_uart.c）→ AtCmd Parse（at_parse.c）
  → AtCmd Register and Dispatch（at_dispatch.c）；命令集 CPU/MEM/TASK/Other + 厂商扩展。
- 平台适配：设备 vendor/hi3863（IoT UART HAL + LOS_*），主机 src/at_port_posix.c（termios + stub）。
- Feature 化编译：`hdc_lite_feature_at`，默认关闭，产品 config.json 显式打开。

## 2. 主机侧验证结果（18/18 PASS）

构建：`gcc -std=c99 -Wall -Wextra -pedantic`（零告警）。

| 编号 | 用例 | 结果 |
|---|---|---|
| V01 | 连通性：`AT` → `OK` | PASS |
| V02 | 执行式：`AT VERSION` → 版本数据 + `OK` | PASS |
| V03 | 查询式：`AT SETLOGPAUSE?` → `paused=0` + `OK` | PASS |
| V04 | 设置式：`AT SETLOGPAUSE=1` → `paused=1`，`=0` 恢复 | PASS |
| V05 | 命令集：MEMINFO/CPUINFO/TASKALLOC/HELP 均返回数据 + `OK` | PASS |
| V06 | 未知命令：`AT XXX` → `ERROR` | PASS |
| V07 | 非 AT 前缀：`HELLO` → `ERROR` | PASS |
| V08 | 空行：无回复，通道存活（后续 `AT` 正常） | PASS |
| V09 | 空白容错：`"  AT MEMINFO  "` 去除首尾空白后正常应答 | PASS |
| V10 | 连续交互：5 条命令逐条发送-应答，顺序与内容正确 | PASS |
| V11 | 超长行（300 字符）：整行丢弃并回 `ERROR`，通道存活 | PASS |
| V12 | 大小写不敏感：`at meminfo` 与 `AT+MEMINFO` 均应答 | PASS |
| V13 | 二进制乱码（0x00/0xFF/0xFE）：容错不崩溃，通道存活 | PASS |
| V14 | 非法端口：`-d /dev/nonexistent` → `init failed`，退出码 1 | PASS |
| V15 | HIDUMPER：`?`/`-dm`/`-dc`/`-dt` 分节输出，非法参数提示用法 + `ERROR` | PASS |
| V16 | 厂商命令：`AT PING=hello world` 回显，`AT DEVINFO` 输出平台信息 | PASS |
| V17 | `AT TIME` 输出 uptime 毫秒值与格式化时钟 | PASS |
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
- 真机交互指引：PC 连 **UART_BUS_2**（115200-8-N-1），逐条发送 `AT` → `AT VERSION` →
  `AT HIDUMPER?` → `AT REBOOT`，验收各命令返回真实内核数据 + `OK`，未知命令 `ERROR`。

## 4. 已知特性与限制

同 README「已知特性与限制」：逐条交互、单字节轮询读、水位线依赖 `LOSCFG_MEM_TASK_STAT`、
SETLOGPAUSE 作用于 hilog_lite、模块自身日志由 `AT_CFG_LOG_LEVEL` 控制（默认 INFO，即默认输出）。

## 评审修复回归验证（2026-11-27）

针对社区评审意见完成的修复与回归记录：

1. 注册竞态（AtTaskInit 与 at_custom_cmd_register 两侧）：检查+注册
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

