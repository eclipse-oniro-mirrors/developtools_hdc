# hdc_lite AT 命令测试流程

> 适用对象：nearlink_dk_3863（Hi3863 / ws63v100，mini / liteos_m）及同类板。
> 配套脚本：`device_test.py`（本文档第 4 节）、`host_verify.py` / `host_pty_test.py`（无硬件回归）。
> 报文格式与字段含义见模块 README「AT 命令使用说明」；编译指令见源码根 `AGENTS.md`「编译指令速查」。

## 1. 测试环境

| 项 | 要求 |
|---|---|
| 硬件 | nearlink_dk_3863 开发板 ×1、USB 转 TTL 串口线（接板卡 **UART_BUS_0** 的 TX/RX/GND，即 USB 调试口） |
| 串口参数 | 115200-8-N-1（或与 `at_cfg.h`/GN 开关实际配置一致），无流控 |
| 串口约定 | ws63：**AT 测试口为 UART_BUS_0**（本模块独占，SDK 原生 AT 引擎经 enable_product_config_patch 补丁关闭），UART1=日志输出（勿接错） |
| 固件 | 含 hdc_lite 的 ws63-liteos-app 镜像（`hdc_lite_feature_at = true` 编译） |
| PC 软件 | 任意串口工具（串口助手 / minicom / SecureCRT）；自动化用 Python3 + pyserial |
| 日志观察 | 可选：另接 UART1（921600）观察 hilog 输出，用于 SETLOGPAUSE 人工核验 |

## 2. 测试前置

1. **编译**（已验证指令，勿重新推导）：
   ```bash
   ./build/prebuilts_download.sh      # 仅初次
   ./build.sh --product-name nearlink_dk_3863 --jobs 6
   ```
2. **确认组件已链接**（固化检查，两条都应非空/为正）：
   ```bash
   ls out/nearlink_dk_3863/nearlink_dk_3863/libs/libat_core.a
   grep -c libat_core device/soc/hisilicon/ws63v100/sdk/output/ws63/acore/ws63-liteos-app/ws63-liteos-app.map
   ```
   烧录文件：`device/soc/hisilicon/ws63v100/sdk/output/ws63/fwpkg/ws63-liteos-app/ws63-liteos-app_all.fwpkg`
3. **烧录**后连接串口线到 UART_BUS_0（板卡 USB 调试口），打开串口工具（115200-8-N-1）。
4. **链路握手**：上电后发送 `AT` + 回车，收到 `OK` 即链路就绪，进入第 4/5 节测试。
   - 无响应：见第 7 节排查表。

## 3. 流程总览

```
主机侧预测试（无硬件，1 分钟）
   └─ gcc 编译 + host_verify.py（18 项）+ host_pty_test.py
上板自动化测试（约 1 分钟）
   └─ device_test.py 20 项用例，逐条下发自动判定
人工核验项（按需）
   ├─ SETLOGPAUSE 日志静默观察（UART1 或日志串口）
   ├─ -dt 栈水位/ovf 标记研判
   └─ REBOOT 后 TIME 归零、业务状态检查
```

## 4. 上板自动化测试（device_test.py）

PC 上执行（`-p` 为 AT 测试口，Windows 形如 `COM3`）：

```bash
pip3 install pyserial        # 仅需 pyserial
python3 developtools/hdc/src/hdc_lite/test/device_test.py -p /dev/ttyUSB0 -b 115200
```

脚本自动完成：链路握手 → 20 项用例逐条下发与判定 → 汇总 `passed x/20`（退出码 0 为全过）。
`AT REBOOT` 故意排在最后：脚本会自动等待设备重新上线并复测 `AT`（最长 20 秒）。

用例清单与判定：

| 编号 | 用例 | 判定要点 |
|---|---|---|
| T01/T02 | `AT` / `at` | 均回 `OK`（大小写不敏感） |
| T03 | `AT+VERSION` | `+` 传统形式与空格形式等价 |
| T04 | `AT HELP` | 列出全部注册命令，含厂商命令 |
| T05 | `AT VERSION` | 含模块版本与 build 时间 |
| T06/T07/T08/T09 | MEMINFO / CPUINFO / TASKALLOC / TIME | 数据行 + `OK`，字段可解析 |
| T10 | SETLOGPAUSE=1 → ? → =0 | paused 状态 1→1→0 闭环 |
| T11 | `AT SETLOGPAUSE=2` | 非法参数回 `ERROR` |
| T12/T14 | DEVINFO / HELLO（厂商示例，需 `hdc_lite_feature_vendor=true`；默认固件自动跳过） | 正常应答，扩展接口可用 |
| T14 | `AT HELLO=oh` + `AT HELLO?` | 回显问候；查询返回调用计数 `called=N` |
| T15 | `AT HIDUMPER=` | cpu usage → mem usage → task info 三段 + `OK` |
| T16/T17/T18 | 未知命令 / 非 AT 输入 / 300 字节超长行 | 分别回 `ERROR`，超长后通道仍存活 |
| T19 | 一致性核对 | CPUINFO==-dc(id=0)、MEMINFO==-dm 首行、TASKALLOC count==-dt count |
| T20 | `AT REBOOT` | 先回 `OK`，设备重启后脚本自动重连并复测 `AT` |

## 5. 人工核验项（脚本覆盖不到的观察点）

1. **SETLOGPAUSE 日志静默**（需能看到设备日志：UART1 或带日志的串口）：
   - `AT SETLOGPAUSE=1` 后，业务日志应立即静默；`AT SETLOGPAUSE=0` 后恢复；
   - 期间 AT 通道（UART_BUS_0）响应始终正常。
2. **HIDUMPER 明细研判**：
   - `-dm`：`maxFree` 远小于 `free` 提示内存碎片化；`waterline` 为 0 属正常（内核未开 `LOSCFG_MEM_TASK_STAT`）；
   - `-dt`：某任务 `stack=当前/栈大小` 接近栈大小，或出现 `ovf` 标记 → 该任务栈不足，需调整；
   - `-dc`：长期接近 100% 的任务或占用异常增长的任务为排查对象。
3. **REBOOT 人工确认**：重启后 `AT TIME` 的 uptime 应明显变小（接近新开机值），业务状态符合重启预期。
4. **数值合理性抽查**：`MEMINFO` 的 `used+free == total`；`TASKALLOC` 的 count 与 `-dt` 行数一致；
   空闲系统 `CPUINFO` 占用率应较低且任务列表包含 `at_cmd`（优先级 24）。

## 6. 主机侧预测试（无硬件，上板前回归）

```bash
gcc -std=c99 -Wall -Wextra -pedantic \
    -I developtools/hdc/src/hdc_lite/include \
    -I base/hiviewdfx/hidumper_lite/mini/interfaces/native/kits \
    -o /tmp/at_core \
    developtools/hdc/src/hdc_lite/src/at_parse.c \
    developtools/hdc/src/hdc_lite/src/at_dispatch.c \
    developtools/hdc/src/hdc_lite/src/at_cmd.c \
    developtools/hdc/src/hdc_lite/src/at_uart.c \
    developtools/hdc/src/hdc_lite/src/at_log.c \
    developtools/hdc/src/hdc_lite/src/at_port_posix.c \
    developtools/hdc/src/hdc_lite/vendor/at_vendor_cmd.c -lpthread

python3 developtools/hdc/src/hdc_lite/test/host_verify.py /tmp/at_core    # 18 项，退出码 0
python3 developtools/hdc/src/hdc_lite/test/host_pty_test.py /tmp/at_core  # 冒烟
```

说明：主机实现返回模拟数据，验证的是**链路、解析、分发、响应格式**；真机数值正确性
（内核 API 对接）以上板结果为准。

## 7. 排查表

| 现象 | 可能原因与处置 |
|---|---|
| `AT` 无任何响应 | ① 接错串口（接到了 UART1 日志口，表现为持续日志/乱码）→ 换回 UART_BUS_0（USB 调试口）；② 波特率不符 → 核对 at_cfg.h/GN 配置；③ 固件未含组件 → 按 2.2 检查 libat_core.a 与 map |
| 全部是乱码 | 波特率/数据位/校验位不匹配 → 按实际 UART 参数配置核对 |
| `AT` 回 `ERROR` 而非 `OK` | 不应出现（无参 AT 恒为 OK）；若出现说明帧错位（上一次回复未读完）→ 清缓冲重发 |
| 偶发半帧/截断 | 逐条交互未被遵守（突发连发）→ 发一条等 `OK`/`ERROR` 再发下一条 |
| `-dc` 回 `ERROR` | 内核 CPUP 未使能（LOSCFG_KERNEL_CPUP 关闭）→ 检查内核裁剪配置 |
| `waterline` 恒为 0 | 正常：内核未开 `LOSCFG_MEM_TASK_STAT`，非缺陷 |
| REBOOT 后连不上 | 等待 5~10 秒再试；仍不通则重新上电（引导未就绪时串口无响应属正常） |
| 上板行为与主机结果不一致 | 主机为模拟数据，属预期；以真机内核数据为准 |

## 8. 测试记录模板

```text
日期：
固件：fwpkg 构建时间（AT VERSION 的 build 字段）：
串口：UART_BUS_0 @ 115200-8-N-1
自动化结果：device_test.py passed __/20（失败项：）
人工核验：SETLOGPAUSE 静默 [通过/不通过]；-dt ovf 检查 [无/有(任务:)];
          REBOOT 后 TIME 归零 [是/否]；一致性抽查 [通过/不通过]
遗留问题：
```
