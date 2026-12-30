# daemon_lite libuv → POSIX 替换记录（Linux 内核侧：公用代码 + adapter/small）

- 基线：daemon_lite 第二轮架构纠偏后版本；POSIX 执行层为 `utils_lite/posix_io.h/.cpp`（用户提供，未改动）
- 结果：**Linux 侧 libuv 依赖 100% 剥离**——全部 4 种构建配置编译链接通过，`ldd` 无 libuv，
  运行时冒烟（`-v` / `-u` 启动进入 posix 事件循环）正常
- 统计：39 个文件、**988 处标识符替换** + include/构建脚本调整；adapter/mini 无 uv 使用，不受影响

---

## 1. 需求表（任务提示清单 × 实际使用 × posix_io 覆盖）

### 1.1 实际使用且已替换（posix_io.h 一一对应）

| 分组 | libuv（实际使用） | posix_io 替换 | 使用文件数 |
|---|---|---|---|
| 事件循环 | uv_run / uv_loop_init / uv_loop_close / uv_stop / uv_walk / uv_close / uv_is_closing / uv_now / uv_hrtime / uv_default_loop | HdcRun / HdcLoopInit / HdcLoopClose / HdcStop / HdcWalk / HdcClose / HdcIsClosing / HdcNow / HdcHrtime / HdcDefaultLoop | base/session/channel/uv_status/main 等 |
| 定时器 | uv_timer_init / uv_timer_start / uv_timer_stop | HdcTimerInit / HdcTimerStart / HdcTimerStop | session/usb/uart/uv_status/channel/heartbeat |
| 异步 | uv_async_init / uv_async_send / uv_idle_init / uv_idle_start | HdcAsyncInit / HdcAsyncSend / HdcIdleInit / HdcIdleStart | session/channel/usb |
| 线程/同步 | uv_thread_self / uv_rwlock_{init,destroy,rdlock,rdunlock,wrlock,wrunlock} / uv_queue_work / uv_cancel | HdcThreadSelf / HdcRwlock* / HdcQueueWork / HdcCancel | session/base/task |
| TCP | uv_tcp_{init,open,bind,getsockname,keepalive} / uv_listen / uv_accept / uv_recv_buffer_size / uv_send_buffer_size | HdcTcp* / HdcListen / HdcAccept / HdcRecvBufferSize / HdcSendBufferSize | tcp/session/channel/base |
| UDP | uv_udp_{init,bind,send,recv_start,recv_stop} | HdcUdp*（含 HdcUdpRecvStop，任务清单未列但已覆盖） | daemon_tcp |
| Pipe/Poll | uv_pipe_{init,open} / uv_poll_{init_socket,start,stop} | HdcPipe* / HdcPoll* | session/channel/usb/uart |
| Stream | uv_read_start / uv_write / uv_is_writable / uv_stream_get_write_queue_size | HdcReadStart / HdcWrite / HdcIsWritable / HdcStreamGetWriteQueueSize | session/channel/tcp/base |
| 文件系统 | uv_fs_{open,close,read,write,stat,lstat,fstat,ftruncate,rename,chmod,chown,mkdir,rmdir,fsync,futime,statfs,scandir,scandir_next,req_cleanup,access} | HdcFs*（签名逐一同形，含 fs_type/result/ptr 字段语义） | file/entry/transfer/compress/base |
| 其它 | uv_ip4_addr / uv_ip6_addr / uv_strerror_r / uv_err_name_r / uv_exepath / uv_os_tmpdir / uv_cwd / uv_random / uv_kill / uv_sleep / uv_fileno / uv_open_osfhandle / uv_buf_init | HdcIp4Addr / HdcIp6Addr / HdcStrerrorR / HdcErrNameR / HdcExepath / HdcOsTmpdir / HdcCwd / HdcRandom / HdcKill / HdcSleep / HdcFileno / HdcOpenOsfhandle / HdcBufInit | base/daemon_tcp/tcp/usb/main |

### 1.2 类型与回调（同步替换）

uv_loop_t→HdcLoop、uv_handle_t→HdcHandle、uv_stream_t→HdcStream、uv_tcp_t→HdcTcp、uv_udp_t→HdcUdp、
uv_pipe_t→HdcPipe、uv_timer_t→HdcTimer、uv_idle_t→HdcIdle、uv_async_t→HdcAsync、uv_poll_t→HdcPoll、
uv_work_t→HdcWorkRequest、uv_fs_t→HdcFsRequest、uv_buf_t→HdcBuffer、uv_write_t→HdcWriteRequest、
uv_udp_send_t→HdcUdpSendRequest、uv_stat_t→HdcStat、uv_statfs_t→HdcStatfs、uv_dirent_t→HdcDirent、
uv_rwlock_t→HdcRwlock、uv_thread_t→HdcThread、uv_os_sock_t→HdcSocket、uv_os_fd_t→HdcFileFd、
uv_handle_type→HdcHandleType；
uv_{close,alloc,read,write,connection,idle,timer,work,after_work,fs}_cb → Hdc{Close,Alloc,Read,Write,Connection,Idle,Timer,Work,AfterWork,Fs}Cb。

### 1.3 常量

UV_RUN_{DEFAULT,ONCE,NOWAIT}→HDC_IO_RUN_*、UV_EOF→HDC_IO_EOF、UV_{EBUSY,EPERM,EACCES,ENOTSOCK}→HDC_IO_*、
UV_READABLE→HDC_IO_READABLE、UV_UDP_REUSEADDR→HDC_IO_UDP_REUSEADDR、UV_FS_O_*→HDC_IO_FS_O_*、
UV_FS_{READ,WRITE}→HDC_IO_FS_{READ,WRITE}（uv_fs_t.fs_type 判别）、UV_DIRENT_*→HDC_IO_DIRENT_*、
UV_TCP/UV_NAMED_PIPE→HDC_IO_TCP/HDC_IO_NAMED_PIPE（handle->type 判别，base.cpp）。

### 1.4 任务清单中列出但 daemon_lite 未使用的（无需适配）

uv_udp_recv_stop 之外的任务清单项：uv_ip4_name、uv_ip6_name、uv_filenr、uv_os_get_passwd、
uv_os_free_passwd（daemon活代码未用，见§2）、uv_spawn（仅注释提及）、uv_write2（等价消除，见§2）、
plain uv_strerror（只用了 _r 变体）。

### 1.5 查漏补缺（实际使用但不在任务清单中）

uv_udp_recv_stop、uv_cancel、uv_fileno、uv_default_loop、uv_cwd、uv_fs_access、uv_fs_rmdir、
uv_open_osfhandle、uv_os_sock_t、uv_os_fd_t、uv_tty_t、uv_handle_type、UV_FS_READ/WRITE（fs_type）、
UV_TCP/UV_NAMED_PIPE、UV_EOF——**posix_io.h 全部已覆盖**（uv_tty_t 以通用 HdcHandle 承接）。

---

## 2. 缺口与特殊处理记录

| libuv 项 | 位置 | 处理 |
|---|---|---|
| uv_os_get_passwd / uv_os_free_passwd / uv_passwd_t | auth.cpp GetUserInfo（原第 129-138 行） | **已删除**：原位于 `#ifdef HDC_HOST` 块，随宿主机宏死代码清理轮整体移除（daemon_lite 永不定义 HDC_HOST） |
| uv_os_gethostname（2处） | auth.cpp GetUserInfo/GetHostName | 同上（原 HDC_HOST 块内，已移除） |
| uv_os_homedir（3处） | auth.cpp 第 266 行、base.cpp 第 1610/2472 行 | 同上（原 HDC_HOST / HOST_OHOS 块内，已移除） |
| uv_write2 | base.cpp SendToStreamEx | **等价消除**：daemon 侧唯一调用链 handleSend 恒为 nullptr，两分支合并为 HdcWrite（行为不变），已注释 |
| UV_ENOBUFS | channel.cpp:152 | **等价替换**为 `-ENOBUFS`（posix_io 错误码风格 = -errno；libuv UV_ENOBUFS 即 -ENOBUFS） |
| uv_tty_t | define_plus.h stdinTty/stdoutTty | 映射为通用 `HdcHandle`（daemon 侧仅做 data 置空，无 TTY io 语义） |
| "uv/unix.h" include | daemon_tcp.h / hdc_usb_small.cpp | 直接删除（无实际依赖符号） |
| INT_MAX | define.h | `<uv.h>` 传递提供，改为显式 `#include <climits>` |
| UV_THREADPOOL_SIZE | session.cpp | 仅设置环境变量字符串（posix_io 无线程池概念，自建工作线程），保留无害 |

## 3. 构建与 include 变更

- `#include <uv.h>` → `#include "posix_io.h"`（common.h、uv_status.h、daemon_tcp.h）；
  adapter/small/hdc_usb_small.cpp 的 `uv/unix.h` 移除；daemon_app.cpp/hdc_usb_small.cpp 补 `<dirent.h>`
- `BUILD.gn`：sources 增 `utils_lite/posix_io.cpp`；external_deps **移除 libuv:uv**
- `CMakeLists.txt`：LITE_LIBS **移除 uv**（`crypto lz4 pthread` + 条件 ssl）

## 4. 验证记录（本地编译验证，securec/c_utils 垫片）

| 配置 | 结果 | libuv 依赖 |
|---|---|---|
| small 默认（仅USB） | 编译/链接/`-v`/`-u` 启动进入事件循环 ✅ | ldd = 0 |
| small 全开（TCP+UART+SSL） | 编译/链接/`-v` ✅ | ldd = 0 |
| small 仅UART | 编译/链接/`-v` ✅ | ldd = 0 |
| mini | 编译/链接/`-v` ✅ | ldd = 0 |

## 5. 后续建议

1. 宿主机宏（HDC_HOST/_WIN32/HOST_*/FEATURE_HOST_LOG_COMPRESS）死分支已整体移除，
   host 编译需求由标准系统版本 src/common 承接，daemon_lite 不再保留任何 host 路径。
2. UV_THREADPOOL_SIZE 环境变量已无效果，可在后续轮随日志文案一并清理。
3. mini 侧业务层现已零 libuv 依赖，LiteOS 真机只需 posix_io 在 LiteOS 下的实现（poll→select/epoll 等价物）。
