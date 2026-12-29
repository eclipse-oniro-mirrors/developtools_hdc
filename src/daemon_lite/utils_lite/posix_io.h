/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
#ifndef HDC_POSIX_IO_H
#define HDC_POSIX_IO_H

#include <atomic>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <csignal>  // G.STD.01: new-style standard header instead of signal.h
#include <sys/stat.h>
#include <sys/types.h>

// Device-only POSIX execution port. Handles/requests remain caller-owned until
// their completion/close callback. Callbacks run on the owning loop, never on an
// I/O worker. Only HdcAsyncSend and HdcStop are cross-thread handle operations.
struct HdcLoop {
    void *state;
    std::atomic<unsigned> activeHandles;
};
enum HdcHandleType {
    HDC_IO_UNKNOWN,
    HDC_IO_TCP,
    HDC_IO_NAMED_PIPE,
    HDC_IO_UDP,
    HDC_IO_TIMER,
    HDC_IO_IDLE,
    HDC_IO_ASYNC,
    HDC_IO_POLL
};
struct HdcHandle {
    void *data;
    HdcLoop *loop;
    HdcHandleType type;
    void *state;
};
using HdcStream = HdcHandle;
using HdcTcp = HdcHandle;
using HdcUdp = HdcHandle;
using HdcTimer = HdcHandle;
using HdcIdle = HdcHandle;
using HdcAsync = HdcHandle;
using HdcPoll = HdcHandle;
using HdcTty = HdcHandle;
using HdcFd = int;
using HdcSocket = int;
using HdcFileFd = int;
using HdcThread = pthread_t;
using HdcRwlock = pthread_rwlock_t;
struct HdcBuffer {
    char *base;
    size_t len;
};
struct HdcWriteRequest {
    void *data;
    HdcStream *handle;
};
struct HdcUdpSendRequest {
    void *data;
    HdcUdp *handle;
};
struct HdcWorkRequest {
    void *data;
    HdcLoop *loop;
};
using HdcCloseCb = void (*)(HdcHandle *);
using HdcAllocCb = void (*)(HdcHandle *, size_t, HdcBuffer *);
using HdcReadCb = void (*)(HdcStream *, ssize_t, const HdcBuffer *);
using HdcWriteCb = void (*)(HdcWriteRequest *, int);
using HdcConnectionCb = void (*)(HdcStream *, int);
using HdcIdleCb = void (*)(HdcIdle *);
using HdcTimerCb = void (*)(HdcTimer *);
using HdcWorkCb = void (*)(HdcWorkRequest *);
using HdcAfterWorkCb = void (*)(HdcWorkRequest *, int);
using HdcUdpRecvCb = void (*)(HdcUdp *, ssize_t, const HdcBuffer *, const sockaddr *, unsigned);
using HdcUdpSendCb = void (*)(HdcUdpSendRequest *, int);
using HdcPollCb = void (*)(HdcPoll *, int, int);
struct HdcStat {
    // camelBack member names per G.NAM.03 (stBlocks style); not a mirror of struct stat.
    uint64_t stDev, stMode, stNlink, stUid, stGid, stRdev, stIno, stSize, stBlksize, stBlocks;
    timespec stAtim, stMtim, stCtim, stBirthtim;
};
struct HdcStatfs {
    uint64_t fType, fBsize, fBlocks, fBfree, fBavail, fFiles, fFfree;
};
constexpr size_t HDC_DIRENT_NAME_MAX = 256; // NAME_MAX (255) + terminating '\0'
struct HdcDirent {
    char name[HDC_DIRENT_NAME_MAX]; // owns the name copy (G.STD.04: never hold c_str())
    int type;
};
struct HdcFsRequest {
    void *data;
    HdcLoop *loop;
    ssize_t result;
    int fsType;
    HdcStat statbuf;
    void *ptr; // owned directory/statfs result; released only by HdcFsReqCleanup
};
using HdcFsCb = void (*)(HdcFsRequest *);
constexpr int HDC_IO_EOF = -4095;
constexpr int HDC_IO_EBUSY = -EBUSY, HDC_IO_ENOENT = -ENOENT, HDC_IO_EACCES = -EACCES, HDC_IO_EPERM = -EPERM,
              HDC_IO_ENOTSOCK = -ENOTSOCK;
constexpr int HDC_IO_READABLE = 1, HDC_IO_WRITABLE = 2;
constexpr int HDC_IO_FS_READ = 1, HDC_IO_FS_WRITE = 2, HDC_IO_FS_SCANDIR = 3, HDC_IO_FS_STATFS = 4;
constexpr int HDC_IO_DIRENT_FILE = 1, HDC_IO_DIRENT_DIR = 2, HDC_IO_DIRENT_LINK = 3;
constexpr int HDC_IO_FS_O_RDWR = O_RDWR, HDC_IO_FS_O_WRONLY = O_WRONLY, HDC_IO_FS_O_CREAT = O_CREAT,
              HDC_IO_FS_O_TRUNC = O_TRUNC, HDC_IO_FS_O_APPEND = O_APPEND, HDC_IO_FS_O_NOFOLLOW = O_NOFOLLOW,
              HDC_IO_UDP_REUSEADDR = 1;
enum HdcRunMode { HDC_IO_RUN_DEFAULT, HDC_IO_RUN_ONCE, HDC_IO_RUN_NOWAIT };
int HdcLoopInit(HdcLoop *);
HdcLoop *HdcDefaultLoop();
int HdcLoopClose(HdcLoop *);
bool HdcLoopHasCapacity(HdcLoop *, size_t);
int HdcRun(HdcLoop *, HdcRunMode);
void HdcStop(HdcLoop *);
void HdcWalk(HdcLoop *, void (*)(HdcHandle *, void *), void *);
void HdcClose(HdcHandle *, HdcCloseCb);
int HdcHandleUninit(HdcHandle *);
int HdcIsClosing(const HdcHandle *);
int HdcAsyncInit(HdcLoop *, HdcAsync *, void (*)(HdcAsync *));
int HdcAsyncSend(HdcAsync *);
int HdcTimerInit(HdcLoop *, HdcTimer *);
int HdcTimerStart(HdcTimer *, HdcTimerCb, uint64_t, uint64_t);
int HdcTimerStop(HdcTimer *);
int HdcIdleInit(HdcLoop *, HdcIdle *);
int HdcIdleStart(HdcIdle *, HdcIdleCb);
int HdcPollInitSocket(HdcLoop *, HdcPoll *, int);
int HdcPollStart(HdcPoll *, int, HdcPollCb);
int HdcPollStop(HdcPoll *);
int HdcQueueWork(HdcLoop *, HdcWorkRequest *, HdcWorkCb, HdcAfterWorkCb);
int HdcTcpInit(HdcLoop *, HdcTcp *);
int HdcTcpOpen(HdcTcp *, int);
int HdcTcpBind(HdcTcp *, const sockaddr *, unsigned);
int HdcTcpGetsockname(const HdcTcp *, sockaddr *, int *);
int HdcTcpKeepalive(HdcTcp *, int, unsigned);
int HdcListen(HdcStream *, int, HdcConnectionCb);
int HdcAccept(HdcStream *, HdcStream *);
int HdcAcceptAndClose(HdcStream *);
// (removed with the P1 dead-code round: HdcCancel / HdcPipeInit / HdcPipeOpen /
// HdcPipe — zero callers across daemon_lite; sessions use HdcPoll, transports
// use HdcTcp. See LIBUV_POSIX_REPLACEMENT.md correction note.)
int HdcReadStart(HdcStream *, HdcAllocCb, HdcReadCb);
int HdcWrite(HdcWriteRequest *, HdcStream *, const HdcBuffer *, unsigned, HdcWriteCb);
size_t HdcStreamGetWriteQueueSize(const HdcStream *);
int HdcIsWritable(const HdcStream *);
int HdcUdpInit(HdcLoop *, HdcUdp *);
int HdcUdpBind(HdcUdp *, const sockaddr *, unsigned);
int HdcUdpRecvStart(HdcUdp *, HdcAllocCb, HdcUdpRecvCb);
int HdcUdpRecvStop(HdcUdp *);
int HdcUdpSend(HdcUdpSendRequest *, HdcUdp *, const HdcBuffer *, unsigned, const sockaddr *, HdcUdpSendCb);
int HdcFileno(const HdcHandle *, int *);
int HdcRecvBufferSize(HdcHandle *, int *);
int HdcSendBufferSize(HdcHandle *, int *);
HdcBuffer HdcBufInit(char *, size_t);
int HdcFsOpen(HdcLoop *, HdcFsRequest *, const char *, int, int, HdcFsCb);
int HdcFsClose(HdcLoop *, HdcFsRequest *, int, HdcFsCb);
int HdcFsRead(HdcLoop *, HdcFsRequest *, int, const HdcBuffer *, unsigned, int64_t, HdcFsCb);
int HdcFsWrite(HdcLoop *, HdcFsRequest *, int, const HdcBuffer *, unsigned, int64_t, HdcFsCb);
int HdcFsStat(HdcLoop *, HdcFsRequest *, const char *, HdcFsCb);
int HdcFsLstat(HdcLoop *, HdcFsRequest *, const char *, HdcFsCb);
int HdcFsFstat(HdcLoop *, HdcFsRequest *, int, HdcFsCb);
int HdcFsFsync(HdcLoop *, HdcFsRequest *, int, HdcFsCb);
int HdcFsFtruncate(HdcLoop *, HdcFsRequest *, int, int64_t, HdcFsCb);
int HdcFsFutime(HdcLoop *, HdcFsRequest *, int, double, double, HdcFsCb);
int HdcFsAccess(HdcLoop *, HdcFsRequest *, const char *, int, HdcFsCb);
int HdcFsChmod(HdcLoop *, HdcFsRequest *, const char *, int, HdcFsCb);
int HdcFsChown(HdcLoop *, HdcFsRequest *, const char *, unsigned, unsigned, HdcFsCb);
int HdcFsRename(HdcLoop *, HdcFsRequest *, const char *, const char *, HdcFsCb);
int HdcFsMkdir(HdcLoop *, HdcFsRequest *, const char *, int, HdcFsCb);
int HdcFsRmdir(HdcLoop *, HdcFsRequest *, const char *, HdcFsCb);
int HdcFsScandir(HdcLoop *, HdcFsRequest *, const char *, int, HdcFsCb);
int HdcFsScandirNext(HdcFsRequest *, HdcDirent *);
int HdcFsStatfs(HdcLoop *, HdcFsRequest *, const char *, HdcFsCb);
void HdcFsReqCleanup(HdcFsRequest *);
uint64_t HdcHrtime();
uint64_t HdcNow(const HdcLoop *);
void HdcSleep(unsigned);
HdcThread HdcThreadSelf();
int HdcRwlockInit(HdcRwlock *);
void HdcRwlockDestroy(HdcRwlock *);
void HdcRwlockRdlock(HdcRwlock *);
void HdcRwlockRdunlock(HdcRwlock *);
void HdcRwlockWrlock(HdcRwlock *);
void HdcRwlockWrunlock(HdcRwlock *);
int HdcIp4Addr(const char *, int, sockaddr_in *);
int HdcIp6Addr(const char *, int, sockaddr_in6 *);
int HdcCwd(char *, size_t *);
int HdcExepath(char *, size_t *);
int HdcOsTmpdir(char *, size_t *);
int HdcRandom(HdcLoop *, void *, void *, size_t, unsigned, void *);
int HdcKill(int, int);
inline int HdcOpenOsfhandle(int fd) { return fd; }
char *HdcStrerrorR(int, char *, size_t);
char *HdcErrNameR(int, char *, size_t);
#endif
