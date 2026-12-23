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
#include "posix_io.h"
#include <securec.h>
#include <algorithm>
#include <arpa/inet.h>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <dirent.h>
#include <functional>
#include <memory>
#include <mutex>
#include <netinet/tcp.h>
#include <poll.h>
#include <csignal>  // G.STD.01: new-style standard header instead of signal.h
#include <string>
#include <sys/statvfs.h>
#include <thread>
#include <unistd.h>
#include <vector>


namespace {
// Keep the per-loop handle cap close to the process fd limit (RLIMIT_NOFILE, 1024 by
// default): every TCP session registers 2 handles here, so a much lower cap would make
// the daemon refuse sessions long before the OS runs out of fds.
constexpr size_t HDC_MAX_HANDLES = 1024;
// (removed with the P1 dead-code round: HDC_MAX_JOBS — only user was the
// deleted HdcLoopSetWorkLimit; the runtime limit is LoopState::workLimit)
constexpr size_t HDC_MAX_WRITES = 128;
constexpr size_t HDC_MAX_WRITE_BYTES = 2 * 1024 * 1024;
constexpr size_t HDC_READ_ALLOC_SIZE = 64 * 1024; // 64KB, default suggested alloc size for read callbacks
constexpr int HDC_IP_PORT_MAX = 65535; // max TCP/UDP port number
constexpr int HDC_RUN_TIMEOUT_MS = 1000; // poll timeout for blocking HdcRun, ms
constexpr size_t HDC_WAKE_DRAIN_BUF_SIZE = 64; // drain buffer for the wake pipe
constexpr uint64_t HDC_NS_PER_MS = 1000000; // nanoseconds per millisecond
struct HdcPendingWrite {
    HdcWriteRequest *request;
    HdcWriteCb callback;
    std::vector<HdcBuffer> buffers;
    size_t index = 0, offset = 0;
};
struct HdcHandleState {
    HdcHandle *handle;
    int fd = -1;
    bool ownsFd = false, active = false;
    std::atomic<bool> closing{false};
    std::atomic<bool> notified{false};
    HdcCloseCb closeCallback = nullptr;
    HdcAllocCb alloc = nullptr;
    HdcReadCb read = nullptr;
    HdcConnectionCb accept = nullptr;
    HdcUdpRecvCb recv = nullptr;
    HdcPollCb poll = nullptr;
    void (*callback)(HdcHandle *) = nullptr;
    int events = 0;
    uint64_t due = 0, repeat = 0;
    size_t writeBytes = 0;
    std::deque<HdcPendingWrite> writes;
};
struct HdcJob {
    void *request;
    pthread_t thread{};
    std::atomic<bool> started{false}, cancelled{false}, done{false};
    std::function<void()> finish;
};
struct HdcLoopState {
    int wake[2]{-1, -1};
    std::atomic<bool> stop{false};
    // 64 pending jobs absorb ~1.6s of worker backlog at transfer speed;
    // beyond that HdcSubmit reports -EBUSY to the caller (bounded retry there)
    unsigned workLimit = 64;
    std::mutex mutex;
    std::vector<std::shared_ptr<HdcHandleState>> handles;
    std::vector<std::shared_ptr<HdcJob>> jobs;
    std::deque<std::function<void()>> completions;
};
HdcLoopState *HdcState(HdcLoop *loop) { return loop ? static_cast<HdcLoopState *>(loop->state) : nullptr; }
HdcHandleState *HdcState(const HdcHandle *handle)
{
    return handle ? static_cast<HdcHandleState *>(handle->state) : nullptr;
}
int HdcError(int rc) { return rc < 0 ? -errno : rc; }
void HdcWake(HdcLoop *loop)
{
    auto *state = HdcState(loop);
    if (!state) {
        return;
    }
    char byte = 1;
    // Nonblocking coalesced notification: EAGAIN means a wake is already queued.
    // Bounded EINTR retry to guarantee loop termination (G.CTL.03); dropping a
    // wake is harmless because later operations trigger HdcWake again.
    constexpr int kWakeEintrRetryMax = 8;
    for (int retry = 0; retry < kWakeEintrRetryMax; ++retry) {
        if (write(state->wake[1], &byte, 1) >= 0 || errno != EINTR) {
            break;
        }
    }
}
int HdcNonblock(int fd)
{
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        return -errno;
    }
    return HdcError(fcntl(fd, F_SETFD, FD_CLOEXEC));
}
void HdcSetActive(HdcHandleState *state, bool active)
{
    if (state->active == active) {
        return;
    }
    state->active = active;
    if (active) {
        ++state->handle->loop->activeHandles;
    } else {
        --state->handle->loop->activeHandles;
    }
}
int HdcInit(HdcLoop *loop, HdcHandle *handle, HdcHandleType type)
{
    auto *state = HdcState(loop);
    if (!state || !handle) {
        return -EINVAL;
    }
    if (state->handles.size() >= HDC_MAX_HANDLES) {
        return -ENOSPC;
    }
    for (const auto &existing : state->handles) {
        if (existing->handle == handle) {
            return -EBUSY;
        }
    }
    auto h = std::make_shared<HdcHandleState>();
    h->handle = handle;
    // Existing code sets data before init. Do not zero the caller's context.
    handle->loop = loop;
    handle->type = type;
    handle->state = h.get();
    state->handles.push_back(std::move(h));
    return 0;
}
int HdcOpen(HdcHandle *handle, int fd, bool owns)
{
    auto *h = HdcState(handle);
    if (!h || h->closing || h->fd >= 0 || fd < 0) {
        return -EINVAL;
    }
    int rc = HdcNonblock(fd);
    if (rc < 0) {
        return rc;
    }
#ifdef SO_NOSIGPIPE
    int enable = 1;
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &enable, sizeof(enable));
#endif
    h->fd = fd;
    h->ownsFd = owns;
    return 0;
}
bool HdcAlive(HdcLoop *loop)
{
    auto *s = HdcState(loop);
    std::lock_guard<std::mutex> lock(s->mutex);
    if (loop->activeHandles || !s->jobs.empty() || !s->completions.empty()) {
        return true;
    }
    for (const auto &h : s->handles) {
        if (h->closing || !h->writes.empty()) {
            return true;
        }
    }
    return false;
}
int HdcSubmit(HdcLoop *loop, void *request, std::function<void()> work, std::function<void()> finish,
              std::function<void()> cancelled)
{
    auto *s = HdcState(loop);
    if (!s) {
        return -EINVAL;
    }
    auto job = std::make_shared<HdcJob>();
    job->request = request;
    job->finish = std::move(finish);
    std::lock_guard<std::mutex> lock(s->mutex);
    if (s->jobs.size() >= s->workLimit) {
        return -EBUSY;
    }
    s->jobs.push_back(job);
    struct HdcThreadContext {
        HdcLoop *loop;
        std::shared_ptr<HdcJob> job;
        std::function<void()> work, cancelled;
    };
    auto context = std::make_unique<HdcThreadContext>(
        HdcThreadContext{loop, job, std::move(work), std::move(cancelled)});
    int result = pthread_create(
        &job->thread, nullptr,
        [](void *opaque) -> void* {  // G.FMT.14: * stays with the type
            std::unique_ptr<HdcThreadContext> ctx(static_cast<HdcThreadContext *>(opaque));
            auto *state = HdcState(ctx->loop);
            if (!state) {
                // Loop already destroyed (HdcLoopClose cleared state) while this
                // worker still runs: do not dereference the null state, just finish and exit
                ctx->cancelled();
                return nullptr;
            }
            bool cancel;
            {
                std::lock_guard<std::mutex> lock(state->mutex);
                ctx->job->started = true;
                cancel = ctx->job->cancelled;
            }
            if (cancel) {
                ctx->cancelled();
            } else {
                ctx->work();
            }
            ctx->job->done.store(true, std::memory_order_release);
            HdcWake(ctx->loop);
            return nullptr;
        },
        context.get());
    if (result != 0) {
        s->jobs.pop_back();
        return -result;
    }
    context.release();
    return 0;
}
void HdcDrain(HdcLoop *loop)
{
    auto *s = HdcState(loop);
    std::vector<std::shared_ptr<HdcJob>> done;
    std::deque<std::function<void()>> completions;
    {
        std::lock_guard<std::mutex> lock(s->mutex);
        for (auto it = s->jobs.begin(); it != s->jobs.end();) {
            if ((*it)->done.load(std::memory_order_acquire)) {
                done.push_back(*it);
                it = s->jobs.erase(it);
            } else {
                ++it;
            }
        }
        completions.swap(s->completions);
    }
    for (auto &job : done) {
        pthread_join(job->thread, nullptr);
        job->finish();
    }
    for (auto &finish : completions) {
        finish();
    }
    // Close callbacks can destroy the containing session/handle. Remove state
    // first; never touch the caller's handle after invoking its callback.
    auto snapshot = s->handles;
    for (auto &h : snapshot) {
        if (!h->closing) {
            continue;
        }
        while (!h->writes.empty()) {
            auto w = std::move(h->writes.front());
            h->writes.pop_front();
            if (w.callback) {
                w.callback(w.request, -ECANCELED);
            }
        }
        h->writeBytes = 0;
        if (h->ownsFd && h->fd >= 0) {
            close(h->fd);
        }
        h->fd = -1;
        auto *handle = h->handle;
        auto cb = h->closeCallback;
        handle->state = nullptr;
        s->handles.erase(std::remove(s->handles.begin(), s->handles.end(), h), s->handles.end());
        if (cb) {
            cb(handle);
        }
    }
}
void HdcFlush(HdcHandleState *h)
{
    while (!h->writes.empty() && !h->closing) {
        auto &w = h->writes.front();
        int result = 0;
        while (w.index < w.buffers.size()) {
            const auto &buf = w.buffers[w.index];
            if (w.offset == buf.len) {
                ++w.index;
                w.offset = 0;
                continue;
            }
#ifdef MSG_NOSIGNAL
            ssize_t n = send(h->fd, buf.base + w.offset, buf.len - w.offset, MSG_NOSIGNAL);
            if (n < 0 && errno == ENOTSOCK) {
                n = write(h->fd, buf.base + w.offset, buf.len - w.offset);
            }
#else
            ssize_t n = write(h->fd, buf.base + w.offset, buf.len - w.offset);
#endif
            if (n < 0 && errno == EINTR) {
                continue;
            }
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                return;
            }
            if (n <= 0) {
                result = n < 0 ? -errno : -EIO;
                break;
            }
            w.offset += size_t(n);
            h->writeBytes -= size_t(n);
        }
        auto cb = w.callback;
        auto *req = w.request;
        if (result) {
            for (size_t i = w.index; i < w.buffers.size(); ++i) {
                h->writeBytes -= w.buffers[i].len - (i == w.index ? w.offset : 0);
            }
        }
        h->writes.pop_front();
        if (cb) {
            cb(req, result);
        }
    }
}
// Read/recv half of HdcReady, extracted to keep HdcReady short and simple
// (G.FUD.05 / oversized-function rule): allocates the read buffer, performs
// the syscall and delivers the result through the read or recv callback.
void HdcReadyRead(HdcHandleState *h)
{
    if (!h->alloc || (!h->read && !h->recv)) {
        return;
    }
    HdcBuffer buffer{};
    h->alloc(h->handle, HDC_READ_ALLOC_SIZE, &buffer);
    ssize_t n = -ENOBUFS;
    sockaddr_storage address{};
    socklen_t length = sizeof(address);
    if (buffer.base && buffer.len) {
        do {
            n = h->recv ? recvfrom(h->fd, buffer.base, buffer.len, 0, reinterpret_cast<sockaddr *>(&address),
                                   &length)
                        : read(h->fd, buffer.base, buffer.len);
        } while (n < 0 && errno == EINTR);
        if (n < 0) {
            n = (errno == EAGAIN || errno == EWOULDBLOCK) ? 0 : -errno;
        } else if (n == 0 && !h->recv) {
            n = HDC_IO_EOF;
        }
    }
    if (h->recv) {
        h->recv(h->handle, n, &buffer, n > 0 ? reinterpret_cast<sockaddr *>(&address) : nullptr, 0);
    } else {
        if (n < 0) {
            HdcSetActive(h, false);
        }
        h->read(h->handle, n, &buffer);
        if (n < 0 && !h->closing) {
            h->read = nullptr;
        }
    }
}
void HdcReady(HdcHandleState *h, short events)
{
    if (h->closing) {
        return;
    }
    if (h->poll) {
        int status = (events & POLLNVAL) ? -EBADF : 0;
        h->poll(h->handle, status,
                ((events & (POLLIN | POLLHUP | POLLERR)) ? HDC_IO_READABLE : 0) |
                    ((events & POLLOUT) ? HDC_IO_WRITABLE : 0));
        return;
    }
    if ((events & (POLLOUT | POLLERR | POLLHUP)) && !h->writes.empty()) {
        HdcFlush(h);
    }
    if (h->closing) {
        return;
    }
    if (!(events & (POLLIN | POLLHUP | POLLERR | POLLNVAL))) {
        return;
    }
    if (h->accept) {
        h->accept(h->handle, (events & POLLNVAL) ? -EBADF : 0);
        return;
    }
    HdcReadyRead(h);
}
} // namespace

int HdcLoopInit(HdcLoop *loop)
{
    if (!loop) {
        return -EINVAL;
    }
    // Clear the stale value first: pipe/open failures below must not leave the
    // old pointer (R7: fd exhaustion crash)
    loop->state = nullptr;
    auto s = std::make_unique<HdcLoopState>();
    if (pipe(s->wake) < 0) {
        return -errno;
    }
    int rc = HdcNonblock(s->wake[0]);
    if (!rc) {
        rc = HdcNonblock(s->wake[1]);
    }
    if (rc) {
        close(s->wake[0]);
        close(s->wake[1]);
        return rc;
    }
    loop->state = s.release();
    loop->activeHandles = 0;
    return 0;
}
// (removed with the P1 dead-code round: HdcLoopSetWorkLimit / HdcCancel /
// HdcPipeInit / HdcPipeOpen — zero callers across daemon_lite)
HdcLoop *HdcDefaultLoop()
{
    static HdcLoop loop{};
    static const int result = HdcLoopInit(&loop);
    return result == 0 ? &loop : nullptr;
}
int HdcLoopClose(HdcLoop *loop)
{
    auto *s = HdcState(loop);
    if (!s) {
        return -EINVAL;
    }
    if (HdcAlive(loop) || !s->handles.empty()) {
        return -EBUSY;
    }
    // Drain all finished jobs before destroy: join the worker thread and run
    // its completion callbacks, preventing the UAF where state is destroyed
    // but the worker still dereferences it (R6④, device-verified)
    {
        std::vector<std::shared_ptr<HdcJob>> done;
        std::deque<std::function<void()>> completions;
        {
            std::lock_guard<std::mutex> lock(s->mutex);
            for (auto it = s->jobs.begin(); it != s->jobs.end();) {
                if ((*it)->done.load(std::memory_order_acquire)) {
                    done.push_back(*it);
                    it = s->jobs.erase(it);
                } else {
                    ++it;
                }
            }
            completions.swap(s->completions);
        }
        for (auto &job : done) {
            pthread_join(job->thread, nullptr);
            job->finish();
        }
        for (auto &finish : completions) {
            finish();
        }
    }
    close(s->wake[0]);
    close(s->wake[1]);
    delete s;
    loop->state = nullptr;
    return 0;
}
bool HdcLoopHasCapacity(HdcLoop *loop, size_t need)
{
    auto *s = HdcState(loop);
    if (!s) {
        return false;
    }
    std::lock_guard<std::mutex> lock(s->mutex);
    return s->handles.size() + need <= HDC_MAX_HANDLES;
}
// --- HdcRun phase helpers -------------------------------------------------
// Extracted from the monolithic HdcRun loop (oversized-function rule: it grew
// past the size/complexity/nesting limits). Each helper owns one phase; the
// behavior is unchanged.

// Advance one timer handle: fire if due, reschedule or deactivate, tighten the poll timeout.
static void HdcRunTimerTick(HdcHandleState *h, const uint64_t now, bool &invoke, int &timeout)
{
    if (h->due <= now) {
        invoke = true;
        if (h->repeat) {
            h->due = now + h->repeat;
        } else {
            HdcSetActive(h, false);
        }
    }
    if (h->active) {
        timeout = std::min<uint64_t>(timeout, h->due > now ? h->due - now : 0);
    }
}

// Fire due async/idle/timer callbacks and tighten the poll timeout.
void HdcRunAdvance(HdcLoopState *s, const uint64_t now, int &timeout)
{
    auto handles = s->handles;
    for (auto &h : handles) {
        if (h->closing || !h->active) {
            continue;
        }
        bool invoke = false;
        if (h->handle->type == HDC_IO_ASYNC) {
            invoke = h->notified.exchange(false);
        } else if (h->handle->type == HDC_IO_IDLE) {
            invoke = true;
            timeout = 0;
        } else if (h->handle->type == HDC_IO_TIMER) {
            HdcRunTimerTick(h.get(), now, invoke, timeout);
        }
        if (invoke && h->callback) {
            h->callback(h->handle);
            timeout = 0;
        }
    }
}

// Build the pollfd set for fds owned by non-closing handles.
void HdcRunPreparePoll(HdcLoopState *s, std::vector<pollfd> &fds,
                       std::vector<std::shared_ptr<HdcHandleState>> &polled)
{
    for (auto &h : s->handles) {
        if (h->closing || h->fd < 0) {
            continue;
        }
        short events = 0;
        if (h->active && (h->read || h->recv || h->accept || (h->events & HDC_IO_READABLE))) {
            events |= POLLIN;
        }
        if (!h->writes.empty() || (h->active && (h->events & HDC_IO_WRITABLE))) {
            events |= POLLOUT;
        }
        if (events) {
            fds.push_back({h->fd, events, 0});
            polled.push_back(h);
        }
    }
}

// Drain the coalesced wake pipe after poll. G.CTL.03: read into an explicit
// variable and exit when the syscall says so, keeping the loop control update
// visible.
void HdcRunDrainWake(HdcLoopState *s, const pollfd &wakeFd)
{
    if (!wakeFd.revents) {
        return;
    }
    char bytes[HDC_WAKE_DRAIN_BUF_SIZE];
    ssize_t nread;
    do {
        nread = read(s->wake[0], bytes, sizeof(bytes));
    } while (nread > 0);
}

// Deliver poll results to the ready handles.
void HdcRunDispatch(const std::vector<pollfd> &fds, const std::vector<std::shared_ptr<HdcHandleState>> &polled)
{
    for (size_t i = 0; i < polled.size(); ++i) {
        if (fds[i + 1].revents) {
            HdcReady(polled[i].get(), fds[i + 1].revents);
        }
    }
}

int HdcRun(HdcLoop *loop, HdcRunMode mode)
{
    auto *s = HdcState(loop);
    if (!s) {
        return -EINVAL;
    }
    do {
        HdcDrain(loop);
        if (s->stop.exchange(false)) {
            break;
        }
        if (!HdcAlive(loop)) {
            break;
        }
        int timeout = mode == HDC_IO_RUN_NOWAIT ? 0 : HDC_RUN_TIMEOUT_MS;
        const auto now = HdcNow(loop);
        HdcRunAdvance(s, now, timeout);
        if (s->stop.exchange(false)) {
            break;
        }
        std::vector<pollfd> fds{{s->wake[0], POLLIN, 0}};
        std::vector<std::shared_ptr<HdcHandleState>> polled;
        HdcRunPreparePoll(s, fds, polled);
        int n = poll(fds.data(), fds.size(), timeout);
        if (n < 0 && errno != EINTR) {
            return -errno;
        }
        HdcRunDrainWake(s, fds[0]);
        HdcRunDispatch(fds, polled);
        HdcDrain(loop);
    } while (mode == HDC_IO_RUN_DEFAULT);
    return HdcAlive(loop) ? 1 : 0;
}
void HdcStop(HdcLoop *loop)
{
    if (auto *s = HdcState(loop)) {
        s->stop = true;
        HdcWake(loop);
    }
}
void HdcWalk(HdcLoop *loop, void (*cb)(HdcHandle *, void *), void *arg)
{
    auto *s = HdcState(loop);
    if (!s || !cb) {
        return;
    }
    auto handles = s->handles;
    for (auto &h : handles) {
        if (!h->closing) {
            cb(h->handle, arg);
        }
    }
}
void HdcClose(HdcHandle *handle, HdcCloseCb cb)
{
    auto *h = HdcState(handle);
    if (!h || h->closing) {
        return;
    }
    h->closing = true;
    h->closeCallback = cb;
    HdcSetActive(h, false);
    HdcWake(handle->loop);
}
// Synchronously unregister a handle whose loop callback is not running yet (e.g. a
// half-built session). Unlike HdcClose, no close callback is queued and the handle is
// removed from the loop immediately, so the caller may free its own struct right after.
int HdcHandleUninit(HdcHandle *handle)
{
    auto *h = HdcState(handle);
    auto *loopState = handle ? HdcState(handle->loop) : nullptr;
    if (!h || !loopState) {
        return -EINVAL;
    }
    if (h->active) {
        HdcSetActive(h, false);
    }
    if (h->ownsFd && h->fd >= 0) {
        close(h->fd);
    }
    h->fd = -1;
    loopState->handles.erase(std::remove_if(loopState->handles.begin(), loopState->handles.end(),
                                            [handle](const auto &entry) { return entry->handle == handle; }),
                             loopState->handles.end());
    handle->state = nullptr;
    handle->loop = nullptr;
    return 0;
}
int HdcIsClosing(const HdcHandle *h)
{
    auto *s = HdcState(h);
    return !s || s->closing;
}
int HdcAsyncInit(HdcLoop *l, HdcAsync *h, void (*cb)(HdcAsync *))
{
    int rc = HdcInit(l, h, HDC_IO_ASYNC);
    if (!rc) {
        HdcState(h)->callback = cb;
        HdcSetActive(HdcState(h), true);
    }
    return rc;
}
int HdcAsyncSend(HdcAsync *h)
{
    auto *s = HdcState(h);
    if (!s) {
        return -EINVAL;
    }
    if (s->closing) {
        return -ECANCELED;
    }
    s->notified = true;
    HdcWake(h->loop);
    return 0;
}
int HdcTimerInit(HdcLoop *l, HdcTimer *h) { return HdcInit(l, h, HDC_IO_TIMER); }
int HdcTimerStart(HdcTimer *h, HdcTimerCb cb, uint64_t timeout, uint64_t repeat)
{
    auto *s = HdcState(h);
    if (!s || s->closing || !cb) {
        return -EINVAL;
    }
    s->callback = cb;
    s->due = HdcNow(h->loop) + timeout;
    s->repeat = repeat;
    HdcSetActive(s, true);
    return 0;
}
int HdcTimerStop(HdcTimer *h)
{
    auto *s = HdcState(h);
    if (!s) {
        return -EINVAL;
    }
    HdcSetActive(s, false);
    return 0;
}
int HdcIdleInit(HdcLoop *l, HdcIdle *h) { return HdcInit(l, h, HDC_IO_IDLE); }
int HdcIdleStart(HdcIdle *h, HdcIdleCb cb)
{
    auto *s = HdcState(h);
    if (!s || s->closing) {
        return -EINVAL;
    }
    s->callback = cb;
    HdcSetActive(s, true);
    return 0;
}
int HdcPollInitSocket(HdcLoop *l, HdcPoll *h, int fd)
{
    if (fd < 0 || fcntl(fd, F_GETFD) < 0) {
        return -EBADF;
    }
    int rc = HdcInit(l, h, HDC_IO_POLL);
    if (rc) {
        return rc;
    }
    rc = HdcOpen(h, fd, false);
    if (rc) {
        auto *state = HdcState(l);
        state->handles.erase(std::remove_if(state->handles.begin(), state->handles.end(),
                                            [h](const auto &entry) { return entry->handle == h; }),
                             state->handles.end());
        h->state = nullptr;
        h->loop = nullptr;
    }
    return rc;
}
int HdcPollStart(HdcPoll *h, int events, HdcPollCb cb)
{
    auto *s = HdcState(h);
    if (!s || s->closing || s->fd < 0) {
        return -EINVAL;
    }
    s->events = events;
    s->poll = cb;
    HdcSetActive(s, true);
    return 0;
}
int HdcPollStop(HdcPoll *h)
{
    auto *s = HdcState(h);
    if (!s) {
        return -EINVAL;
    }
    HdcSetActive(s, false);
    return 0;
}
int HdcQueueWork(HdcLoop *l, HdcWorkRequest *r, HdcWorkCb work, HdcAfterWorkCb cb)
{
    if (!r || !work) {
        return -EINVAL;
    }
    r->loop = l;
    auto cancelled = std::make_shared<bool>(false);
    return HdcSubmit(
        l, r, [work, r] { work(r); },
        [cb, r, cancelled] {
            if (cb) {
                cb(r, *cancelled ? -ECANCELED : 0);
            }
        },
        [cancelled] { *cancelled = true; });
}
int HdcTcpInit(HdcLoop *l, HdcTcp *h) { return HdcInit(l, h, HDC_IO_TCP); }
int HdcTcpOpen(HdcTcp *h, int fd) { return HdcOpen(h, fd, true); }
namespace {
int HdcBind(HdcHandle *h, const sockaddr *addr, bool reuse, int type)
{
    auto *s = HdcState(h);
    if (!s || s->closing || !addr) {
        return -EINVAL;
    }
    if (s->fd < 0) {
        int fd = socket(addr->sa_family, type, 0);
        if (fd < 0) {
            return -errno;
        }
        int rc = HdcOpen(h, fd, true);
        if (rc) {
            close(fd);
            return rc;
        }
    }
    if (reuse) {
        int enable = 1;
        if (setsockopt(s->fd, SOL_SOCKET, SO_REUSEADDR, &enable, sizeof(enable)) < 0) {
            return -errno;
        }
    }
    return HdcError(
        bind(s->fd, addr, addr->sa_family == AF_INET6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in)));
}
} // namespace
int HdcTcpBind(HdcTcp *h, const sockaddr *addr, unsigned) { return HdcBind(h, addr, true, SOCK_STREAM); }
int HdcTcpGetsockname(const HdcTcp *h, sockaddr *addr, int *len)
{
    auto *s = HdcState(h);
    if (!s || !len) {
        return -EINVAL;
    }
    socklen_t n = *len;
    int rc = HdcError(getsockname(s->fd, addr, &n));
    *len = n;
    return rc;
}
int HdcTcpKeepalive(HdcTcp *h, int enabled, unsigned delay)
{
    auto *s = HdcState(h);
    if (!s) {
        return -EINVAL;
    }
    if (setsockopt(s->fd, SOL_SOCKET, SO_KEEPALIVE, &enabled, sizeof(enabled)) < 0) {
        return -errno;
    }
#ifdef TCP_KEEPIDLE
    if (enabled && setsockopt(s->fd, IPPROTO_TCP, TCP_KEEPIDLE, &delay, sizeof(delay)) < 0) {
        return -errno;
    }
#else
    (void)delay;
#endif
    return 0;
}
int HdcListen(HdcStream *h, int backlog, HdcConnectionCb cb)
{
    auto *s = HdcState(h);
    if (!s || !cb) {
        return -EINVAL;
    }
    if (listen(s->fd, backlog) < 0) {
        return -errno;
    }
    s->accept = cb;
    HdcSetActive(s, true);
    return 0;
}
int HdcAccept(HdcStream *server, HdcStream *client)
{
    auto *s = HdcState(server);
    if (!s) {
        return -EINVAL;
    }
    int fd = accept(s->fd, nullptr, nullptr);
    if (fd < 0) {
        return -errno;
    }
    int rc = HdcOpen(client, fd, true);
    if (rc) {
        close(fd);
    }
    return rc;
}
// Accept one pending connection and close it immediately. Used when a session cannot
// be created: the peer must be shed, otherwise the level-triggered poll on the listener
// keeps firing on the same connection and spins the loop.
int HdcAcceptAndClose(HdcStream *server)
{
    auto *s = HdcState(server);
    if (!s || s->closing || s->fd < 0) {
        return -EINVAL;
    }
    int fd = accept(s->fd, nullptr, nullptr);
    if (fd < 0) {
        return -errno;
    }
    close(fd);
    return 0;
}
int HdcReadStart(HdcStream *h, HdcAllocCb alloc, HdcReadCb cb)
{
    auto *s = HdcState(h);
    if (!s || s->closing || s->fd < 0 || !alloc || !cb) {
        return -EINVAL;
    }
    s->alloc = alloc;
    s->read = cb;
    HdcSetActive(s, true);
    return 0;
}
int HdcWrite(HdcWriteRequest *r, HdcStream *h, const HdcBuffer *bufs, unsigned count, HdcWriteCb cb)
{
    auto *s = HdcState(h);
    if (!r || !s || s->closing || s->fd < 0 || !bufs || !count) {
        return -EINVAL;
    }
    size_t size = 0;
    for (unsigned i = 0; i < count; ++i) {
        if (bufs[i].len > HDC_MAX_WRITE_BYTES - size) {
            return -ENOBUFS;
        }
        size += bufs[i].len;
    }
    if (s->writes.size() >= HDC_MAX_WRITES || size > HDC_MAX_WRITE_BYTES - s->writeBytes) {
        return -ENOBUFS;
    }
    r->handle = h;
    s->writes.push_back({r, cb, {bufs, bufs + count}, 0, 0});
    s->writeBytes += size;
    HdcWake(h->loop);
    return 0;
}
size_t HdcStreamGetWriteQueueSize(const HdcStream *h)
{
    auto *s = HdcState(h);
    return s ? s->writeBytes : 0;
}
int HdcIsWritable(const HdcStream *h)
{
    auto *s = HdcState(h);
    return s && !s->closing && s->fd >= 0;
}
int HdcUdpInit(HdcLoop *l, HdcUdp *h) { return HdcInit(l, h, HDC_IO_UDP); }
int HdcUdpBind(HdcUdp *h, const sockaddr *addr, unsigned flags)
{
    return HdcBind(h, addr, flags & HDC_IO_UDP_REUSEADDR, SOCK_DGRAM);
}
int HdcUdpRecvStart(HdcUdp *h, HdcAllocCb alloc, HdcUdpRecvCb cb)
{
    auto *s = HdcState(h);
    if (!s || s->closing || s->fd < 0) {
        return -EINVAL;
    }
    s->alloc = alloc;
    s->recv = cb;
    HdcSetActive(s, true);
    return 0;
}
int HdcUdpRecvStop(HdcUdp *h)
{
    auto *s = HdcState(h);
    if (!s) {
        return -EINVAL;
    }
    s->recv = nullptr;
    HdcSetActive(s, false);
    return 0;
}
int HdcUdpSend(HdcUdpSendRequest *r, HdcUdp *h, const HdcBuffer *bufs, unsigned count, const sockaddr *addr,
               HdcUdpSendCb cb)
{
    auto *s = HdcState(h);
    if (!r || !s || s->closing || !addr || !bufs || !count) {
        return -EINVAL;
    }
    std::vector<iovec> iov;
    for (unsigned i = 0; i < count; ++i) {
        iov.push_back({bufs[i].base, bufs[i].len});
    }
    msghdr msg{};
    msg.msg_name = const_cast<sockaddr *>(addr);
    msg.msg_namelen = addr->sa_family == AF_INET6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in);
    msg.msg_iov = iov.data();
    msg.msg_iovlen = iov.size();
    ssize_t n;
    do {
        n = sendmsg(s->fd, &msg, 0);
    } while (n < 0 && errno == EINTR);
    if (n < 0) {
        return -errno;
    }
    r->handle = h;
    auto *loop = HdcState(h->loop);
    std::lock_guard<std::mutex> lock(loop->mutex);
    loop->completions.push_back([r, cb] {
        if (cb) {
            cb(r, 0);
        }
    });
    HdcWake(h->loop);
    return 0;
}
int HdcFileno(const HdcHandle *h, int *fd)
{
    auto *s = HdcState(h);
    if (!s || !fd || s->fd < 0) {
        return -EBADF;
    }
    *fd = s->fd;
    return 0;
}
namespace {
int HdcSocketBuffer(HdcHandle *h, int *size, int option)
{
    auto *s = HdcState(h);
    if (!s || !size) {
        return -EINVAL;
    }
    if (*size) {
        return HdcError(setsockopt(s->fd, SOL_SOCKET, option, size, sizeof(*size)));
    }
    socklen_t len = sizeof(*size);
    return HdcError(getsockopt(s->fd, SOL_SOCKET, option, size, &len));
}
} // namespace
int HdcRecvBufferSize(HdcHandle *h, int *size) { return HdcSocketBuffer(h, size, SO_RCVBUF); }
int HdcSendBufferSize(HdcHandle *h, int *size) { return HdcSocketBuffer(h, size, SO_SNDBUF); }
HdcBuffer HdcBufInit(char *base, size_t len) { return {base, len}; }

namespace {
struct HdcDirectory {
    std::vector<std::pair<std::string, int>> entries;
    size_t next = 0;
};
int HdcFsSubmit(HdcLoop *loop, HdcFsRequest *request, int type, HdcFsCb cb,
                std::function<ssize_t(HdcFsRequest *)> operation)
{
    if (cb && (!loop || !request)) {
        return -EINVAL;
    }
    HdcFsRequest local{};
    auto *r = request ? request : &local;
    r->loop = loop;
    r->result = 0;
    r->fsType = type;
    r->ptr = nullptr;
    if (!cb) {
        r->result = operation(r);
        return static_cast<int>(r->result);
    }
    int rc = HdcSubmit(loop, r, [r, operation] { r->result = operation(r); }, [r, cb] { cb(r); },
                       [r] { r->result = -ECANCELED; });
    if (rc) {
        r->result = rc;
    }
    return rc;
}
ssize_t HdcFsResult(ssize_t result) { return result < 0 ? -errno : result; }
void HdcCopyStat(HdcStat &to, const struct stat &from)
{
    to.stDev = from.st_dev;
    to.stMode = from.st_mode;
    to.stNlink = from.st_nlink;
    to.stUid = from.st_uid;
    to.stGid = from.st_gid;
    to.stRdev = from.st_rdev;
    to.stIno = from.st_ino;
    to.stSize = from.st_size;
    to.stBlksize = from.st_blksize;
    to.stBlocks = from.st_blocks;
    to.stAtim = from.st_atim;
    to.stMtim = from.st_mtim;
    to.stCtim = from.st_ctim;
    to.stBirthtim = {};
}
// One positioned/plain read-or-write step shared by HdcFsIo's EINTR retry loop.
ssize_t HdcFsOp(int fd, char *base, size_t len, int64_t offset, ssize_t total, bool writing)
{
    if (writing) {
        return offset < 0 ? write(fd, base, len) : pwrite(fd, base, len, offset + total);
    }
    return offset < 0 ? read(fd, base, len) : pread(fd, base, len, offset + total);
}
ssize_t HdcFsIo(int fd, const std::vector<HdcBuffer> &buffers, int64_t offset, bool writing)
{
    ssize_t total = 0;
    for (const auto &buf : buffers) {
        size_t done = 0;
        while (done < buf.len) {
            ssize_t n;
            do {
                n = HdcFsOp(fd, buf.base + done, buf.len - done, offset, total, writing);
            } while (n < 0 && errno == EINTR);
            if (n < 0) {
                return total ? total : -errno;
            }
            if (n == 0) {
                return writing && !total ? -EIO : total;
            }
            total += n;
            done += size_t(n);
            // A stream/endpoint read completes with the available packet. Do not
            // wait for the rest of the caller's buffer (especially USB bulk).
            if (!writing && (offset < 0 || done < buf.len)) {
                return total;
            }
        }
    }
    return total;
}
} // namespace
int HdcFsOpen(HdcLoop *l, HdcFsRequest *r, const char *path, int flags, int mode, HdcFsCb cb)
{
    if (!path) {
        return -EINVAL;
    }
    std::string p(path);
    return HdcFsSubmit(l, r, 0, cb, [p, flags, mode](HdcFsRequest *) {
        int fd;
        do {
            fd = open(p.c_str(), flags, mode);
        } while (fd < 0 && errno == EINTR);
        return HdcFsResult(fd);
    });
}
int HdcFsClose(HdcLoop *l, HdcFsRequest *r, int fd, HdcFsCb cb)
{
    return HdcFsSubmit(l, r, 0, cb, [fd](HdcFsRequest *) { return HdcFsResult(close(fd)); });
}
int HdcFsRead(HdcLoop *l, HdcFsRequest *r, int fd, const HdcBuffer *bufs, unsigned count, int64_t offset,
              HdcFsCb cb)
{
    if (!bufs || !count) {
        return -EINVAL;
    }
    std::vector<HdcBuffer> v(bufs, bufs + count);
    return HdcFsSubmit(l, r, HDC_IO_FS_READ, cb,
                       [fd, v, offset](HdcFsRequest *) { return HdcFsIo(fd, v, offset, false); });
}
int HdcFsWrite(HdcLoop *l, HdcFsRequest *r, int fd, const HdcBuffer *bufs, unsigned count, int64_t offset,
               HdcFsCb cb)
{
    if (!bufs || !count) {
        return -EINVAL;
    }
    std::vector<HdcBuffer> v(bufs, bufs + count);
    return HdcFsSubmit(l, r, HDC_IO_FS_WRITE, cb,
                       [fd, v, offset](HdcFsRequest *) { return HdcFsIo(fd, v, offset, true); });
}
int HdcFsStat(HdcLoop *l, HdcFsRequest *r, const char *path, HdcFsCb cb)
{
    if (!path) {
        return -EINVAL;
    }
    std::string p(path);
    return HdcFsSubmit(l, r, 0, cb, [p](HdcFsRequest *q) {
        struct stat st {};
        int rc = stat(p.c_str(), &st);
        if (!rc) {
            HdcCopyStat(q->statbuf, st);
        }
        return HdcFsResult(rc);
    });
}
int HdcFsLstat(HdcLoop *l, HdcFsRequest *r, const char *path, HdcFsCb cb)
{
    if (!path) {
        return -EINVAL;
    }
    std::string p(path);
    return HdcFsSubmit(l, r, 0, cb, [p](HdcFsRequest *q) {
        struct stat st {};
        int rc = lstat(p.c_str(), &st);
        if (!rc) {
            HdcCopyStat(q->statbuf, st);
        }
        return HdcFsResult(rc);
    });
}
int HdcFsFstat(HdcLoop *l, HdcFsRequest *r, int fd, HdcFsCb cb)
{
    return HdcFsSubmit(l, r, 0, cb, [fd](HdcFsRequest *q) {
        struct stat st {};
        int rc = fstat(fd, &st);
        if (!rc) {
            HdcCopyStat(q->statbuf, st);
        }
        return HdcFsResult(rc);
    });
}
int HdcFsFsync(HdcLoop *l, HdcFsRequest *r, int fd, HdcFsCb cb)
{
    return HdcFsSubmit(l, r, 0, cb, [fd](HdcFsRequest *) { return HdcFsResult(fsync(fd)); });
}
int HdcFsFtruncate(HdcLoop *l, HdcFsRequest *r, int fd, int64_t length, HdcFsCb cb)
{
    return HdcFsSubmit(l, r, 0, cb, [fd, length](HdcFsRequest *) { return HdcFsResult(ftruncate(fd, length)); });
}
int HdcFsFutime(HdcLoop *l, HdcFsRequest *r, int fd, double atime, double mtime, HdcFsCb cb)
{
    return HdcFsSubmit(l, r, 0, cb, [fd, atime, mtime](HdcFsRequest *) {
        timespec times[2]{{time_t(atime), long((atime - time_t(atime)) * 1e9)},
                          {time_t(mtime), long((mtime - time_t(mtime)) * 1e9)}};
        return HdcFsResult(futimens(fd, times));
    });
}
int HdcFsAccess(HdcLoop *l, HdcFsRequest *r, const char *path, int mode, HdcFsCb cb)
{
    if (!path) {
        return -EINVAL;
    }
    std::string p(path);
    return HdcFsSubmit(l, r, 0, cb, [p, mode](HdcFsRequest *) { return HdcFsResult(access(p.c_str(), mode)); });
}
int HdcFsChmod(HdcLoop *l, HdcFsRequest *r, const char *path, int mode, HdcFsCb cb)
{
    if (!path) {
        return -EINVAL;
    }
    std::string p(path);
    return HdcFsSubmit(l, r, 0, cb, [p, mode](HdcFsRequest *) { return HdcFsResult(chmod(p.c_str(), mode)); });
}
int HdcFsChown(HdcLoop *l, HdcFsRequest *r, const char *path, unsigned uid, unsigned gid, HdcFsCb cb)
{
    if (!path) {
        return -EINVAL;
    }
    std::string p(path);
    return HdcFsSubmit(l, r, 0, cb, [p, uid, gid](HdcFsRequest *) { return HdcFsResult(chown(p.c_str(), uid, gid)); });
}
int HdcFsRename(HdcLoop *l, HdcFsRequest *r, const char *from, const char *to, HdcFsCb cb)
{
    if (!from || !to) {
        return -EINVAL;
    }
    std::string a(from);
    std::string b(to);
    return HdcFsSubmit(l, r, 0, cb,
                       [a, b](HdcFsRequest *) { return HdcFsResult(rename(a.c_str(), b.c_str())); });
}
int HdcFsMkdir(HdcLoop *l, HdcFsRequest *r, const char *path, int mode, HdcFsCb cb)
{
    if (!path) {
        return -EINVAL;
    }
    std::string p(path);
    return HdcFsSubmit(l, r, 0, cb, [p, mode](HdcFsRequest *) { return HdcFsResult(mkdir(p.c_str(), mode)); });
}
int HdcFsRmdir(HdcLoop *l, HdcFsRequest *r, const char *path, HdcFsCb cb)
{
    if (!path) {
        return -EINVAL;
    }
    std::string p(path);
    return HdcFsSubmit(l, r, 0, cb, [p](HdcFsRequest *) { return HdcFsResult(rmdir(p.c_str())); });
}
int HdcFsScandir(HdcLoop *l, HdcFsRequest *r, const char *path, int flags, HdcFsCb cb)
{
    if (!path || flags) {
        return -EINVAL;
    }
    std::string p(path);
    return HdcFsSubmit(l, r, HDC_IO_FS_SCANDIR, cb, [p](HdcFsRequest *q) -> ssize_t {
        DIR *dir = opendir(p.c_str());
        if (!dir) {
            return -errno;
        }
        auto result = std::make_unique<HdcDirectory>();
        int error = 0;
        bool reading = true;
        while (reading) {
            errno = 0;
            auto *entry = readdir(dir);
            if (!entry) {
                error = errno;
                reading = false;
                continue;
            }
            if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) {
                continue;
            }
            // File type may be DT_UNKNOWN. lstat also prevents following
            // directory links while selecting the transfer recursion branch.
            struct stat st {};
            std::string child = p + "/" + entry->d_name;
            if (lstat(child.c_str(), &st) < 0) {
                error = errno;
                reading = false;
                continue;
            }
            int type = S_ISREG(st.st_mode)   ? HDC_IO_DIRENT_FILE
                       : S_ISDIR(st.st_mode) ? HDC_IO_DIRENT_DIR
                       : S_ISLNK(st.st_mode) ? HDC_IO_DIRENT_LINK
                                             : 0;
            result->entries.emplace_back(entry->d_name, type);
        }
        closedir(dir);
        if (error) {
            return -error;
        }
        std::sort(result->entries.begin(), result->entries.end());
        auto n = result->entries.size();
        q->ptr = result.release();
        return n;
    });
}
int HdcFsScandirNext(HdcFsRequest *r, HdcDirent *entry)
{
    if (!r || !entry || r->fsType != HDC_IO_FS_SCANDIR) {
        return -EINVAL;
    }
    auto *dir = static_cast<HdcDirectory *>(r->ptr);
    if (!dir || dir->next == dir->entries.size()) {
        return HDC_IO_EOF;
    }
    auto &item = dir->entries[dir->next++];
    // G.STD.04: copy the name into the caller-owned buffer instead of holding a
    // pointer returned by std::string::c_str()
    if (item.first.size() >= HDC_DIRENT_NAME_MAX) {
        return -ENAMETOOLONG;
    }
    // memcpy_s: bounded, checked copy (unsafe-function rule; the guard above
    // already proves size + 1 fits, the EOK check keeps it explicit).
    if (memcpy_s(entry->name, HDC_DIRENT_NAME_MAX, item.first.c_str(), item.first.size() + 1) != EOK) {
        return -ENAMETOOLONG;
    }
    entry->type = item.second;
    return 0;
}
int HdcFsStatfs(HdcLoop *l, HdcFsRequest *r, const char *path, HdcFsCb cb)
{
    if (!path) {
        return -EINVAL;
    }
    std::string p(path);
    return HdcFsSubmit(l, r, HDC_IO_FS_STATFS, cb, [p](HdcFsRequest *q) -> ssize_t {
        struct statvfs s {};
        if (statvfs(p.c_str(), &s) < 0) {
            return -errno;
        }
        q->ptr = new HdcStatfs{
            0, s.f_frsize ? s.f_frsize : s.f_bsize, s.f_blocks, s.f_bfree, s.f_bavail, s.f_files, s.f_ffree};
        return 0;
    });
}
void HdcFsReqCleanup(HdcFsRequest *r)
{
    if (!r) {
        return;
    }
    if (r->fsType == HDC_IO_FS_SCANDIR) {
        delete static_cast<HdcDirectory *>(r->ptr);
    } else if (r->fsType == HDC_IO_FS_STATFS) {
        delete static_cast<HdcStatfs *>(r->ptr);
    }
    r->ptr = nullptr;
    // result/statbuf/loop/data must survive cleanup: original completion handlers
    // clean the request before interpreting the result or scheduling follow-up.
}
uint64_t HdcHrtime()
{
    return std::chrono::duration_cast<std::chrono::nanoseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}
uint64_t HdcNow(const HdcLoop *) { return HdcHrtime() / HDC_NS_PER_MS; }
void HdcSleep(unsigned ms) { std::this_thread::sleep_for(std::chrono::milliseconds(ms)); }
HdcThread HdcThreadSelf() { return pthread_self(); }
int HdcRwlockInit(HdcRwlock *l) { return -pthread_rwlock_init(l, nullptr); }
void HdcRwlockDestroy(HdcRwlock *l) { pthread_rwlock_destroy(l); }
void HdcRwlockRdlock(HdcRwlock *l) { pthread_rwlock_rdlock(l); }
void HdcRwlockRdunlock(HdcRwlock *l) { pthread_rwlock_unlock(l); }
void HdcRwlockWrlock(HdcRwlock *l) { pthread_rwlock_wrlock(l); }
void HdcRwlockWrunlock(HdcRwlock *l) { pthread_rwlock_unlock(l); }
int HdcIp4Addr(const char *ip, int port, sockaddr_in *addr)
{
    if (!ip || !addr || port < 0 || port > HDC_IP_PORT_MAX) {
        return -EINVAL;
    }
    *addr = {};
    addr->sin_family = AF_INET;
    addr->sin_port = htons(port);
    return inet_pton(AF_INET, ip, &addr->sin_addr) == 1 ? 0 : -EINVAL;
}
int HdcIp6Addr(const char *ip, int port, sockaddr_in6 *addr)
{
    if (!ip || !addr || port < 0 || port > HDC_IP_PORT_MAX) {
        return -EINVAL;
    }
    *addr = {};
    addr->sin6_family = AF_INET6;
    addr->sin6_port = htons(port);
    return inet_pton(AF_INET6, ip, &addr->sin6_addr) == 1 ? 0 : -EINVAL;
}
int HdcCwd(char *buf, size_t *size)
{
    if (!buf || !size) {
        return -EINVAL;
    }
    if (!getcwd(buf, *size)) {
        return -errno;
    }
    *size = strlen(buf);
    return 0;
}
int HdcExepath(char *buf, size_t *size)
{
    if (!buf || !size || !*size) {
        return -EINVAL;
    }
    ssize_t n = readlink("/proc/self/exe", buf, *size - 1);
    if (n < 0) {
        return -errno;
    }
    if (size_t(n) == *size - 1) {
        return -ENOBUFS;
    }
    buf[n] = 0;
    *size = n;
    return 0;
}
int HdcOsTmpdir(char *buf, size_t *size)
{
    if (!buf || !size) {
        return -EINVAL;
    }
    const char *tmp = getenv("TMPDIR");
    if (!tmp) {
        tmp = "/tmp";
    }
    size_t n = strlen(tmp);
    if (n + 1 > *size) {
        *size = n + 1;
        return -ENOBUFS;
    }
    if (memcpy_s(buf, *size, tmp, n + 1) != EOK) {
        return -EINVAL;
    }
    *size = n;
    return 0;
}
int HdcRandom(HdcLoop *, void *, void *buffer, size_t size, unsigned flags, void *callback)
{
    if ((!buffer && size) || flags || callback) {
        return -EINVAL;
    }
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return -errno;
    }
    size_t done = 0;
    int error = 0;
    while (done < size) {
        ssize_t n = read(fd, static_cast<char *>(buffer) + done, size - done);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            error = n < 0 ? -errno : -EIO;
            break;
        }
        done += n;
    }
    close(fd);
    return error;
}
int HdcKill(int pid, int signal) { return HdcError(kill(pid, signal)); }
char *HdcStrerrorR(int code, char *buf, size_t size)
{
    if (buf && size) {
        if (snprintf_s(buf, size, size - 1, "%s",
                       code == HDC_IO_EOF ? "end of stream" : strerror(code < 0 ? -code : code)) < 0) {
            buf[0] = '\0';
        }
    }
    return buf;
}
char *HdcErrNameR(int code, char *buf, size_t size) { return HdcStrerrorR(code, buf, size); }
