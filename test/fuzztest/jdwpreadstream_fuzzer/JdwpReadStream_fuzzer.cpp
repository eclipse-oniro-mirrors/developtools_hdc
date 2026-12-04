/*
 * Copyright (c) 2023 Huawei Device Co., Ltd.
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

#include "JdwpReadStream_fuzzer.h"
#include <algorithm>
#include <array>
#include <cstring>
#include <mutex>
#include <sys/socket.h>
#include <unistd.h>
#include <uv.h>
#include <uv_status.h>

namespace Hdc {
namespace {
constexpr size_t HEADER_SIZE = 2;

class HdcJdwpFuzzer {
public:
    static std::unique_ptr<HdcJdwp> Instance(uv_loop_t *loop, LoopStatus *loopStatus)
    {
        std::unique_ptr<HdcJdwp> jdwp = std::make_unique<HdcJdwp>(loop, loopStatus);
        return jdwp;
    }
};

void DrainLoop(uv_loop_t *loop)
{
    constexpr int maxRounds = 16;
    for (int i = 0; i < maxRounds; ++i) {
        uv_run(loop, UV_RUN_NOWAIT);
        if (!uv_loop_alive(loop)) {
            break;
        }
    }
}

ssize_t SelectReadLength(uint8_t selector, size_t size)
{
    switch (selector % 8) {
        case 0:
            return UV_ENOBUFS;
        case 1:
            return 0;
        case 2:
            return UV_EOF;
        case 3:
            return -1;
        case 4:
            return 4;
        case 5:
            return 3;
        case 6:
            return 5;
        default:
            return static_cast<ssize_t>(size);
    }
}

void ReleaseUninitializedContext(HdcJdwp *jdwp, HdcJdwp::HCtxJdwp ctx)
{
    if (jdwp == nullptr || ctx == nullptr) {
        return;
    }
    {
        std::lock_guard<std::mutex> lock(jdwp->mutex);
        if (jdwp->refCount > 0) {
            --jdwp->refCount;
        }
    }
    delete ctx;
}

bool OpenContextPipe(HdcJdwp *jdwp, HdcJdwp::HCtxJdwp ctx, int *peerFd)
{
    int sockets[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) != 0) {
        return false;
    }
    if (uv_pipe_init(jdwp->loop, &ctx->pipe, 0) != 0) {
        close(sockets[0]);
        close(sockets[1]);
        ReleaseUninitializedContext(jdwp, ctx);
        return false;
    }
    ctx->pipe.data = ctx;
    if (uv_pipe_open(&ctx->pipe, sockets[0]) != 0) {
        close(sockets[0]);
        close(sockets[1]);
        jdwp->FreeContext(ctx);
        return false;
    }
    *peerFd = sockets[1];
    return true;
}

void DriveReadStream(HdcJdwp *jdwp, const uint8_t *data, size_t size, uint8_t selector)
{
    if (jdwp == nullptr) {
        return;
    }
    HdcJdwp::HCtxJdwp ctx = (HdcJdwp::HCtxJdwp)jdwp->MallocContext();
    if (ctx == nullptr) {
        return;
    }
    // MallocContext() only initializes the class pointer and refcount. The
    // production reader and FreeContext() consume these fields immediately.
    ctx->finish = false;
    ctx->pid = 0;
    (void)memset_s(ctx->buf, sizeof(ctx->buf), 0, sizeof(ctx->buf));
    int peerFd = -1;
    if (!OpenContextPipe(jdwp, ctx, &peerFd)) {
        return;
    }
    size_t copyLen = std::min(size, sizeof(ctx->buf));
    if (copyLen > 0) {
        (void)memcpy_s(ctx->buf, sizeof(ctx->buf), data, copyLen);
    }
    ssize_t nread = SelectReadLength(selector, copyLen);
    if (selector % 8 == 4) {
        // Non-JS JDWP clients send exactly four ASCII bytes containing the PID.
        copyLen = sizeof(uint32_t);
        (void)memcpy_s(ctx->buf, sizeof(ctx->buf), "1234", copyLen);
        nread = static_cast<ssize_t>(copyLen);
    }
    if (peerFd >= 0 && nread > 0) {
        ssize_t ignored = write(peerFd, ctx->buf, static_cast<size_t>(nread));
        (void)ignored;
    }
    uv_buf_t readBuf = uv_buf_init(ctx->buf, sizeof(ctx->buf));
    HdcJdwp::ReadStream(reinterpret_cast<uv_stream_t *>(&ctx->pipe), nread, &readBuf);
    close(peerFd);
    // Invalid packets are released by ReadStream(). A valid PID only adds the
    // context to the map, so close it here as well to keep every iteration clean.
    jdwp->FreeContext(ctx);
}

void DriveAdministration(HdcJdwp *jdwp, uint8_t selector, size_t size)
{
    if (jdwp == nullptr) {
        return;
    }
    constexpr uint32_t pid = 0x12345678;
    HdcJdwp::HCtxJdwp ctx = (HdcJdwp::HCtxJdwp)jdwp->MallocContext();
    if (ctx == nullptr) {
        return;
    }
    ctx->finish = false;
    ctx->pid = pid;
    if (uv_pipe_init(jdwp->loop, &ctx->pipe, 0) != 0) {
        ReleaseUninitializedContext(jdwp, ctx);
        return;
    }
    ctx->pipe.data = ctx;
    jdwp->AdminContext(OP_ADD, pid, ctx);
    (void)jdwp->AdminContext(OP_QUERY, pid, nullptr);
    jdwp->pollNodeMap.emplace(0x7fffffff, HdcJdwp::PollNode(0x7fffffff, pid));
    std::vector<struct pollfd> pollFds;
    jdwp->GetPollFd(pollFds);
    jdwp->AdminContext(OP_REMOVE, pid, nullptr);
    jdwp->AdminContext(OP_ADD, pid, ctx);
    jdwp->AdminContext(OP_CLEAR, pid, nullptr);
    jdwp->FreeContext(ctx);

    std::array<char, 64> listBuffer = {};
    for (size_t i = 0; i < listBuffer.size(); i += 13) {
        (void)jdwp->JdwpProcessListMsg(listBuffer.data(), i, static_cast<uint8_t>(size));
    }
    (void)jdwp->JdwpProcessListMsg(listBuffer.data(), listBuffer.size(), selector);

    TaskInformation task = {};
    task.taskType = TYPE_UNITY;
    task.taskClass = &task;
    jdwp->CreateJdwpTracker(&task);
    jdwp->CreateJdwpTracker(nullptr);
    jdwp->ProcessListUpdated();
    jdwp->RemoveJdwpTracker(&task);
    jdwp->RemoveJdwpTracker(nullptr);
}
} // namespace

bool FuzzJdwpReadStream(const uint8_t *data, size_t size)
{
    static const uint8_t emptyInput[HEADER_SIZE] = {};
    if (data == nullptr) {
        data = emptyInput;
        size = 0;
    }
    uint8_t selector = size > 0 ? data[0] : 0;
    const uint8_t *body = data + std::min(size, HEADER_SIZE);
    size_t bodySize = size > HEADER_SIZE ? size - HEADER_SIZE : 0;

    uv_loop_t loop;
    if (uv_loop_init(&loop) != 0) {
        return false;
    }
    {
        LoopStatus ls(&loop, "not support");
        auto jdwp = HdcJdwpFuzzer::Instance(&loop, &ls);
        if (jdwp == nullptr) {
            uv_loop_close(&loop);
            return false;
        }
        DriveReadStream(jdwp.get(), body, bodySize, selector);
        DriveAdministration(jdwp.get(), selector, bodySize);
        jdwp->Stop();
        DrainLoop(&loop);
    }
    (void)uv_loop_close(&loop);
    return true;
}
} // namespace Hdc

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Run your code on data */
    Hdc::FuzzJdwpReadStream(data, size);
    return 0;
}
