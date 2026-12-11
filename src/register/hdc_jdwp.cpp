/*
 * Copyright (C) 2021-2022 Huawei Device Co., Ltd.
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
 *
 */
#include "hdc_jdwp.h"
#include "parameter.h"
#include <sys/epoll.h>
#include <unistd.h>

#ifdef IMAGE_LIFECYCLE_ENABLE
#include "app_image_observer_manager.h"
#include "appmgr/app_mgr_constants.h"
#endif

namespace Hdc {

HdcJdwpSimulator::HdcJdwpSimulator(const std::string processName, const std::string pkgName, bool isDebug, Callback cb)
{
    processName_ = processName;
    pkgName_ = pkgName;
    isDebug_ = isDebug;
    cb_ = cb;
    cfd_ = -1;
    disconnectFlag_ = false;
    notified_ = false;
    AddWatchHdcdJdwp();
    AddApplicationUpdateCallback();
}

void HdcJdwpSimulator::Disconnect()
{
    disconnectFlag_ = true;
    cv_.notify_one();
    if (cfd_ > -1) {
        shutdown(cfd_, SHUT_RDWR);
    }
}

HdcJdwpSimulator::~HdcJdwpSimulator()
{
    Disconnect();
    DelWatchHdcdJdwp();
}

bool HdcJdwpSimulator::SendBuf(const uint8_t *buf, const int bufLen)
{
    int totalWritten = 0;
    while (totalWritten < bufLen) {
        ssize_t rc = write(cfd_, buf + totalWritten, bufLen - totalWritten);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            HILOG_FATAL(LOG_CORE, "SendBuf failed errno:%{public}d", errno);
            return false;
        }
        if (rc == 0) {
            HILOG_FATAL(LOG_CORE, "SendBuf failed, connection closed");
            return false;
        }
        totalWritten += rc;
    }
    return true;
}

bool HdcJdwpSimulator::Connect2Jdwp()
{
    const char jdwp[] = { '\0', 'o', 'h', 'j', 'p', 'i', 'd', '-', 'c', 'o', 'n', 't', 'r', 'o', 'l', 0 };
    struct sockaddr_un caddr;
    if (memset_s(&caddr, sizeof(caddr), 0, sizeof(caddr)) != EOK) {
        HILOG_FATAL(LOG_CORE, "memset_s failed");
        return false;
    }
    caddr.sun_family = AF_UNIX;
    for (size_t i = 0; i < sizeof(jdwp); i++) {
        caddr.sun_path[i] = jdwp[i];
    }
    cfd_ = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (cfd_ < 0) {
        HILOG_FATAL(LOG_CORE, "socket failed errno:%{public}d", errno);
        return false;
    }
#ifdef HDC_HILOG
    fdsan_exchange_owner_tag(cfd_, 0, fdsan_create_owner_tag(FDSAN_OWNER_TYPE_FILE, FDSAN_TAG));
#endif
    struct timeval timeout;
    timeout.tv_sec = 1;
    timeout.tv_usec = 0;
    setsockopt(cfd_, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
    size_t caddrLen = sizeof(caddr.sun_family) + sizeof(jdwp) - 1;
    constexpr int maxRetry = 3;
    int retry = maxRetry;
    int rc = 0;
    int err = 0;
    while (retry-- > 0) {
        rc = connect(cfd_, reinterpret_cast<struct sockaddr *>(&caddr), caddrLen);
        if (rc == 0) {
            HILOG_DEBUG(LOG_CORE, "connect success cfd:%{public}d", cfd_);
            break;
        }
        err = errno; // sleep may overwrite errno, save it right after connect fails
        constexpr int to = 3;
        sleep(to);
    }
    if (rc != 0) {
        HILOG_WARN(LOG_CORE, "connect jdwp control failed after %{public}d retries, errno:%{public}d", maxRetry, err);
        CloseFd(cfd_);
        cfd_ = -1;
        return false;
    }
    return true;
}

bool HdcJdwpSimulator::Send2Jdwp()
{
#ifdef JS_JDWP_CONNECT
    uint32_t pidCurr = static_cast<uint32_t>(getprocpid());
    std::string processName = processName_;
    std::string pkgName = pkgName_;
    bool isDebug = isDebug_;
    std::string pp = pkgName;
    if (!processName.empty()) {
        pp += "/" + processName;
    }
    uint32_t ppSize = pp.size() + sizeof(JsMsgHeader);
    uint8_t* info = new (std::nothrow) uint8_t[ppSize]();
    if (info == nullptr) {
        HILOG_FATAL(LOG_CORE, "Send2Jdwp new info fail.");
        return false;
    }
    if (memset_s(info, ppSize, 0, ppSize) != EOK) {
        delete[] info;
        info = nullptr;
        return false;
    }
    JsMsgHeader *jsMsg = reinterpret_cast<JsMsgHeader *>(info);
    jsMsg->msgLen = ppSize;
    jsMsg->pid = pidCurr;
    jsMsg->isDebug = isDebug;
    HILOG_INFO(LOG_CORE,
        "Send2Jdwp send pid:%{public}d, pp:%{public}s, isDebug:%{public}d, msglen:%{public}d",
        jsMsg->pid, pp.c_str(), isDebug, jsMsg->msgLen);
    bool ret = true;
    if (memcpy_s(info + sizeof(JsMsgHeader), pp.size(), &pp[0], pp.size()) != EOK) {
        HILOG_FATAL(LOG_CORE, "Send2Jdwp memcpy_s fail :%{public}s.", pp.c_str());
        ret = false;
    } else {
        ret = SendBuf(static_cast<uint8_t*>(info), ppSize);
    }
    delete[] info;
    return ret;
#endif
    return false;
}

bool HdcJdwpSimulator::HandleJdwpMessage(int rfd)
{
    constexpr size_t size = 256;
    constexpr ssize_t minlen = sizeof(int32_t);
    uint8_t buf[size] = { 0 };
    constexpr int len = CMSG_SPACE(static_cast<unsigned int>(sizeof(int)));
    char ctlBuf[len] = { 0 };
    struct iovec iov = { buf, size - 1 };
    struct msghdr msg = {};
    msg.msg_name = nullptr;
    msg.msg_namelen = 0;
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_controllen = sizeof(ctlBuf);
    msg.msg_control = ctlBuf;
    ssize_t cnt = recvmsg(rfd, &msg, 0);
    if (cnt < 0) {
        HILOG_FATAL(LOG_CORE, "Read recvmsg rfd:%{public}d errno:%{public}d", rfd, errno);
        return false;
    } else if (cnt == 0) {
        HILOG_WARN(LOG_CORE, "Read recvmsg socket peer closed rfd:%{public}d", rfd);
        return false;
    } else if (cnt < minlen) {
        HILOG_WARN(LOG_CORE, "Read recvmsg cnt:%{public}zd rfd:%{public}d", cnt, rfd);
        return true;
    }
    int newfd = -1;
    int32_t fd = *reinterpret_cast<int32_t *>(buf);
    std::string str(reinterpret_cast<char *>(buf + sizeof(int32_t)), cnt - sizeof(int32_t));
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (cmsg != nullptr && cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS &&
        cmsg->cmsg_len == CMSG_LEN(sizeof(int))) {
        newfd = *(reinterpret_cast<int *>(CMSG_DATA(cmsg)));
    }
    HILOG_INFO(LOG_CORE, "Read fd:%{public}d newfd:%{public}d str:%{public}s", fd, newfd, str.c_str());
    if (newfd >= 0 && cb_ != nullptr) {
        cb_(newfd, str);
    } else {
        HILOG_INFO(LOG_CORE, "newfd:%{public}d or cb is nullptr", newfd);
        if (newfd >= 0) {
            close(newfd);
        }
    }
    return true;
}

void HdcJdwpSimulator::ReadFromJdwp()
{
    constexpr long sec = 5;
    constexpr long ms = 1000;
    constexpr int maxevents = 1;
    struct epoll_event ev;
    struct epoll_event evs[maxevents];
    int efd = epoll_create(maxevents);
    if (efd == -1) {
        HILOG_FATAL(LOG_CORE, "Read epoll_create error:%{public}d", errno);
        return;
    }
#ifdef HDC_HILOG
    fdsan_exchange_owner_tag(efd, 0, fdsan_create_owner_tag(FDSAN_OWNER_TYPE_FILE, FDSAN_TAG));
#endif
    ev.data.fd = cfd_;
    ev.events = EPOLLIN ;
    int rc = epoll_ctl(efd, EPOLL_CTL_ADD, cfd_, &ev);
    if (rc == -1) {
        HILOG_FATAL(LOG_CORE, "Read epoll_ctl add cfd:%{public}d error:%{public}d",
            cfd_, errno);
        CloseFd(efd);
        return;
    }
    while (!disconnectFlag_) {
        rc = epoll_wait(efd, evs, maxevents, sec * ms);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            HILOG_FATAL(LOG_CORE, "Read epoll_wait cfd:%{public}d error:%{public}d",
                cfd_, errno);
            break;
        } else if (rc == 0) {
            continue;
        }
        if (!HandleJdwpMessage(evs[0].data.fd)) {
            break;
        }
    }
    rc = epoll_ctl(efd, EPOLL_CTL_DEL, cfd_, nullptr);
    if (rc == -1) {
        HILOG_WARN(LOG_CORE, "Read epoll_ctl del cfd:%{public}d error:%{public}d", cfd_, errno);
    }
    CloseFd(cfd_);
    cfd_ = -1;
    CloseFd(efd);
}

void HdcJdwpSimulator::CloseFd(int fd)
{
    if (fd < 0) {
        return;
    }
#ifdef HDC_HILOG
    fdsan_close_with_tag(fd, fdsan_create_owner_tag(FDSAN_OWNER_TYPE_FILE, FDSAN_TAG));
#else
    close(fd);
#endif
}

bool HdcJdwpSimulator::Connect()
{
    while (!disconnectFlag_) {
        if (cfd_ > -1) {
            HILOG_INFO(LOG_CORE, "close cfd:%{public}d", cfd_);
            CloseFd(cfd_);
            cfd_ = -1;
        }
        bool b = Connect2Jdwp();
        if (!b) {
            WaitForJdwp();
            continue;
        }
        b = Send2Jdwp();
        if (!b) {
            HILOG_WARN(LOG_CORE, "Send2Jdwp failed cfd:%{public}d", cfd_);
            continue;
        }
        ReadFromJdwp();
    }
    CloseFd(cfd_);
    cfd_ = -1;
    return true;
}

void HdcJdwpSimulator::WaitForJdwp()
{
    {
        std::unique_lock<std::mutex> lock(mutex_);
        cv_.wait(lock, [this]() -> bool { return this->notified_ || this->disconnectFlag_; });
    }
    notified_ = false;
}

void HdcJdwpSimulator::AddWatchHdcdJdwp()
{
    int rc = WatchParameter(PERSIST_HDC_JDWP, HdcJdwpSimulator::ParameterChanged, this);
    if (rc != 0) {
        HILOG_WARN(LOG_CORE, "AddWatchHdcdJdwp failed rc:%{public}d", rc);
    }
}

void HdcJdwpSimulator::DelWatchHdcdJdwp()
{
    int rc = RemoveParameterWatcher(PERSIST_HDC_JDWP, nullptr, nullptr);
    if (rc != 0) {
        HILOG_WARN(LOG_CORE, "DelWatchHdcdJdwp failed rc:%{public}d", rc);
    }
}

void HdcJdwpSimulator::ParameterChanged(const char *key, const char *value, void *context)
{
    if (key == nullptr || value == nullptr || context == nullptr) {
        HILOG_FATAL(LOG_CORE, "ParameterChanged parame is null");
        return;
    }
    if (strncmp(key, PERSIST_HDC_JDWP, strlen(PERSIST_HDC_JDWP)) != 0) {
        return;
    }
    if (strncmp(value, "1", strlen("1")) != 0) {
        return;
    }
    auto that = reinterpret_cast<HdcJdwpSimulator *>(context);
    std::unique_lock<std::mutex> lock(that->mutex_);
    that->notified_ = true;
    that->cv_.notify_one();
}

void HdcJdwpSimulator::AddApplicationUpdateCallback()
{
#ifdef IMAGE_LIFECYCLE_ENABLE
    using namespace OHOS::AppExecFwk;
    auto& img = AppImageObserverManager::GetInstance();
    if (img.GetImageProcessType() != static_cast<int32_t>(ImageProcessType::TEMPLATE) || img.IsAbilityCreated()) {
        HILOG_DEBUG(LOG_CORE, "skip register image callback, type:%{public}d abilityCreated:%{public}d",
            img.GetImageProcessType(), img.IsAbilityCreated());
        return;
    }

    class HdcCallback : public OHOS::AbilityRuntime::ApplicationUpdateCallback {
    public:
        explicit HdcCallback(void* hdcJdwpSimulator)
        {
            hdcJdwpSimulator_ = hdcJdwpSimulator;
        }

        virtual ~HdcCallback() = default;

        void NotifyApplicationUpdate() override
        {
            HILOG_DEBUG(LOG_CORE, "recv image callback");
            HdcJdwpSimulator::ParameterChanged(PERSIST_HDC_JDWP, "1", hdcJdwpSimulator_);
        }

    private:
        void* hdcJdwpSimulator_ = nullptr;
    };

    callbacks_ = std::make_shared<HdcCallback>(this);
    img.RegisterImageLifecycleCallback(callbacks_);
    HILOG_INFO(LOG_CORE, "register image callback");
#endif
}
} // namespace Hdc
