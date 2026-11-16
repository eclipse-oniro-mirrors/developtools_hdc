/*
 * Copyright (C) 2026 Huawei Device Co., Ltd.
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
#include "daemon_base.h"
#include "base.h"
#include "define.h"

namespace {
static const int32_t DEFAULT_USER_ID = 100;
}

namespace Hdc {
namespace HdcDaemonBase {
// daemon_lite: HDC_LITE_TRIM — OS account adapter (daemon_account) removed, L1 has no multi-account
static int32_t GetUserId()
{
    return 0;
}

bool CheckBundlePath(const std::string &bundleName, std::string &mountPath)
{
    int32_t currentUserId = GetUserId();
    if (currentUserId == 0) {
        WRITE_LOG(LOG_FATAL, "GetUserId failed, use default userId");
        currentUserId = DEFAULT_USER_ID;
    }
    std::string bundlePath = DEBUG_BUNDLE_PATH + std::to_string(currentUserId) + "/debug_hap/";
    HdcFsRequest req;
    int rc = HdcFsLstat(HdcDefaultLoop(), &req, bundlePath.c_str(), nullptr);
    if (rc != 0) {
        WRITE_LOG(LOG_FATAL, "debug path %s lstat failed, rc:%d", bundlePath.c_str(), rc);
        HdcFsReqCleanup(&req);
        return false;
    }
    if (req.statbuf.st_mode & S_IFLNK) {
        WRITE_LOG(LOG_FATAL, "debug path %s is a symlink", bundlePath.c_str());
        HdcFsReqCleanup(&req);
        return false;
    }
    HdcFsReqCleanup(&req);
    if (access(bundlePath.c_str(), F_OK) != 0 || !Base::CheckBundleName(bundleName)) {
        WRITE_LOG(LOG_FATAL, "debug path %s not found", bundlePath.c_str());
        return false;
    }
    string targetPath = "";
    targetPath += bundlePath;
    targetPath += bundleName;
    if (access(targetPath.c_str(), F_OK) != 0) {
        WRITE_LOG(LOG_FATAL, "bundle mount path %s not found", targetPath.c_str());
        return false;
    }
    mountPath = targetPath;
    return true;
}
}
}

