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
#ifndef LITE_UT_PROP_HELPER_H
#define LITE_UT_PROP_HELPER_H
// adapter/small's PropertyGet/PropertySet read and write the fixed path /etc/hdc_lite/param.cfg
// (the path is not injectable). This guard gives cases "control the content when the file is
// writable, skip gracefully when not": the ctor backs up any existing file, the dtor removes
// test writes and restores the backup, leaving zero residue on host or device. POSIX-only calls
// (no std::filesystem, friendly to old toolchains).
#include <cstdio>
#include <fstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

namespace Hdc {
namespace LiteUT {
constexpr const char *PROP_FILE = "/etc/hdc_lite/param.cfg";
constexpr const char *PROP_FILE_BAK = "/etc/hdc_lite/param.cfg.ut_bak";
constexpr const char *PROP_DIR = "/etc/hdc_lite";

class PropFileGuard {
public:
    PropFileGuard()
    {
        hadBackup_ = ::rename(PROP_FILE, PROP_FILE_BAK) == 0;
        writable_ = TryTouch();
        if (!writable_) {
            // Directory not writable (e.g. read-only /etc on a device): restore and let cases take the skip branch
            RestoreBackup();
        }
    }
    ~PropFileGuard()
    {
        ::unlink(PROP_FILE);
        RestoreBackup();
    }
    // /etc/hdc_lite is writable (common for host root; false in restricted environments, where
    // write cases should skip)
    bool Writable() const
    {
        return writable_;
    }
    bool Write(const std::string &content)
    {
        ::mkdir(PROP_DIR, S_IRWXU | S_IRGRP | S_IXGRP | S_IROTH | S_IXOTH); // rwxr-xr-x
        std::ofstream of(PROP_FILE, std::ios::trunc);
        if (!of.is_open()) {
            return false;
        }
        of << content;
        return true;
    }
    bool Remove()
    {
        return ::unlink(PROP_FILE) == 0 || !Exists();
    }
    static bool Exists()
    {
        struct stat st {};
        return ::stat(PROP_FILE, &st) == 0;
    }

private:
    bool TryTouch()
    {
        if (!Write("# lite_ut_touch\n")) {
            return false;
        }
        return Remove();
    }
    void RestoreBackup()
    {
        if (hadBackup_) {
            ::rename(PROP_FILE_BAK, PROP_FILE);
            hadBackup_ = false;
        }
    }
    bool hadBackup_ = false;
    bool writable_ = false;
};
} // namespace LiteUT
} // namespace Hdc
#endif // LITE_UT_PROP_HELPER_H
