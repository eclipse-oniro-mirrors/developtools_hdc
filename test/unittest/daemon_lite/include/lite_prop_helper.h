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
// adapter/small 的 PropertyGet/PropertySet 读写固定路径 /etc/hdc_lite/param.cfg
// （路径不可注入）。用例通过本守卫获得“文件可写则控制内容、不可写则优雅跳过”
// 的能力：构造时备份既有文件，析构时删除测试写入并恢复备份，保证对宿主/设备
// 环境零残留。仅 POSIX 调用（无 std::filesystem，兼容老工具链）。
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
            // 目录不可写（如设备只读 /etc）：恢复原状并让用例走跳过分支
            RestoreBackup();
        }
    }
    ~PropFileGuard()
    {
        ::unlink(PROP_FILE);
        RestoreBackup();
    }
    // /etc/hdc_lite 可写（宿主 root 常见；受限环境为 false，写类用例应跳过）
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
