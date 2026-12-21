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
#include "hdc_property.h"

#include <cstdio>
#include <fstream>
#include <mutex>
#include <sstream>
#include <sys/stat.h>
#include <unistd.h>

#include "base.h"

namespace Hdc {
namespace Adapter {
namespace {
constexpr const char *K_PROP_FILE = "/etc/hdc_lite/param.cfg";
constexpr const char *K_PROP_DIR = "/etc/hdc_lite";
constexpr size_t K_PROP_FILE_MAX = 16 * 1024; // sanity cap
// G.CNS.02: permission bits for the /etc/hdc_lite directory created on demand.
constexpr mode_t K_PROP_DIR_MODE = 0755; // owner rwx, group/other r-x
// G.CNS.02: explicit store file mode — rename() replaces the inode, so the
// temp file's umask-derived bits would become the store's bits otherwise.
constexpr mode_t K_PROP_FILE_MODE = 0644; // owner rw, group/other r

std::mutex g_propLock;

// "key=value" per line, '#' comments allowed. Missing/unreadable file => empty.
bool LoadPropFile(std::string &content)
{
    std::ifstream file(K_PROP_FILE, std::ios::in);
    if (!file.is_open()) {
        return false;
    }
    content.assign(std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>());
    return content.size() <= K_PROP_FILE_MAX;
}

bool FindPropValue(const std::string &content, const char *key, std::string &value)
{
    const std::string want = std::string(key) + "=";
    std::string line;
    std::istringstream input(content);
    while (std::getline(input, line)) {
        Base::Trim(line);
        if (line.empty() || line[0] == '#') {
            continue;
        }
        if (line.compare(0, want.size(), want) == 0) {
            value = line.substr(want.size());
            Base::Trim(value);
            return true;
        }
    }
    return false;
}
}  // namespace

bool PropertyGet(const char *key, std::string &out, const char *preDefine)
{
    std::lock_guard<std::mutex> lock(g_propLock);
    std::string content;
    if (LoadPropFile(content) && FindPropValue(content, key, out)) {
        return true;
    }
    out = (preDefine != nullptr) ? preDefine : "";
    return false;
}

bool PropertySet(const char *key, const char *value)
{
    std::lock_guard<std::mutex> lock(g_propLock);
    std::string content;
    LoadPropFile(content); // missing file is fine, append below
    std::string line;
    std::istringstream input(content);
    std::string kept;
    const std::string want = std::string(key) + "=";
    while (std::getline(input, line)) {
        Base::Trim(line);
        if (line.compare(0, want.size(), want) == 0) {
            continue; // drop old value lines
        }
        kept += line;
        kept += "\n";
    }
    kept += std::string(key) + "=" + value + "\n";
    if (kept.size() > K_PROP_FILE_MAX) {
        // Mirror the read-side sanity cap: never grow the store past what
        // LoadPropFile is willing to read back.
        WRITE_LOG(LOG_WARN, "PropertySet: store would exceed %zu bytes, key %s dropped",
            K_PROP_FILE_MAX, key);
        return false;
    }
    mkdir(K_PROP_DIR, K_PROP_DIR_MODE); // ok if exists
    // Atomic replace: write the new content to a per-process temp file in the
    // same directory, then rename() it over the store — a kill mid-write can
    // never leave an empty (preset keys lost) store.
    const std::string tmpFile = std::string(K_PROP_FILE) + "." + std::to_string(getpid()) + ".tmp";
    {
        std::ofstream of(tmpFile, std::ios::trunc);
        if (!of.is_open()) {
            WRITE_LOG(LOG_WARN, "PropertySet: cannot open %s", tmpFile.c_str());
            return false;
        }
        of << kept;
        of.flush();
        if (!of.good()) {
            WRITE_LOG(LOG_WARN, "PropertySet: write %s failed", tmpFile.c_str());
            std::remove(tmpFile.c_str());
            return false;
        }
    } // close the stream before the rename
    if (chmod(tmpFile.c_str(), K_PROP_FILE_MODE) != 0) {
        // non-fatal: the rename below still swaps the content atomically
        WRITE_LOG(LOG_WARN, "PropertySet: chmod %s failed", tmpFile.c_str());
    }
    if (std::rename(tmpFile.c_str(), K_PROP_FILE) != 0) {
        WRITE_LOG(LOG_WARN, "PropertySet: rename %s to %s failed", tmpFile.c_str(), K_PROP_FILE);
        std::remove(tmpFile.c_str());
        return false;
    }
    return true;
}

uint32_t PropertyGetUint(const char *key, uint32_t defaultValue)
{
    return defaultValue;
}

bool DeviceReboot(const std::string &cmd)
{
    constexpr size_t kMaxRebootArgLen = 12;
    if (cmd.size() > kMaxRebootArgLen) {
        WRITE_LOG(LOG_WARN, "DeviceReboot: cmd too long, size:%zu", cmd.size());
        return false;
    }
    if (cmd != "" && cmd != "recovery" && cmd != "bootloader" && cmd != "fastboot" &&
        cmd != "shutdown" && cmd != "restart" && cmd != "cold" && cmd != "flashd") {
        WRITE_LOG(LOG_WARN, "DeviceReboot: unauthorized reboot target:%s", cmd.c_str());
        return false;
    }
    std::string reason = "reboot";
    if (cmd != "") {
        reason += ",";
        reason += cmd;
    }
    WRITE_LOG(LOG_DEBUG, "DoReboot with args:[%s] for cmd:[%s]", reason.c_str(), cmd.c_str());
    return PropertySet("ohos.startup.powerctrl", reason.c_str());
}
}  // namespace Adapter
}  // namespace Hdc
