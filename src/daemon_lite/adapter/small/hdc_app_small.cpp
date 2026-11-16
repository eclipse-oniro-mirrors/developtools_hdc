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
// Linux (small system) implementation of the app adapter: the Bundle Manager
// `bm` tool. Command building is ported verbatim from daemon_app.cpp so the
// on-wire behavior of `hdc install/uninstall` stays identical.
#include "hdc_app.h"

#include "base.h"

namespace Hdc {
namespace Adapter {
std::string AppInstallCmd(const std::string &options, const std::string &package)
{
    if (options.find("-p") == std::string::npos && options.find("-s") == std::string::npos) {
        // basic mode: blank options or both "-s" / "-p" are omitted
        // eg. hdc install x.hap --> bm install -p x.hap
        // eg. hdc install -r x.hap --> bm install -r -p x.hap
        return Base::StringFormat("bm install %s -p %s", options.c_str(), package.c_str());
    }
    // advansed mode for -p/-r/-s and some other options in the future
    return Base::StringFormat("bm install %s %s", options.c_str(), package.c_str());
}

std::string AppUninstallCmd(const std::string &options, const std::string &package)
{
    if (options.find("-n") == std::string::npos) {
        // basic mode: blank options or "-n" is omitted
        // eg. hdc uninstall com.xx.xx --> bm uninstall -n com.xx.xx
        // eg. hdc uninstall -s com.xx.xx --> bm uninstall -s -n com.xx.xx
        return Base::StringFormat("bm uninstall %s -n %s", options.c_str(), package.c_str());
    }
    // advansed mode for -s/-n and some other options in the future
    return Base::StringFormat("bm uninstall %s %s", options.c_str(), package.c_str());
}
}  // namespace Adapter
}  // namespace Hdc
