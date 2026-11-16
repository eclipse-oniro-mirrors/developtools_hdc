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
#ifndef HDC_ADAPTER_APP_H
#define HDC_ADAPTER_APP_H
// App install/uninstall abstraction. Pure interface: no OS headers.
// Each OS exposes its own package manager; the business layer
// (daemon_app.cpp) only executes whatever command line the adapter returns
// and reports "not supported" for an empty string.
// adapter/small builds the "bm install/uninstall" commands (ported from
// daemon_app.cpp); adapter/mini returns empty (no package manager).
#include <string>

namespace Hdc {
namespace Adapter {
// options : user-supplied options string (may be empty)
// package : local package path (install) or bundle name (uninstall)
// Returns the full command line, or "" when unsupported on this OS.
std::string AppInstallCmd(const std::string &options, const std::string &package);
std::string AppUninstallCmd(const std::string &options, const std::string &package);
}  // namespace Adapter
}  // namespace Hdc
#endif  // HDC_ADAPTER_APP_H
