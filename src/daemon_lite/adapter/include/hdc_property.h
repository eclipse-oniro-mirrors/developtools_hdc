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
#ifndef HDC_ADAPTER_PROPERTY_H
#define HDC_ADAPTER_PROPERTY_H
// OS property / parameter abstraction (replaces the old SystemDepend module).
// Pure interface: no OS headers, no OS types. The implementation lives in
// adapter/small (Linux, parameter service or param-tool fallback).
#include <cstdint>
#include <string>

namespace Hdc {
namespace Adapter {
// Read a system parameter. Returns true when the key exists; when the key or
// the property store is missing it fills only the predefined default and
// returns false (same contract as the L2 SystemDepend::GetDevItem — callers
// must treat "missing" as the fail-safe case, e.g. require authentication).
bool PropertyGet(const char *key, std::string &out, const char *preDefine = nullptr);
// Write a system parameter. Returns false when writing is not supported.
bool PropertySet(const char *key, const char *value);
// Read an unsigned parameter, returning defaultValue when unavailable.
uint32_t PropertyGetUint(const char *key, uint32_t defaultValue);
// Reboot the device ("", "recovery", "bootloader", "shutdown", ...).
// Each adapter validates its own supported reboot targets.
bool DeviceReboot(const std::string &cmd);
}  // namespace Adapter
}  // namespace Hdc
#endif  // HDC_ADAPTER_PROPERTY_H
