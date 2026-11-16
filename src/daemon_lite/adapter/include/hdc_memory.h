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
#ifndef HDC_ADAPTER_MEMORY_H
#define HDC_ADAPTER_MEMORY_H
// Memory management abstraction. Pure interface: no OS headers.
// Business allocators (utils_lite/memory_pool.cpp) route through these hooks
// so each kernel can bind its own heap. adapter/small maps to the C heap;
// adapter/mini keeps the C heap until the LOS heap (uos mem) binding lands.
#include <cstddef>

namespace Hdc {
namespace Adapter {
void *MemAlloc(size_t size);
void *MemCalloc(size_t count, size_t size);
void *MemRealloc(void *ptr, size_t newSize);
void MemFree(void *ptr);
}  // namespace Adapter
}  // namespace Hdc
#endif  // HDC_ADAPTER_MEMORY_H
