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
// Linux (small system) implementation of the memory adapter: C heap.
#include "hdc_memory.h"

#include <cstdlib>

namespace Hdc {
namespace Adapter {
void *MemAlloc(size_t size)
{
    return malloc(size);
}

void *MemCalloc(size_t count, size_t size)
{
    return calloc(count, size);
}

void *MemRealloc(void *ptr, size_t newSize)
{
    return realloc(ptr, newSize);
}

void MemFree(void *ptr)
{
    free(ptr);
}
}  // namespace Adapter
}  // namespace Hdc
