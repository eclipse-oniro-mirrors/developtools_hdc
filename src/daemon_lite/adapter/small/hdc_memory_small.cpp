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
#include <malloc.h>
#include <securec.h>

namespace Hdc {
namespace Adapter {
namespace {
// G.MEM.01: every allocation below passes this gate first — empty requests and
// sizes that can only come from a broken length computation are rejected.
// Business blocks are KB-scale, so the cap is a last-resort guard.
constexpr size_t MEM_ALLOC_MAX_SIZE = 64 * 1024 * 1024; // 64MB sanity cap

// G.FUU.09: realloc() is banned (divergent behaviors, easy to misuse), so
// grow/shrink is emulated: malloc a fresh block, copy min(old usable size,
// newSize), release the old block. On failure the original block is left
// untouched, exactly like realloc.
void *MemGrowCopy(void *ptr, size_t newSize)
{
    if (newSize == 0 || newSize > MEM_ALLOC_MAX_SIZE) {
        return nullptr;
    }
    void *newPtr = malloc(newSize);
    if (newPtr == nullptr) {
        return nullptr;
    }
    if (ptr != nullptr) {
        size_t oldSize = malloc_usable_size(ptr);
        size_t copySize = (oldSize < newSize) ? oldSize : newSize;
        if (copySize > 0 && memcpy_s(newPtr, newSize, ptr, copySize) != EOK) {
            free(newPtr);  // copy failed: report failure, original block intact
            return nullptr;
        }
        free(ptr);
    }
    return newPtr;
}
}  // namespace

void *MemAlloc(size_t size)
{
    if (size == 0 || size > MEM_ALLOC_MAX_SIZE) {
        return nullptr;
    }
    return malloc(size);
}

void *MemCalloc(size_t count, size_t size)
{
    if (count == 0 || size == 0 || count > MEM_ALLOC_MAX_SIZE / size) {
        return nullptr;
    }
    return calloc(count, size);
}

void *MemRealloc(void *ptr, size_t newSize)
{
    if (newSize == 0) {
        free(ptr);  // realloc(p, 0) semantics: release the block, report failure
        return nullptr;
    }
    if (newSize > MEM_ALLOC_MAX_SIZE) {
        return nullptr;
    }
    return MemGrowCopy(ptr, newSize);
}

void MemFree(void *ptr)
{
    free(ptr);
}
}  // namespace Adapter
}  // namespace Hdc
