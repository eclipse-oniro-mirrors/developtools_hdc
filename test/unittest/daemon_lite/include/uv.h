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

/*
 * Empty stub, target-scoped to hdc_test_lite_base only.
 *
 * test/unittest/common/usb_ut.cpp (reused L2 asset, deliberately unmodified —
 * see the R6 red lines) carries a dead `#include <uv.h>`: daemon_lite replaced
 * libuv with utils_lite/posix_io (LIBUV_POSIX_REPLACEMENT.md), so nothing in
 * the test body references libuv symbols. The small-system build has no libuv
 * part at all; this stub exists solely so that include resolves on the OH
 * toolchain. Do NOT add libuv declarations here — if daemon_lite ever grows a
 * real libuv dependency, remove this stub and depend on the libuv part.
 */

#ifndef HDC_LITE_UT_UV_STUB_H
#define HDC_LITE_UT_UV_STUB_H
#endif
