/*
 * Copyright (C) 2021 Huawei Device Co., Ltd.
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
#ifndef HDC_COMMON_H
#define HDC_COMMON_H

#include <algorithm>
#include <assert.h>
#include <atomic>
#include <cctype>
#include <cinttypes>
#include <condition_variable>
#include <cstdarg>
#include <ctime>
#include <fcntl.h>
#include <functional>
#include <list>
#ifdef CONFIG_USE_JEMALLOC_DFX_INIF
#include <malloc.h>
#endif
#include <map>
#include <mutex>
/* daemon_lite: crypto stack dual backend, OpenSSL -> mbedTLS -> OpenHiTLS ->
 * macro-isolated dual backend. Exactly one of HDC_SUPPORT_OPENHITLS /
 * HDC_SUPPORT_MBEDTLS (injected by the hdc_lite_crypto_backend gni arg) picks
 * the backend headers here; backend types may only appear in these blocks and
 * the guarded member blocks of hdc_ssl.h / auth.h.
 * See MBEDTLS_MIGRATION.md (round 2), OPENHITLS_MIGRATION.md (round 3). The
 * TLS session layer header is included below where HDC_SUPPORT_ENCRYPT_TCP
 * guards it. */
#if defined(HDC_SUPPORT_OPENHITLS) && defined(HDC_SUPPORT_MBEDTLS)
#error "HDC_SUPPORT_OPENHITLS and HDC_SUPPORT_MBEDTLS are mutually exclusive"
#endif
#if !defined(HDC_SUPPORT_OPENHITLS) && !defined(HDC_SUPPORT_MBEDTLS)
#error "exactly one crypto backend is required (HDC_SUPPORT_OPENHITLS or HDC_SUPPORT_MBEDTLS)"
#endif
#if defined(HDC_SUPPORT_OPENHITLS)
#include "crypt_eal_md.h"
#include "crypt_eal_pkey.h"
#include "crypt_eal_rand.h"
#include "bsl_base64.h"
#include "bsl_uio.h"
#include "crypt_types.h"
#elif defined(HDC_SUPPORT_MBEDTLS)
#include <mbedtls/base64.h>
#include <mbedtls/pk.h>
#endif
#include <queue>
#include <set>
#include <stdio.h>
#include <string>
#include <sys/types.h>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_set>
#include <vector>

using std::condition_variable;
using std::list;
using std::map;
using std::mutex;
using std::string;
using std::vector;

// clang-format off
#include "posix_io.h"  // POSIX execution port (replaces libuv)

#include <sys/socket.h>
#include <sys/un.h>

#include <securec.h>
#include <limits.h>

#include "circle_buffer.h"
#include "define.h"
#include "base.h"
#include "task.h"
#ifdef HDC_SUPPORT_ENCRYPT_TCP
#include "hdc_ssl.h"
#endif
#include "channel.h"
#include "session.h"
#include "auth.h"

#include "tcp.h"
#include "usb.h"
#ifdef HDC_SUPPORT_UART
#include "uart.h"
#endif
#include "file_descriptor.h"

// clang-format on

#endif  // !defined(COMMON_H_INCLUDED)
