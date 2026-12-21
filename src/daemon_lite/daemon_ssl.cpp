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
#ifdef HDC_SUPPORT_ENCRYPT_TCP
#include "daemon_ssl.h"
#include "define.h"
namespace Hdc {
// TLS server endpoint (isDaemon=true drives the server role inside the
// backend impl). The SetPsk/SetSSLEndpoint overrides retired with the
// dual-backend split — daemon_ssl.cpp is backend-neutral now.
HdcDaemonSSL::HdcDaemonSSL(SSLInfoPtr hSSLInfo) : HdcSSLBase(hSSLInfo)
{
}

HdcDaemonSSL::~HdcDaemonSSL()
{
    WRITE_LOG(LOG_DEBUG, "~HdcDaemonSSL");
}
} // namespace Hdc
#endif // HDC_SUPPORT_ENCRYPT_TCP
