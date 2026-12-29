/*
 * Copyright (C) 2025 Huawei Device Co., Ltd.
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
HdcDaemonSSL::HdcDaemonSSL(SSLInfoPtr hSSLInfo) : HdcSSLBase(hSSLInfo)
{
}

HdcDaemonSSL::~HdcDaemonSSL()
{
    WRITE_LOG(LOG_DEBUG, "~HdcDaemonSSL");
}

int HdcDaemonSSL::SetSSLEndpoint()
{
    // ex TLS_server_method() + SSL_set_accept_state(): the endpoint role is set on
    // the OpenHiTLS context (HITLS_SetEndPoint) by the base class
    return SSL_ENDPOINT_SERVER;
}

bool HdcDaemonSSL::SetPsk()
{
    // ex SSL_CTX_set_ex_data + SSL_CTX_set_psk_server_callback: the daemon knows
    // the PSK already. OpenHiTLS uses a callback form — the instance rides on
    // HITLS_SetUserData (set by InitSSL) and the callback copies preSharedKey
    // back when the peer identity matches.
    if (HITLS_CFG_SetPskServerCallback(config_, PskServerCb) != 0) {
        return false;
    }
    return true;
}
} // namespace Hdc
#endif // HDC_SUPPORT_ENCRYPT_TCP
