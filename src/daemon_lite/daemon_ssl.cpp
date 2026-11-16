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
    // ex TLS_server_method() + SSL_set_accept_state(): the endpoint role in the
    // config replaces both the method and the accept state
    return MBEDTLS_SSL_IS_SERVER;
}

bool HdcDaemonSSL::SetPsk()
{
    // ex SSL_CTX_set_ex_data + SSL_CTX_set_psk_server_callback: the daemon knows
    // the PSK already, so it is registered statically (the OpenSSL callback only
    // copied it back from the ex_data slot)
    if (mbedtls_ssl_conf_psk(&sslConf, preSharedKey, BUF_SIZE_PSK,
        reinterpret_cast<const unsigned char *>(STR_PSK_IDENTITY.c_str()),
        STR_PSK_IDENTITY.size()) != 0) {
        return false;
    }
#if defined(MBEDTLS_SSL_PROTO_TLS1_3)
    // TLS1.3 PSK(-only) key exchange, matching the TLS_AES_128_GCM_SHA256 suite
    mbedtls_ssl_conf_tls13_key_exchange_modes(&sslConf, MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_PSK);
#endif
    return true;
}
} // namespace Hdc
#endif // HDC_SUPPORT_ENCRYPT_TCP
