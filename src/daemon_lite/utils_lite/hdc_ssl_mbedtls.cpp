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
// daemon_lite(crypto): mbedTLS backend of the TLS session layer. Bodies
// recovered from the round-2 migration (OpenSSL -> mbedTLS, MBEDTLS_MIGRATION.md,
// loopback-verified then) and adapted to the dual-backend split. Known
// pitfalls from that round, do not regress: mbedtls spells TLS1.3 suites
// "TLS1-3-*" so the IANA name needs a translation layer, ssl_write may consume
// partially and must loop, and an empty memory BIO must surface as
// MBEDTLS_ERR_SSL_WANT_READ (not EOF) in the recv callback. The openhitls
// twin is hdc_ssl_openhitls.cpp.
#include "hdc_ssl.h"
#include "auth.h"

namespace Hdc {
// mbedtls needs no global init (ex OPENSSL_init_ssl/SSL_library_init); the shared
// CTR-DRBG is prepared lazily by HdcAuth::GetCtrDrbg.

HdcSSLBase::HdcSSLBase(SSLInfoPtr hSSLInfo)
{
    cipher = hSSLInfo->cipher;
    sessionId = hSSLInfo->sessionId;
    isDaemon = hSSLInfo->isDaemon;
    if (memset_s(preSharedKey, sizeof(preSharedKey), 0, sizeof(preSharedKey)) != EOK) {
        WRITE_LOG(LOG_FATAL, "memset_s preSharedKey failed");
    }
}

HdcSSLBase::~HdcSSLBase()
{
    if (!isInited) {
        return;
    }
    outBio.Reset();          // ex BIO_reset(outBIO)
    inBio.Reset();           // ex BIO_reset(inBIO)
    mbedtls_ssl_free(&ssl);  // ex SSL_free
    mbedtls_ssl_config_free(&sslConf);  // ex SSL_CTX_free
    WRITE_LOG(LOG_INFO, "SSL free finished for sid:%s", Hdc::MaskSessionIdToString(sessionId).c_str());
    isInited = false;
}

void HdcSSLBase::SetSSLInfo(SSLInfoPtr hSSLInfo, HSession hSession)
{
    hSSLInfo->cipher = TLS_AES_128_GCM_SHA256;
    hSSLInfo->isDaemon = !hSession->serverOrDaemon;
    hSSLInfo->sessionId = hSession->sessionId;
}

// ex SSL_CTX_set_ciphersuites(name): the wire/IANA name (used by the L2 host and
// define.h) is "TLS_AES_128_GCM_SHA256", while mbedtls spells its TLS1.3 suites
// "TLS1-3-AES-128-GCM-SHA256" and mbedtls_ssl_get_ciphersuite_id() only knows
// the mbedtls spelling — translate instead of the name lookup.
static int GetCiphersuiteId(const string &ianaName)
{
    if (ianaName == "TLS_AES_128_GCM_SHA256") {
        return MBEDTLS_TLS1_3_AES_128_GCM_SHA256;
    }
    if (ianaName == "TLS_AES_256_GCM_SHA384") {
        return MBEDTLS_TLS1_3_AES_256_GCM_SHA384;
    }
    if (ianaName == "TLS_CHACHA20_POLY1305_SHA256") {
        return MBEDTLS_TLS1_3_CHACHA20_POLY1305_SHA256;
    }
    if (ianaName == "TLS_AES_128_CCM_SHA256") {
        return MBEDTLS_TLS1_3_AES_128_CCM_SHA256;
    }
    return mbedtls_ssl_get_ciphersuite_id(ianaName.c_str());
}

// ex SSL_CTX_set_ciphersuites and friends: everything between config init and
// mbedtls_ssl_setup — the conf_* calls keep raw pointers into members
// (ciphersuites, drbg), so this must stay a member function
bool HdcSSLBase::SetupTLS13Config()
{
    // ex SSL_CTX_new(TLS_server_method()) + SSL_set_accept_state: the endpoint
    // role is part of the config; it rides on isDaemon (SSL_ENDPOINT_SERVER
    // == MBEDTLS_SSL_IS_SERVER, SSL_ENDPOINT_CLIENT == MBEDTLS_SSL_IS_CLIENT)
    isClient_ = !isDaemon;
    int endpoint = isDaemon ? SSL_ENDPOINT_SERVER : SSL_ENDPOINT_CLIENT;
    if (mbedtls_ssl_config_defaults(&sslConf, endpoint, MBEDTLS_SSL_TRANSPORT_STREAM,
        MBEDTLS_SSL_PRESET_DEFAULT) != 0) {
        WRITE_LOG(LOG_FATAL, "SSL config defaults failed");
        return false;
    }
    void *drbg = HdcAuth::GetCtrDrbg();
    if (drbg == nullptr) {
        WRITE_LOG(LOG_FATAL, "SSL rng init failed");
        return false;
    }
    mbedtls_ssl_conf_rng(&sslConf, HdcAuth::RandomCb, drbg);
    // TLS 1.3 only: the negotiated suite is TLS_AES_128_GCM_SHA256
    mbedtls_ssl_conf_min_tls_version(&sslConf, MBEDTLS_SSL_VERSION_TLS1_3);
    mbedtls_ssl_conf_max_tls_version(&sslConf, MBEDTLS_SSL_VERSION_TLS1_3);
    // ex SSL_CTX_set_ciphersuites
    int ciphersuiteId = GetCiphersuiteId(cipher);
    if (ciphersuiteId == 0) {
        WRITE_LOG(LOG_FATAL, "SSL ciphersuite %s unknown", cipher.c_str());
        return false;
    }
    ciphersuites[0] = ciphersuiteId;
    mbedtls_ssl_conf_ciphersuites(&sslConf, ciphersuites);
    // ex SSL_CTX_set_psk_server_callback: the daemon already knows the PSK,
    // so it is registered statically (conf_psk is role-agnostic: the server
    // copies it back on identity match, the client offers it). The old
    // SetPsk() virtual lived in daemon_ssl.cpp before the dual-backend
    // split.
    if (mbedtls_ssl_conf_psk(&sslConf, preSharedKey, BUF_SIZE_PSK,
        reinterpret_cast<const unsigned char *>(STR_PSK_IDENTITY.c_str()),
        STR_PSK_IDENTITY.size()) != 0) {
        WRITE_LOG(LOG_FATAL, "SetPsk failed");
        return false;
    }
    // TLS1.3 PSK(-only) key exchange, matching the TLS_AES_128_GCM_SHA256 suite
    mbedtls_ssl_conf_tls13_key_exchange_modes(&sslConf, MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_PSK);
    return true;
}

// Init failure-path cleanup: a half-built session must not leak any mbedtls objects
void HdcSSLBase::ReleaseInitResources()
{
    mbedtls_ssl_free(&ssl);
    mbedtls_ssl_config_free(&sslConf);
}

int HdcSSLBase::InitSSL()
{
    mbedtls_ssl_config_init(&sslConf);
    if (!SetupTLS13Config()) {
        ReleaseInitResources();
        return ERR_GENERIC;
    }
    if (mbedtls_ssl_setup(&ssl, &sslConf) != 0) {  // ex SSL_new
        WRITE_LOG(LOG_FATAL, "SSL setup failed");
        ReleaseInitResources();
        return ERR_GENERIC;
    }
    // ex SSL_set_bio(ssl, inBIO, outBIO): memory buffers behind the callbacks
    mbedtls_ssl_set_bio(&ssl, this, BioSendCb, BioRecvCb, nullptr);
    isInited = true;
    WRITE_LOG(LOG_DEBUG, "SSL init finished for sid:%s", Hdc::MaskSessionIdToString(sessionId).c_str());
    return RET_SUCCESS;
}

int HdcSSLBase::BioSendCb(void *ctx, const unsigned char *buf, size_t len)
{
    auto *self = static_cast<HdcSSLBase *>(ctx);
    int written = self->outBio.Write(buf, static_cast<int>(len));
    if (written < 0) {
        return MBEDTLS_ERR_SSL_BUFFER_TOO_SMALL;
    }
    return written;
}

int HdcSSLBase::BioRecvCb(void *ctx, unsigned char *buf, size_t len)
{
    auto *self = static_cast<HdcSSLBase *>(ctx);
    int nread = self->inBio.Read(buf, static_cast<int>(len));
    if (nread == 0) {
        // no peer data yet; 0 would mean EOF for mbedtls
        return MBEDTLS_ERR_SSL_WANT_READ;
    }
    return nread;
}

int HdcSSLBase::DoSSLWrite(const int bufLen, uint8_t *bufPtr)
{
    // ex SSL_write(bufPtr, bufLen): OpenSSL writes everything or fails; mbedtls
    // may consume partially, so loop until the whole buffer is taken
    int total = 0;
    while (total < bufLen) {
        int retSSL = mbedtls_ssl_write(&ssl, bufPtr + total, bufLen - total);
        if (retSSL < 0) {
            WRITE_LOG(LOG_WARN, "SSL write error, ret:%d", retSSL);
            if (retSSL == MBEDTLS_ERR_SSL_WANT_READ || retSSL == MBEDTLS_ERR_SSL_WANT_WRITE) {
                DEBUG_LOG("SSL write error, ret:%d, retry", retSSL);
            }
            return retSSL;
        }
        total += retSSL;
    }
    return total;
}

int HdcSSLBase::Encrypt(const int bufLen, uint8_t *bufPtr)
{
    int retSSL = DoSSLWrite(bufLen, bufPtr);
    if (retSSL < 0) {
        return retSSL;
    }
    int sslBufLen = GetOutPending();
    int retBIO = DoBIORead(bufPtr, sslBufLen);
    return retBIO;
}

int HdcSSLBase::DoSSLRead(const int bufLen, int &index, uint8_t *bufPtr)
{
    int nSSLRead = mbedtls_ssl_read(&ssl, bufPtr + index,
        std::min(static_cast<int>(BUF_SIZE_DEFAULT16), bufLen - index));
    if (nSSLRead < 0) {
        if (nSSLRead == MBEDTLS_ERR_SSL_WANT_READ) {  // ex SSL_ERROR_WANT_READ
            DEBUG_LOG("SSL_ERROR_WANT_READ, availTailIndex: %d", index);
            if (index > static_cast<int>(BUF_SIZE_DEFAULT16)) {
                return RET_SUCCESS;
            }
            return ERR_DECRYPT_WANT_READ;
        }
        WRITE_LOG(LOG_FATAL, "nSSLRead is failed errno: %d", nSSLRead);
        return ERR_GENERIC;
    } else {
        index += nSSLRead;
        return GetInPending();
    }
}

int HdcSSLBase::DoBIOWrite(uint8_t *bufPtr, const int nread) const
{
    return inBio.Write(bufPtr, nread);  // ex BIO_write(inBIO, ...)
}

int HdcSSLBase::DoBIORead(uint8_t *bufPtr, const int bufLen) const
{
    return outBio.Read(bufPtr, bufLen);  // ex BIO_read(outBIO, ...)
}


bool HdcSSLBase::IsHandshakeFinish() const
{
    // return 1 if handshake is finished, else 0
    return (mbedtls_ssl_is_handshake_over(const_cast<mbedtls_ssl_context *>(&ssl)) != 0);
}

int HdcSSLBase::DoHandshake()
{
    if (isInited == false) {
        WRITE_LOG(LOG_FATAL, "ssl is not inited");
        return ERR_GENERIC;
    }
    int ret = mbedtls_ssl_handshake(&ssl);
    if (ret < 0) {
        if (ret != MBEDTLS_ERR_SSL_WANT_READ && ret != MBEDTLS_ERR_SSL_WANT_WRITE) {
            WRITE_LOG(LOG_DEBUG, "SSL handshake error ret is %d ", ret);
        }
    }
    return ret;
}

// use with BIO_read and SSL_write
int HdcSSLBase::GetOutPending() const
{
    return static_cast<int>(outBio.Pending());
}

// use with BIO_write and SSL_read
int HdcSSLBase::GetInPending() const
{
    return static_cast<int>(inBio.Pending());
}

void HdcSSLBase::ShowSSLInfo()
{
    WRITE_LOG(LOG_INFO, "SSL handshake status is %d, version is %s, cipher is %s",
        mbedtls_ssl_is_handshake_over(const_cast<mbedtls_ssl_context *>(&ssl)),
        mbedtls_ssl_get_version(&ssl), mbedtls_ssl_get_ciphersuite(&ssl));
}

bool HdcSSLBase::ClearPsk()
{
    // NOTE: 32 is the max length of psk
    if (memset_s(preSharedKey, sizeof(preSharedKey), 0, sizeof(preSharedKey)) != EOK) {
        WRITE_LOG(LOG_FATAL, "ClearPsk memset_s failed");
        return false;
    }
    return true;
}

// Kept behind HDC_UNIT_TEST: ssl_test needs a deterministic-PSK entry to drive both
// endpoints through a shared-secret handshake.
#ifdef HDC_UNIT_TEST
bool HdcSSLBase::InputPsk(unsigned char *psk, int len)
{
    if (psk == nullptr || len <= 0 || len > static_cast<int>(sizeof(preSharedKey))) {
        return false;
    }
    return memcpy_s(preSharedKey, sizeof(preSharedKey), psk, len) == EOK;
}
#endif

bool HdcSSLBase::GenPsk()
{
    unsigned char* buf = preSharedKey;
    if (!HdcAuth::SecureRandom(buf, BUF_SIZE_PSK)) {  // ex RAND_priv_bytes
        WRITE_LOG(LOG_FATAL, "SecureRandom failed");
        return false;
    }
    return true;
}

int HdcSSLBase::GetPskEncrypt(unsigned char *bufPtr, const int bufLen, const string &pubkey)
{
    if (bufLen < BUF_SIZE_PSK_ENCRYPTED) {
        WRITE_LOG(LOG_FATAL, "bufLen is too short, bufLen = %d", bufLen);
        return ERR_GENERIC;
    }
    unsigned char* buf = preSharedKey;
    int payloadSize = HdcAuth::RsaPubkeyEncryptPsk(buf, BUF_SIZE_PSK, bufPtr, bufLen, pubkey);
    WRITE_LOG(LOG_INFO, "RsaPubkeyEncrypt payloadSize = %d, sid: %s", payloadSize,
        Hdc::MaskSessionIdToString(sessionId).c_str());
    return payloadSize; // return the size of encrypted psk
}

int HdcSSLBase::Decrypt(const int nread, const int bufLen, uint8_t *bufPtr, int &index)
{
    // the bufPtr need at least BUF_SIZE_DEFAULT16
    if (!IsHandshakeFinish()) {
        WRITE_LOG(LOG_WARN, "SSL is not init finished");
        return ERR_GENERIC;
    }
    int left = nread;
    int retBio = DoBIOWrite(bufPtr + index, nread); // write to "in"
    if (retBio != nread) {
        WRITE_LOG(LOG_WARN, "BIO write failed, ret is %d", retBio);
        return ERR_GENERIC;
    }
    while (left > 0) {
        int result = DoSSLRead(bufLen, index, bufPtr); // read from ssl, output to bufPtr
        if (result < 0) {
            return result;
        }
        left = result;
        DEBUG_LOG("nread=%d, retbio=%d, sslread = %d, left = %d", nread, retBio, index, left);
    }
    return RET_SUCCESS;
}

int HdcSSLBase::PerformHandshake(vector<uint8_t> &outBuf)
{
    if (IsHandshakeFinish()) {
        return RET_SSL_HANDSHAKE_FINISHED;
    }
    DoHandshake();
    int nread = GetOutPending();
    if (nread <= 0) {
        WRITE_LOG(LOG_WARN, "SSL PerformHandshake failed, nread = %d", nread);
        return ERR_GENERIC;
    }
    if (nread > MAX_SSL_BUFFER_SIZE) {
        WRITE_LOG(LOG_WARN, "SSL buffer too large: %d", nread);
        return ERR_GENERIC;
    }
    outBuf.resize(nread);
    int outLen = DoBIORead(outBuf.data(), nread);
    if (outLen < 0) {
        WRITE_LOG(LOG_WARN, "BIO_read failed");
        return ERR_GENERIC;
    }
    while (outLen < nread) {
        int tempLen = DoBIORead(outBuf.data() + outLen, nread - outLen);
        if (tempLen > 0) {
            outLen += tempLen;
            WRITE_LOG(LOG_WARN, "PerformHandshake BIO_read left data size %d", tempLen);
        } else if (tempLen == 0) {
            break;
        } else {
            WRITE_LOG(LOG_FATAL, "DoBIORead failed");
            return ERR_GENERIC;
        }
    }
    return RET_SUCCESS;
}

bool HdcSSLBase::SetHandshakeLabel(HSession hSession)
{
    if (!IsHandshakeFinish()) {
        return false;
    }
    ShowSSLInfo();
    hSession->sslHandshake = true;
    return true;
}
} // namespace Hdc
#endif // HDC_SUPPORT_ENCRYPT_TCP
