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
// daemon_lite(crypto): OpenHiTLS backend of the TLS session layer (crypto
// round 3, board-verified 2026-11-24/25 — see OPENHITLS_MIGRATION.md; the
// mbedtls twin is hdc_ssl_mbedtls.cpp).
#include "hdc_ssl.h"
#include "auth.h"
#include "define.h"
#include "hitls_cert_init.h"
#include "hitls_crypt_init.h"

namespace Hdc {
// OpenHiTLS uses the library default crypto provider for TLS-layer randomness;
// no per-session RNG callback wiring is needed (ex mbedtls conf_rng/CTR-DRBG).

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
    if (ctx_ != nullptr) {
        HITLS_Clear(ctx_);   // ex BIO_reset(inBIO/outBIO): drop pending record state
        HITLS_Free(ctx_);    // ex SSL_free
        ctx_ = nullptr;
    }
    if (inUio_ != nullptr) {
        BSL_UIO_Free(inUio_);
        inUio_ = nullptr;
    }
    if (outUio_ != nullptr) {
        BSL_UIO_Free(outUio_);
        outUio_ = nullptr;
    }
    WRITE_LOG(LOG_INFO, "SSL free finished for sid:%s", Hdc::MaskSessionIdToString(sessionId).c_str());
    isInited = false;
}

void HdcSSLBase::SetSSLInfo(SSLInfoPtr hSSLInfo, HSession hSession)
{
    hSSLInfo->cipher = "TLS_AES_128_GCM_SHA256";
    hSSLInfo->isDaemon = !hSession->serverOrDaemon;
    hSSLInfo->sessionId = hSession->sessionId;
}

// ex SSL_CTX_set_ciphersuites(name): the OpenHiTLS suite enum carries the IANA
// value (0x1301) directly, so the mbedtls IANA→internal-ID translation layer is
// no longer needed — the configured `cipher` name maps by table lookup.
static uint16_t GetCiphersuiteId(const string &ianaName)
{
    if (ianaName == "TLS_AES_128_GCM_SHA256") {
        return HITLS_AES_128_GCM_SHA256; // 0x1301
    }
    if (ianaName == "TLS_AES_256_GCM_SHA384") {
        return HITLS_AES_256_GCM_SHA384;
    }
    if (ianaName == "TLS_CHACHA20_POLY1305_SHA256") {
        return HITLS_CHACHA20_POLY1305_SHA256;
    }
    if (ianaName == "TLS_AES_128_CCM_SHA256") {
        return HITLS_AES_128_CCM_SHA256;
    }
    return 0;
}

// The TLS13 config factory needs two registrations:
// 1) HITLS_CertMethodInit — cert manager (SAL_CERT_MgrIsEnable); without it
//    NewTLS13Config returns HITLS_UNREGISTERED_CALLBACK (board-verified 2026-11-24);
// 2) HITLS_CryptMethodInit — TLS crypt callbacks (rand/hmac/digest/aead/hkdf);
//    without it SAL_CRYPT_Rand fails in SESSMGR_New (binlog 16704 "Rand fail"
//    → 16577 "sessMgr new fail") and NewTLS13Config also returns NULL
//    (board binlog 2026-11-25). openhitls crypt_self provides CRYPT_DEFAULT_*
//    passthrough impls; one call suffices, repeats are idempotent.
bool HdcSSLBase::SetupTLS13Config()
{
    if (HITLS_CertMethodInit() != 0) {
        WRITE_LOG(LOG_FATAL, "HITLS_CertMethodInit failed");
    }
    HITLS_CryptMethodInit();
    // ex SSL_CTX_new(TLS_server_method()) + conf min/max version pinning: the
    // TLS1.3 config already restricts the session to TLS 1.3 only
    config_ = HITLS_CFG_NewTLS13Config();
    if (config_ == nullptr) {
        WRITE_LOG(LOG_FATAL, "SSL config defaults failed");
        return false;
    }
    // ex SSL_CTX_set_ciphersuites: the negotiated suite is TLS_AES_128_GCM_SHA256
    uint16_t suites[1] = { GetCiphersuiteId(cipher) };
    if (suites[0] == 0) {
        WRITE_LOG(LOG_FATAL, "SSL ciphersuite %s unknown", cipher.c_str());
        return false;
    }
    if (HITLS_CFG_SetCipherSuites(config_, suites, 1) != 0) {
        WRITE_LOG(LOG_FATAL, "SSL set ciphersuites failed");
        return false;
    }
    // TLS1.3 PSK(-only) key exchange, matching the configured suite
    if (HITLS_CFG_SetKeyExchMode(config_, HITLS_KEY_EXCH_PSK) != 0) {
        WRITE_LOG(LOG_FATAL, "SSL set key exchange mode failed");
        return false;
    }
    // ex SSL_CTX_set_psk_server_callback: the daemon already knows the PSK, so
    // the role-matching callback is registered here (the instance rides on
    // HITLS_SetUserData, set by InitSSL) — the old SetPsk() virtual lived in
    // daemon_ssl.cpp before the dual-backend split.
    if (isDaemon) {
        if (HITLS_CFG_SetPskServerCallback(config_, PskServerCb) != 0) {
            WRITE_LOG(LOG_FATAL, "SetPsk failed");
            return false;
        }
    } else {
        if (HITLS_CFG_SetPskClientCallback(config_, PskClientCb) != 0) {
            WRITE_LOG(LOG_FATAL, "SetPsk failed");
            return false;
        }
    }
    return true;
}

// Init failure-path cleanup: a half-built session must not leak any OpenHiTLS objects
void HdcSSLBase::ReleaseInitResources()
{
    if (ctx_ != nullptr) {
        HITLS_Free(ctx_);
        ctx_ = nullptr;
    }
    if (config_ != nullptr) {
        HITLS_CFG_FreeConfig(config_);
        config_ = nullptr;
    }
    if (inUio_ != nullptr) {
        BSL_UIO_Free(inUio_);
        inUio_ = nullptr;
    }
    if (outUio_ != nullptr) {
        BSL_UIO_Free(outUio_);
        outUio_ = nullptr;
    }
}

int HdcSSLBase::InitSSL()
{
    int ret = ERR_GENERIC;
    do {
        if (!SetupTLS13Config()) {
            break;
        }
        ctx_ = HITLS_New(config_);
        if (ctx_ == nullptr) {  // ex SSL_new
            WRITE_LOG(LOG_FATAL, "SSL setup failed");
            break;
        }
        HITLS_CFG_FreeConfig(config_);  // HITLS_New deep-copies the config
        config_ = nullptr;
        // ex SSL_set_accept_state/connect_state: the endpoint role rides on
        // isDaemon (SetSSLInfo derives it from the session)
        isClient_ = !isDaemon;
        if (HITLS_SetEndPoint(ctx_, isClient_) != 0) {
            WRITE_LOG(LOG_FATAL, "SSL set endpoint failed");
            break;
        }
        HITLS_SetUserData(ctx_, this);
        // ex SSL_set_bio(ssl, inBIO, outBIO): separate memory UIOs for the two
        // directions — peer ciphertext in, session records out
        inUio_ = BSL_UIO_New(BSL_UIO_MemMethod());
        outUio_ = BSL_UIO_New(BSL_UIO_MemMethod());
        if (inUio_ == nullptr || outUio_ == nullptr) {
            WRITE_LOG(LOG_FATAL, "SSL uio create failed");
            break;
        }
        if (HITLS_SetUio(ctx_, outUio_) != 0 || HITLS_SetReadUio(ctx_, inUio_) != 0) {
            WRITE_LOG(LOG_FATAL, "SSL set uio failed");
            break;
        }
        isInited = true;
        ret = RET_SUCCESS;
    } while (0);

    if (ret != RET_SUCCESS) {
        ReleaseInitResources();
        return ERR_GENERIC;
    }
    WRITE_LOG(LOG_DEBUG, "SSL init finished for sid:%s", Hdc::MaskSessionIdToString(sessionId).c_str());
    return RET_SUCCESS;
}

uint32_t HdcSSLBase::PskServerCb(HITLS_Ctx *ctx, const uint8_t *identity, uint8_t *psk, uint32_t maxPskLen)
{
    // ex SSL_CTX_set_psk_server_callback: the daemon already knows the PSK, so the
    // callback copies it back when the identity matches (the OpenSSL flow used
    // ex_data to reach the same state)
    auto *self = static_cast<HdcSSLBase *>(HITLS_GetUserData(ctx));
    if (self == nullptr || identity == nullptr || psk == nullptr) {
        return 0;
    }
    if (STR_PSK_IDENTITY.size() > maxPskLen) {
        return 0;
    }
    if (memcmp(identity, STR_PSK_IDENTITY.c_str(), STR_PSK_IDENTITY.size()) != 0) {
        return 0;
    }
    if (memcpy_s(psk, maxPskLen, self->preSharedKey, BUF_SIZE_PSK) != EOK) {
        return 0;
    }
    return BUF_SIZE_PSK;
}

uint32_t HdcSSLBase::PskClientCb(HITLS_Ctx *ctx, const uint8_t *hint, uint8_t *identity,
    uint32_t maxIdentityLen, uint8_t *psk, uint32_t maxPskLen)
{
    auto *self = static_cast<HdcSSLBase *>(HITLS_GetUserData(ctx));
    if (self == nullptr || identity == nullptr || psk == nullptr) {
        return 0;
    }
    if (STR_PSK_IDENTITY.size() > maxIdentityLen || BUF_SIZE_PSK > maxPskLen) {
        return 0;
    }
    if (memcpy_s(identity, maxIdentityLen, STR_PSK_IDENTITY.c_str(), STR_PSK_IDENTITY.size()) != EOK) {
        return 0;
    }
    if (memcpy_s(psk, maxPskLen, self->preSharedKey, BUF_SIZE_PSK) != EOK) {
        return 0;
    }
    return BUF_SIZE_PSK;
}

int HdcSSLBase::DoSSLWrite(const int bufLen, uint8_t *bufPtr)
{
    // ex SSL_write(bufPtr, bufLen): OpenHiTLS reports the consumed application
    // length; the memory UIO cannot block, so a single call covers the buffer
    uint32_t writeLen = 0;
    int retSSL = HITLS_Write(ctx_, bufPtr, static_cast<uint32_t>(bufLen), &writeLen);
    if (retSSL != 0) {
        WRITE_LOG(LOG_WARN, "SSL write error, ret:%d", retSSL);
        if (retSSL == HITLS_WANT_READ || retSSL == HITLS_WANT_WRITE) {
            return ERR_DECRYPT_WANT_READ;
        }
        return ERR_GENERIC;
    }
    return static_cast<int>(writeLen);
}

int HdcSSLBase::Encrypt(const int bufLen, uint8_t *bufPtr)
{
    int retSSL = DoSSLWrite(bufLen, bufPtr);
    if (retSSL < 0) {
        return retSSL;
    }
    int sslBufLen = GetSSLBufLen(bufLen); // ciphertext upper bound (ex GetOutPending)
    int retBIO = DoBIORead(bufPtr, sslBufLen);
    return retBIO;
}

int HdcSSLBase::DoSSLRead(const int bufLen, int &index, uint8_t *bufPtr)
{
    uint32_t readLen = 0;
    int retSSL = HITLS_Read(ctx_, bufPtr + index,
        static_cast<uint32_t>(std::min(static_cast<int>(BUF_SIZE_DEFAULT16), bufLen - index)), &readLen);
    if (retSSL != 0) {
        if (retSSL == HITLS_WANT_READ) {  // ex SSL_ERROR_WANT_READ
            DEBUG_LOG("SSL_ERROR_WANT_READ, availTailIndex: %d", index);
            if (index > static_cast<int>(BUF_SIZE_DEFAULT16)) {
                return RET_SUCCESS;
            }
            return ERR_DECRYPT_WANT_READ;
        }
        WRITE_LOG(LOG_FATAL, "nSSLRead is failed errno: %d", retSSL);
        return ERR_GENERIC;
    }
    if (readLen == 0) {
        return ERR_DECRYPT_WANT_READ;
    }
    index += static_cast<int>(readLen);
    bool pending = false;
    if (HITLS_ReadHasPending(ctx_, &pending) != 0) {
        return ERR_GENERIC;
    }
    return pending ? 1 : 0; // >0 keeps the Decrypt loop running (ex GetInPending)
}

int HdcSSLBase::DoBIOWrite(uint8_t *bufPtr, const int nread) const
{
    // ex BIO_write(inBIO, ...): push peer ciphertext into the read-path UIO
    uint32_t written = 0;
    if (BSL_UIO_Write(inUio_, bufPtr, static_cast<uint32_t>(nread), &written) != 0) {
        return -1;
    }
    return static_cast<int>(written);
}

int HdcSSLBase::DoBIORead(uint8_t *bufPtr, const int bufLen) const
{
    // ex BIO_read(outBIO, ...): drain session records produced by the TLS stack
    uint32_t readLen = 0;
    if (BSL_UIO_Read(outUio_, bufPtr, static_cast<uint32_t>(bufLen), &readLen) != 0) {
        return -1;
    }
    return static_cast<int>(readLen);
}


bool HdcSSLBase::IsHandshakeFinish() const
{
    uint8_t done = 0;
    if (HITLS_IsHandShakeDone(const_cast<HITLS_Ctx *>(ctx_), &done) != 0) {
        return false;
    }
    return done != 0;
}

int HdcSSLBase::DoHandshake()
{
    if (isInited == false) {
        WRITE_LOG(LOG_FATAL, "ssl is not inited");
        return ERR_GENERIC;
    }
    // server drives HITLS_Accept, client drives HITLS_Connect
    int ret = isClient_ ? HITLS_Connect(ctx_) : HITLS_Accept(ctx_);
    // hitls.h contract: RECV_BUF_EMPTY (read buffer empty, awaiting peer
    // flight) / IO_BUSY (write busy, resend next round) are non-fatal
    // "handshake may continue" returns — mapped to the existing
    // WANT_READ/WRITE semantics so WANT_* callers keep their behavior.
    if (ret == HITLS_REC_NORMAL_RECV_BUF_EMPTY) {
        ret = HITLS_WANT_READ;
    } else if (ret == HITLS_REC_NORMAL_IO_BUSY) {
        ret = HITLS_WANT_WRITE;
    }
    if (ret < 0 || (ret != HITLS_SUCCESS && ret != HITLS_WANT_ACCEPT && ret != HITLS_WANT_CONNECT &&
        ret != HITLS_WANT_READ && ret != HITLS_WANT_WRITE)) {
        WRITE_LOG(LOG_DEBUG, "SSL handshake error ret is %d ", ret);
    }
    return ret;
}

// use with BIO_read and SSL_write
int HdcSSLBase::GetOutPending() const
{
    // the memory UIO has no cheap pending query; callers pass the buffer cap
    // (GetSSLBufLen) as the drain bound, so report that bound
    return GetSSLBufLen(BUF_SIZE_DEFAULT16);
}

// use with BIO_write and SSL_read
int HdcSSLBase::GetInPending() const
{
    bool pending = false;
    if (HITLS_ReadHasPending(const_cast<HITLS_Ctx *>(ctx_), &pending) != 0) {
        return 0;
    }
    return pending ? 1 : 0;
}

void HdcSSLBase::ShowSSLInfo()
{
    uint16_t version = 0;
    HITLS_GetNegotiatedVersion(ctx_, &version);
    WRITE_LOG(LOG_INFO, "SSL handshake status is %d, version is 0x%04X, cipher is %s",
        IsHandshakeFinish(), version, cipher.c_str());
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
    int retBio = DoBIOWrite(bufPtr + index, nread); // write to "in"
    if (retBio != nread) {
        WRITE_LOG(LOG_WARN, "BIO write failed, ret is %d", retBio);
        return ERR_GENERIC;
    }
    while (true) {
        int result = DoSSLRead(bufLen, index, bufPtr); // read from ssl, output to bufPtr
        if (result < 0) {
            return result;
        }
        if (result == 0) {
            break; // no pending app data: everything drained (ex left == 0)
        }
    }
    return RET_SUCCESS;
}

int HdcSSLBase::PerformHandshake(vector<uint8_t> &outBuf)
{
    if (IsHandshakeFinish()) {
        return RET_SSL_HANDSHAKE_FINISHED;
    }
    int ret = DoHandshake();
    if (!IsHandshakeFinish() && ret != 0 && ret != HITLS_WANT_ACCEPT && ret != HITLS_WANT_CONNECT &&
        ret != HITLS_WANT_READ && ret != HITLS_WANT_WRITE) {
        WRITE_LOG(LOG_WARN, "SSL PerformHandshake failed, ret = %d", ret);
        return ERR_GENERIC;
    }
    // drain the handshake records (ciphertext the stack produced for the peer)
    uint8_t chunk[BUF_SIZE_DEFAULT16];
    uint32_t readLen = 0;
    while (BSL_UIO_Read(outUio_, chunk, sizeof(chunk), &readLen) == 0 && readLen > 0) {
        outBuf.insert(outBuf.end(), chunk, chunk + readLen);
        if (outBuf.size() > static_cast<size_t>(MAX_SSL_BUFFER_SIZE)) {
            WRITE_LOG(LOG_WARN, "SSL buffer too large: %zu", outBuf.size());
            return ERR_GENERIC;
        }
    }
    if (outBuf.empty()) {
        WRITE_LOG(LOG_WARN, "SSL PerformHandshake produced no records");
        return ERR_GENERIC;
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
