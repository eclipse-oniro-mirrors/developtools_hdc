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
#ifndef HDC_SSL_H
#define HDC_SSL_H
#include "common.h"

// daemon_lite(crypto) dual backend: the TLS session layer compiles against
// exactly one backend, selected by the HDC_SUPPORT_OPENHITLS /
// HDC_SUPPORT_MBEDTLS pair (arbitrated in common.h). The class interface below
// is backend-neutral apart from the guarded member block; the method bodies
// live in hdc_ssl_openhitls.cpp / hdc_ssl_mbedtls.cpp. Both backends pin the
// session to TLS1.3-PSK + TLS_AES_128_GCM_SHA256 over a memory BIO/UIO pair.
#if defined(HDC_SUPPORT_OPENHITLS)
#include "hitls_error.h"
// session + config APIs (HITLS_New/Write/Read/..., suite enums, version
// query): nothing else pulls hitls.h in transitively, it must be explicit
#include "hitls.h"
// PSK callback registration (HITLS_CFG_SetPsk{Server,Client}Callback)
#include "hitls_psk.h"
// Compile-time check: the TLS1.3-PSK session requires the TLS1.3 protocol in the
// OpenHiTLS build (the small unified build defines it in the openhitls BUILD.gn
// public defines). Cross-component gni import is not allowed, so instead of
// reading that build argument here, this header checks the macro.
#if !defined(HITLS_TLS_PROTO_TLS13)
#error "hdcd_lite HDC_SUPPORT_ENCRYPT_TCP requires the OpenHiTLS TLS1.3 feature"
#endif
#elif defined(HDC_SUPPORT_MBEDTLS)
#include <mbedtls/ssl.h>
// The mbedtls component exports this marker in its lite public_configs when it
// is built with mbedtls_enable_ssl_srv=true. That injection (MBEDTLS_SSL_SRV_C
// + MBEDTLS_KEY_EXCHANGE_PSK_ENABLED) is propagated to consumers as well —
// mbedtls_ssl_config fields are gated on those macros, so a consumer compiled
// without them has a different struct layout than the library and conf_psk
// writes out of bounds. No marker therefore means no server code in the
// library and every handshake would fail; fail the build instead.
#if !defined(MBEDTLS_SSL_SRV_BUILT)
#error "hdcd_lite HDC_SUPPORT_ENCRYPT_TCP requires mbedtls_enable_ssl_srv=true"
#endif
#endif

namespace Hdc {
// endpoint markers (ex MBEDTLS_SSL_IS_SERVER/IS_CLIENT). The endpoint role is
// carried by the isDaemon member (SetSSLInfo derives it from the session), so
// unlike the OpenSSL era no per-endpoint method/state hook is needed.
constexpr int SSL_ENDPOINT_SERVER = 0;
constexpr int SSL_ENDPOINT_CLIENT = 1;

#if defined(HDC_SUPPORT_MBEDTLS)
// mbedtls has no BIO abstraction: the OpenSSL memory BIO pair (ex HdcMemBio in
// the round-2 migration) is a ring buffer pair behind the ssl_set_bio
// send/recv callbacks.
class HdcMemBio {
public:
    HdcMemBio() = default;
    HdcMemBio(const HdcMemBio &) = delete;
    HdcMemBio &operator=(const HdcMemBio &) = delete;
    ~HdcMemBio() = default;
    // ex BIO_write: appends to the buffer, returns length written or -1
    // (-fno-exceptions build: an insert failure aborts, no try/catch here)
    int Write(const unsigned char *buf, int len)
    {
        buffer_.insert(buffer_.end(), buf, buf + len);
        return len;
    }
    // ex BIO_read: consumes from the buffer, 0 when empty
    int Read(unsigned char *buf, int len)
    {
        size_t avail = buffer_.size() - pos_;
        size_t n = std::min(static_cast<size_t>(len), avail);
        if (n > 0 && memcpy_s(buf, len, buffer_.data() + pos_, n) != EOK) {
            return -1;
        }
        pos_ += n;
        if (pos_ == buffer_.size()) {
            buffer_.clear();
            pos_ = 0;
        }
        return static_cast<int>(n);
    }
    // ex BIO_pending
    size_t Pending() const
    {
        return buffer_.size() - pos_;
    }
    // ex BIO_reset
    void Reset()
    {
        buffer_.clear();
        pos_ = 0;
    }
private:
    std::vector<unsigned char> buffer_;
    size_t pos_ = 0;
};
#endif

// In-memory IO for the TLS session: peer ciphertext is pushed into the read
// path (DoBIOWrite, ex BIO_write(inBIO)), session records produced by the
// stack are drained from the write path (DoBIORead, ex BIO_read(outBIO)).
class HdcSSLBase {
public:
    explicit HdcSSLBase(SSLInfoPtr hSSLInfo);
    HdcSSLBase(const HdcSSLBase&) = delete;
    virtual ~HdcSSLBase();
    int Encrypt(const int bufLen, uint8_t *bufPtr);
    int Decrypt(const int nread, const int bufLen, uint8_t *bufPtr, int &index);
    int InitSSL();
    uint32_t sessionId;
    int DoBIOWrite(uint8_t *bufPtr, const int nread) const;
    int DoBIORead(uint8_t *bufPtr, const int bufLen) const;
    bool IsHandshakeFinish() const;
    int DoHandshake();
    void ShowSSLInfo();
    int GetOutPending() const; // use with BIO_read and SSL_write
    int GetInPending() const; // use with BIO_write and SSL_read
    bool ClearPsk();
    bool GenPsk();
#ifdef HDC_UNIT_TEST
    // Test-support only (ssl_test installs a deterministic PSK on both endpoints):
    // product code must use GenPsk — InputPsk installs a caller-provided key.
    bool InputPsk(unsigned char *psk, int len);
#endif
    int GetPskEncrypt(unsigned char *bufPtr, const int bufLen, const string &pubkey);
    static void SetSSLInfo(SSLInfoPtr hSSLInfo, HSession hsession);
    int PerformHandshake(vector<uint8_t> &outBuf);
    bool SetHandshakeLabel(HSession hSession);
    inline static int GetSSLBufLen(const int bufLen)
    {
        return (bufLen + (((bufLen - 1) / BUF_SIZE_DEFAULT16) + 1) * BUF_SIZE_SSL_HEAD);
    }

private:
    static constexpr int MAX_SSL_BUFFER_SIZE = 16 * 1024 * 1024; // 16MB
    int DoSSLWrite(const int bufLen, uint8_t *bufPtr);
    int DoSSLRead(const int bufLen, int &index, uint8_t *bufPtr);
protected:
    bool isDaemon = false;                    // endpoint role: the daemon drives the server side
    bool isInited = false;
    bool isClient_ = false;
    unsigned char preSharedKey[BUF_SIZE_PSK]; // pre-shared key for TLS 1.3, TLS_AES_128_GCM_SHA256(password)
    string cipher;
#if defined(HDC_SUPPORT_OPENHITLS)
    // PSK callbacks (ex SSL_CTX_set_psk_server_callback): the openhitls impl
    // registers the role-matching one; the instance rides on HITLS_SetUserData
    static uint32_t PskServerCb(HITLS_Ctx *ctx, const uint8_t *identity, uint8_t *psk,
        uint32_t maxPskLen);
    static uint32_t PskClientCb(HITLS_Ctx *ctx, const uint8_t *hint, uint8_t *identity,
        uint32_t maxIdentityLen, uint8_t *psk, uint32_t maxPskLen);
    // InitSSL split in two: the TLS1.3 config factory (certMgr/cipher/PSK
    // callback registration) and failure-path cleanup of half-built resources
    bool SetupTLS13Config();
    void ReleaseInitResources();
    HITLS_Config *config_ = nullptr;  // ex SSL_CTX (freed right after HITLS_New deep-copies it)
    HITLS_Ctx *ctx_ = nullptr;        // ex SSL
    // peer ciphertext is pushed into inUio_ (ex BIO_write(inBIO)), session
    // records are drained from outUio_ (ex BIO_read(outBIO))
    BSL_UIO *inUio_ = nullptr;
    BSL_UIO *outUio_ = nullptr;
#elif defined(HDC_SUPPORT_MBEDTLS)
    // mbedtls set_bio callbacks: p_bio is this, routed to inBio/outBio members
    static int BioSendCb(void *ctx, const unsigned char *buf, size_t len);
    static int BioRecvCb(void *ctx, unsigned char *buf, size_t len);
    // InitSSL split in two (mirrors the openhitls side): the TLS1.3 config
    // population (endpoint/rng/cipher/PSK) and failure-path cleanup of
    // half-built resources
    bool SetupTLS13Config();
    void ReleaseInitResources();
    mbedtls_ssl_config sslConf = {};  // ex SSL_CTX (endpoint role via config_defaults)
    mbedtls_ssl_context ssl = {};     // ex SSL
    int ciphersuites[2] = { 0, 0 };   // conf_ciphersuites keeps the pointer, must outlive sslConf
    mutable HdcMemBio inBio;          // peer ciphertext in (ex inBIO)
    mutable HdcMemBio outBio;         // session records out (ex outBIO)
#endif
};
} // namespace Hdc
#endif // HDC_SSL_H
