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
#ifndef HDC_SSL_H
#define HDC_SSL_H
#include "common.h"
#include "hitls_error.h"
// Compile-time check: the TLS1.3-PSK session requires the TLS1.3 protocol in the
// OpenHiTLS build (the small unified build defines it in the openhitls BUILD.gn
// public defines). Cross-component gni import is not allowed, so instead of
// reading that build argument here, this header checks the macro. Applies only
// when HDC_SUPPORT_ENCRYPT_TCP is enabled (common.h includes this header under
// that macro), that is exactly when the server side is required.
#if !defined(HITLS_TLS_PROTO_TLS13)
#error "hdcd_lite HDC_SUPPORT_ENCRYPT_TCP requires the OpenHiTLS TLS1.3 feature"
#endif

namespace Hdc {
// endpoint markers for SetSSLEndpoint() (ex MBEDTLS_SSL_IS_SERVER/IS_CLIENT)
constexpr int SSL_ENDPOINT_SERVER = 0;
constexpr int SSL_ENDPOINT_CLIENT = 1;

// In-memory IO for the TLS session (ex the OpenSSL memory BIO pair / mbedtls
// HdcMemBio callback pair): OpenHiTLS drives two memory UIOs — ciphertext from
// the peer is pushed into inUio_ (ex BIO_write(inBIO)), records produced by the
// session are drained from outUio_ (ex BIO_read(outBIO)).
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
    // product code must use GenPsk/SetPsk — InputPsk installs a caller-provided key.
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
    // InitSSL 的两段拆分：TLS1.3 配置工厂（certMgr/cipher/PSK 回调注册）与
    // 失败路径的半建资源回收
    bool SetupTLS13Config();
    void ReleaseInitResources();
    bool isDaemon = false;
    bool isInited = false;
    bool isClient_ = false;
protected:
    // PSK server callback (ex SSL_CTX_set_psk_server_callback): identity match ->
    // copy the session pre-shared key; the instance rides on HITLS_SetUserData
    static uint32_t PskServerCb(HITLS_Ctx *ctx, const uint8_t *identity, uint8_t *psk,
        uint32_t maxPskLen);
    static uint32_t PskClientCb(HITLS_Ctx *ctx, const uint8_t *hint, uint8_t *identity,
        uint32_t maxIdentityLen, uint8_t *psk, uint32_t maxPskLen);
    virtual bool SetPsk() = 0;          // ex SetPskCallback: register the TLS1.3 PSK
    virtual int SetSSLEndpoint() = 0;   // ex SetSSLMethod/SetSSLState: SERVER or CLIENT
    unsigned char preSharedKey[BUF_SIZE_PSK]; // pre-shared key for TLS 1.3, TLS_AES_128_GCM_SHA256(password)
    string cipher;
    HITLS_Config *config_ = nullptr;  // ex SSL_CTX (freed right after HITLS_New deep-copies it)
    HITLS_Ctx *ctx_ = nullptr;        // ex SSL
    // ex inBIO/outBIO: peer ciphertext is pushed into inUio_ (ex BIO_write(inBIO)),
    // session records are drained from outUio_ (ex BIO_read(outBIO))
    BSL_UIO *inUio_ = nullptr;
    BSL_UIO *outUio_ = nullptr;
};
} // namespace Hdc
#endif // HDC_SSL_H
