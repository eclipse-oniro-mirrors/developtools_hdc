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
#include <mbedtls/ssl.h>
// Compile-time check: the TLS1.3 PSK server requires MBEDTLS_SSL_SRV_C, which
// the mbedtls component only compiles when its product switch
// mbedtls_enable_ssl_srv=true. Cross-component gni import is not allowed, so
// instead of reading that build argument here, this header checks the macro the
// mbedtls component defines in its public_configs (third_party/mbedtls/
// BUILD.gn, lightweight system branch). Applies only when
// HDC_SUPPORT_ENCRYPT_TCP is enabled (common.h includes this header under that
// macro), that is exactly when the server side is required.
#if !defined(MBEDTLS_SSL_SRV_BUILT)
#error "hdcd_lite HDC_SUPPORT_ENCRYPT_TCP requires mbedtls_enable_ssl_srv=true"
#endif
namespace Hdc {
// In-memory BIO replacement for the OpenSSL memory BIO pair (mbedtls has no BIO
// abstraction): network payloads enter inBio (ex BIO_write/SSL_read), handshake
// and ciphertext records leave through outBio (ex SSL_write/BIO_read).
class HdcMemBio {
public:
    HdcMemBio() = default;
    HdcMemBio(const HdcMemBio &) = delete;
    HdcMemBio &operator=(const HdcMemBio &) = delete;
    ~HdcMemBio() = default;
    // ex BIO_write: appends to the buffer, returns length written or -1
    int Write(const unsigned char *buf, int len)
    {
        try {
            buffer_.insert(buffer_.end(), buf, buf + len);
            return len;
        } catch (const std::bad_alloc &) {
            return -1;
        }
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
    bool isDaemon = false;
    bool isInited = false;
    // mbedtls bio callbacks: p_bio is this, routed to outBio/inBio members
    static int BioSendCb(void *ctx, const unsigned char *buf, size_t len);
    static int BioRecvCb(void *ctx, unsigned char *buf, size_t len);

protected:
    virtual bool SetPsk() = 0;          // ex SetPskCallback: register the TLS1.3 PSK
    virtual int SetSSLEndpoint() = 0;   // ex SetSSLMethod/SetSSLState: IS_SERVER or IS_CLIENT
    unsigned char preSharedKey[BUF_SIZE_PSK]; // pre-shared key for TLS 1.3, TLS_AES_128_GCM_SHA256(password)
    string cipher;
    mbedtls_ssl_config sslConf = {};  // ex SSL_CTX
    mbedtls_ssl_context ssl = {};    // ex SSL
    int ciphersuites[2] = { 0, 0 };  // conf_ciphersuites keeps the pointer, must outlive sslConf
    // mutable: the (const) BIO accessors mutate the buffers, as the old BIO* members did
    // ex inBIO: SSL decrypt: BIO_write from buffer to "in" , then SSL read from "in" to another buffer.
    mutable HdcMemBio inBio;
    // ex outBIO: SSL encrypt: SSL_write form buffer, then BIO_read from "out" to another buffer.
    mutable HdcMemBio outBio;
};
} // namespace Hdc
#endif // HDC_SSL_H
