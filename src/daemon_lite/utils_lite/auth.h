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
#ifndef HDC_AUTH_H
#define HDC_AUTH_H
#include "common.h"

// daemon_lite(crypto): OpenSSL -> mbedTLS -> OpenHiTLS -> dual backend. This
// header is the backend-neutral facade: HdcPkeyCtx aliases the real pkey type
// of the selected backend (headers come from the common.h include block).
// Backend bodies live in auth_openhitls.cpp / auth_mbedtls.cpp; the shared
// allowlist plumbing lives in auth.cpp. The HDC_HOST branches (keygen/sign/
// PEM-write host flows) stay removed — L2 src/common/auth.cpp owns them.
// History: MBEDTLS_MIGRATION.md (round 2), OPENHITLS_MIGRATION.md (round 3).
namespace HdcAuth {
const uint8_t RSA_TOKEN_SIZE = 20;  // SHA_DIGEST_LENGTH

// legacy hdckey.pub allowlist entry: backend-neutral binary layout, must stay
// compatible with the OpenSSL-era wire format (ex BN_ULONG = unsigned long on
// LP64)
constexpr uint32_t RSANUMBYTES = 512;  // 4096 bit key length
constexpr uint32_t RSANUMWORDS = (RSANUMBYTES / sizeof(uint32_t));
struct RSAPublicKey {
    int wordModulusSize;            // Length of n[] in number of uint32_t */
    uint32_t rsaN0inv;              // -1 / n[0] mod 2^32
    uint32_t modulus[RSANUMWORDS];  // modulus as little endian array
    uint32_t rr[RSANUMWORDS];       // R^2 as little endian array
    unsigned long exponent;         // 3 or 65537
};

// legacy allowlist entries are fixed 2048-bit; both backends pin the modulus
// size to this value in the v1.5 verify path
constexpr int LEGACY_PUBKEY_MODULUS_SIZE = 256;

// in daemon out=RSAPublicKey*
bool KeylistIncrement(list<void *> *listKey, uint8_t &authKeyIndex, void **out);
void FreeKey(bool publicOrPrivate, list<void *> *listKey);

// shared default-entropy DRBG wrapper — formerly OpenSSL RAND_priv_bytes,
// mbedtls CTR-DRBG, now the OpenHiTLS default-provider DRBG (one per backend,
// both mutex-serialized because the random callbacks are not thread-safe)
bool SecureRandom(unsigned char *out, size_t len);
#if defined(HDC_SUPPORT_MBEDTLS)
// mbedtls f_rng plumbing for the TLS layer (auth_mbedtls.cpp only); mbedtls
// types stay out of the header via void* and the standard callback signature
void *GetCtrDrbg();
int RandomCb(void *ctx, unsigned char *out, size_t len);
#endif

// ---- pkey facade: HdcPkeyCtx aliases the backend pkey type ----
#if defined(HDC_SUPPORT_OPENHITLS)
using HdcPkeyCtx = CRYPT_EAL_PkeyCtx;
#elif defined(HDC_SUPPORT_MBEDTLS)
using HdcPkeyCtx = mbedtls_pk_context;
#endif

// create an empty RSA pkey context (fill via ParsePemRsaPubkey or
// RSAPublicKey2RSA); free with PkeyFreeCtx (null-safe)
HdcPkeyCtx *PkeyNewRsaCtx();
void PkeyFreeCtx(HdcPkeyCtx *pubkey);

// RSA modulus length in bytes (ex RSA_size / EVP_PKEY_size)
uint32_t RsaGetKeyLen(HdcPkeyCtx *pubkey);

// Parse a host-side PEM SubjectPublicKeyInfo ("-----BEGIN PUBLIC KEY-----")
// into an RSA public-key context. Caller creates the ctx via PkeyNewRsaCtx.
bool ParsePemRsaPubkey(const string &pem, HdcPkeyCtx *pubkey);

// legacy allowlist RSAPublicKey struct -> fresh RSA pkey ctx (ex RSA_new +
// RSA_set0_key(BN_bin2bn(modulus), BN_new(), BN_new()), public part only);
// caller frees via PkeyFreeCtx
bool RSAPublicKey2RSA(const uint8_t *keyBuf, HdcPkeyCtx **outCtx);

// RSASSA-PSS / SHA-512 verify over an already-computed digest, any salt length
// accepted (ex EVP_PKEY_verify + PSS padding + RSA_PSS_SALTLEN_AUTO; the host
// signs with RSA_PSS_SALTLEN_DIGEST, src/common/auth.cpp). RSA_3072_SHA512
// negotiated-auth main path.
bool RsaVerifyPssSha512(HdcPkeyCtx *pubkey, const uint8_t *digest, uint32_t digestLen,
    const uint8_t *sig, uint32_t sigLen, const string &sessionIdMaskStr);

// legacy RSA_ENCRYPT path (verifyType != 3072, old hosts only; ex
// RSA_public_decrypt(PKCS1) + plaintext compare): verify the v1.5 block over
// the raw token. NO_PADDING semantics.
bool RsaVerifyNoPadLegacy(HdcPkeyCtx *pubkey, const uint8_t *token, size_t tokenLen,
    const uint8_t *sig, uint32_t sigLen, const string &sessionIdMaskStr);

// one-shot digests (ex SHA256()/SHA512()); *outLen receives the digest size
bool CalcSha256(const uint8_t *in, size_t inLen, uint8_t *out, uint32_t *outLen);
bool CalcSha512(const uint8_t *in, size_t inLen, uint8_t *out, uint32_t *outLen);

// OAEP+SHA-1 (the OpenSSL RSA_public_encrypt default) encrypt of the PSK,
// Base64-encoded; returns the encoded length or -1
int RsaPubkeyEncryptPsk(const unsigned char *in, int inLen, unsigned char *out, int outBufSize,
    const string &pubkey);

// daemon: legacy allowlist v1.5 verify over hdckey.pub entries (ex
// RSA_verify(NID_sha256, token, 20, ...))
bool AuthVerify(uint8_t *token, uint8_t *sig, int siglen);
} // namespace HdcAuth
#endif // HDC_AUTH_H
