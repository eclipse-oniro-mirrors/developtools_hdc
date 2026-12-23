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
// daemon_lite(crypto): mbedTLS backend for the auth.h facade. Bodies recovered
// from the round-2 migration (OpenSSL -> mbedTLS, MBEDTLS_MIGRATION.md, then
// loopback-verified) and adapted to the facade. Known pitfalls from that round,
// do not regress: pk_parse_public_key needs the terminating NUL inside keylen
// (+1), the legacy DigestInfo verify must start childRet at -1 (0-init accepted
// length-mismatched signatures — auth bypass, fixed in the openhitls twin), and
// the RNG paths share one mutex (mbedtls random callbacks are not thread-safe).
#include "auth.h"
#include <mbedtls/base64.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/md.h>
#include <mbedtls/rsa.h>

using namespace Hdc;

namespace HdcAuth {
// ---------------- shared crypto RNG (ex OpenSSL RAND_priv_bytes) ----------------
// mbedtls has no global RNG; one lazily seeded CTR-DRBG is shared by the TLS
// layer (ssl conf f_rng) and RSA padding. Serialized by mutex: mbedtls_*
// random callbacks on the same context are not thread-safe, while the OpenSSL
// RAND_* APIs were.
static mbedtls_ctr_drbg_context g_ctrDrbg;
static mbedtls_entropy_context g_entropy;
static std::mutex g_rngMutex;
static bool g_rngReady = false;

// returns the seeded CTR-DRBG (as void*, mbedtls types stay out of auth.h),
// nullptr when the entropy source failed
void *GetCtrDrbg()
{
    std::lock_guard<std::mutex> lock(g_rngMutex);
    if (!g_rngReady) {
        mbedtls_ctr_drbg_init(&g_ctrDrbg);
        mbedtls_entropy_init(&g_entropy);
        if (mbedtls_ctr_drbg_seed(&g_ctrDrbg, mbedtls_entropy_func, &g_entropy, nullptr, 0) == 0) {
            g_rngReady = true;
        } else {
            mbedtls_ctr_drbg_free(&g_ctrDrbg);
            mbedtls_entropy_free(&g_entropy);
        }
    }
    return g_rngReady ? &g_ctrDrbg : nullptr;
}

// mbedtls_f_rng_t compatible callback (f_rng / p_rng pair)
int RandomCb(void *ctx, unsigned char *out, size_t len)
{
    std::lock_guard<std::mutex> lock(g_rngMutex);
    return mbedtls_ctr_drbg_random(ctx, out, len);
}

// ex RAND_priv_bytes(buf, len)
bool SecureRandom(unsigned char *out, size_t len)
{
    return RandomCb(GetCtrDrbg(), out, len) == 0;
}

// ---------------- pkey facade ----------------

HdcPkeyCtx *PkeyNewRsaCtx()
{
    auto *key = new (std::nothrow) mbedtls_pk_context;
    if (key == nullptr) {
        return nullptr;
    }
    mbedtls_pk_init(key);
    return key;
}

void PkeyFreeCtx(HdcPkeyCtx *pubkey)
{
    if (pubkey != nullptr) {
        mbedtls_pk_free(pubkey);
        delete pubkey;
    }
}

uint32_t RsaGetKeyLen(HdcPkeyCtx *pubkey)
{
    return static_cast<uint32_t>(mbedtls_pk_get_len(pubkey));
}

bool CalcSha256(const uint8_t *in, size_t inLen, uint8_t *out, uint32_t *outLen)
{
    if (mbedtls_sha256(in, inLen, out, 0) != 0) {  // 0: SHA-256, not SHA-224
        return false;
    }
    *outLen = SHA256_DIGEST_LENGTH;
    return true;
}

bool CalcSha512(const uint8_t *in, size_t inLen, uint8_t *out, uint32_t *outLen)
{
    if (mbedtls_sha512(in, inLen, out, 0) != 0) {  // 0: SHA-512, not SHA-384
        return false;
    }
    *outLen = SHA512_DIGEST_LENGTH;
    return true;
}

// SHA-256 DigestInfo DER header with a 20-byte (0x14) OCTET STRING, the exact
// wire format legacy hosts produced via OpenSSL RSA_sign(NID_sha256, token, 20).
// mbedtls rejects hashlen != md digest size, so the DigestInfo is built here and
// verified as raw data (MBEDTLS_MD_NONE).
static const uint8_t SHA256_DIGESTINFO_PREFIX[] = {
    0x30, 0x25, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
    0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x14
};

bool RSAPublicKey2RSA(const uint8_t *keyBuf, HdcPkeyCtx **outCtx)
{
    const int pubKeyModulusSize = LEGACY_PUBKEY_MODULUS_SIZE;
    const int pubKeyModulusSizeWords = pubKeyModulusSize / 4;

    const RSAPublicKey *keyStruct = reinterpret_cast<const RSAPublicKey *>(keyBuf);
    auto *key = new (std::nothrow) mbedtls_pk_context;
    if (key == nullptr) {
        *outCtx = nullptr;
        return false;
    }
    bool ret = false;
    uint8_t modulusBuffer[pubKeyModulusSize];
    mbedtls_mpi N;
    mbedtls_mpi E;
    mbedtls_mpi_init(&N);
    mbedtls_mpi_init(&E);
    mbedtls_pk_init(key);
    do {
        if (keyStruct->wordModulusSize != pubKeyModulusSizeWords) {
            break;
        }
        if (memcpy_s(modulusBuffer, sizeof(modulusBuffer), keyStruct->modulus, sizeof(modulusBuffer)) != EOK) {
            break;
        }
        Base::ReverseBytes(modulusBuffer, sizeof(modulusBuffer));

        if (mbedtls_pk_setup(key, mbedtls_pk_info_from_type(MBEDTLS_PK_RSA)) != 0) {
            break;
        }
        // ex RSA_new + RSA_set0_key(BN_bin2bn(modulus), BN_new(), BN_new()):
        // public part only (N, E), no private components
        if (mbedtls_mpi_read_binary(&N, modulusBuffer, sizeof(modulusBuffer)) != 0 ||
            mbedtls_mpi_lset(&E, static_cast<long>(keyStruct->exponent)) != 0) {
            break;
        }
        mbedtls_rsa_context *rsa = mbedtls_pk_rsa(*key);
        if (mbedtls_rsa_import(rsa, &N, nullptr, nullptr, nullptr, &E) != 0 ||
            mbedtls_rsa_check_pubkey(rsa) != 0) {
            break;
        }
        ret = true;
    } while (0);

    mbedtls_mpi_free(&N);
    mbedtls_mpi_free(&E);
    if (!ret) {
        mbedtls_pk_free(key);
        delete key;
        key = nullptr;
    }
    *outCtx = key;
    return ret;
}

bool AuthVerify(uint8_t *token, uint8_t *sig, int siglen)
{
    list<void *> listPublicKey;
    uint8_t authKeyIndex = 0;
    void *ptr = nullptr;
    int ret = 0;
    // mbedtls v1.5 verify: 0 = success. Start from "not verified": with 0 here a
    // signature whose length never matches the RSA modulus skipped the verify
    // call and was accepted as verified (auth bypass, same fix as the openhitls
    // twin).
    int childRet = -1;
    while (KeylistIncrement(&listPublicKey, authKeyIndex, &ptr)) {
        HdcPkeyCtx *key = nullptr;
        if (!RSAPublicKey2RSA((const uint8_t *)ptr, &key)) {
            break;
        }
        // ex RSA_verify(NID_sha256, token, RSA_TOKEN_SIZE, sig, siglen, rsa):
        // PKCS#1 v1.5 verify of DigestInfo(SHA-256) || token(20 bytes), the
        // exact bytes the legacy host signed via OpenSSL RSA_sign(NID_sha256).
        if (siglen == LEGACY_PUBKEY_MODULUS_SIZE &&
            siglen == static_cast<int>(mbedtls_pk_get_len(key))) {
            uint8_t digestInfo[sizeof(SHA256_DIGESTINFO_PREFIX) + RSA_TOKEN_SIZE];
            if (memcpy_s(digestInfo, sizeof(digestInfo), SHA256_DIGESTINFO_PREFIX,
                sizeof(SHA256_DIGESTINFO_PREFIX)) == EOK &&
                memcpy_s(digestInfo + sizeof(SHA256_DIGESTINFO_PREFIX), RSA_TOKEN_SIZE, token,
                RSA_TOKEN_SIZE) == EOK) {
                childRet = mbedtls_rsa_rsassa_pkcs1_v15_verify(mbedtls_pk_rsa(*key), MBEDTLS_MD_NONE,
                    sizeof(SHA256_DIGESTINFO_PREFIX) + RSA_TOKEN_SIZE, digestInfo,
                    reinterpret_cast<const unsigned char *>(sig));
            }
        }
        PkeyFreeCtx(key);
        if (childRet == 0) {
            ret = 1;
            break;
        }
    }
    FreeKey(true, &listPublicKey);
    return ret;
}

// --------------------------------------daemon code------------------------------------------
bool ParsePemRsaPubkey(const string &pem, HdcPkeyCtx *pubkey)
{
    if (pubkey == nullptr) {
        return false;
    }
    // ex BIO_new(BIO_s_mem)+BIO_write+PEM_read_bio_RSA_PUBKEY: parse the PEM
    // public key directly from the memory buffer; mbedtls requires the
    // terminating NUL inside the length (+1) or pkparse rejects the buffer
    if (mbedtls_pk_parse_public_key(pubkey, reinterpret_cast<const unsigned char *>(pem.c_str()),
        pem.length() + 1) != 0) {
        WRITE_LOG(LOG_DEBUG, "ParsePemRsaPubkey: parse failed");
        return false;
    }
    return true;
}

int RsaPubkeyEncryptPsk(const unsigned char *in, int inLen, unsigned char *out, int outBufSize, const string &pubkey)
{
    if (in == nullptr || out == nullptr) {
        WRITE_LOG(LOG_FATAL, "RsaPubkeyEncryptPsk IO buf is alloc failed");
        return -1;
    }
    int outLen = -1;
    HdcPkeyCtx *key = PkeyNewRsaCtx();
    do {
        if (key == nullptr) {
            WRITE_LOG(LOG_FATAL, "RsaPubkeyEncryptPsk new ctx failed");
            break;
        }
        if (!ParsePemRsaPubkey(pubkey, key)) {
            WRITE_LOG(LOG_FATAL, "RsaPubkeyEncryptPsk parse pubkey failed");
            break;
        }
        mbedtls_rsa_context *rsa = mbedtls_pk_rsa(*key);
        // ex RSA_public_encrypt(RSA_PKCS1_OAEP_PADDING): OAEP+SHA-1, the OpenSSL default
        if (mbedtls_rsa_set_padding(rsa, MBEDTLS_RSA_PKCS_V21, MBEDTLS_MD_SHA1) != 0) {
            WRITE_LOG(LOG_FATAL, "RsaPubkeyEncryptPsk set padding failed");
            break;
        }
        unsigned char encryptedBuf[BUF_SIZE_DEFAULT2] = { 0 };
        if (mbedtls_rsa_rsaes_oaep_encrypt(rsa, RandomCb, GetCtrDrbg(), nullptr, 0,
            static_cast<size_t>(inLen), in, encryptedBuf) != 0) {
            WRITE_LOG(LOG_FATAL, "encrypt PreShared Key failed");
            break;
        }
        int encryptedBufSize = static_cast<int>(mbedtls_rsa_get_len(rsa));
        if (outBufSize < ((encryptedBufSize + 2) / 3 * 4)) {  // (x+2)/3*4 base64 encode size
            WRITE_LOG(LOG_FATAL, "encrypt PreShared Key failed, encryptedBufSize: %d", encryptedBufSize);
            break;
        }
        // ex EVP_EncodeBlock
        size_t encodeLen = 0;
        if (mbedtls_base64_encode(out, static_cast<size_t>(outBufSize), &encodeLen,
            encryptedBuf, static_cast<size_t>(encryptedBufSize)) != 0) {
            WRITE_LOG(LOG_FATAL, "base64 encode PreShared Key failed");
            break;
        }
        outLen = static_cast<int>(encodeLen);
    } while (0);

    PkeyFreeCtx(key);
    return outLen;
}

bool RsaVerifyPssSha512(HdcPkeyCtx *pubkey, const uint8_t *digest, uint32_t digestLen,
    const uint8_t *sig, uint32_t sigLen, const string &sessionIdMaskStr)
{
    // RSASSA-PSS / SHA-512 verify, any salt length accepted (ex
    // RSA_PSS_SALTLEN_AUTO): one pk_verify_ext call covers padding+salt+md,
    // digest passed as-is (the caller hashed the token already)
    mbedtls_pk_rsassa_pss_options pssOptions;
    pssOptions.mgf1_hash_id = MBEDTLS_MD_SHA512;
    pssOptions.expected_salt_len = MBEDTLS_RSA_SALT_LEN_ANY;
    if (mbedtls_pk_verify_ext(MBEDTLS_PK_RSASSA_PSS, &pssOptions, pubkey, MBEDTLS_MD_SHA512,
        digest, static_cast<size_t>(digestLen), sig, static_cast<size_t>(sigLen)) != 0) {
        WRITE_LOG(LOG_FATAL, "verify failed for session %s", sessionIdMaskStr.c_str());
        return false;
    }
    return true;
}

bool RsaVerifyNoPadLegacy(HdcPkeyCtx *pubkey, const uint8_t *token, size_t tokenLen,
    const uint8_t *sig, uint32_t sigLen, const string &sessionIdMaskStr)
{
    // legacy RSA_ENCRYPT path: ex RSA_public_decrypt(PKCS1) + compare — the
    // client "signs" the raw token with RSA_private_encrypt(PKCS1), equivalent
    // to a RSASSA-PKCS1-v1.5 signature over raw data (MBEDTLS_MD_NONE);
    // verifying against the token replaces recover+compare.
    mbedtls_rsa_context *rsa = mbedtls_pk_rsa(*pubkey);
    if (mbedtls_rsa_rsassa_pkcs1_v15_verify(rsa, MBEDTLS_MD_NONE, tokenLen, token, sig) != 0) {
        WRITE_LOG(LOG_FATAL, "decrypt failed for session %s", sessionIdMaskStr.c_str());
        return false;
    }
    return true;
}
} // namespace HdcAuth
