/*
 * Copyright (C) 2021 Huawei Device Co., Ltd.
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
#include "auth.h"
// daemon_lite(mbedtls): OpenSSL fully replaced by third_party/mbedtls.
// HDC_HOST branches (GenerateKey/RsaSign/RsaEncrypt/PEM read-write host flows and
// their uv_os_* remnants) were removed: daemon_lite never defines HDC_HOST and the
// L2 src/common/auth.cpp keeps owning them, see MBEDTLS_MIGRATION.md.
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/md.h>
#include <mbedtls/pk.h>
#include <mbedtls/rsa.h>

using namespace Hdc;
#define BIGNUMTOBIT 32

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
    void *ctrDrbg = GetCtrDrbg();
    if (ctrDrbg == nullptr) {
        WRITE_LOG(LOG_FATAL, "SecureRandom: CTR-DRBG unavailable (entropy source failed)");
        return false;
    }
    return RandomCb(ctrDrbg, out, len) == 0;
}


const uint32_t RSANUMBYTES = 512;  // 4096 bit key length
const uint32_t RSANUMWORDS = (RSANUMBYTES / sizeof(uint32_t));
struct RSAPublicKey {
    int wordModulusSize;            // Length of n[] in number of uint32_t */
    uint32_t rsaN0inv;              // -1 / n[0] mod 2^32
    uint32_t modulus[RSANUMWORDS];  // modulus as little endian array
    uint32_t rr[RSANUMWORDS];       // R^2 as little endian array
    unsigned long exponent;         // 3 or 65537 (ex OpenSSL BN_ULONG, layout kept)
};

// SHA-256 DigestInfo DER header with a 20-byte (0x14) OCTET STRING, the exact
// wire format legacy hosts produced via OpenSSL RSA_sign(NID_sha256, token, 20).
// mbedtls rejects hashlen != md digest size, so the DigestInfo is built here and
// verified as raw data (MBEDTLS_MD_NONE).
static const uint8_t SHA256_DIGESTINFO_PREFIX[] = {
    0x30, 0x25, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
    0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x14
};

bool RSAPublicKey2RSA(const uint8_t *keyBuf, mbedtls_pk_context *key)
{
    const int pubKeyModulusSize = 256;
    const int pubKeyModulusSizeWords = pubKeyModulusSize / 4;

    const RSAPublicKey *keyStruct = reinterpret_cast<const RSAPublicKey *>(keyBuf);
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
            mbedtls_mpi_lset(&E, keyStruct->exponent) != 0) {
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
    }
    return ret;
}

void ReadDaemonKeys(const char *file, list<void *> *listPublicKey)
{
    char buf[BUF_SIZE_DEFAULT2] = { 0 };
    char *sep = nullptr;
    int ret;
    FILE *f = Base::Fopen(file, "re");
    if (!f) {
        WRITE_LOG(LOG_DEBUG, "Can't open '%s'", file);
        return;
    }
    while (fgets(buf, sizeof(buf), f)) {
        RSAPublicKey *key = new RSAPublicKey();
        if (!key) {
            break;
        }
        sep = strpbrk(buf, " \t");
        if (sep) {
            *sep = '\0';
        }
        ret = Base::Base64DecodeBuf(reinterpret_cast<uint8_t *>(buf), strlen(buf), reinterpret_cast<uint8_t *>(key));
        if (ret != sizeof(RSAPublicKey)) {
            WRITE_LOG(LOG_DEBUG, "%s: Invalid base64 data ret=%d", file, ret);
            delete key;
            continue;
        }

        if (key->wordModulusSize != RSANUMWORDS) {
            WRITE_LOG(LOG_DEBUG, "%s: Invalid key len %d\n", file, key->wordModulusSize);
            delete key;
            continue;
        }
        listPublicKey->push_back(key);
    }
    fclose(f);
}

bool AuthVerify(uint8_t *token, uint8_t *sig, int siglen)
{
    list<void *> listPublicKey;
    uint8_t authKeyIndex = 0;
    void *ptr = nullptr;
    int ret = 0;
    // mbedtls verify: 0 = success. Start from "not verified": with 0 here a
    // signature whose length never matches the RSA modulus skipped the verify
    // call and was accepted as verified (auth bypass).
    int childRet = -1;
    while (KeylistIncrement(&listPublicKey, authKeyIndex, &ptr)) {
        mbedtls_pk_context key;
        if (!RSAPublicKey2RSA((const uint8_t *)ptr, &key)) {
            break;
        }
        // ex RSA_verify(NID_sha256, token, RSA_TOKEN_SIZE, sig, siglen, rsa):
        // PKCS#1 v1.5 verify of DigestInfo(SHA-256) || token(20 bytes)
        size_t sigLen = static_cast<size_t>(siglen);
        if (sigLen == mbedtls_rsa_get_len(mbedtls_pk_rsa(key))) {
            uint8_t digestInfo[sizeof(SHA256_DIGESTINFO_PREFIX) + RSA_TOKEN_SIZE];
            if (memcpy_s(digestInfo, sizeof(digestInfo), SHA256_DIGESTINFO_PREFIX,
                sizeof(SHA256_DIGESTINFO_PREFIX)) == EOK &&
                memcpy_s(digestInfo + sizeof(SHA256_DIGESTINFO_PREFIX), RSA_TOKEN_SIZE, token,
                RSA_TOKEN_SIZE) == EOK) {
                childRet = mbedtls_rsa_rsassa_pkcs1_v15_verify(mbedtls_pk_rsa(key), MBEDTLS_MD_NONE,
                    sizeof(SHA256_DIGESTINFO_PREFIX) + RSA_TOKEN_SIZE, digestInfo, sig);
            }
        }
        mbedtls_pk_free(&key);
        if (childRet == 0) {
            ret = 1;
            break;
        }
    }
    FreeKey(true, &listPublicKey);
    return ret;
}

void LoadDaemonKey(list<void *> *listPublicKey)
{
#ifdef HDC_PCDEBUG
    char keyPaths[][BUF_SIZE_SMALL] = { "/root/.harmony/hdckey.pub" };
#else
    char keyPaths[][BUF_SIZE_SMALL] = { "/data/service/el1/public/hdc/hdc_keys" };
#endif
    int num = sizeof(keyPaths) / sizeof(keyPaths[0]);
    struct stat buf;

    for (int i = 0; i < num; ++i) {
        char *p = keyPaths[i];
        if (!stat(p, &buf)) {
            WRITE_LOG(LOG_DEBUG, "Loading keys from '%s'", p);
            ReadDaemonKeys(p, listPublicKey);
        }
    }
}

// --------------------------------------common code------------------------------------------
bool KeylistIncrement(list<void *> *listKey, uint8_t &authKeyIndex, void **out)
{
    if (!listKey->size()) {
        LoadDaemonKey(listKey);
    }
    if (authKeyIndex == listKey->size()) {
        // all finish
        return false;
    }
    auto listIndex = listKey->begin();
    // Advance by the CURRENT index, then increment: the old pre-increment
    // (advance + ++authKeyIndex) skipped key 0 entirely and, on the last key,
    // advanced to end() and dereferenced it (UB — hits every single-key config).
    std::advance(listIndex, authKeyIndex);
    ++authKeyIndex;
    *out = *listIndex;
    if (!*out) {
        return false;
    }
    return true;
}

void FreeKey(bool publicOrPrivate, list<void *> *listKey)
{
    for (auto &&v : *listKey) {
        // daemon side only stores RSAPublicKey structs (host RSA* branch removed)
        delete (RSAPublicKey *)v;
        v = nullptr;
    }
    listKey->clear();
}

// --------------------------------------daemon code------------------------------------------
int RsaPubkeyEncryptPsk(const unsigned char* in, int inLen, unsigned char* out, int outBufSize, const string& pubkey)
{
    if (in == nullptr || out == nullptr) {
        WRITE_LOG(LOG_FATAL, "RsaPubkeyEncryptPsk IO buf is alloc failed");
        return -1;
    }
    mbedtls_pk_context key;
    int outLen = -1;
    do {
        // ex BIO_new(BIO_s_mem)+BIO_write+PEM_read_bio_RSA_PUBKEY: parse the PEM
        // public key directly from the memory buffer (no BIO abstraction in
        // mbedtls); mbedtls requires the terminating NUL inside the length
        mbedtls_pk_init(&key);
        if (mbedtls_pk_parse_public_key(&key, reinterpret_cast<const unsigned char *>(pubkey.c_str()),
            pubkey.length() + 1) != 0) {
            WRITE_LOG(LOG_FATAL, "RsaPubkeyEncryptPsk rsa failed");
            break;
        }
        mbedtls_rsa_context *rsa = mbedtls_pk_rsa(key);
        // ex RSA_public_encrypt(RSA_PKCS1_OAEP_PADDING): OAEP+SHA-1, the OpenSSL default
        if (mbedtls_rsa_set_padding(rsa, MBEDTLS_RSA_PKCS_V21, MBEDTLS_MD_SHA1) != 0) {
            WRITE_LOG(LOG_FATAL, "RsaPubkeyEncryptPsk set padding failed");
            break;
        }
        unsigned char encryptedBuf[BUF_SIZE_DEFAULT2] = { 0 };
        void *rngCtx = GetCtrDrbg();
        if (rngCtx == nullptr) {
            WRITE_LOG(LOG_FATAL, "RsaPubkeyEncryptPsk: CTR-DRBG unavailable");
            break;
        }
        if (mbedtls_rsa_rsaes_oaep_encrypt(rsa, RandomCb, rngCtx, nullptr, 0,
            inLen, in, encryptedBuf) != 0) {
            WRITE_LOG(LOG_FATAL, "encrypt PreShared Key failed");
            break;
        }
        int encryptedBufSize = mbedtls_rsa_get_len(rsa);
        if (outBufSize < ((encryptedBufSize + 2) / 3 * 4)) {  // (x+2)/3*4 base64 encode size
            WRITE_LOG(LOG_FATAL, "encrypt PreShared Key failed, encryptedBufSize: %d", encryptedBufSize);
            break;
        }
        // ex EVP_EncodeBlock
        size_t encodeLen = 0;
        if (mbedtls_base64_encode(out, outBufSize, &encodeLen, encryptedBuf, encryptedBufSize) != 0) {
            WRITE_LOG(LOG_FATAL, "base64 encode PreShared Key failed");
            break;
        }
        outLen = static_cast<int>(encodeLen);
    } while (0);

    mbedtls_pk_free(&key);
    return outLen;
}
}
