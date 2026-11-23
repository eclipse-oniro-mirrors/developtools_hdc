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
// Tier 0 first batch: utils_lite/auth.{h,cpp} — daemon-side mbedtls auth path.
// Covers the RSA loops B/C/D from MBEDTLS_MIGRATION.md §5 as committed tests:
// legacy RSAPublicKey struct -> mbedtls verify, and PEM -> OAEP-SHA1 -> base64.
#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <mbedtls/base64.h>
#include <mbedtls/pk.h>
#include <mbedtls/rsa.h>

#include "auth.h"
#include "securec.h"

using namespace testing::ext;
using namespace testing;

// internal to auth.cpp (not in auth.h), external linkage — declared for testing
namespace HdcAuth {
bool RSAPublicKey2RSA(const uint8_t *keyBuf, mbedtls_pk_context *key);
} // namespace HdcAuth

namespace Hdc {
namespace {

// SHA-256 DigestInfo DER prefix for a 20-byte OCTET STRING — the legacy wire
// format OpenSSL RSA_sign(NID_sha256, token, 20) produced. Duplicated on purpose:
// the test must pin the format independently of the implementation.
const uint8_t UT_SHA256_DIGESTINFO_PREFIX[] = {
    0x30, 0x25, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
    0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x14
};

// 2048-bit keypair (legacy hdckey modulus size): gen once per test, host-fast
bool UtGenRsaKey(mbedtls_pk_context *pk)
{
    mbedtls_pk_init(pk);
    if (mbedtls_pk_setup(pk, mbedtls_pk_info_from_type(MBEDTLS_PK_RSA)) != 0) {
        return false;
    }
    return mbedtls_rsa_gen_key(mbedtls_pk_rsa(*pk), HdcAuth::RandomCb, HdcAuth::GetCtrDrbg(),
        2048, 65537) == 0;
}
} // namespace

class HdcLiteAuthTest : public testing::Test {
public:
    static void SetUpTestCase(void) {}
    static void TearDownTestCase(void) {}
    void SetUp() {}
    void TearDown() {}
};

// ---------------- shared CTR-DRBG (ex RAND_priv_bytes) ----------------

HWTEST_F(HdcLiteAuthTest, SecureRandom_DrbgReady_TwoDrawsDiffer, TestSize.Level1)
{
    EXPECT_NE(HdcAuth::GetCtrDrbg(), nullptr);
    unsigned char a[32] = { 0 };
    unsigned char b[32] = { 0 };
    ASSERT_TRUE(HdcAuth::SecureRandom(a, sizeof(a)));
    ASSERT_TRUE(HdcAuth::SecureRandom(b, sizeof(b)));
    EXPECT_NE(memcmp(a, b, sizeof(a)), 0);
    // RandomCb itself is an mbedtls f_rng callback: ctx must be the GetCtrDrbg
    // pointer per that contract (null ctx is UB by design, not tested here)
}

// ---------------- RsaPubkeyEncryptPsk: PEM -> OAEP-SHA1 -> base64 (doc loop D) ----------------

HWTEST_F(HdcLiteAuthTest, RsaPubkeyEncryptPsk_OaepSha1Base64Roundtrip, TestSize.Level1)
{
    mbedtls_pk_context pk;
    ASSERT_TRUE(UtGenRsaKey(&pk));

    // host-side PEM public key
    unsigned char pemOut[2048] = { 0 };
    ASSERT_EQ(mbedtls_pk_write_pubkey_pem(&pk, pemOut, sizeof(pemOut)), 0);
    string pubkey(reinterpret_cast<char *>(pemOut));

    // encrypt a 32B psk -> base64 text
    unsigned char psk[32];
    for (int i = 0; i < 32; i++) {
        psk[i] = static_cast<unsigned char>(i);
    }
    unsigned char encoded[512] = { 0 };
    int encLen = HdcAuth::RsaPubkeyEncryptPsk(psk, sizeof(psk), encoded, sizeof(encoded), pubkey);
    ASSERT_GT(encLen, 0);
    EXPECT_EQ(encLen % 4, 0); // base64 quad boundary

    // decode + OAEP-SHA1 decrypt must give the psk back
    unsigned char cipher[512] = { 0 };
    size_t cipherLen = 0;
    ASSERT_EQ(mbedtls_base64_decode(cipher, sizeof(cipher), &cipherLen, encoded, encLen), 0);
    ASSERT_EQ(cipherLen, static_cast<size_t>(mbedtls_rsa_get_len(mbedtls_pk_rsa(pk))));
    mbedtls_rsa_set_padding(mbedtls_pk_rsa(pk), MBEDTLS_RSA_PKCS_V21, MBEDTLS_MD_SHA1);
    unsigned char plain[64] = { 0 };
    size_t plainLen = 0;
    ASSERT_EQ(mbedtls_rsa_rsaes_oaep_decrypt(mbedtls_pk_rsa(pk), HdcAuth::RandomCb,
        HdcAuth::GetCtrDrbg(), nullptr, 0, &plainLen, cipher, plain, sizeof(plain)), 0);
    ASSERT_EQ(plainLen, sizeof(psk));
    EXPECT_EQ(memcmp(plain, psk, sizeof(psk)), 0);

    mbedtls_pk_free(&pk);
}

HWTEST_F(HdcLiteAuthTest, RsaPubkeyEncryptPsk_BadPem_Rejected, TestSize.Level1)
{
    unsigned char psk[32] = { 0 };
    unsigned char out[512] = { 0 };
    EXPECT_EQ(HdcAuth::RsaPubkeyEncryptPsk(psk, sizeof(psk), out, sizeof(out), "not a pem"), -1);
    // PEM parse needs the terminating NUL inside the buffer (doc §5 bug 2):
    // an empty key never parses either
    EXPECT_EQ(HdcAuth::RsaPubkeyEncryptPsk(psk, sizeof(psk), out, sizeof(out), ""), -1);
}

HWTEST_F(HdcLiteAuthTest, RsaPubkeyEncryptPsk_ShortOutBuf_Rejected, TestSize.Level1)
{
    mbedtls_pk_context pk;
    ASSERT_TRUE(UtGenRsaKey(&pk));
    unsigned char pemOut[2048] = { 0 };
    ASSERT_EQ(mbedtls_pk_write_pubkey_pem(&pk, pemOut, sizeof(pemOut)), 0);
    string pubkey(reinterpret_cast<char *>(pemOut));
    unsigned char psk[32] = { 0 };
    unsigned char out[8] = { 0 }; // far below the base64 size of a 256B cipher
    EXPECT_EQ(HdcAuth::RsaPubkeyEncryptPsk(psk, sizeof(psk), out, sizeof(out), pubkey), -1);
    mbedtls_pk_free(&pk);
}

// ---------------- legacy RSAPublicKey struct -> mbedtls, v1.5 DigestInfo verify (doc loop C) ----------------

HWTEST_F(HdcLiteAuthTest, RsaPublicKey2RSA_LegacyStructVerifyRoundtrip, TestSize.Level1)
{
    mbedtls_pk_context pk;
    ASSERT_TRUE(UtGenRsaKey(&pk));
    mbedtls_mpi N;
    mbedtls_mpi_init(&N);
    ASSERT_EQ(mbedtls_rsa_export(mbedtls_pk_rsa(pk), &N, nullptr, nullptr, nullptr, nullptr), 0);

    // build the legacy little-endian struct: wordModulusSize=64 (2048bit), e=65537.
    // layout must mirror auth.cpp RSAPublicKey exactly (modulus/rr are RSANUMWORDS
    // =128 words each; only the first 256 bytes of modulus carry the 2048-bit N)
    const int modulusBytes = 256;
    unsigned char nBE[modulusBytes];
    ASSERT_EQ(mbedtls_mpi_write_binary(&N, nBE, sizeof(nBE)), 0);
    struct UtKey {
        int wordModulusSize;
        uint32_t rsaN0inv;
        uint32_t modulus[128];
        uint32_t rr[128];
        unsigned long exponent;
    } key = {};
    key.wordModulusSize = modulusBytes / sizeof(uint32_t);
    key.exponent = 65537;
    Base::ReverseBytes(nBE, sizeof(nBE)); // struct stores little-endian
    memcpy_s(key.modulus, sizeof(key.modulus), nBE, sizeof(nBE));

    mbedtls_pk_context pub;
    ASSERT_TRUE(HdcAuth::RSAPublicKey2RSA(reinterpret_cast<const uint8_t *>(&key), &pub));
    ASSERT_EQ(mbedtls_rsa_check_pubkey(mbedtls_pk_rsa(pub)), 0);

    // sign DigestInfo(SHA-256)||token(20B) as raw v1.5 (daemon-side AuthVerify
    // verifies exactly this layout)
    uint8_t token[HdcAuth::RSA_TOKEN_SIZE];
    for (int i = 0; i < HdcAuth::RSA_TOKEN_SIZE; i++) {
        token[i] = static_cast<uint8_t>(0xA0 + i);
    }
    uint8_t digestInfo[sizeof(UT_SHA256_DIGESTINFO_PREFIX) + HdcAuth::RSA_TOKEN_SIZE];
    memcpy_s(digestInfo, sizeof(digestInfo), UT_SHA256_DIGESTINFO_PREFIX,
        sizeof(UT_SHA256_DIGESTINFO_PREFIX));
    memcpy_s(digestInfo + sizeof(UT_SHA256_DIGESTINFO_PREFIX), HdcAuth::RSA_TOKEN_SIZE, token,
        HdcAuth::RSA_TOKEN_SIZE);

    unsigned char sig[512] = { 0 };
    ASSERT_EQ(mbedtls_rsa_rsassa_pkcs1_v15_sign(mbedtls_pk_rsa(pk), HdcAuth::RandomCb,
        HdcAuth::GetCtrDrbg(), MBEDTLS_MD_NONE, sizeof(digestInfo), digestInfo, sig), 0);
    ASSERT_EQ(mbedtls_rsa_rsassa_pkcs1_v15_verify(mbedtls_pk_rsa(pub), MBEDTLS_MD_NONE,
        sizeof(digestInfo), digestInfo, sig), 0);

    // tampered signature must fail
    sig[0] ^= 0xFF;
    EXPECT_NE(mbedtls_rsa_rsassa_pkcs1_v15_verify(mbedtls_pk_rsa(pub), MBEDTLS_MD_NONE,
        sizeof(digestInfo), digestInfo, sig), 0);

    mbedtls_pk_free(&pub);
    mbedtls_pk_free(&pk);
    mbedtls_mpi_free(&N);
}

HWTEST_F(HdcLiteAuthTest, RsaPublicKey2RSA_WrongModulusSize_Rejected, TestSize.Level1)
{
    struct UtKey {
        int wordModulusSize;
        uint32_t rsaN0inv;
        uint32_t modulus[128];
        uint32_t rr[128];
        unsigned long exponent;
    } key = {};
    key.wordModulusSize = 32; // not 64 -> rejected by the converter
    key.exponent = 65537;
    mbedtls_pk_context pub;
    EXPECT_FALSE(HdcAuth::RSAPublicKey2RSA(reinterpret_cast<const uint8_t *>(&key), &pub));
}

// ---------------- keylist (daemon key file absent on host) ----------------

HWTEST_F(HdcLiteAuthTest, KeylistIncrement_NoKeyFile_NoMore, TestSize.Level1)
{
    // host: /data/service/el1/public/hdc/hdc_keys does not exist -> empty list
    list<void *> keys;
    uint8_t index = 0;
    void *out = nullptr;
    EXPECT_FALSE(HdcAuth::KeylistIncrement(&keys, index, &out));
    HdcAuth::FreeKey(true, &keys);
    EXPECT_TRUE(keys.empty());
}

HWTEST_F(HdcLiteAuthTest, AuthVerify_NoKeyFile_ReturnsFalse, TestSize.Level1)
{
    uint8_t token[HdcAuth::RSA_TOKEN_SIZE] = { 0 };
    uint8_t sig[512] = { 0 };
    EXPECT_FALSE(HdcAuth::AuthVerify(token, sig, sizeof(sig)));
}

// ---------------- keylist traversal (P1: advance-then-increment fix) ----------------
// The old pre-increment `std::advance(listIndex, ++authKeyIndex)` skipped key 0
// entirely and, on the last key, advanced past end() and dereferenced it (UB on
// every single-key whitelist). Entries are opaque pointers to KeylistIncrement,
// so plain int markers are enough to pin the traversal contract.

HWTEST_F(HdcLiteAuthTest, KeylistIncrement_TraversesAllKeys_NoSkipNoOverrun, TestSize.Level1)
{
    int k0 = 0;
    int k1 = 1;
    int k2 = 2;
    list<void *> keys;
    keys.push_back(&k0);
    keys.push_back(&k1);
    keys.push_back(&k2);
    uint8_t index = 0;
    void *out = nullptr;
    // key0 must come back FIRST (the old code skipped it)
    ASSERT_TRUE(HdcAuth::KeylistIncrement(&keys, index, &out));
    EXPECT_EQ(out, &k0);
    EXPECT_EQ(index, 1);
    ASSERT_TRUE(HdcAuth::KeylistIncrement(&keys, index, &out));
    EXPECT_EQ(out, &k1);
    EXPECT_EQ(index, 2);
    ASSERT_TRUE(HdcAuth::KeylistIncrement(&keys, index, &out));
    EXPECT_EQ(out, &k2);
    EXPECT_EQ(index, 3);
    // exhausted -> false, index stays at size (the old code dereferenced end())
    EXPECT_FALSE(HdcAuth::KeylistIncrement(&keys, index, &out));
    EXPECT_EQ(index, 3);
    // single-key whitelist: first call returns key0 (not skipped), then false
    list<void *> single;
    single.push_back(&k0);
    index = 0;
    ASSERT_TRUE(HdcAuth::KeylistIncrement(&single, index, &out));
    EXPECT_EQ(out, &k0);
    EXPECT_EQ(index, 1);
    EXPECT_FALSE(HdcAuth::KeylistIncrement(&single, index, &out));
}

HWTEST_F(HdcLiteAuthTest, KeylistIncrement_NullEntry_StopsIteration, TestSize.Level1)
{
    int k0 = 0;
    list<void *> keys;
    keys.push_back(&k0);
    keys.push_back(nullptr);
    uint8_t index = 0;
    void *out = nullptr;
    ASSERT_TRUE(HdcAuth::KeylistIncrement(&keys, index, &out));
    EXPECT_EQ(out, &k0);
    // a null entry ends the iteration instead of handing a null key downstream
    EXPECT_FALSE(HdcAuth::KeylistIncrement(&keys, index, &out));
}
} // namespace Hdc
