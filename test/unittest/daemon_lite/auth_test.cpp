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
// Tier 0: utils_lite/auth.{h,cpp} — daemon-side auth path (dual backend:
// OpenHiTLS / mbedTLS selected by HDC_SUPPORT_OPENHITLS / HDC_SUPPORT_MBEDTLS;
// history: OpenSSL -> mbedTLS -> OpenHiTLS -> macro-isolated pair). The
// facade-level cases below are backend-neutral; only the keygen/sign plumbing
// and the decrypt halves are backend-specific (guarded per case).
#include <gtest/gtest.h>

#include "auth.h"
#include "securec.h"
#if defined(HDC_SUPPORT_OPENHITLS)
#include "crypt_eal_rand.h"
#include "crypt_eal_md.h"
#include "crypt_eal_pkey.h"
#include "crypt_params_key.h"
#include "bsl_params.h"
#include "hitls_cert_init.h"
#elif defined(HDC_SUPPORT_MBEDTLS)
#include <mbedtls/base64.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/rsa.h>
#endif

using namespace testing::ext;
using namespace testing;

namespace Hdc {
namespace {

// legacy hdckey modulus size (2048-bit); UtExportModulus 的 outLen 契约与之对应
constexpr uint32_t UT_RSA_KEY_BITS = 2048;
// host 端真实规格 RSA-3072（MakeRsa3072Key 用；须能被 daemon 侧 DerWalkRsaSpki 接受）
constexpr uint32_t UT_RSA3072_KEY_BITS = 3072;
// RSA F4 公开指数（行业标准值 0x10001；RSAPublicKey2RSA 组件验证用）
constexpr unsigned long UT_RSA_E_F4 = 65537;
// 负向用例：故意传错的 wordModulusSize（正确值应为 64，见 256 字节模长换算）
constexpr int UT_BAD_WORD_SIZE = 32;

// RFC 1421: PEM 正文每行 64 字符（UtBuildPemSpki 换行用）
constexpr size_t PEM_LINE_WIDTH = 64;
// base64 尺寸上界系数：每字节集最多编 4 字符（UtBuildPemSpki 缓冲分配用）
constexpr size_t BASE64_UNIT_CHARS = 4;

#if defined(HDC_SUPPORT_OPENHITLS)
// generate a 2048-bit RSA keypair (legacy hdckey modulus size) with e=65537
bool UtGenRsaKey(CRYPT_EAL_PkeyCtx *ctx)
{
    unsigned char e65537[3] = { 0x01, 0x00, 0x01 };
    CRYPT_EAL_PkeyPara para = {};
    para.id = CRYPT_PKEY_RSA;
    para.para.rsaPara.e = e65537;
    para.para.rsaPara.eLen = sizeof(e65537);
    para.para.rsaPara.bits = UT_RSA_KEY_BITS;
    if (CRYPT_EAL_PkeySetPara(ctx, &para) != 0) {
        return false;
    }
    return CRYPT_EAL_PkeyGen(ctx) == 0;
}

bool UtGenRsaKeyBits(CRYPT_EAL_PkeyCtx *ctx, uint32_t bits)
{
    unsigned char e65537[3] = { 0x01, 0x00, 0x01 };
    CRYPT_EAL_PkeyPara para = {};
    para.id = CRYPT_PKEY_RSA;
    para.para.rsaPara.e = e65537;
    para.para.rsaPara.eLen = sizeof(e65537);
    para.para.rsaPara.bits = bits;
    if (CRYPT_EAL_PkeySetPara(ctx, &para) != 0) {
        return false;
    }
    return CRYPT_EAL_PkeyGen(ctx) == 0;
}

// export the modulus (big-endian) of the generated key
bool UtExportModulus(CRYPT_EAL_PkeyCtx *ctx, unsigned char *out, uint32_t outLen)
{
    CRYPT_EAL_PkeyPub pub = {};
    pub.id = CRYPT_PKEY_RSA;  // openhitls 校验 pub.id == pkey->id,零初始化会 ALGID 失败
    unsigned char nBuf[512];   // 4096-bit 上限;openhitls 契约:调用方预分配,库写入并回填 useLen
    unsigned char eBuf[8];
    pub.key.rsaPub.n = nBuf;
    pub.key.rsaPub.nLen = sizeof(nBuf);
    pub.key.rsaPub.e = eBuf;
    pub.key.rsaPub.eLen = sizeof(eBuf);
    if (CRYPT_EAL_PkeyGetPub(ctx, &pub) != 0) {
        return false;
    }
    if (pub.key.rsaPub.nLen != outLen) {
        return false;
    }
    return memcpy_s(out, outLen, pub.key.rsaPub.n, pub.key.rsaPub.nLen) == EOK;
}

bool UtExportPubParts(CRYPT_EAL_PkeyCtx *ctx, unsigned char *n, uint32_t *nLen,
    unsigned char *e, uint32_t *eLen)
{
    CRYPT_EAL_PkeyPub pub = {};
    pub.id = CRYPT_PKEY_RSA;
    pub.key.rsaPub.n = n;
    pub.key.rsaPub.nLen = 512;
    pub.key.rsaPub.e = e;
    pub.key.rsaPub.eLen = 8;
    if (CRYPT_EAL_PkeyGetPub(ctx, &pub) != 0) {
        return false;
    }
    *nLen = pub.key.rsaPub.nLen;
    *eLen = pub.key.rsaPub.eLen;
    return true;
}
#elif defined(HDC_SUPPORT_MBEDTLS)
bool UtGenRsaKeyBits(HdcAuth::HdcPkeyCtx *ctx, uint32_t bits)
{
    if (mbedtls_pk_setup(ctx, mbedtls_pk_info_from_type(MBEDTLS_PK_RSA)) != 0) {
        return false;
    }
    auto *drbg = static_cast<mbedtls_ctr_drbg_context *>(HdcAuth::GetCtrDrbg());
    if (drbg == nullptr) {
        return false;
    }
    return mbedtls_rsa_gen_key(mbedtls_pk_rsa(*ctx), HdcAuth::RandomCb, drbg,
        bits, static_cast<int>(UT_RSA_E_F4)) == 0;
}

bool UtGenRsaKey(HdcAuth::HdcPkeyCtx *ctx)
{
    return UtGenRsaKeyBits(ctx, UT_RSA_KEY_BITS);
}

// export the modulus (big-endian) of the generated key
bool UtExportModulus(HdcAuth::HdcPkeyCtx *ctx, unsigned char *out, uint32_t outLen)
{
    mbedtls_mpi N;
    mbedtls_mpi_init(&N);
    bool ret = false;
    do {
        if (mbedtls_rsa_export(mbedtls_pk_rsa(*ctx), &N, nullptr, nullptr, nullptr, nullptr) != 0) {
            break;
        }
        if (mbedtls_mpi_size(&N) != outLen || mbedtls_mpi_write_binary(&N, out, outLen) != 0) {
            break;
        }
        ret = true;
    } while (0);
    mbedtls_mpi_free(&N);
    return ret;
}

bool UtExportPubParts(HdcAuth::HdcPkeyCtx *ctx, unsigned char *n, uint32_t *nLen,
    unsigned char *e, uint32_t *eLen)
{
    mbedtls_mpi N;
    mbedtls_mpi E;
    mbedtls_mpi_init(&N);
    mbedtls_mpi_init(&E);
    bool ret = false;
    do {
        if (mbedtls_rsa_export(mbedtls_pk_rsa(*ctx), &N, nullptr, nullptr, nullptr, &E) != 0) {
            break;
        }
        size_t nSize = mbedtls_mpi_size(&N);
        size_t eSize = mbedtls_mpi_size(&E);
        if (nSize > 512 || eSize > 8 ||
            mbedtls_mpi_write_binary(&N, n, nSize) != 0 ||
            mbedtls_mpi_write_binary(&E, e, eSize) != 0) {
            break;
        }
        *nLen = static_cast<uint32_t>(nSize);
        *eLen = static_cast<uint32_t>(eSize);
        ret = true;
    } while (0);
    mbedtls_mpi_free(&N);
    mbedtls_mpi_free(&E);
    return ret;
}
#endif

// build the PEM SubjectPublicKeyInfo body from the exported n/e (the inverse of
// the facade ParsePemRsaPubkey parse): the fixed-shape RSA SPKI template
std::string UtBuildPemSpki(const unsigned char *n, uint32_t nLen, unsigned char *e, uint32_t eLen)
{
    auto putLen = [](std::vector<uint8_t> &v, size_t len) {
        if (len < 0x80) {
            v.push_back(static_cast<uint8_t>(len));
        } else if (len < 0x100) {
            v.push_back(0x81);
            v.push_back(static_cast<uint8_t>(len));
        } else {
            v.push_back(0x82);
            v.push_back(static_cast<uint8_t>(len >> 8));
            v.push_back(static_cast<uint8_t>(len & 0xFF));
        }
    };
    std::vector<uint8_t> der;
    // inner RSAPublicKey SEQUENCE(必须包住两个 INTEGER,产品 DerWalkRsaSpki 按
    // 标准 SPKI 找这个 SEQ;缺了它会读到 0x02 并报 SPKI walk failed)
    std::vector<uint8_t> intTlv;
    intTlv.push_back(0x02);
    putLen(intTlv, nLen);
    intTlv.insert(intTlv.end(), n, n + nLen);
    intTlv.push_back(0x02);
    putLen(intTlv, eLen);
    intTlv.insert(intTlv.end(), e, e + eLen);
    std::vector<uint8_t> keySeq;
    keySeq.push_back(0x30);
    putLen(keySeq, intTlv.size());
    keySeq.insert(keySeq.end(), intTlv.begin(), intTlv.end());
    // BIT STRING: 00 unused-bits || keySeq
    std::vector<uint8_t> bits;
    bits.push_back(0x03);
    putLen(bits, keySeq.size() + 1);
    bits.push_back(0x00);
    bits.insert(bits.end(), keySeq.begin(), keySeq.end());
    // AlgorithmIdentifier: SEQ { OID rsaEncryption, NULL }
    std::vector<uint8_t> alg = { 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86,
        0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00 };  // len 0x0D=13(OID TLV 11 + NULL 2)
    // outer SEQUENCE
    std::vector<uint8_t> spki;
    spki.push_back(0x30);
    putLen(spki, alg.size() + bits.size());
    spki.insert(spki.end(), alg.begin(), alg.end());
    spki.insert(spki.end(), bits.begin(), bits.end());

    // base64 (via the backend-neutral Base wrapper) + PEM_LINE_WIDTH-char wrapping
    std::vector<uint8_t> b64(spki.size() * BASE64_UNIT_CHARS + BASE64_UNIT_CHARS + 1, 0);
    int b64Len = Base::Base64EncodeBuf(spki.data(), static_cast<int>(spki.size()), b64.data());
    if (b64Len <= 0) {
        return "";
    }
    std::string body(reinterpret_cast<char *>(b64.data()), static_cast<size_t>(b64Len));
    std::string pem = "-----BEGIN PUBLIC KEY-----\n";
    for (size_t i = 0; i < body.size(); i += PEM_LINE_WIDTH) {
        pem += body.substr(i, PEM_LINE_WIDTH) + "\n";
    }
    pem += "-----END PUBLIC KEY-----\n";
    return pem;
}
// convenience: build the PEM directly from a generated key context
#if defined(HDC_SUPPORT_OPENHITLS) || defined(HDC_SUPPORT_MBEDTLS)
std::string UtBuildPemSpki(HdcAuth::HdcPkeyCtx *ctx)
{
    unsigned char nBuf[512];
    unsigned char eBuf[8];
    uint32_t nLen = 0;
    uint32_t eLen = 0;
    if (!UtExportPubParts(ctx, nBuf, &nLen, eBuf, &eLen)) {
        return "";
    }
    return UtBuildPemSpki(nBuf, nLen, eBuf, eLen);
}
#endif
} // namespace

class HdcLiteAuthTest : public testing::Test {
public:
    static void SetUpTestCase(void) {}
    static void TearDownTestCase(void) {}
    // RSA keygen/PkeySign 依赖后端全局随机数初始化后才 working;单测过滤跑批时
    // 前面的 SecureRandom 用例可能不执行,这里统一触发初始化
    void SetUp() override
    {
#if defined(HDC_SUPPORT_OPENHITLS)
        EXPECT_EQ(HITLS_CertMethodInit(), 0);  // TLS13 配置工厂依赖证书管理器
#endif
        unsigned char seedProbe[4];
        EXPECT_TRUE(HdcAuth::SecureRandom(seedProbe, sizeof(seedProbe)));
    }
    void TearDown() {}
};

// ---------------- shared DRBG (ex RAND_priv_bytes) ----------------

HWTEST_F(HdcLiteAuthTest, SecureRandom_DrbgReady_TwoDrawsDiffer, TestSize.Level1)
{
    unsigned char a[32] = { 0 };
    unsigned char b[32] = { 0 };
    ASSERT_TRUE(HdcAuth::SecureRandom(a, sizeof(a)));
    ASSERT_TRUE(HdcAuth::SecureRandom(b, sizeof(b)));
    EXPECT_NE(memcmp(a, b, sizeof(a)), 0);
}

// ---------------- RsaPubkeyEncryptPsk: PEM -> OAEP -> base64 ----------------

HWTEST_F(HdcLiteAuthTest, RsaPubkeyEncryptPsk_OaepRoundtrip, TestSize.Level1)
{
    HdcAuth::HdcPkeyCtx *pk = HdcAuth::PkeyNewRsaCtx();
    ASSERT_NE(pk, nullptr);
    ASSERT_TRUE(UtGenRsaKey(pk));
#if defined(HDC_SUPPORT_OPENHITLS)
    // OAEP context (the encrypt helper sets it too; set here for the decrypt half)
    // OpenHiTLS 的 OAEP ctrl 不接受 nullptr,需 BSL_Param(MD_ID + MGF1_ID)
    int32_t oaepMd = CRYPT_MD_SHA1;
    int32_t oaepMgf = CRYPT_MD_SHA1;
    BSL_Param oaepParams[3];
    (void)BSL_PARAM_InitValue(&oaepParams[0], CRYPT_PARAM_RSA_MD_ID,
        BSL_PARAM_TYPE_INT32, &oaepMd, sizeof(oaepMd));
    (void)BSL_PARAM_InitValue(&oaepParams[1], CRYPT_PARAM_RSA_MGF1_ID,
        BSL_PARAM_TYPE_INT32, &oaepMgf, sizeof(oaepMgf));
    oaepParams[2] = BSL_PARAM_END;
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pk, CRYPT_CTRL_SET_RSA_RSAES_OAEP, oaepParams,
        sizeof(oaepParams)), 0);
#endif

    std::string pem = UtBuildPemSpki(pk);

    unsigned char psk[32];
    for (int i = 0; i < 32; i++) {
        psk[i] = static_cast<unsigned char>(i);
    }
    unsigned char encoded[512] = { 0 };
    int encLen = HdcAuth::RsaPubkeyEncryptPsk(psk, sizeof(psk), encoded, sizeof(encoded), pem);
    ASSERT_GT(encLen, 0);
    EXPECT_EQ(encLen % 4, 0); // base64 quad boundary

    // decrypt half (per backend)
    unsigned char cipher[512] = { 0 };
    unsigned char plain[64] = { 0 };
#if defined(HDC_SUPPORT_OPENHITLS)
    uint32_t cipherLen = sizeof(cipher);
    ASSERT_EQ(BSL_BASE64_Decode(reinterpret_cast<const char *>(encoded), static_cast<uint32_t>(encLen),
        cipher, &cipherLen) == 0, true);
    uint32_t plainLen = sizeof(plain);
    ASSERT_EQ(CRYPT_EAL_PkeyDecrypt(pk, cipher, cipherLen, plain, &plainLen), 0);
    ASSERT_EQ(plainLen, sizeof(psk));
#elif defined(HDC_SUPPORT_MBEDTLS)
    size_t cipherLen = 0;
    ASSERT_EQ(mbedtls_base64_decode(cipher, sizeof(cipher), &cipherLen, encoded,
        static_cast<size_t>(encLen)), 0);
    auto *drbg = static_cast<mbedtls_ctr_drbg_context *>(HdcAuth::GetCtrDrbg());
    ASSERT_NE(drbg, nullptr);
    mbedtls_rsa_context *rsa = mbedtls_pk_rsa(*pk);
    ASSERT_EQ(mbedtls_rsa_set_padding(rsa, MBEDTLS_RSA_PKCS_V21, MBEDTLS_MD_SHA1), 0);
    size_t plainLen = 0;
    ASSERT_EQ(mbedtls_rsa_rsaes_oaep_decrypt(rsa, HdcAuth::RandomCb, drbg, nullptr, 0,
        &plainLen, cipher, plain, sizeof(plain)), 0);
    ASSERT_EQ(plainLen, sizeof(psk));
#endif
    EXPECT_EQ(memcmp(plain, psk, sizeof(psk)), 0);

    HdcAuth::PkeyFreeCtx(pk);
}

HWTEST_F(HdcLiteAuthTest, RsaPubkeyEncryptPsk_BadPem_Rejected, TestSize.Level1)
{
    unsigned char psk[32] = { 0 };
    unsigned char out[512] = { 0 };
    EXPECT_EQ(HdcAuth::RsaPubkeyEncryptPsk(psk, sizeof(psk), out, sizeof(out), "not a pem"), -1);
    // armor-missing input never parses either
    EXPECT_EQ(HdcAuth::RsaPubkeyEncryptPsk(psk, sizeof(psk), out, sizeof(out), ""), -1);
}

HWTEST_F(HdcLiteAuthTest, RsaPubkeyEncryptPsk_ShortOutBuf_Rejected, TestSize.Level1)
{
    HdcAuth::HdcPkeyCtx *pk = HdcAuth::PkeyNewRsaCtx();
    ASSERT_NE(pk, nullptr);
    ASSERT_TRUE(UtGenRsaKey(pk));
    std::string pem = UtBuildPemSpki(pk);
    unsigned char psk[32] = { 0 };
    unsigned char out[8] = { 0 }; // far below the base64 size of a 256B cipher
    EXPECT_EQ(HdcAuth::RsaPubkeyEncryptPsk(psk, sizeof(psk), out, sizeof(out), pem), -1);
    HdcAuth::PkeyFreeCtx(pk);
}

// ---------------- legacy RSAPublicKey struct -> backend ctx ----------------

HWTEST_F(HdcLiteAuthTest, RsaPublicKey2RSA_LegacyStructVerifyRoundtrip, TestSize.Level1)
{
    HdcAuth::HdcPkeyCtx *pk = HdcAuth::PkeyNewRsaCtx();
    ASSERT_NE(pk, nullptr);
    ASSERT_TRUE(UtGenRsaKey(pk));
    unsigned char nBE[UT_RSA_KEY_BITS / 8]; // 2048-bit 模长 BE 字节
    ASSERT_TRUE(UtExportModulus(pk, nBE, sizeof(nBE)));

    // build the legacy little-endian struct: wordModulusSize=64 (2048bit), e=65537.
    // layout must mirror auth.h RSAPublicKey exactly (modulus/rr are RSANUMWORDS
    // =128 words each; only the first 256 bytes of modulus carry the 2048-bit N)
    HdcAuth::RSAPublicKey key = {};
    key.wordModulusSize = UT_RSA_KEY_BITS / 8 / static_cast<int>(sizeof(uint32_t));
    key.exponent = UT_RSA_E_F4;
    Base::ReverseBytes(nBE, sizeof(nBE)); // struct stores little-endian
    if (memcpy_s(key.modulus, sizeof(key.modulus), nBE, sizeof(nBE)) != 0) {
        ADD_FAILURE() << "memcpy_s failed";
        return;
    }

    HdcAuth::HdcPkeyCtx *pub = nullptr;
    ASSERT_TRUE(HdcAuth::RSAPublicKey2RSA(reinterpret_cast<const uint8_t *>(&key), &pub));
    ASSERT_NE(pub, nullptr);

    // sign with the legacy host form, then run the same verify the facade uses
    uint8_t token[HdcAuth::RSA_TOKEN_SIZE];
    for (int i = 0; i < HdcAuth::RSA_TOKEN_SIZE; i++) {
        token[i] = static_cast<uint8_t>(0xA0 + i);
    }
    unsigned char sig[512] = { 0 };
#if defined(HDC_SUPPORT_OPENHITLS)
    uint32_t sigLen = sizeof(sig);
    // openhitls RSA 契约:Sign/Verify 前必须用 CRYPT_CTRL_SET_RSA_EMSA_PKCSV15
    // (val=int32_t mdId)设置 sign pad——新 ctx pad.type=0,PkeySign 直接返回
    // CRYPT_RSA_PAD_NO_SET_ERROR(0x0103000F)。SET_SIGN_MD 只挂在 DSA/ECDSA
    // 的 ctrl 上,RSA 走 default 返回不支持(2026-11-25 源码 + 板上实证)。
    // PkeySign(md) 内部先按 md 哈希再走 SignData:签名输入长度必须等于
    // pad mdId 的摘要长度(SHA1=20 == RSA_TOKEN_SIZE)。
    int32_t signMd = CRYPT_MD_SHA1;
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pk, CRYPT_CTRL_SET_RSA_EMSA_PKCSV15, &signMd, sizeof(signMd)), 0);

    ASSERT_EQ(CRYPT_EAL_PkeySign(pk, CRYPT_MD_SHA1, token, HdcAuth::RSA_TOKEN_SIZE, sig, &sigLen), 0);
    ASSERT_EQ(static_cast<size_t>(sigLen), sizeof(nBE));
    // 验签侧的 pub ctx 同样需要先设置 pad(RSAPublicKey2RSA 只灌了公钥)
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pub, CRYPT_CTRL_SET_RSA_EMSA_PKCSV15, &signMd, sizeof(signMd)), 0);
    EXPECT_EQ(CRYPT_EAL_PkeyVerify(pub, CRYPT_MD_SHA1, token, HdcAuth::RSA_TOKEN_SIZE, sig, sigLen), 0);

    // tampered signature must fail (same md so this exercises the real VERIFY_FAIL path)
    sig[0] ^= 0xFF;
    EXPECT_NE(CRYPT_EAL_PkeyVerify(pub, CRYPT_MD_SHA1, token, HdcAuth::RSA_TOKEN_SIZE, sig, sigLen), 0);
#elif defined(HDC_SUPPORT_MBEDTLS)
    // legacy host form: OpenSSL RSA_sign(NID_sha256, token, 20) produced a v1.5
    // block over DigestInfo(SHA-256) || token — mbedtls enforces hashlen == md
    // digest size, so sign the assembled DigestInfo as raw data (MD_NONE)
    static const uint8_t digestInfoPrefix[] = {
        0x30, 0x25, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
        0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x14
    };
    uint8_t digestInfo[sizeof(digestInfoPrefix) + HdcAuth::RSA_TOKEN_SIZE];
    ASSERT_EQ(memcpy_s(digestInfo, sizeof(digestInfo), digestInfoPrefix,
        sizeof(digestInfoPrefix)), EOK);
    ASSERT_EQ(memcpy_s(digestInfo + sizeof(digestInfoPrefix), HdcAuth::RSA_TOKEN_SIZE,
        token, HdcAuth::RSA_TOKEN_SIZE), EOK);
    auto *drbg = static_cast<mbedtls_ctr_drbg_context *>(HdcAuth::GetCtrDrbg());
    ASSERT_NE(drbg, nullptr);
    ASSERT_EQ(mbedtls_rsa_rsassa_pkcs1_v15_sign(mbedtls_pk_rsa(*pk), HdcAuth::RandomCb, drbg,
        MBEDTLS_MD_NONE, sizeof(digestInfo), digestInfo, sig), 0);
    ASSERT_EQ(mbedtls_rsa_get_len(mbedtls_pk_rsa(*pub)), sizeof(nBE));
    EXPECT_EQ(mbedtls_rsa_rsassa_pkcs1_v15_verify(mbedtls_pk_rsa(*pub), MBEDTLS_MD_NONE,
        sizeof(digestInfo), digestInfo, sig), 0);

    // tampered signature must fail
    sig[0] ^= 0xFF;
    EXPECT_NE(mbedtls_rsa_rsassa_pkcs1_v15_verify(mbedtls_pk_rsa(*pub), MBEDTLS_MD_NONE,
        sizeof(digestInfo), digestInfo, sig), 0);
#endif

    HdcAuth::PkeyFreeCtx(pub);
    HdcAuth::PkeyFreeCtx(pk);
}

HWTEST_F(HdcLiteAuthTest, RsaPublicKey2RSA_WrongModulusSize_Rejected, TestSize.Level1)
{
    HdcAuth::RSAPublicKey key = {};
    key.wordModulusSize = UT_BAD_WORD_SIZE; // not 64 -> rejected by the converter
    key.exponent = UT_RSA_E_F4;
    HdcAuth::HdcPkeyCtx *pub = nullptr;
    EXPECT_FALSE(HdcAuth::RSAPublicKey2RSA(reinterpret_cast<const uint8_t *>(&key), &pub));
    EXPECT_EQ(pub, nullptr);
}

// ---------------- keylist traversal (P1: advance-then-increment fix) ----------------
// The old pre-increment `std::advance(listIndex, ++authKeyIndex)` skipped key 0
// entirely and, on the last key, advanced past end() and dereferenced it (UB on
// every single-key allowlist). Entries are opaque pointers to KeylistIncrement,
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
    // key0 must be handed back FIRST (the old code skipped it)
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
    // single-key allowlist: first call returns key0 (not skipped), then false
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

// G.FUD.05:主用例拆出的两个阶段 helper(各 <50 行;ASSERT 语义以返回值传递)
#if defined(HDC_SUPPORT_OPENHITLS)
// 生成 RSA3072 密钥(e=65537)
static bool MakeRsa3072Key(CRYPT_EAL_PkeyCtx *pk)
{
    return UtGenRsaKeyBits(pk, UT_RSA3072_KEY_BITS);
}

// 从签名 ctx 导出公钥 → 独立验签 ctx(产品 RSAPublicKey2RSA 形态)→ 施加同一 PSS ctrl
static bool MakeVerifyCtxWithPss(CRYPT_EAL_PkeyCtx *signPk, BSL_Param *pssParam,
                                 CRYPT_EAL_PkeyCtx **outPub)
{
    CRYPT_EAL_PkeyPub pubExp = {};
    pubExp.id = CRYPT_PKEY_RSA;
    unsigned char nBuf[512];
    unsigned char eBuf[8];
    pubExp.key.rsaPub.n = nBuf;
    pubExp.key.rsaPub.nLen = sizeof(nBuf);
    pubExp.key.rsaPub.e = eBuf;
    pubExp.key.rsaPub.eLen = sizeof(eBuf);
    if (CRYPT_EAL_PkeyGetPub(signPk, &pubExp) != 0) {
        return false;
    }
    CRYPT_EAL_PkeyCtx *pub = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_RSA);
    if (pub == nullptr) {
        return false;
    }
    if (CRYPT_EAL_PkeySetPub(pub, &pubExp) != 0 ||
        CRYPT_EAL_PkeyCtrl(pub, CRYPT_CTRL_SET_RSA_EMSA_PSS, pssParam, 0) != 0) {
        CRYPT_EAL_PkeyFreeCtx(pub);
        return false;
    }
    *outPub = pub;
    return true;
}
#endif

// ---------------- RSA_3072_SHA512 协商认证算法(PSS/SHA512)组件验证 ----------------
// 握手 TLV(TAG_AUTH_TYPE=1)协商出的增强算法,验签链路 = facade
// RsaVerifyPssSha512 的产品序列:host 私钥对 token 摘要
// PSS(SHA512, MGF1=SHA512, SALTLEN=AUTO)签名,daemon 用白名单公钥
// 以摘要为输入验证。
HWTEST_F(HdcLiteAuthTest, Rsa3072Sha512PssSignVerify_NegotiatedAuthAlgorithm, TestSize.Level1)
{
    constexpr uint32_t RSA3072_BYTES = UT_RSA3072_KEY_BITS / 8;
    constexpr uint32_t SHA512_LEN = 64;

    // daemon: CalcSha512 先算摘要(产品 RsaSignVerify 同序)
    uint8_t token[HdcAuth::RSA_TOKEN_SIZE];
    for (int i = 0; i < HdcAuth::RSA_TOKEN_SIZE; i++) {
        token[i] = static_cast<uint8_t>(0x5A + i);
    }
    unsigned char tokenSha512[SHA512_LEN];
    uint32_t sha512Len = sizeof(tokenSha512);
    ASSERT_TRUE(HdcAuth::CalcSha512(token, sizeof(token), tokenSha512, &sha512Len));
    ASSERT_EQ(sha512Len, SHA512_LEN);

    unsigned char sig[RSA3072_BYTES];
#if defined(HDC_SUPPORT_OPENHITLS)
    CRYPT_EAL_PkeyCtx *pk = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_RSA);
    ASSERT_NE(pk, nullptr);
    ASSERT_TRUE(MakeRsa3072Key(pk));

    // 产品 RsaVerifyPssSha512 的 ctrl 序列(签名侧)
    int32_t pssMdId = CRYPT_MD_SHA512;
    int32_t pssMgfId = CRYPT_MD_SHA512;  // MGF1 hash = signature hash (OpenSSL default)
    int32_t pssSaltLen = CRYPT_RSA_SALTLEN_TYPE_AUTOLEN;
    BSL_Param pssParam[] = {
        {CRYPT_PARAM_RSA_MD_ID, BSL_PARAM_TYPE_INT32, &pssMdId, sizeof(pssMdId), 0},
        {CRYPT_PARAM_RSA_MGF1_ID, BSL_PARAM_TYPE_INT32, &pssMgfId, sizeof(pssMgfId), 0},
        {CRYPT_PARAM_RSA_SALTLEN, BSL_PARAM_TYPE_INT32, &pssSaltLen, sizeof(pssSaltLen), 0},
        BSL_PARAM_END
    };
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pk, CRYPT_CTRL_SET_RSA_EMSA_PSS, pssParam, 0), 0);

    // host: PkeySignData(摘要输入)出 PSS 签名
    uint32_t sigLen = sizeof(sig);
    ASSERT_EQ(CRYPT_EAL_PkeySignData(pk, tokenSha512, sizeof(tokenSha512), sig, &sigLen), 0);
    ASSERT_EQ(sigLen, RSA3072_BYTES);

    // daemon: 公钥独立 ctx + 同一 PSS ctrl + PkeyVerifyData
    CRYPT_EAL_PkeyCtx *pub = nullptr;
    ASSERT_TRUE(MakeVerifyCtxWithPss(pk, pssParam, &pub));
    EXPECT_EQ(CRYPT_EAL_PkeyVerifyData(pub, tokenSha512, sizeof(tokenSha512), sig, sigLen), 0);

    // 篡改摘要必须失败(与板上真实拒绝行为同构)
    tokenSha512[0] ^= 0xFF;
    EXPECT_NE(CRYPT_EAL_PkeyVerifyData(pub, tokenSha512, sizeof(tokenSha512), sig, sigLen), 0);

    CRYPT_EAL_PkeyFreeCtx(pub);
    CRYPT_EAL_PkeyFreeCtx(pk);
#elif defined(HDC_SUPPORT_MBEDTLS)
    HdcAuth::HdcPkeyCtx *pk = HdcAuth::PkeyNewRsaCtx();
    ASSERT_NE(pk, nullptr);
    ASSERT_TRUE(UtGenRsaKeyBits(pk, UT_RSA3072_KEY_BITS));
    auto *drbg = static_cast<mbedtls_ctr_drbg_context *>(HdcAuth::GetCtrDrbg());
    ASSERT_NE(drbg, nullptr);
    mbedtls_rsa_context *rsa = mbedtls_pk_rsa(*pk);
    ASSERT_EQ(mbedtls_rsa_set_padding(rsa, MBEDTLS_RSA_PKCS_V21, MBEDTLS_MD_SHA512), 0);

    // host: PSS 签名(摘要输入)
    ASSERT_EQ(mbedtls_rsa_rsassa_pss_sign(rsa, HdcAuth::RandomCb, drbg, MBEDTLS_MD_SHA512,
        sizeof(tokenSha512), tokenSha512, sig), 0);

    // daemon: 产品门面路径(pk_verify_ext, salt AUTO)
    std::string sidMask = "ut-rsa3072";
    EXPECT_TRUE(HdcAuth::RsaVerifyPssSha512(pk, tokenSha512, sizeof(tokenSha512),
        sig, sizeof(sig), sidMask));

    // 篡改摘要必须失败(与板上真实拒绝行为同构)
    tokenSha512[0] ^= 0xFF;
    EXPECT_FALSE(HdcAuth::RsaVerifyPssSha512(pk, tokenSha512, sizeof(tokenSha512),
        sig, sizeof(sig), sidMask));

    HdcAuth::PkeyFreeCtx(pk);
#endif
}
} // namespace Hdc
