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
// Tier 0: utils_lite/auth.{h,cpp} — daemon-side OpenHiTLS auth path (crypto
// round 3: OpenSSL -> mbedTLS -> OpenHiTLS, see OPENHITLS_MIGRATION.md).
#include <gtest/gtest.h>

#include "auth.h"
#include "securec.h"
#include "crypt_eal_rand.h"
#include "crypt_eal_md.h"
#include "crypt_eal_pkey.h"
#include "crypt_params_key.h"
#include "bsl_params.h"
#include "hitls_cert_init.h"

using namespace testing::ext;
using namespace testing;

// internal to auth.cpp (not in auth.h), external linkage — declared for testing
namespace HdcAuth {
bool RSAPublicKey2RSA(const uint8_t *keyBuf, CRYPT_EAL_PkeyCtx **outCtx);
} // namespace HdcAuth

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

// build the PEM SubjectPublicKeyInfo body from the exported n/e (the inverse of
// auth.cpp ParsePemRsaPubkey's DER walk): the fixed-shape RSA SPKI template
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

    // base64 (BSL) + PEM_LINE_WIDTH-char PEM wrapping
    std::vector<char> b64(spki.size() * BASE64_UNIT_CHARS + BASE64_UNIT_CHARS, 0);
    uint32_t b64Len = static_cast<uint32_t>(b64.size());
    if (BSL_BASE64_Encode(spki.data(), static_cast<uint32_t>(spki.size()), b64.data(), &b64Len) != 0) {
        return "";
    }
    std::string body(b64.data(), b64Len);
    std::string pem = "-----BEGIN PUBLIC KEY-----\n";
    for (size_t i = 0; i < body.size(); i += PEM_LINE_WIDTH) {
        pem += body.substr(i, PEM_LINE_WIDTH) + "\n";
    }
    pem += "-----END PUBLIC KEY-----\n";
    return pem;
}
// convenience: build the PEM directly from a generated key context
std::string UtBuildPemSpki(CRYPT_EAL_PkeyCtx *ctx)
{
    CRYPT_EAL_PkeyPub pub = {};
    pub.id = CRYPT_PKEY_RSA;
    unsigned char nBuf[512];
    unsigned char eBuf[8];
    pub.key.rsaPub.n = nBuf;
    pub.key.rsaPub.nLen = sizeof(nBuf);
    pub.key.rsaPub.e = eBuf;
    pub.key.rsaPub.eLen = sizeof(eBuf);
    if (CRYPT_EAL_PkeyGetPub(ctx, &pub) != 0) {
        return "";
    }
    return UtBuildPemSpki(pub.key.rsaPub.n, pub.key.rsaPub.nLen, pub.key.rsaPub.e,
        pub.key.rsaPub.eLen);
}
} // namespace

class HdcLiteAuthTest : public testing::Test {
public:
    static void SetUpTestCase(void) {}
    static void TearDownTestCase(void) {}
    // RSA keygen/PkeySign 依赖 openhitls 全局随机数(RandInit 后才 working);
    // 单测过滤跑批时前面的 SecureRandom 用例可能不执行,这里统一触发初始化
    void SetUp() override
    {
        EXPECT_EQ(HITLS_CertMethodInit(), 0);  // TLS13 配置工厂依赖证书管理器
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

// ---------------- RsaPubkeyEncryptPsk: PEM -> OAEP -> base64 (doc loop D) ----------------

HWTEST_F(HdcLiteAuthTest, RsaPubkeyEncryptPsk_OaepRoundtripOnOpenHitls, TestSize.Level1)
{
    CRYPT_EAL_PkeyCtx *pk = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_RSA);
    ASSERT_NE(pk, nullptr);
    ASSERT_TRUE(UtGenRsaKey(pk));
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

    std::string pem = UtBuildPemSpki(pk);
    printf("  [dbg] pem.len=%zu\n  [dbg] PEM_START%sPEM_END\n", pem.size(), pem.c_str());

    unsigned char psk[32];
    for (int i = 0; i < 32; i++) {
        psk[i] = static_cast<unsigned char>(i);
    }
    unsigned char encoded[512] = { 0 };
    int encLen = HdcAuth::RsaPubkeyEncryptPsk(psk, sizeof(psk), encoded, sizeof(encoded), pem);
    ASSERT_GT(encLen, 0);
    EXPECT_EQ(encLen % 4, 0); // base64 quad boundary

    unsigned char cipher[512] = { 0 };
    uint32_t cipherLen = sizeof(cipher);
    ASSERT_EQ(BSL_BASE64_Decode(reinterpret_cast<const char *>(encoded), static_cast<uint32_t>(encLen),
        cipher, &cipherLen) == 0, true);
    unsigned char plain[64] = { 0 };
    uint32_t plainLen = sizeof(plain);
    ASSERT_EQ(CRYPT_EAL_PkeyDecrypt(pk, cipher, cipherLen, plain, &plainLen), 0);
    ASSERT_EQ(plainLen, sizeof(psk));
    EXPECT_EQ(memcmp(plain, psk, sizeof(psk)), 0);

    CRYPT_EAL_PkeyFreeCtx(pk);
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
    CRYPT_EAL_PkeyCtx *pk = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_RSA);
    ASSERT_NE(pk, nullptr);
    ASSERT_TRUE(UtGenRsaKey(pk));
    std::string pem = UtBuildPemSpki(pk);
    unsigned char psk[32] = { 0 };
    unsigned char out[8] = { 0 }; // far below the base64 size of a 256B cipher
    EXPECT_EQ(HdcAuth::RsaPubkeyEncryptPsk(psk, sizeof(psk), out, sizeof(out), pem), -1);
    CRYPT_EAL_PkeyFreeCtx(pk);
}

// ---------------- legacy RSAPublicKey struct -> OpenHiTLS (doc loop C) ----------------

HWTEST_F(HdcLiteAuthTest, RsaPublicKey2RSA_LegacyStructVerifyRoundtrip, TestSize.Level1)
{
    CRYPT_EAL_PkeyCtx *pk = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_RSA);
    ASSERT_NE(pk, nullptr);
    ASSERT_TRUE(UtGenRsaKey(pk));
    unsigned char nBE[UT_RSA_KEY_BITS / 8]; // 2048-bit 模长 BE 字节
    ASSERT_TRUE(UtExportModulus(pk, nBE, sizeof(nBE)));

    // build the legacy little-endian struct: wordModulusSize=64 (2048bit), e=65537.
    // layout must mirror auth.cpp RSAPublicKey exactly (modulus/rr are RSANUMWORDS
    // =128 words each; only the first 256 bytes of modulus carry the 2048-bit N)
    struct UtKey {
        int wordModulusSize;
        uint32_t rsaN0inv;
        uint32_t modulus[128];
        uint32_t rr[128];
        unsigned long exponent;
    } key = {};
    key.wordModulusSize = UT_RSA_KEY_BITS / 8 / static_cast<int>(sizeof(uint32_t));
    key.exponent = UT_RSA_E_F4;
    Base::ReverseBytes(nBE, sizeof(nBE)); // struct stores little-endian
    if (memcpy_s(key.modulus, sizeof(key.modulus), nBE, sizeof(nBE)) != 0) {
        ADD_FAILURE() << "memcpy_s failed";
        return;
    }

    CRYPT_EAL_PkeyCtx *pub = nullptr;
    ASSERT_TRUE(HdcAuth::RSAPublicKey2RSA(reinterpret_cast<const uint8_t *>(&key), &pub));
    ASSERT_NE(pub, nullptr);

    // AuthVerify's real path: OpenHiTLS PkeyVerify(CRYPT_MD_SHA256, token, 20)
    // (the framework assembles the same DigestInfo the legacy host signed)
    uint8_t token[HdcAuth::RSA_TOKEN_SIZE];
    for (int i = 0; i < HdcAuth::RSA_TOKEN_SIZE; i++) {
        token[i] = static_cast<uint8_t>(0xA0 + i);
    }
    unsigned char sig[512] = { 0 };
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

    CRYPT_EAL_PkeyFreeCtx(pub);
    CRYPT_EAL_PkeyFreeCtx(pk);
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
    key.wordModulusSize = UT_BAD_WORD_SIZE; // not 64 -> rejected by the converter
    key.exponent = UT_RSA_E_F4;
    CRYPT_EAL_PkeyCtx *pub = nullptr;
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
// 生成 RSA3072 密钥(e=65537)
static bool MakeRsa3072Key(CRYPT_EAL_PkeyCtx *pk)
{
    unsigned char e65537[3] = { 0x01, 0x00, 0x01 };
    CRYPT_EAL_PkeyPara para = {};
    para.id = CRYPT_PKEY_RSA;
    para.para.rsaPara.e = e65537;
    para.para.rsaPara.eLen = sizeof(e65537);
    para.para.rsaPara.bits = UT_RSA3072_KEY_BITS;
    if (CRYPT_EAL_PkeySetPara(pk, &para) != 0) {
        return false;
    }
    return CRYPT_EAL_PkeyGen(pk) == 0;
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

// ---------------- RSA_3072_SHA512 协商认证算法(PSS/SHA512)组件验证 ----------------
// 握手 TLV(TAG_AUTH_TYPE=1)协商出的增强算法,验签链路 = daemon.cpp
// SetRsaPssPadding + RsaSignVerify 的产品序列:host 私钥对 token 摘要
// PSS(SHA512, MGF1=SHA512, SALTLEN=AUTO)签名,daemon 用白名单公钥
// PkeyVerifyData(摘要输入,不是 PkeyVerify——后者会再哈希一次)验证。
// 本用例在板端把同一 ctrl 序列走一遍,证明 arm32 openhitls 支持该算法组合。
HWTEST_F(HdcLiteAuthTest, Rsa3072Sha512PssSignVerify_NegotiatedAuthAlgorithm, TestSize.Level1)
{
    constexpr uint32_t RSA3072_BYTES = UT_RSA3072_KEY_BITS / 8;
    constexpr uint32_t SHA512_LEN = 64;

    CRYPT_EAL_PkeyCtx *pk = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_RSA);
    ASSERT_NE(pk, nullptr);
    ASSERT_TRUE(MakeRsa3072Key(pk));

    // 产品 SetRsaPssPadding 的 ctrl 序列(签名侧)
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

    // daemon: CRYPT_EAL_Md(SHA512, token) 先算摘要
    uint8_t token[HdcAuth::RSA_TOKEN_SIZE];
    for (int i = 0; i < HdcAuth::RSA_TOKEN_SIZE; i++) {
        token[i] = static_cast<uint8_t>(0x5A + i);
    }
    unsigned char tokenSha512[SHA512_LEN];
    uint32_t sha512Len = sizeof(tokenSha512);
    ASSERT_EQ(CRYPT_EAL_Md(CRYPT_MD_SHA512, token, sizeof(token), tokenSha512, &sha512Len), 0);
    ASSERT_EQ(sha512Len, SHA512_LEN);

    // host: PkeySignData(摘要输入)出 PSS 签名
    unsigned char sig[RSA3072_BYTES];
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
}
} // namespace Hdc
