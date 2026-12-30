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
#include "crypt_params_key.h"
#include "bsl_params.h"
#include "crypt_eal_rand.h"
// daemon_lite(crypto): OpenSSL fully replaced by third_party/mbedTLS (round 2,
// see MBEDTLS_MIGRATION.md), then by third_party/openhitls EAL (round 3, see
// OPENHITLS_MIGRATION.md). HDC_HOST branches stay removed (L2 src/common/auth.cpp
// keeps owning them).

using namespace Hdc;
#define BIGNUMTOBIT 32

namespace HdcAuth {
// ---------------- shared crypto RNG (ex OpenSSL RAND_priv_bytes) ----------------
// OpenHiTLS has no process-wide default generator bound to these EAL calls; one
// lazily seeded DRBG is shared by GenPsk/RsaPubkeyEncryptPsk. Serialized by
// mutex: the EAL Drbg interfaces are not thread-safe (header note), while the
// OpenSSL RAND_* APIs were.
static std::mutex g_rngMutex;
static bool g_rndReady = false;

// OpenHiTLS 没有进程级默认生成器;随机数统一走 CRYPT_EAL_RandInit/Randbytes。
// RandInit 内部完成:默认熵源方法 + 种子池(系统熵 getentropy/getrandom/
// /dev/random,加可选硬件熵)+ SHA256 DRBG 实例化 + working 置位。
// 不能用 CRYPT_EAL_DrbgNew(id, nullptr, nullptr) + DrbgSeed:该产物
// working=false 且无熵回调,Seed 必返回 CRYPT_EAL_ERR_RAND_NO_WORKING
// (2026-11-24 hispark_taurus 板上实证,当时 8 个 SSL/Auth 用例因此失败)。
static bool EnsureRandCtx()
{
    std::lock_guard<std::mutex> lock(g_rngMutex);
    if (g_rndReady) {
        return true;
    }
    if (CRYPT_EAL_RandInit(CRYPT_RAND_SHA256, nullptr, nullptr, nullptr, 0) != 0) {
        WRITE_LOG(LOG_FATAL, "CRYPT_EAL_RandInit failed");
        return false;
    }
    g_rndReady = true;
    return true;
}

// ex RAND_priv_bytes(buf, len)
bool SecureRandom(unsigned char *out, size_t len)
{
    if (!EnsureRandCtx()) {
        WRITE_LOG(LOG_FATAL, "SecureRandom: DRBG unavailable (entropy source failed)");
        return false;
    }
    return CRYPT_EAL_Randbytes(out, static_cast<uint32_t>(len)) == 0;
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

// legacy allowlist entries are fixed 2048-bit: CRYPT_EAL_PkeySetPub validates the
// component lengths, and every verify below pins the modulus size to this value
constexpr int LEGACY_PUBKEY_MODULUS_SIZE = 256;

// SPKI walk bounds (DerWalkRsaSpki): the Windows host key is RSA-3072 (nLen = 384)
// — the old n cap reused LEGACY_PUBKEY_MODULUS_SIZE and rejected every handshake
// pubkey; bound only by what OpenHiTLS itself accepts. e is a 32-bit integer
// (e=65537 etc.), at most 4 bytes in the DER INTEGER.
constexpr uint32_t MAX_RSA_MODULUS_SIZE = 512;   // 4096-bit
constexpr uint32_t MAX_RSA_EXPONENT_SIZE = 4;
// OAEP ctrl 的 BSL_Param 实参数：MD_ID + MGF1_ID，数组多留一格放 BSL_PARAM_END
constexpr size_t OAEP_PARAM_COUNT = 2;

bool RSAPublicKey2RSA(const uint8_t *keyBuf, CRYPT_EAL_PkeyCtx **outCtx)
{
    const int pubKeyModulusSize = LEGACY_PUBKEY_MODULUS_SIZE;
    const int pubKeyModulusSizeWords = pubKeyModulusSize / 4;

    const RSAPublicKey *keyStruct = reinterpret_cast<const RSAPublicKey *>(keyBuf);
    bool ret = false;
    uint8_t modulusBuffer[pubKeyModulusSize];
    do {
        if (keyStruct->wordModulusSize != pubKeyModulusSizeWords) {
            break;
        }
        if (memcpy_s(modulusBuffer, sizeof(modulusBuffer), keyStruct->modulus, sizeof(modulusBuffer)) != EOK) {
            break;
        }
        Base::ReverseBytes(modulusBuffer, sizeof(modulusBuffer));

        // ex RSA_new + RSA_set0_key(BN_bin2bn(modulus), BN_new(), BN_new()):
        // public part only (N, E), no private components. CRYPT_EAL_PkeySetPub
        // validates the component lengths (ex mbedtls_rsa_check_pubkey).
        CRYPT_EAL_PkeyPub pub = {};
        pub.id = CRYPT_PKEY_RSA;
        unsigned char eBuf[3] = { 0x01, 0x00, 0x01 }; // 65537 big-endian
        pub.key.rsaPub.e = eBuf;
        pub.key.rsaPub.eLen = sizeof(eBuf);
        pub.key.rsaPub.n = modulusBuffer;
        pub.key.rsaPub.nLen = sizeof(modulusBuffer);
        *outCtx = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_RSA);
        if (*outCtx == nullptr) {
            break;
        }
        if (CRYPT_EAL_PkeySetPub(*outCtx, &pub) != 0) {
            CRYPT_EAL_PkeyFreeCtx(*outCtx);
            *outCtx = nullptr;
            break;
        }
        ret = true;
    } while (0);

    if (!ret) {
        *outCtx = nullptr;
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
    // OpenHiTLS PkeyVerify: 0 = success. Start from "not verified": with 0 here a
    // signature whose length never matches the RSA modulus skipped the verify
    // call and was accepted as verified (auth bypass).
    int childRet = -1;
    while (KeylistIncrement(&listPublicKey, authKeyIndex, &ptr)) {
        CRYPT_EAL_PkeyCtx *key = nullptr;
        if (!RSAPublicKey2RSA((const uint8_t *)ptr, &key)) {
            break;
        }
        // ex RSA_verify(NID_sha256, token, RSA_TOKEN_SIZE, sig, siglen, rsa):
        // the v1.5 signature the legacy host built over DigestInfo(SHA-256) ||
        // SHA-256(token) — OpenHiTLS PkeyVerify(SHA256) assembles the same
        // DigestInfo internally, hashing token first and then checking
        // GetHashLen(pad.mdId)==32 against the digest.
        // openhitls RSA 契约:Sign/Verify 前必须用 SET_RSA_EMSA_PKCSV15 设置
        // sign pad(新 ctx pad.type=0,PkeyVerify 直接返回
        // CRYPT_RSA_PAD_NO_SET_ERROR 0x0103000F;SET_SIGN_MD 只挂在
        // DSA/ECDSA 的 ctrl 上,RSA 走 default 报不支持——2026-11-25 实测)。
        int32_t padMd = CRYPT_MD_SHA256;
        if (CRYPT_EAL_PkeyCtrl(key, CRYPT_CTRL_SET_RSA_EMSA_PKCSV15, &padMd, sizeof(padMd)) != 0) {
            WRITE_LOG(LOG_DEBUG, "AuthVerify set EMSA_PKCSV15 pad failed");
            CRYPT_EAL_PkeyFreeCtx(key);
            break;
        }
        if (siglen == LEGACY_PUBKEY_MODULUS_SIZE) {
            childRet = CRYPT_EAL_PkeyVerify(key, CRYPT_MD_SHA256,
                reinterpret_cast<const uint8_t *>(token), RSA_TOKEN_SIZE,
                reinterpret_cast<const uint8_t *>(sig), static_cast<uint32_t>(siglen));
        }
        CRYPT_EAL_PkeyFreeCtx(key);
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
// Strip the PEM armor ("-----BEGIN/END PUBLIC KEY-----") and base64-decode the
// DER SubjectPublicKeyInfo body into a heap buffer.
static bool DecodePemBody(const string &pem, vector<uint8_t> &der)
{
    auto begin = pem.find("-----BEGIN PUBLIC KEY-----");
    auto bodyBegin = (begin == string::npos) ? string::npos : pem.find('\n', begin);
    auto end = pem.find("-----END PUBLIC KEY-----");
    if (bodyBegin == string::npos || end == string::npos || bodyBegin >= end) {
        WRITE_LOG(LOG_DEBUG, "ParsePemRsaPubkey: PEM armor not found");
        return false;
    }
    string b64;
    b64.reserve(end - bodyBegin);
    for (size_t i = bodyBegin + 1; i < end; i++) {
        if (pem[i] != '\r' && pem[i] != '\n') {
            b64 += pem[i];
        }
    }
    if (b64.empty()) {
        return false;
    }
    // base64 尺寸换算：每 4 个字符编码 3 字节；尾部 +3 覆盖末尾不齐量子的余数
    const size_t scaleOfEncrypt = 4;
    const size_t scaleOfDecrypt = 3;
    der.assign((b64.size() / scaleOfEncrypt) * scaleOfDecrypt + scaleOfDecrypt, 0);
    uint32_t realLen = static_cast<uint32_t>(der.size());
    if (BSL_BASE64_Decode(b64.c_str(), static_cast<uint32_t>(b64.size()), der.data(), &realLen) != 0) {
        WRITE_LOG(LOG_DEBUG, "ParsePemRsaPubkey: base64 decode failed");
        return false;
    }
    der.resize(realLen);
    return true;
}

// Read one DER TLV header at `pos`: expect tag `expectTag`, decode the short- or
// long-form length into `outLen`, advance `pos` past the header. The [walkdbg]
// prints trace the raw wire shape when a hostile/legacy key fails to parse.
static bool DerReadTagLen(const vector<uint8_t> &der, size_t &pos, uint8_t expectTag, size_t &outLen)
{
    // X.690 short-form TLV header is fixed: one tag byte + one length byte;
    // long-form continuation length bytes are validated after decoding `b`
    constexpr size_t minTlvHeaderLen = 2;
    if (pos + minTlvHeaderLen > der.size() || der[pos] != expectTag) {
        printf("  [walkdbg] TAGFAIL pos=%zu byte=%02x expect=%02x size=%zu\n",
            pos, der[pos], expectTag, der.size());
        return false;
    }
    pos++;
    uint8_t b = der[pos++];
    // long-form flag / remaining length-byte count of the first length octet
    constexpr uint8_t derLongFormFlag = 0x80;
    constexpr uint8_t derLenCountMask = 0x7F;
    if ((b & derLongFormFlag) == 0) {
        outLen = b;
    } else {
        size_t numLenBytes = b & derLenCountMask;
        if (numLenBytes == 0 || numLenBytes > sizeof(size_t) || pos + numLenBytes > der.size()) {
            return false;
        }
        outLen = 0;
        for (size_t i = 0; i < numLenBytes; i++) {
            // 大端逐字节装配：每字节左移一个完整字节宽
            constexpr size_t bitsPerByte = 8;
            outLen = (outLen << bitsPerByte) | der[pos++];
        }
    }
    bool ok = outLen <= der.size() - pos;
    printf("  [walkdbg] len=%zu pos=%zu remain=%zu %s\n", outLen, pos,
        der.size() - pos, ok ? "OK" : "OVERFLOW");
    return ok;
}

// walk from the SPKI head to the RSAPublicKey SEQUENCE: SPKI SEQ → skip
// AlgorithmIdentifier content → BIT STRING (unused-bit count must be 0) →
// inner SEQ. On success `pos` sits at the modulus INTEGER and `keySeqLen`
// bounds both INTEGERs.
static bool WalkSpkiToKey(const vector<uint8_t> &der, size_t &pos, size_t &keySeqLen)
{
    size_t seqLen = 0;
    if (!DerReadTagLen(der, pos, 0x30, seqLen)) {  // SubjectPublicKeyInfo SEQUENCE
        return false;
    }
    size_t algLen = 0;
    if (!DerReadTagLen(der, pos, 0x30, algLen)) {  // AlgorithmIdentifier SEQUENCE (OID + NULL)
        return false;
    }
    // DerReadTagLen left pos at the algId CONTENT start — skipping the content
    // wholesale is just pos += algLen. (L1 bugfix: the old `pos = algStart +
    // algLen` measured from the TAG byte and landed two bytes short, inside
    // the OID, so every parse failed with "SPKI walk failed".)
    pos += algLen;
    size_t bitsLen = 0;
    if (!DerReadTagLen(der, pos, 0x03, bitsLen)) { // BIT STRING
        return false;
    }
    if (bitsLen == 0 || der[pos] != 0x00) {  // unused-bit count must be 0
        return false;
    }
    pos++;
    bitsLen--;
    return DerReadTagLen(der, pos, 0x30, keySeqLen) && keySeqLen <= bitsLen;  // RSAPublicKey SEQUENCE
}

// read one bounded DER INTEGER body; on success `pos` ends at the content start
static bool ReadRsaInteger(const vector<uint8_t> &der, size_t &pos, size_t maxLen,
    const uint8_t **out, uint32_t *outLen)
{
    size_t intLen = 0;
    if (!DerReadTagLen(der, pos, 0x02, intLen) || intLen == 0 || intLen > maxLen) {
        return false;
    }
    *out = der.data() + pos;
    *outLen = static_cast<uint32_t>(intLen);
    return true;
}

// Minimal DER walk over the fixed-shape RSA SubjectPublicKeyInfo:
// SEQ { SEQ { OID rsaEncryption, NULL } BIT STRING { 00 SEQ { INTEGER n, INTEGER e } } }
static bool DerWalkRsaSpki(const vector<uint8_t> &der, const uint8_t **n, uint32_t *nLen,
    const uint8_t **e, uint32_t *eLen)
{
    size_t pos = 0;
    size_t keySeqLen = 0;
    printf("  [walkdbg] der.size=%zu\n", der.size());
    if (!WalkSpkiToKey(der, pos, keySeqLen)) {
        return false;
    }
    if (!ReadRsaInteger(der, pos, keySeqLen, n, nLen)) {  // INTEGER n
        return false;
    }
    pos += *nLen;  // advance past the modulus content (raw length, pre-strip)
    if ((*n)[0] == 0x00) {  // strip the sign byte
        (*n)++;
        (*nLen)--;
    }
    if (*nLen == 0 || *nLen > MAX_RSA_MODULUS_SIZE) {
        return false;
    }
    if (!ReadRsaInteger(der, pos, MAX_RSA_EXPONENT_SIZE, e, eLen)) {  // INTEGER e
        return false;
    }
    return true;
}

bool ParsePemRsaPubkey(const string &pem, CRYPT_EAL_PkeyCtx *pubkey)
{
    vector<uint8_t> der;
    if (!DecodePemBody(pem, der)) {
        return false;
    }
    const uint8_t *n = nullptr;
    const uint8_t *e = nullptr;
    uint32_t nLen = 0;
    uint32_t eLen = 0;
    if (!DerWalkRsaSpki(der, &n, &nLen, &e, &eLen)) {
        WRITE_LOG(LOG_DEBUG, "ParsePemRsaPubkey: SPKI walk failed");
        return false;
    }
    CRYPT_EAL_PkeyPub pub = {};
    pub.id = CRYPT_PKEY_RSA;
    pub.key.rsaPub.e = const_cast<uint8_t *>(e);
    pub.key.rsaPub.eLen = eLen;
    pub.key.rsaPub.n = const_cast<uint8_t *>(n);
    pub.key.rsaPub.nLen = nLen;
    if (CRYPT_EAL_PkeySetPub(pubkey, &pub) != 0) {
        WRITE_LOG(LOG_DEBUG, "ParsePemRsaPubkey: SetPub failed");
        return false;
    }
    return true;
}

// ex RSA_default_md:OAEP+SHA-1(the OpenSSL/RSA_public_encrypt default)。
// OpenHiTLS 的 OAEP ctrl 不接受 nullptr,需要 BSL_Param 数组(MD_ID + MGF1_ID)
// —— mbedtls 时代的 nullptr 用法在其上报 CRYPT_NULL_INPUT(R3 迁移漏项,2026-11-24 实测)。
static int32_t SetOaepSha1Padding(CRYPT_EAL_PkeyCtx *key)
{
    int32_t mdId = CRYPT_MD_SHA1;
    int32_t mgfId = CRYPT_MD_SHA1;
    BSL_Param params[OAEP_PARAM_COUNT + 1];
    (void)BSL_PARAM_InitValue(&params[0], CRYPT_PARAM_RSA_MD_ID,
        BSL_PARAM_TYPE_INT32, &mdId, sizeof(mdId));
    (void)BSL_PARAM_InitValue(&params[1], CRYPT_PARAM_RSA_MGF1_ID,
        BSL_PARAM_TYPE_INT32, &mgfId, sizeof(mgfId));
    params[OAEP_PARAM_COUNT] = BSL_PARAM_END;
    return CRYPT_EAL_PkeyCtrl(key, CRYPT_CTRL_SET_RSA_RSAES_OAEP, params, sizeof(params));
}

int RsaPubkeyEncryptPsk(const unsigned char* in, int inLen, unsigned char* out, int outBufSize, const string& pubkey)
{
    int outLen = -1;
    // ParsePemRsaPubkey 的契约是"传入已就绪的 ctx"(见 daemon.cpp AuthVerify 的
    // 用法:先 PkeyNewCtx 再解析)。原实现传了未初始化的 nullptr,
    // SetPub 报 CRYPT_NULL_INPUT → "SetPub failed" → OAEP 加密必失败
    // (2026-11-25 板上实证,R3 迁移漏项)。
    CRYPT_EAL_PkeyCtx *key = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_RSA);
    do {
        if (key == nullptr) {
            WRITE_LOG(LOG_FATAL, "RsaPubkeyEncryptPsk new ctx failed");
            break;
        }
        if (!ParsePemRsaPubkey(pubkey, key) || key == nullptr) {
            WRITE_LOG(LOG_FATAL, "RsaPubkeyEncryptPsk parse pubkey failed");
            break;
        }
        if (SetOaepSha1Padding(key) != 0) {
            WRITE_LOG(LOG_FATAL, "RsaPubkeyEncryptPsk set padding failed");
            break;
        }
        unsigned char encryptedBuf[BUF_SIZE_DEFAULT2] = { 0 };
        uint32_t encryptedBufSize = sizeof(encryptedBuf);
        int32_t encRet = CRYPT_EAL_PkeyEncrypt(key, in, static_cast<uint32_t>(inLen), encryptedBuf,
            &encryptedBufSize);
        if (encRet != 0) {
            // 诊断:板上 OAEP 加密失败时能直接看到 openhitls 错误码(0x0103xxxx)
            WRITE_LOG(LOG_FATAL, "encrypt PreShared Key failed ret=0x%X", encRet);
            printf("  [auth] PkeyEncrypt ret=0x%X\n", encRet);
            break;
        }
        int encSize = static_cast<int>(encryptedBufSize);
        if (outBufSize < ((encSize + 2) / 3 * 4)) {  // (x+2)/3*4 base64 encode size
            WRITE_LOG(LOG_FATAL, "encrypt PreShared Key failed, encryptedBufSize: %d", encSize);
            break;
        }
        // ex EVP_EncodeBlock
        uint32_t encodeLen = static_cast<uint32_t>(outBufSize);
        if (BSL_BASE64_Encode(encryptedBuf, static_cast<uint32_t>(encSize),
            reinterpret_cast<char *>(out), &encodeLen) != 0) {
            WRITE_LOG(LOG_FATAL, "base64 encode PreShared Key failed");
            break;
        }
        outLen = static_cast<int>(encodeLen);
    } while (0);

    if (key != nullptr) {
        CRYPT_EAL_PkeyFreeCtx(key);
    }
    return outLen;
}
}
