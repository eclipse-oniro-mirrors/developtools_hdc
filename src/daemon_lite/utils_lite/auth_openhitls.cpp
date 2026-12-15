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
// daemon_lite(crypto): OpenHiTLS backend for the auth.h facade. Bodies moved
// verbatim from the pre-split auth.cpp (crypto round 3, board-verified
// 2026-11-24/25 — do not casually rework the ctrl sequences; every padding
// ctrl needs an explicit BSL_Param, nullptr reports CRYPT_NULL_INPUT, and
// PkeyVerify vs PkeyVerifyData differ in message vs digest input, see
// OPENHITLS_MIGRATION.md).
#include "auth.h"
#include "crypt_params_key.h"
#include "bsl_params.h"
#include "crypt_eal_rand.h"

using namespace Hdc;

namespace HdcAuth {
// ---------------- shared crypto RNG (ex OpenSSL RAND_priv_bytes) ----------------
// OpenHiTLS has no process-wide default generator bound to these EAL calls; one
// lazily seeded DRBG is shared by GenPsk/RsaPubkeyEncryptPsk. Serialized by
// mutex: the EAL Drbg interfaces are not thread-safe (header note), while the
// OpenSSL RAND_* APIs were.
static std::mutex g_rngMutex;
static bool g_rndReady = false;

// OpenHiTLS has no process-wide default generator; all randomness goes
// through CRYPT_EAL_RandInit/Randbytes: default entropy source + seed pool
// (getentropy/getrandom//dev/random, optional hw entropy) + a SHA256 DRBG
// with working=true. Do NOT use CRYPT_EAL_DrbgNew(id, nullptr, nullptr) +
// DrbgSeed: that leaves working=false with no entropy callback, so Seed
// always returns CRYPT_EAL_ERR_RAND_NO_WORKING (board-verified 2026-11-24
// on hispark_taurus; it broke 8 SSL/Auth cases).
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

// ---------------- pkey facade ----------------

HdcPkeyCtx *PkeyNewRsaCtx()
{
    return CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_RSA);
}

void PkeyFreeCtx(HdcPkeyCtx *pubkey)
{
    if (pubkey != nullptr) {
        CRYPT_EAL_PkeyFreeCtx(pubkey);
    }
}

uint32_t RsaGetKeyLen(HdcPkeyCtx *pubkey)
{
    return CRYPT_EAL_PkeyGetKeyLen(pubkey);
}

bool CalcSha256(const uint8_t *in, size_t inLen, uint8_t *out, uint32_t *outLen)
{
    return CRYPT_EAL_Md(CRYPT_MD_SHA256, in, inLen, out, outLen) == 0;
}

bool CalcSha512(const uint8_t *in, size_t inLen, uint8_t *out, uint32_t *outLen)
{
    return CRYPT_EAL_Md(CRYPT_MD_SHA512, in, inLen, out, outLen) == 0;
}

// SPKI walk bounds (DerWalkRsaSpki): the Windows host key is RSA-3072 (nLen = 384)
// — the old n cap reused LEGACY_PUBKEY_MODULUS_SIZE and rejected every handshake
// pubkey; bound only by what OpenHiTLS itself accepts. e is a 32-bit integer
// (e=65537 etc.), at most 4 bytes in the DER INTEGER.
constexpr uint32_t MAX_RSA_MODULUS_SIZE = 512;   // 4096-bit
constexpr uint32_t MAX_RSA_EXPONENT_SIZE = 4;
// OAEP ctrl takes BSL_Param args: MD_ID + MGF1_ID, one extra slot for BSL_PARAM_END
constexpr size_t OAEP_PARAM_COUNT = 2;

bool RSAPublicKey2RSA(const uint8_t *keyBuf, HdcPkeyCtx **outCtx)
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
        HdcPkeyCtx *key = nullptr;
        if (!RSAPublicKey2RSA((const uint8_t *)ptr, &key)) {
            break;
        }
        // ex RSA_verify(NID_sha256, token, RSA_TOKEN_SIZE, sig, siglen, rsa):
        // the v1.5 signature the legacy host built over DigestInfo(SHA-256) ||
        // SHA-256(token) — OpenHiTLS PkeyVerify(SHA256) assembles the same
        // DigestInfo internally, hashing token first and then checking
        // GetHashLen(pad.mdId)==32 against the digest.
        // openhitls RSA contract: set the sign pad via SET_RSA_EMSA_PKCSV15
        // before Sign/Verify — a fresh ctx has pad.type=0 so PkeyVerify
        // returns CRYPT_RSA_PAD_NO_SET_ERROR 0x0103000F; SET_SIGN_MD exists
        // only on DSA/ECDSA ctrls, RSA via default reports unsupported
        // (tested 2026-11-25).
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
    // base64 size: every 4 chars encode 3 bytes; trailing +3 covers a partial final quantum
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
            // Big-endian assembly: shift in one full byte-width per byte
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

bool ParsePemRsaPubkey(const string &pem, HdcPkeyCtx *pubkey)
{
    if (pubkey == nullptr) {
        return false;
    }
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

// ex RSA_default_md:OAEP+SHA-1(the OpenSSL/RSA_public_encrypt default).
// OpenHiTLS's OAEP ctrl rejects nullptr and needs a BSL_Param array
// (MD_ID + MGF1_ID); the mbedtls-era nullptr usage reports CRYPT_NULL_INPUT
// (missed in the R3 migration, board-tested 2026-11-24).
static int32_t SetOaepSha1Padding(HdcPkeyCtx *key)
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

int RsaPubkeyEncryptPsk(const unsigned char *in, int inLen, unsigned char *out, int outBufSize, const string &pubkey)
{
    int outLen = -1;
    // ParsePemRsaPubkey expects an already-ready ctx (see AuthVerify in
    // daemon.cpp: PkeyNewRsaCtx first, then parse). The old code passed an
    // uninitialized nullptr, so SetPub returned CRYPT_NULL_INPUT →
    // "SetPub failed" → OAEP encryption always failed (board 2026-11-25, R3 miss).
    HdcPkeyCtx *key = PkeyNewRsaCtx();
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
            // Diagnostics: on-board OAEP failures surface the openhitls error code (0x0103xxxx)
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

    PkeyFreeCtx(key);
    return outLen;
}

// RSASSA-PSS / SHA-512 verify, any salt length accepted (ex
// EVP_PKEY_CTX_set_rsa_padding(RSA_PKCS1_PSS_PADDING) +
// set_rsa_pss_saltlen(RSA_PSS_SALTLEN_AUTO)). OpenHiTLS's
// CRYPT_CTRL_SET_RSA_EMSA_PSS requires an explicit BSL_Param list —
// val==NULL returns CRYPT_NULL_INPUT (rsa_ctrl.c RsaSetPss), which is
// what silently kept PSS unset and failed every host auth. saltLen
// AUTO(-3) makes the verify recover the salt length from the signature.
bool RsaVerifyPssSha512(HdcPkeyCtx *pubkey, const uint8_t *digest, uint32_t digestLen,
    const uint8_t *sig, uint32_t sigLen, const string &sessionIdMaskStr)
{
    int32_t pssMdId = CRYPT_MD_SHA512;
    int32_t pssMgfId = CRYPT_MD_SHA512;  // MGF1 hash = signature hash (OpenSSL default)
    int32_t pssSaltLen = CRYPT_RSA_SALTLEN_TYPE_AUTOLEN;
    BSL_Param pssParam[] = {
        {CRYPT_PARAM_RSA_MD_ID, BSL_PARAM_TYPE_INT32, &pssMdId, sizeof(pssMdId), 0},
        {CRYPT_PARAM_RSA_MGF1_ID, BSL_PARAM_TYPE_INT32, &pssMgfId, sizeof(pssMgfId), 0},
        {CRYPT_PARAM_RSA_SALTLEN, BSL_PARAM_TYPE_INT32, &pssSaltLen, sizeof(pssSaltLen), 0},
        BSL_PARAM_END
    };
    if (CRYPT_EAL_PkeyCtrl(pubkey, CRYPT_CTRL_SET_RSA_EMSA_PSS, pssParam, 0) != 0) {
        WRITE_LOG(LOG_FATAL, "set PSS padding failed for session %s", sessionIdMaskStr.c_str());
        return false;
    }
    // ex EVP_PKEY_verify(ctx, sig, sigLen, digest, digestLen): `digest` is the
    // already-computed SHA-512 of the token, so it must go through
    // PkeyVerifyData (method CRYPT_RSA_VerifyData, digest input). The plain
    // PkeyVerify (CRYPT_RSA_Verify) hashes `data` with the md id AGAIN before
    // verifying — passing the digest there double-hashed and never matched.
    if (CRYPT_EAL_PkeyVerifyData(pubkey, digest, digestLen, sig, sigLen) != 0) {
        WRITE_LOG(LOG_FATAL, "verify failed for session %s", sessionIdMaskStr.c_str());
        return false;
    }
    return true;
}

// legacy RSA_ENCRYPT path: ex RSA_public_decrypt(PKCS1) + compare — the client
// "signs" the raw token with RSA_private_encrypt(PKCS1), i.e. the v1.5 block
// over raw data. OpenHiTLS has no MD_NONE flavor: with NO_PADDING the verify
// recovers the raw block and compares it against the expected payload (same
// recover+compare semantics). Known-broken legacy path (openhitls verify
// dispatch has no NO_PAD case) — kept faithful to the pre-split behavior.
bool RsaVerifyNoPadLegacy(HdcPkeyCtx *pubkey, const uint8_t *token, size_t tokenLen,
    const uint8_t *sig, uint32_t sigLen, const string &sessionIdMaskStr)
{
    if (CRYPT_EAL_PkeyCtrl(pubkey, CRYPT_CTRL_SET_NO_PADDING, nullptr, 0) != 0) {
        WRITE_LOG(LOG_FATAL, "set NO_PADDING failed for session %s", sessionIdMaskStr.c_str());
        return false;
    }
    if (CRYPT_EAL_PkeyVerify(pubkey, CRYPT_MD_SHA512, token, tokenLen, sig, sigLen) != 0) {
        WRITE_LOG(LOG_FATAL, "decrypt failed for session %s", sessionIdMaskStr.c_str());
        return false;
    }
    return true;
}
} // namespace HdcAuth
