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
#ifndef HDC_AUTH_H
#define HDC_AUTH_H
#include "common.h"

// If these functions occupy too high a load, you can consider placing them in a thread for execution, and perform
// subsequent processing in the callback directly after completion.
// daemon_lite(mbedtls): HDC_HOST branches (keygen/sign/PEM-write host flows) were
// removed in the OpenSSL -> mbedTLS round; the L2 src/common/auth.cpp owns those
// paths. Only daemon-side verify/PSK-encrypt code remains here, see MBEDTLS_MIGRATION.md.
namespace HdcAuth {
const uint8_t RSA_TOKEN_SIZE = 20;  // SHA_DIGEST_LENGTH
// in daemon out=RSAPublicKey*
bool KeylistIncrement(list<void *> *listKey, uint8_t &authKeyIndex, void **out);
void FreeKey(bool publicOrPrivate, list<void *> *listKey);

// shared CTR-DRBG (ex OpenSSL RAND_priv_bytes / RNG callbacks), mbedtls types stay internal
void *GetCtrDrbg();
int RandomCb(void *ctx, unsigned char *out, size_t len);  // mbedtls f_rng compatible
bool SecureRandom(unsigned char *out, size_t len);

int RsaPubkeyEncryptPsk(const unsigned char* in, int inLen, unsigned char* out, int outBufSize, const string& pubkey);

// daemon
bool AuthVerify(uint8_t *token, uint8_t *sig, int siglen);
}
#endif
