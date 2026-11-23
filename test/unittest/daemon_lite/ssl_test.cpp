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
// Tier 0 first batch: utils_lite/hdc_ssl.{h,cpp} — the mbedtls migration path.
// The TLS1.3-PSK loopback and WANT_READ semantics below turn the one-shot local
// verification described in MBEDTLS_MIGRATION.md §5 into committed unit tests.
#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <mbedtls/debug.h>

#include "auth.h"
#include "hdc_ssl.h"
#include "securec.h"

using namespace testing::ext;
using namespace testing;

namespace Hdc {
namespace {
// mbedtls debug hook (host build compiles MBEDTLS_DEBUG_C): prints to stderr
void UTDbgHook(mbedtls_ssl_config *conf)
{
#ifdef MBEDTLS_DEBUG_C
    mbedtls_ssl_conf_dbg(conf, [](void *, int, const char *file, int line, const char *msg) {
        fprintf(stderr, "mbedtls[%s:%d]: %s", file, line, msg);
    }, nullptr);
    mbedtls_debug_set_threshold(2);
#endif
}

// concrete endpoints mirroring daemon_ssl.cpp (server) and the L2 host side
// (client): TLS1.3 PSK-only, identity/psk from define.h
class UTServerSSL : public HdcSSLBase {
public:
    explicit UTServerSSL(SSLInfoPtr info) : HdcSSLBase(info) {}

protected:
    bool SetPsk() override
    {
        UTDbgHook(&sslConf);
        if (mbedtls_ssl_conf_psk(&sslConf, preSharedKey, BUF_SIZE_PSK,
            reinterpret_cast<const unsigned char *>(STR_PSK_IDENTITY.c_str()),
            STR_PSK_IDENTITY.size()) != 0) {
            return false;
        }
#ifdef MBEDTLS_SSL_PROTO_TLS1_3
        mbedtls_ssl_conf_tls13_key_exchange_modes(&sslConf, MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_PSK);
#endif
        return true;
    }
    int SetSSLEndpoint() override { return MBEDTLS_SSL_IS_SERVER; }
};

class UTClientSSL : public HdcSSLBase {
public:
    explicit UTClientSSL(SSLInfoPtr info) : HdcSSLBase(info) {}

protected:
    bool SetPsk() override
    {
        UTDbgHook(&sslConf);
        if (mbedtls_ssl_conf_psk(&sslConf, preSharedKey, BUF_SIZE_PSK,
            reinterpret_cast<const unsigned char *>(STR_PSK_IDENTITY.c_str()),
            STR_PSK_IDENTITY.size()) != 0) {
            return false;
        }
#ifdef MBEDTLS_SSL_PROTO_TLS1_3
        mbedtls_ssl_conf_tls13_key_exchange_modes(&sslConf, MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_PSK);
#endif
        return true;
    }
    int SetSSLEndpoint() override { return MBEDTLS_SSL_IS_CLIENT; }
};

HdcSSLInfo MakeSSLInfo(bool isDaemon)
{
    return HdcSSLInfo{ isDaemon, 0x11223344, string(TLS_AES_128_GCM_SHA256) };
}

// fixed 32B psk so both endpoints agree without a key exchange
void FillTestPsk(HdcSSLBase &ssl, uint8_t seed)
{
    unsigned char psk[BUF_SIZE_PSK];
    for (int i = 0; i < BUF_SIZE_PSK; i++) {
        psk[i] = static_cast<unsigned char>(seed + i);
    }
    ASSERT_TRUE(ssl.InputPsk(psk, BUF_SIZE_PSK));
}
} // namespace

class HdcLiteSSLTest : public testing::Test {
public:
    static void SetUpTestCase(void) {}
    static void TearDownTestCase(void) {}
    void SetUp() {}
    void TearDown() {}
};

// ---------------- HdcMemBio (mbedtls has no BIO: this replaces the OpenSSL pair) ----------------

HWTEST_F(HdcLiteSSLTest, MemBio_WriteReadRoundtrip, TestSize.Level1)
{
    HdcMemBio bio;
    const unsigned char in[] = "hdc lite mem bio";
    ASSERT_EQ(bio.Write(in, sizeof(in)), static_cast<int>(sizeof(in)));
    unsigned char out[sizeof(in)] = { 0 };
    ASSERT_EQ(bio.Read(out, sizeof(out)), static_cast<int>(sizeof(in)));
    EXPECT_EQ(memcmp(in, out, sizeof(in)), 0);
    // drained: read returns 0, not EOF-error
    EXPECT_EQ(bio.Read(out, sizeof(out)), 0);
    EXPECT_EQ(bio.Pending(), static_cast<size_t>(0));
}

HWTEST_F(HdcLiteSSLTest, MemBio_PartialReadKeepsPending, TestSize.Level1)
{
    HdcMemBio bio;
    const unsigned char in[] = "0123456789";
    ASSERT_EQ(bio.Write(in, sizeof(in)), static_cast<int>(sizeof(in)));
    unsigned char out[4] = { 0 };
    ASSERT_EQ(bio.Read(out, 4), 4);
    EXPECT_EQ(memcmp(out, "0123", 4), 0);
    EXPECT_EQ(bio.Pending(), static_cast<size_t>(sizeof(in) - 4));
    // consume the rest in two steps
    ASSERT_EQ(bio.Read(out, 4), 4);
    EXPECT_EQ(memcmp(out, "4567", 4), 0);
    ASSERT_EQ(bio.Read(out, 4), 3); // "89\0"
    EXPECT_EQ(bio.Pending(), static_cast<size_t>(0));
}

HWTEST_F(HdcLiteSSLTest, MemBio_ResetDiscardsData, TestSize.Level1)
{
    HdcMemBio bio;
    const unsigned char in[] = "stale";
    ASSERT_EQ(bio.Write(in, sizeof(in)), static_cast<int>(sizeof(in)));
    bio.Reset();
    EXPECT_EQ(bio.Pending(), static_cast<size_t>(0));
    unsigned char out[8] = { 0 };
    EXPECT_EQ(bio.Read(out, sizeof(out)), 0);
}

// ---------------- HdcSSLBase helpers ----------------

HWTEST_F(HdcLiteSSLTest, GetSSLBufLen_CoversHeadPerBlock, TestSize.Level1)
{
    // every 16K block carries one SSL record head
    EXPECT_EQ(HdcSSLBase::GetSSLBufLen(1), 1 + BUF_SIZE_SSL_HEAD);
    EXPECT_EQ(HdcSSLBase::GetSSLBufLen(BUF_SIZE_DEFAULT16),
        static_cast<int>(BUF_SIZE_DEFAULT16 + BUF_SIZE_SSL_HEAD));
    EXPECT_EQ(HdcSSLBase::GetSSLBufLen(BUF_SIZE_DEFAULT16 + 1),
        static_cast<int>(BUF_SIZE_DEFAULT16 + 1 + 2 * BUF_SIZE_SSL_HEAD));
    EXPECT_GT(HdcSSLBase::GetSSLBufLen(100), 100);
    // bufLen=0 quirk (pinned, callers never pass it): (0-1) promotes to
    // unsigned and wraps, giving one head per 16K of 0xFFFFFFFF
    EXPECT_EQ(HdcSSLBase::GetSSLBufLen(0),
        static_cast<int>((0xFFFFFFFFu / BUF_SIZE_DEFAULT16 + 1u) * BUF_SIZE_SSL_HEAD));
}

HWTEST_F(HdcLiteSSLTest, Psk_InputOverlongRejected, TestSize.Level1)
{
    HdcSSLInfo info = MakeSSLInfo(true);
    UTServerSSL ssl(&info);
    unsigned char overlong[BUF_SIZE_PSK + 1] = { 0 };
    EXPECT_FALSE(ssl.InputPsk(overlong, sizeof(overlong)));
    // boundary value is accepted
    unsigned char exact[BUF_SIZE_PSK] = { 0 };
    EXPECT_TRUE(ssl.InputPsk(exact, BUF_SIZE_PSK));
}

HWTEST_F(HdcLiteSSLTest, Psk_GenThenClear, TestSize.Level1)
{
    HdcSSLInfo info = MakeSSLInfo(true);
    UTServerSSL ssl(&info);
    EXPECT_TRUE(ssl.GenPsk());
    EXPECT_TRUE(ssl.ClearPsk());
    EXPECT_EQ(ssl.preSharedKey[0], 0); // -fno-access-control, same as L2 UT style
}

// ---------------- TLS1.3 PSK loopback (MBEDTLS_MIGRATION.md §5) ----------------

HWTEST_F(HdcLiteSSLTest, Handshake_NoPeerData_WantReadNotEof, TestSize.Level1)
{
    // BioRecvCb must translate "empty" to WANT_READ: returning 0 would read as
    // EOF and kill the handshake (OpenSSL BIO semantics kept)
    HdcSSLInfo cInfo = MakeSSLInfo(false);
    UTClientSSL client(&cInfo);
    FillTestPsk(client, 1);
    ASSERT_EQ(client.InitSSL(), RET_SUCCESS);
    EXPECT_EQ(client.DoHandshake(), MBEDTLS_ERR_SSL_WANT_READ);
    EXPECT_FALSE(client.IsHandshakeFinish());
}

HWTEST_F(HdcLiteSSLTest, Tls13Psk_Loopback_HandshakeAndAppData, TestSize.Level1)
{
    HdcSSLInfo cInfo = MakeSSLInfo(false);
    HdcSSLInfo sInfo = MakeSSLInfo(true);
    UTClientSSL client(&cInfo);
    UTServerSSL server(&sInfo);
    FillTestPsk(client, 0x10);
    FillTestPsk(server, 0x10); // psk must match
    ASSERT_EQ(client.InitSSL(), RET_SUCCESS);
    ASSERT_EQ(server.InitSSL(), RET_SUCCESS);

    // pump: each side's handshake output feeds the peer's inBio, max 10 flights
    vector<uint8_t> flight;
    int round = 0;
    while (!(client.IsHandshakeFinish() && server.IsHandshakeFinish())) {
        ASSERT_LT(round++, 10) << "handshake did not converge";
        if (!client.IsHandshakeFinish()) {
            flight.clear();
            client.PerformHandshake(flight);
            if (!flight.empty()) {
                ASSERT_EQ(server.DoBIOWrite(flight.data(), static_cast<int>(flight.size())),
                    static_cast<int>(flight.size()));
            }
        }
        if (!server.IsHandshakeFinish()) {
            flight.clear();
            server.PerformHandshake(flight);
            if (!flight.empty()) {
                ASSERT_EQ(client.DoBIOWrite(flight.data(), static_cast<int>(flight.size())),
                    static_cast<int>(flight.size()));
            }
        }
    }

    // negotiated parameters: TLS1.3 + the translated IANA suite (doc §5 bug 1:
    // mbedtls spells it TLS1-3-AES-128-GCM-SHA256)
    EXPECT_STREQ(mbedtls_ssl_get_version(&client.ssl), "TLSv1.3");
    EXPECT_STREQ(mbedtls_ssl_get_ciphersuite(&client.ssl), "TLS1-3-AES-128-GCM-SHA256");

    // application data roundtrip, both directions (29B as in the doc loopback)
    const string request = "hdc lite tls13 psk payload";
    uint8_t buf[BUF_SIZE_DEFAULT16] = { 0 };
    memcpy_s(buf, sizeof(buf), request.data(), request.size());
    int cipherLen = client.Encrypt(static_cast<int>(request.size()), buf);
    ASSERT_GT(cipherLen, 0);
    int plainIdx = 0;
    ASSERT_EQ(server.Decrypt(cipherLen, sizeof(buf), buf, plainIdx), RET_SUCCESS);
    EXPECT_EQ(memcmp(buf, request.data(), request.size()), 0);

    const string response = "ack-from-daemon-lite";
    memset_s(buf, sizeof(buf), 0, sizeof(buf));
    memcpy_s(buf, sizeof(buf), response.data(), response.size());
    cipherLen = server.Encrypt(static_cast<int>(response.size()), buf);
    ASSERT_GT(cipherLen, 0);
    plainIdx = 0;
    ASSERT_EQ(client.Decrypt(cipherLen, sizeof(buf), buf, plainIdx), RET_SUCCESS);
    EXPECT_EQ(memcmp(buf, response.data(), response.size()), 0);
}

HWTEST_F(HdcLiteSSLTest, Decrypt_BeforeHandshake_Rejected, TestSize.Level1)
{
    HdcSSLInfo cInfo = MakeSSLInfo(false);
    UTClientSSL client(&cInfo);
    FillTestPsk(client, 1);
    ASSERT_EQ(client.InitSSL(), RET_SUCCESS);
    uint8_t buf[BUF_SIZE_DEFAULT16] = { 0 };
    int index = 0;
    EXPECT_EQ(client.Decrypt(4, sizeof(buf), buf, index), ERR_GENERIC);
}
} // namespace Hdc
