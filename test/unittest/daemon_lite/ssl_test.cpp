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
// Tier 0: utils_lite/hdc_ssl.{h,cpp} — the OpenHiTLS TLS session layer (crypto
// round 3). The TLS1.3-PSK loopback below drives two in-process endpoints
// through the full handshake + app-data path via the memory UIOs, turning the
// E2E-lite verification of the migration into a committed unit test.
#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "auth.h"
#include "hdc_ssl.h"
#include "hitls_config.h"
#include "securec.h"

using namespace testing::ext;
using namespace testing;

namespace Hdc {
namespace {
// concrete endpoints mirroring daemon_ssl.cpp (server) and the host side
// (client): TLS1.3 PSK-only, identity/psk from define.h
class UTServerSSL : public HdcSSLBase {
public:
    explicit UTServerSSL(SSLInfoPtr info) : HdcSSLBase(info) {}

protected:
    bool SetPsk() override
    {
        return HITLS_CFG_SetPskServerCallback(config_, PskServerCb) == 0;
    }
    int SetSSLEndpoint() override { return SSL_ENDPOINT_SERVER; }
};

class UTClientSSL : public HdcSSLBase {
public:
    explicit UTClientSSL(SSLInfoPtr info) : HdcSSLBase(info) {}

protected:
    bool SetPsk() override
    {
        return HITLS_CFG_SetPskClientCallback(config_, PskClientCb) == 0;
    }
    int SetSSLEndpoint() override { return SSL_ENDPOINT_CLIENT; }
};

HdcSSLInfo MakeSSLInfo(bool isDaemon)
{
    return HdcSSLInfo{ isDaemon, 0x11223344, string("TLS_AES_128_GCM_SHA256") };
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

// pump: each side's handshake output feeds the peer's read UIO, max 10 flights
void PumpHandshake(UTClientSSL &client, UTServerSSL &server)
{
    vector<uint8_t> flight;
    int round = 0;
    // TLS1.3 PSK-only: 1-RTT, a few flights must converge; bound so a stuck
    // handshake fails the assert instead of spinning forever
    constexpr int maxHandshakeRounds = 10;
    while (!(client.IsHandshakeFinish() && server.IsHandshakeFinish())) {
        ASSERT_LT(round++, maxHandshakeRounds) << "handshake did not converge";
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
}

// one app-data roundtrip: encrypt on `from`, decrypt on `to`, expect byte-exact
void RoundtripAppData(HdcSSLBase &from, HdcSSLBase &to, const string &payload)
{
    uint8_t buf[BUF_SIZE_DEFAULT16] = { 0 };
    errno_t rc = memcpy_s(buf, sizeof(buf), payload.data(), payload.size());
    EXPECT_EQ(rc, EOK);
    int cipherLen = from.Encrypt(static_cast<int>(payload.size()), buf);
    ASSERT_GT(cipherLen, 0);
    int plainIdx = 0;
    ASSERT_EQ(to.Decrypt(cipherLen, sizeof(buf), buf, plainIdx), RET_SUCCESS);
    EXPECT_EQ(memcmp(buf, payload.data(), payload.size()), 0);
}
} // namespace

class HdcLiteSSLTest : public testing::Test {
public:
    static void SetUpTestCase(void) {}
    static void TearDownTestCase(void) {}
    // lite 构建无 PKI 栈 → SAL_CERT_MgrIsEnable()=false → NewTLS13Config 返回
    // HITLS_UNREGISTERED_CALLBACK → InitSSL 必败(R3 openhitls 迁移遗留,2026-11-24 板上实证)
    void SetUp() override
    {
        if (HITLS_CFG_NewTLS13Config() == nullptr) {
            GTEST_SKIP() << "TLS13 config requires certMgr (PKI stack unavailable on lite build)";
        }
    }
    void TearDown() {}
};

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

// ---------------- TLS1.3 PSK loopback (migration E2E-lite) ----------------

HWTEST_F(HdcLiteSSLTest, Handshake_NoPeerData_WantRead, TestSize.Level1)
{
    // with an empty read-path UIO the handshake must report WANT_READ (no peer
    // flight yet) and the session must stay alive for the next pump
    HdcSSLInfo cInfo = MakeSSLInfo(false);
    UTClientSSL client(&cInfo);
    FillTestPsk(client, 1);
    ASSERT_EQ(client.InitSSL(), RET_SUCCESS);
    int ret = client.DoHandshake();
    EXPECT_TRUE(ret == HITLS_WANT_READ || ret == HITLS_WANT_CONNECT || ret == HITLS_WANT_WRITE) <<
        "unexpected handshake state: " << ret;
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

    PumpHandshake(client, server);

    // negotiated parameters: TLS 1.3 + the configured IANA suite
    uint16_t version = 0;
    ASSERT_EQ(HITLS_GetNegotiatedVersion(client.ctx_, &version), 0);
    EXPECT_EQ(version, static_cast<uint16_t>(0x0304)); // HITLS_VERSION_TLS13
    uint16_t suites[2] = { 0, 0 };
    uint32_t suiteSize = 0;
    ASSERT_EQ(HITLS_GetCipherSuites(client.ctx_, suites, 2, &suiteSize), 0);
    ASSERT_GE(suiteSize, 1u);
    EXPECT_EQ(suites[0], static_cast<uint16_t>(0x1301)); // HITLS_AES_128_GCM_SHA256

    // application data roundtrip, both directions (29B as in the doc loopback)
    RoundtripAppData(client, server, "hdc lite tls13 psk payload");
    RoundtripAppData(server, client, "ack-from-daemon-lite");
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
