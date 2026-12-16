/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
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
#include "host_notify_session_free_test.h"

using namespace testing::ext;

namespace Hdc {
void HdcHostNotifySessionFreeTest::SetUpTestCase() {}
void HdcHostNotifySessionFreeTest::TearDownTestCase() {}

void HdcHostNotifySessionFreeTest::SetUp()
{
    server = new HdcServer(true);
}

void HdcHostNotifySessionFreeTest::TearDown()
{
    if (server != nullptr) {
        delete server;
        server = nullptr;
    }
}

HSession HdcHostNotifySessionFreeTest::NewFakeSession(uint32_t sessionId, const std::string &connectKey)
{
    HSession hSession = new(std::nothrow) HdcSession();
    if (hSession == nullptr) {
        return nullptr;
    }
    hSession->classInstance = server;
    hSession->connType = CONN_USB;
    hSession->classModule = nullptr;
    hSession->isDead = false;
    hSession->sessionId = sessionId;
    hSession->serverOrDaemon = true;
    hSession->connectKey = connectKey;
    return hSession;
}

void HdcHostNotifySessionFreeTest::AddDaemonInfo(const std::string &connectKey, HSession owner, uint8_t connStatus)
{
    HdcDaemonInformation di;
    di.connectKey = connectKey;
    di.connType = CONN_USB;
    di.connStatus = connStatus;
    di.hSession = owner;
    di.inited = (connStatus == STATUS_CONNECTED);
    di.usbMountPoint = "1-2";
    di.devName = "TestDevice";
    di.version = "Ver: 3.1.0a";
    HDaemonInfo pDi = &di;
    server->AdminDaemonMap(OP_ADD, connectKey, pDi);
}

HDaemonInfo HdcHostNotifySessionFreeTest::QueryDaemonInfo(const std::string &connectKey)
{
    HDaemonInfo hdi = nullptr;
    server->AdminDaemonMap(OP_QUERY, connectKey, hdi);
    return hdi;
}

void HdcHostNotifySessionFreeTest::RemoveDaemonInfo(const std::string &connectKey)
{
    HDaemonInfo hdi = nullptr;
    server->AdminDaemonMap(OP_REMOVE, connectKey, hdi);
}

/*
 * Feature: NotifyInstanceSessionFree stale-free guard
 */
HWTEST_F(HdcHostNotifySessionFreeTest, Test_NotifyInstanceSessionFree_StaleFreeDoesNotWipeNewOwner, TestSize.Level0)
{
    const std::string connectKey = "SN-STALE-0001";

    // A newly discovered session has re-registered the same connectKey (USB re-enumeration)
    HSession newSession = NewFakeSession(0x2222, connectKey);
    ASSERT_NE(newSession, nullptr);
    AddDaemonInfo(connectKey, newSession, STATUS_CONNECTED);

    // The old session (different pointer, same connectKey) is finally freed after a long delay
    HSession oldSession = NewFakeSession(0x1111, connectKey);
    ASSERT_NE(oldSession, nullptr);
    server->NotifyInstanceSessionFree(oldSession, false);

    HDaemonInfo hdiQuery = QueryDaemonInfo(connectKey);
    ASSERT_NE(hdiQuery, nullptr);
    // The new session's daemon info must survive the stale free of the old session
    EXPECT_EQ(hdiQuery->hSession, newSession);
    EXPECT_EQ(hdiQuery->connStatus, STATUS_CONNECTED);

    RemoveDaemonInfo(connectKey);
    delete newSession;
    delete oldSession;
}

HWTEST_F(HdcHostNotifySessionFreeTest, Test_NotifyInstanceSessionFree_OwnerFreeMarksOffline, TestSize.Level0)
{
    const std::string connectKey = "SN-OWNER-0002";

    // The daemon info is owned by the very session being freed (normal path)
    HSession session = NewFakeSession(0x3333, connectKey);
    ASSERT_NE(session, nullptr);
    AddDaemonInfo(connectKey, session, STATUS_CONNECTED);

    server->NotifyInstanceSessionFree(session, false);

    HDaemonInfo hdiQuery = QueryDaemonInfo(connectKey);
    ASSERT_NE(hdiQuery, nullptr);
    // A legitimate owner free still marks the entry offline and clears the session pointer
    EXPECT_EQ(hdiQuery->hSession, nullptr);
    EXPECT_EQ(hdiQuery->connStatus, STATUS_OFFLINE);
    EXPECT_FALSE(hdiQuery->inited);

    RemoveDaemonInfo(connectKey);
    delete session;
}
} // namespace Hdc
