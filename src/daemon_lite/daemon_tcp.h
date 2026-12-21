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
#ifndef HDC_DAEMON_TCP_H
#define HDC_DAEMON_TCP_H
#include <cstdint>
#include <string>
#include "posix_io.h"
#include "tcp.h"
struct sockaddr;

namespace Hdc {
class HdcDaemonTCP : public HdcTCPBase {
public:
    HdcDaemonTCP(const bool serverOrDaemonIn, void *ptrMainBase);
    virtual ~HdcDaemonTCP();
    void RecvUDPEntry(const sockaddr *addrSrc, HdcUdp *handle, const HdcBuffer *rcvbuf, ssize_t nread) override;
    uint16_t tcpListenPort;
    int Initial();
    void Stop();

private:
    static void AcceptClient(HdcStream *server, int status);
    void TransmitConfig(const sockaddr *addrSrc, HdcUdp *handle);
    int SetTCPListen();
    int SetUDPListen();
    void BuildUDPReplyPayload();

    // Built once the listen port is known and never modified afterwards, so the
    // asynchronous send always refers to storage that outlives the request.
    std::string udpReplyPayload;

    HdcTcp servTCP = {};
    HdcUdp servUDP = {};
};
}  // namespace Hdc

#endif
