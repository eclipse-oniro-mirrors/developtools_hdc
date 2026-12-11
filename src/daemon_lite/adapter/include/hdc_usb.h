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
#ifndef HDC_ADAPTER_USB_H
#define HDC_ADAPTER_USB_H
#include <cstdint>

namespace Hdc {
namespace Adapter {
// Opaque handle of the daemon-side USB transport service.
using UsbServHandle = void *;
UsbServHandle UsbServCreate(void *owner);
void UsbServDestroy(UsbServHandle serv);
// Bind endpoints / publish descriptors; false on failure.
bool UsbServInitial(UsbServHandle serv);
void UsbServStop(UsbServHandle serv);
// Session handshake notifications forwarded by the business layer.
void UsbServOnNewHandshakeOK(UsbServHandle serv, uint32_t sessionId);
// hSession is the opaque HSession; adapters cast to the business type.
void UsbServOnSessionFreeFinally(UsbServHandle serv, void *hSession);
}  // namespace Adapter
}  // namespace Hdc
#endif  // HDC_ADAPTER_USB_H
