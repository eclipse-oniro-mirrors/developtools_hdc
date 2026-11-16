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
#ifndef HDC_ADAPTER_UART_H
#define HDC_ADAPTER_UART_H
// UART transport abstraction. Pure interface: no OS headers (no termios),
// no OS types. adapter/small implements it over the Linux tty layer (the
// ported HdcDaemonUART); adapter/mini returns nullptr until the LiteOS
// serial-driver port lands.
#include <cstdint>

namespace Hdc {
namespace Adapter {
// Opaque handle of the daemon-side UART transport service.
using UartServHandle = void *;
// owner is the HdcDaemon instance (kept opaque). Returns nullptr when UART
// is not supported on this OS.
UartServHandle UartServCreate(void *owner);
void UartServDestroy(UartServHandle serv);
// Open and configure the UART device node; false on failure.
bool UartServInitial(UartServHandle serv);
void UartServStop(UartServHandle serv);
void UartServOnNewHandshakeOK(UartServHandle serv, uint32_t sessionId);
}  // namespace Adapter
}  // namespace Hdc
#endif  // HDC_ADAPTER_UART_H
