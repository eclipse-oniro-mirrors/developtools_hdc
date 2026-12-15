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

#ifndef HDC_CONNECT_VALIDATION_H
#define HDC_CONNECT_VALIDATION_H

#include <string>
#include "define_enum.h"

namespace HdcValidation {
int GetConnectValidationParam();
// daemon_lite(mbedtls): HDC_HOST declarations removed with the host branch in
// connect_validation.cpp (L2 src/common owns them), see MBEDTLS_MIGRATION.md.
bool CheckAuthPubKeyIsValid(std::string &key);
}  // namespace HdcValidation
#endif  // HDC_CONNECT_VALIDATION_H
