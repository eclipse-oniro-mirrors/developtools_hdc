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
#ifndef HDC_SHELL_H
#define HDC_SHELL_H
#include "task.h"

namespace Hdc {
class HdcShell : public HdcTaskBase {
public:
    HdcShell(HTaskInfo hTaskInfo);
    ~HdcShell() override;
    bool CommandDispatch(const uint16_t command, uint8_t *payload, const int payloadSize) override;
    void StopTask() override;
    bool ReadyForRelease() override;

private:
    static bool FinishShellProc(const void *context, const bool result, const string exitMsg);
    static bool ChildReadCallback(const void *context, uint8_t *buf, const int size);
    bool InitShell(uint8_t *payload, const int payloadSize);
    int StartShell();
    bool SpecialSignal(uint8_t ch);

    HdcFileDescriptor *childShell;
    pid_t pidShell = 0;
    int fdPTY;
    string optionPath;
};
}  // namespace Hdc
#endif
