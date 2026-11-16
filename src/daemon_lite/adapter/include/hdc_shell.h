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
#ifndef HDC_ADAPTER_SHELL_H
#define HDC_ADAPTER_SHELL_H
// Shell process abstraction. Pure interface: no OS headers (no termios/pty
// types). The business layer (HdcShell session) reads/writes the returned
// master fd; process creation details belong to the adapters.
// adapter/small implements fork + /dev/ptmx + exec (the ported machinery,
// including SELinux relabel and oom-score handling); adapter/mini returns
// unsupported until the LiteOS shell-task binding lands.
#include <cstdint>

namespace Hdc {
namespace Adapter {
// Spawn an interactive shell child attached to a pseudo terminal.
// cmd  : shell binary path; arg0/arg1 : argv[0]/argv[1] (arg1 may be nullptr)
// workDir : working directory for the child (may be nullptr)
// Returns the master fd (>= 0) on success and stores the child pid in outPid;
// returns a negative value when spawning is not supported or failed.
int ShellSpawnPty(const char *cmd, const char *arg0, const char *arg1,
                  const char *workDir, int *outPid);
}  // namespace Adapter
}  // namespace Hdc
#endif  // HDC_ADAPTER_SHELL_H
