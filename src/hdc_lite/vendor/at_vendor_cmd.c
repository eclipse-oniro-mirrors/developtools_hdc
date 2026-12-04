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

/**
 * @file at_vendor_cmd.c
 * @brief Vendor custom AT commands and the extension reference.
 *
 * Add vendor commands here (or in another vendor file compiled into the
 * module): write one AtCmdHandler per command, add entries to the table
 * and return AtCmdRegisterTable(...). Nothing else needs to change;
 * commands registered here show up in AT HELP automatically.
 *
 * Directory layout: this file holds vendor custom commands only; board
 * adaptation (UART parameter mapping, kernel debug data sources) lives
 * in vendor/hi3863/ (at_port_hi3863.c / at_debug_hi3863.c). The two
 * kinds of extension do not interfere with each other.
 */

#include "at_command_lite.h"
#include "at_parse.h"

/*
 * HELLO call counter: shows that a vendor command can keep its own state
 * and expose it through the query form.
  */
static uint32_t g_helloCount = 0;

static int CmdHello(const AtCmdCtx *ctx)
{
    g_helloCount++;
    if (ctx->op == '?') {
        (void)AtRespPrintf("+HELLO: called=%u", (unsigned)g_helloCount);
        return AT_OK;
    }
    const char *name = "hdc_lite";
    if (ctx->op == '=' && ctx->params != NULL && ctx->params[0] != '\0') {
        name = ctx->params;
    }
    (void)AtRespPrintf("+HELLO: hello %s", name);
    return AT_OK;
}

static int CmdPing(const AtCmdCtx *ctx)
{
    (void)AtRespPrintf("+PING: %s", (ctx->params != NULL) ? ctx->params : "");
    return AT_OK;
}

static int CmdDevInfo(const AtCmdCtx *ctx)
{
    (void)ctx;
    char platform[96];
    if (AtDebugGetPlatformInfo(platform, sizeof(platform)) != AT_OK) {
        return AT_ERROR;
    }
    (void)AtRespPrintf("+DEVINFO: %s", platform);
    return AT_OK;
}

static const AtCmdEntry g_vendorCmds[] = {
    {"HELLO", CmdHello, "vendor test command (=name|? call count)"},
    {"PING", CmdPing, "echo back the parameters"},
    {"DEVINFO", CmdDevInfo, "show board/platform information"},
};

int AtVendorCmdRegister(void)
{
    /*
     * Shell-style alias example: "hidumper free" reuses the memory dump.
     * Vendors register their own bare commands the same way.
     *
     * Lock discipline: every registration entry point here
     * (AtShellAliasRegister and AtCmdRegisterTable) requires the caller
     * to hold the port critical section, same as AtCmdRegister(); the
     * call site of this function (AtTaskInit's registration gate)
     * already holds it. Do NOT take AtPortEnterCritical inside — it
     * must not be nested (LOS_TaskLock has no nesting count).
     */
    (void)AtShellAliasRegister("free", "AT HIDUMPER=-dm");
    return AtCmdRegisterTable(g_vendorCmds, sizeof(g_vendorCmds) / sizeof(g_vendorCmds[0]));
}
