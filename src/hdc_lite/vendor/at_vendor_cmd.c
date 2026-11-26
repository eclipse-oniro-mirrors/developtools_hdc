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
 * 目录分工：本文件只放"厂商自定义命令"；板级适配（UART 参数映射、内核
 * 调测数据源）在 vendor/hi3863/ 的 at_port_hi3863.c / at_debug_hi3863.c，
 * 两类扩展互不干扰。
 */

#include "at_command_lite.h"

/* HELLO 调用计数：演示厂商命令可以持有自身状态并经查询形式观察。 */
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
    return AtCmdRegisterTable(g_vendorCmds, sizeof(g_vendorCmds) / sizeof(g_vendorCmds[0]));
}
