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
 * @file at_dispatch.c
 * @brief AT command registry and dispatcher (AtCmd Register and Dispatch).
 *
 * The registry is the module's extension point: built-in commands register
 * through AtCmdRegisterBuiltins(), vendor commands through
 * AtVendorCmdRegister(); both end up in the same table and are matched
 * case-insensitively at dispatch time.
 */

#include "at_command_lite.h"
#include "at_log.h"
#include "at_parse.h"
#include "at_uart.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

static AtCmdEntry g_atCmdTable[AT_CFG_CMD_MAX];
static size_t g_atCmdCount = 0;

static char AtToLower(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
}

static int AtNameCaseEq(const char *a, const char *b)
{
    while (*a != '\0' && AtToLower(*a) == AtToLower(*b)) {
        a++;
        b++;
    }
    return (*a == '\0' && *b == '\0');
}

static const AtCmdEntry *AtCmdFind(const char *name)
{
    for (size_t i = 0; i < g_atCmdCount; i++) {
        if (AtNameCaseEq(g_atCmdTable[i].name, name)) {
            return &g_atCmdTable[i];
        }
    }
    return NULL;
}

int AtCmdRegister(const char *name, AtCmdHandler handler, const char *help)
{
    if (name == NULL || handler == NULL) {
        return AT_ERROR;
    }
    size_t nameLen = strlen(name);
    if (nameLen == 0 || nameLen >= AT_CFG_CMD_NAME_MAX) {
        return AT_ERROR;
    }
    if (AtCmdFind(name) != NULL) {
        return AT_ERROR;
    }
    if (g_atCmdCount >= AT_CFG_CMD_MAX) {
        return AT_ERR_FULL;
    }
    AtCmdEntry *entry = &g_atCmdTable[g_atCmdCount];
    entry->name = name;
    entry->handler = handler;
    entry->help = (help != NULL) ? help : "";
    g_atCmdCount++;
    return AT_OK;
}

int AtCmdRegisterTable(const AtCmdEntry *entries, size_t count)
{
    if (entries == NULL) {
        return AT_ERROR;
    }
    for (size_t i = 0; i < count; i++) {
        int ret = AtCmdRegister(entries[i].name, entries[i].handler, entries[i].help);
        if (ret != AT_OK) {
            return ret;
        }
    }
    return AT_OK;
}

size_t AtCmdCount(void)
{
    return g_atCmdCount;
}

const AtCmdEntry *AtCmdGetEntry(size_t index)
{
    if (index >= g_atCmdCount) {
        return NULL;
    }
    return &g_atCmdTable[index];
}

int AtRespText(const char *text)
{
    return AtUartSend(text);
}

int AtRespPrintf(const char *fmt, ...)
{
    char line[AT_CFG_TEXT_MAX];
    va_list args;

    va_start(args, fmt);
    int n = vsnprintf(line, sizeof(line), fmt, args);
    va_end(args);
    if (n < 0) {
        return AT_ERROR;
    }
    /*
     * Reserve two bytes for CRLF: cap the content at sizeof(line) - 3 so
     * that even a truncated payload keeps a complete "\r\n" terminator.
     * Without the reservation a payload of exactly sizeof(line) - 2 or
     * longer would emit a partial ("\r" only) or missing terminator, and
     * the following "OK" would glue onto the payload line.
      */
    size_t len = (n >= (int)sizeof(line) - 2) ? sizeof(line) - 3 : (size_t)n;
    line[len] = '\0';
    (void)strncat(line, "\r\n", sizeof(line) - len - 1);
    return AtUartSend(line);
}

int AtCmdExecute(char *line, size_t size)
{
    AtParseResult parsed;
    int ret = AtParseLine(line, size, &parsed);
    if (ret == AT_ERR_EMPTY) {
        return ret; /* blank line: keep the channel quiet */
    }
    if (ret != AT_OK) {
        (void)AtUartSend("ERROR\r\n");
        return ret;
    }
    if (parsed.plainAt) {
        (void)AtUartSend("OK\r\n");
        return AT_OK;
    }

    const AtCmdEntry *entry = AtCmdFind(parsed.name);
    if (entry == NULL) {
        AT_LOG_WARN("unknown cmd: %s", parsed.name);
        (void)AtUartSend("ERROR\r\n");
        return AT_ERR_NOT_FOUND;
    }

    AT_LOG_DEBUG("exec: %s op=%c", entry->name, parsed.op ? parsed.op : '-');
    AtCmdCtx ctx;
    ctx.name = entry->name;
    ctx.op = parsed.op;
    ctx.params = parsed.params;

    /*
     * Opt-in RAM tracking (AT^RAMSTAT=1): sample the system pool used
     * size before and after the handler and emit one "+RAMSTAT:" line
     * so the operator can watch per-command RAM behavior. The true
     * intra-command peak is tracked by the kernel only with
     * LOSCFG_MEM_TASK_STAT (the water line stays 0 on this kernel),
     * hence the boundary sampling.
     */
    AtMemInfo memBefore;
    int memSampled = 0;
    if (AtRamStatEnabled() && AtDebugGetMemInfo(&memBefore) == AT_OK) {
        memSampled = 1;
    }
    ret = entry->handler(&ctx);
    if (memSampled) {
        AtMemInfo memAfter;
        if (AtDebugGetMemInfo(&memAfter) == AT_OK) {
            int delta = (int)memAfter.usedSize - (int)memBefore.usedSize;
            (void)AtRespPrintf("+RAMSTAT: used %u -> %u (delta %+d)",
                (unsigned)memBefore.usedSize, (unsigned)memAfter.usedSize, delta);
        }
    }

    (void)AtUartSend((ret == AT_OK) ? "OK\r\n" : "ERROR\r\n");
    return ret;
}
