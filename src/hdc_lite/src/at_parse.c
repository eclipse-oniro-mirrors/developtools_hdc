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
 * @file at_parse.c
 * @brief AT command line parser (AtCmd Parse layer).
 */

#include "at_parse.h"

#include "at_command_lite.h"

#include <string.h>

static char AtToLower(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
}

static int AtIsBlank(char c)
{
    return c == ' ' || c == '\t';
}

static int AtIsSpace(char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static char *AtTrimHead(char *p)
{
    while (AtIsSpace(*p)) {
        p++;
    }
    return p;
}

static void AtTrimTail(char *p)
{
    char *end = p + strlen(p);
    while (end > p && AtIsSpace(end[-1])) {
        end--;
    }
    *end = '\0';
}

int AtParseLine(char *line, AtParseResult *out)
{
    if (line == NULL || out == NULL) {
        return AT_ERROR;
    }

    char *p = AtTrimHead(line);
    AtTrimTail(p);
    if (*p == '\0') {
        return AT_ERR_EMPTY;
    }

    /* "AT" prefix: followed by end (plain AT), blanks (space form) or '+'. */
    if (!(AtToLower(p[0]) == 'a' && AtToLower(p[1]) == 't')) {
        return AT_ERR_SYNTAX;
    }
    p += 2;
    if (*p == '+') {
        p++;
    } else if (*p != '\0' && !AtIsBlank(*p)) {
        return AT_ERR_SYNTAX;
    }
    p = AtTrimHead(p);
    if (*p == '\0') {
        if ((p - line) <= 2) {
            out->plainAt = 1;
            out->name = NULL;
            out->params = NULL;
            out->op = '\0';
            return AT_OK;
        }
        return AT_ERR_SYNTAX;
    }

    /* Command name: up to the first blank, '?' or '='. */
    char *nameEnd = p;
    while (*nameEnd != '\0' && !AtIsBlank(*nameEnd) &&
        *nameEnd != '?' && *nameEnd != '=') {
        nameEnd++;
    }
    size_t nameLen = (size_t)(nameEnd - p);
    if (nameLen == 0 || nameLen >= AT_CFG_CMD_NAME_MAX) {
        return AT_ERR_SYNTAX;
    }

    out->plainAt = 0;
    out->params = NULL;
    if (*nameEnd == '\0') {
        out->name = p;
        out->op = '\0';
        return AT_OK;
    }

    char c = *nameEnd;
    *nameEnd = '\0';
    out->name = p;
    if (c == '?') {
        /* Query: nothing but blanks may follow. */
        char *rest = AtTrimHead(nameEnd + 1);
        if (*rest != '\0') {
            return AT_ERR_SYNTAX;
        }
        out->op = '?';
        return AT_OK;
    }
    if (c == '=') {
        out->op = '=';
        out->params = AtTrimHead(nameEnd + 1);
        return AT_OK;
    }

    /* Blank after the name: allow "AT HIDUMPER ?" / "AT NAME = param". */
    char *q = AtTrimHead(nameEnd + 1);
    if (*q == '?') {
        char *rest = AtTrimHead(q + 1);
        if (*rest != '\0') {
            return AT_ERR_SYNTAX;
        }
        out->op = '?';
        return AT_OK;
    }
    if (*q == '=') {
        out->op = '=';
        out->params = AtTrimHead(q + 1);
        return AT_OK;
    }
    return AT_ERR_SYNTAX;
}
