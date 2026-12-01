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

#include <stdio.h>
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

/*
 * Shell-style hidumper lines (self-built UART channel only).
 *
 * Native hidumper option spellings are accepted without any AT prefix,
 * mirroring hidumper_lite's OH_Hidumper_StartCmd: the first token must
 * be "hidumper" (case-insensitive), the option token has all of its
 * leading '-' characters stripped before matching, and matched options
 * are rewritten in place into the equivalent "AT HIDUMPER=<sub>" form
 * so the regular parser, dispatcher and section dumps handle them.
 * The SDK AT port keeps its AT-prefix-only rule.
 */
static const struct {
    const char *arg;    /* option after stripping leading '-' chars */
    const char *mapped; /* equivalent HIDUMPER subparameter        */
} g_hidumperAliases[] = {
    { "p",        "-dt" },
    { "dt",       "-dt" },
    { "cpuusage", "-dc" },
    { "dc",       "-dc" },
    { "mem",      "-dm" },
    { "dm",       "-dm" },
    { "h",        "-h"  },
    { "help",     "-h"  },
};

/*
 * Rewrite "hidumper [option]" (case-insensitive name) into
 * "AT HIDUMPER=<sub>" in place. Returns 1 when the line was rewritten.
 */
static int AtParseHidumperAlias(char *line)
{
    static const char name[] = "hidumper";
    char *p = AtTrimHead(line);

    for (size_t i = 0; i < sizeof(name) - 1; i++) {
        if (AtToLower(p[i]) != name[i]) {
            return 0;
        }
    }
    char *rest = p + sizeof(name) - 1;
    if (*rest != '\0' && !AtIsBlank(*rest)) {
        /*
         * Glued form such as "hidumper-p" or "hidumper?": hidumper_lite's
         * shell entry sees it as one unknown command and answers the
         * usage text plus ERROR. Reproduce that by feeding the whole
         * token to HIDUMPER as an unmatched subparameter.
         */
        char *gluedEnd = rest;
        while (*gluedEnd != '\0' && !AtIsBlank(*gluedEnd)) {
            gluedEnd++;
        }
        *gluedEnd = '\0';
        (void)snprintf(line, AT_CFG_LINE_MAX, "AT HIDUMPER=%s", p);
        return 1;
    }
    rest = AtTrimHead(rest);

    /* End of the option token (blank or end of line). */
    char *tokenEnd = rest;
    while (*tokenEnd != '\0' && !AtIsBlank(*tokenEnd)) {
        tokenEnd++;
    }
    *tokenEnd = '\0';

    /* Strip every leading '-'; an empty remainder means a plain dump. */
    char *opt = rest;
    while (*opt == '-') {
        opt++;
    }
    const char *mapped = "";
    if (*opt != '\0') {
        size_t i;
        for (i = 0; i < sizeof(g_hidumperAliases) / sizeof(g_hidumperAliases[0]); i++) {
            if (strcmp(opt, g_hidumperAliases[i].arg) == 0) {
                mapped = g_hidumperAliases[i].mapped;
                break;
            }
        }
        if (i == sizeof(g_hidumperAliases) / sizeof(g_hidumperAliases[0])) {
            /*
             * Unknown option: pass it through so HIDUMPER's usage path
             * answers with the help text and ERROR.
             */
            mapped = opt;
        }
    }
    /* Rewrite in place; the buffer is AT_CFG_LINE_MAX so this fits. */
    (void)snprintf(line, AT_CFG_LINE_MAX, "AT HIDUMPER=%s", mapped);
    return 1;
}

int AtParseLine(char *line, AtParseResult *out)
{
    if (line == NULL || out == NULL) {
        return AT_ERROR;
    }

    /*
     * Shell-style "hidumper [option]" lines are rewritten into the
     * equivalent AT form first; anything else keeps the AT grammar.
     */
    (void)AtParseHidumperAlias(line);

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
