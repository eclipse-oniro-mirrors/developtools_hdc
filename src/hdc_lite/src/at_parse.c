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
 * Shell-style bare commands (no AT prefix), mirroring hidumper_lite's
 * OH_Hidumper_StartCmd behavior. The first token is looked up in a
 * registrable alias table: a hit rewrites the line in place into the
 * registered AT line (e.g. "hidumper -p" -> "AT HIDUMPER=-dt"); the
 * "hidumper" entry additionally accepts an option token whose leading
 * '-' characters are stripped and matched against the same table.
 * Vendors add their own bare commands via AtShellAliasRegister().
 */
typedef struct {
    const char *arg;    /* token after stripping leading '-' chars */
    const char *atLine; /* AT line the token rewrites into         */
} AtShellAlias;

static AtShellAlias g_shellAliases[AT_CFG_SHELL_ALIAS_MAX];
static size_t g_shellAliasCount = 0;

/*
 * Builtin hidumper aliases, registered once from AtParseInit(); the
 * option-less "hidumper" form is handled separately (full dump).
 */
static const AtShellAlias g_hidumperAliases[] = {
    { "p",        "AT HIDUMPER=-dt" },
    { "dt",       "AT HIDUMPER=-dt" },
    { "cpuusage", "AT HIDUMPER=-dc" },
    { "dc",       "AT HIDUMPER=-dc" },
    { "mem",      "AT HIDUMPER=-dm" },
    { "dm",       "AT HIDUMPER=-dm" },
    { "h",        "AT HIDUMPER=-h"  },
    { "help",     "AT HIDUMPER=-h"  },
};

/*
 * Find the AT line registered for a stripped option token, or NULL.
 */
static const char *AtShellAliasFind(const char *arg)
{
    for (size_t i = 0; i < g_shellAliasCount; i++) {
        if (strcmp(arg, g_shellAliases[i].arg) == 0) {
            return g_shellAliases[i].atLine;
        }
    }
    return NULL;
}

int AtShellAliasRegister(const char *arg, const char *atLine)
{
    /*
     * Lock discipline: same as AtCmdRegister() — the caller must hold
     * the port critical section (AtPortEnterCritical/ExitCritical).
     * This function takes no lock itself: AtVendorCmdRegister() (the
     * recommended entry) runs inside AtTaskInit's section, and nesting
     * AtPortEnterCritical is forbidden by the port contract (the
     * device-side LOS_TaskLock has no nesting count, an inner unlock
     * would release the outer section early and reopen the
     * registration race).
     */
    if (arg == NULL || atLine == NULL || arg[0] == '\0' || atLine[0] == '\0') {
        return AT_ERROR;
    }
    if (strlen(arg) >= AT_CFG_CMD_NAME_MAX) {
        return AT_ERROR;
    }
    if (strlen(atLine) >= AT_CFG_LINE_MAX) {
        /* The rewrite target is a caller line buffer; keep the AT line
         * within the documented minimum capacity so a fit is guaranteed
         * (snprintf additionally truncates at the caller's real size). */
        return AT_ERROR;
    }
    if (AtShellAliasFind(arg) != NULL) {
        return AT_ERROR;
    }
    if (g_shellAliasCount >= AT_CFG_SHELL_ALIAS_MAX) {
        return AT_ERR_FULL;
    }
    g_shellAliases[g_shellAliasCount].arg = arg;
    g_shellAliases[g_shellAliasCount].atLine = atLine;
    g_shellAliasCount++;
    return AT_OK;
}

void AtParseInit(void)
{
    /*
     * Registers the builtin hidumper aliases through
     * AtShellAliasRegister(); the caller (AtTaskInit) must hold the
     * port critical section, matching the command-table registration
     * gate next to it. Duplicate args are rejected, so the call is
     * idempotent.
     */
    for (size_t i = 0; i < sizeof(g_hidumperAliases) / sizeof(g_hidumperAliases[0]); i++) {
        (void)AtShellAliasRegister(g_hidumperAliases[i].arg, g_hidumperAliases[i].atLine);
    }
}

/*
 * Rewrite a bare "hidumper [option]" line (case-insensitive name) into
 * the registered AT form in place. Returns 1 when the line was rewritten.
 */
static int AtParseHidumperAlias(char *line, size_t size)
{
    static const char name[] = "hidumper";
    char *p = AtTrimHead(line);

    for (size_t i = 0; i < sizeof(name) - 1; i++) {
        if (AtToLower(p[i]) != name[i]) {
            return 0;
        }
    }
    char *rest = p + sizeof(name) - 1;
    if (*rest == '=') {
        /*
         * "hidumper=" / "hidumper=-dc" spellings: '=' is accepted as the
         * option separator, mirroring the AT form "AT HIDUMPER=...".
         * Skip it and fall through to the normal option parsing, so an
         * empty option yields the plain full dump and a known option
         * rewrites to its registered AT line.
         */
        rest++;
    } else if (*rest != '\0' && !AtIsBlank(*rest)) {
        /*
         * Glued form such as "hidumper-p" or "hidumper?": hidumper_lite's
         * shell entry sees it as one unknown command and answers the
         * usage text plus ERROR ("hidumper?" is intentionally not a
         * supported spelling any more). Reproduce that by feeding the
         * whole token to HIDUMPER as an unmatched subparameter. The
         * token lives in the same buffer being rewritten, so copy it to
         * a local buffer first (snprintf with an aliased %s source is
         * undefined behavior and behaves differently between host and
         * device libc).
         */
        char glued[AT_CFG_CMD_NAME_MAX];
        char *gluedEnd = rest;
        while (*gluedEnd != '\0' && !AtIsBlank(*gluedEnd)) {
            gluedEnd++;
        }
        size_t gluedLen = (size_t)(gluedEnd - p);
        if (gluedLen >= sizeof(glued)) {
            gluedLen = sizeof(glued) - 1;
        }
        memcpy(glued, p, gluedLen);
        glued[gluedLen] = '\0';
        (void)snprintf(line, size, "AT HIDUMPER=%s", glued);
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
    const char *atLine = NULL;
    char unknown[AT_CFG_CMD_NAME_MAX];
    if (*opt != '\0') {
        atLine = AtShellAliasFind(opt);
        if (atLine == NULL) {
            /*
             * Unknown option: pass it through so HIDUMPER's usage path
             * answers with the help text and ERROR. Copy the option to
             * a local buffer first, same anti-aliasing reason as the
             * glued form above.
             */
            size_t optLen = strlen(opt);
            if (optLen >= sizeof(unknown)) {
                optLen = sizeof(unknown) - 1;
            }
            memcpy(unknown, opt, optLen);
            unknown[optLen] = '\0';
            (void)snprintf(line, size, "AT HIDUMPER=%s", unknown);
            return 1;
        }
    }
    /*
     * An empty option rewrites to the plain full dump; a known option
     * rewrites to its registered AT line. The buffer is
     * AT_CFG_LINE_MAX so this always fits.
     */
    (void)snprintf(line, size, "%s",
                   (atLine != NULL) ? atLine : "AT HIDUMPER=");
    return 1;
}

int AtParseLine(char *line, size_t size, AtParseResult *out)
{
    if (line == NULL || out == NULL || size == 0) {
        return AT_ERROR;
    }

    /*
     * Shell-style "hidumper [option]" lines are rewritten into the
     * equivalent AT form first; anything else keeps the AT grammar.
     * The rewrite uses the caller-provided capacity (size), never the
     * compile-time AT_CFG_LINE_MAX, so a smaller caller buffer cannot
     * be overrun.
     */
    (void)AtParseHidumperAlias(line, size);

    char *p = AtTrimHead(line);
    AtTrimTail(p);
    if (*p == '\0') {
        return AT_ERR_EMPTY;
    }

    /*
     * "AT" prefix: followed by end (plain AT), blanks (space form),
     * '+' or '^' (traditional spellings).
     */
    if (!(AtToLower(p[0]) == 'a' && AtToLower(p[1]) == 't')) {
        return AT_ERR_SYNTAX;
    }
    p += 2;
    if (*p == '+' || *p == '^') {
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
