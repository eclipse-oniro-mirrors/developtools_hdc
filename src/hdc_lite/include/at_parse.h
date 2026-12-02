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
 * @file at_parse.h
 * @brief AT command line parser.
 *
 * The parser works in place: name and params of AtParseResult point into
 * the caller's line buffer, which is modified (terminators inserted).
 * Recognized forms, all case-insensitive:
 *   "AT"                 connectivity test
 *   "AT NAME"            plain execute
 *   "AT NAME?"           query
 *   "AT NAME=PARAMS"     set, PARAMS is the raw remainder
 *   "AT+NAME[?|=PARAMS]" traditional spelling
 */

#ifndef AT_PARSE_H
#define AT_PARSE_H

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

/**
 * @brief Parse result; all pointers reference the modified line buffer.
 */
typedef struct {
    char *name;   /**< Command name, null terminated. */
    char *params; /**< Text after '=', or NULL when there is none. */
    char op;      /**< '?' query, '=' set, '\0' plain execute. */
    int plainAt;  /**< 1 when the line was exactly "AT". */
} AtParseResult;

/**
 * @brief Parse one received line.
 *
 * @param line Line buffer, modified in place by the parser.
 * @param out Parse result to fill in.
 * @return AT_OK, AT_ERR_EMPTY (blank line, ignore silently) or
 *         AT_ERR_SYNTAX (malformed, answer ERROR).
 */
int AtParseLine(char *line, AtParseResult *out);

/**
 * @brief Register one shell-style bare-command alias.
 *
 * Lines starting with "hidumper <arg>" (after '-' stripping) are
 * rewritten into the registered AT line before regular parsing; other
 * bare first tokens are matched against the same table by future
 * entries. The builtin hidumper set is registered by AtParseInit().
 *
 * @param arg Token after stripping leading '-' characters, e.g. "p".
 * @param atLine AT line to rewrite into, e.g. "AT HIDUMPER=-dt".
 * @return AT_OK on success; AT_ERR_FULL when the table is full;
 *         AT_ERROR on NULL/empty/duplicate/overlong arg.
 * @note Thread safe via the port critical section; register before
 *       the AT task starts receiving, alongside AtVendorCmdRegister().
 */
int AtShellAliasRegister(const char *arg, const char *atLine);

/**
 * @brief One-shot parser initialization: registers the builtin
 *        hidumper shell aliases into the alias table.
 * @return No return value.
 * @note Idempotent-safe to call once at task startup (AtTaskInit).
 */
void AtParseInit(void);

#ifdef __cplusplus
}
#endif // __cplusplus

#endif // AT_PARSE_H
