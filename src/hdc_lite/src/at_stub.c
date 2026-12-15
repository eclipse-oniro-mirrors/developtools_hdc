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
 * @file at_stub.c
 * @brief Placeholder translation unit used when the AT feature is off.
 *
 * Background: when the GN argument hdc_lite_feature_at is false the
 * component compiles no AT command code at all; but if libat_core.a were
 * not produced, a stale archive left in the SDK directory by a previous
 * build could still be linked into the image (incremental builds would
 * then show "feature off but commands still alive").
 *
 * Compiling this file instead keeps libat_core.a regenerated on every
 * build while containing no command implementation. The archive is linked
 * by the SDK with --whole-archive, so a single empty function is kept as
 * the placeholder and the code size is negligible.
 */

/** @brief Placeholder symbol that only keeps the static archive non-empty. */
void AtCoreStubAnchor(void);

/** @brief Placeholder implementation with an empty body. */
void AtCoreStubAnchor(void)
{
}
