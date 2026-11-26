/*
 * Copyright (c) 2026 OpenHarmony Project
 *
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
 * @brief hdc_lite 的 AT 特性关闭时的占位编译单元。
 *
 * 背景：GN 参数 hdc_lite_feature_at 为 false 时，本组件不编译任何 AT 命令
 * 代码；但如果 libat_core.a 完全不产出，SDK 侧目录中上一次构建残留的旧库
 * 仍可能被链接进镜像（增量构建时出现“关了特性但命令还在”的现象）。
 *
 * 因此关闭特性时改为编译本文件，让 libat_core.a 每次构建都被重新生成，
 * 其中不含任何命令实现。该库被 SDK 以 --whole-archive 方式链接，所以这里
 * 只保留一个空函数作为占位，代码体积可忽略。
 */

/** @brief 占位符号，仅用于保证静态库非空，无任何实际功能。 */
void AtCoreStubAnchor(void);

/** @brief 占位函数实现，函数体为空。 */
void AtCoreStubAnchor(void)
{
}
