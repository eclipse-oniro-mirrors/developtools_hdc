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

#include "BaseFile_fuzzer.h"

#include <algorithm>
#include <cstdlib>
#include <string>
#include <vector>

#include <sys/stat.h>
#include <uv.h>

#include "base.h"
#include "define.h"
#include "server_cmd_log.h"

namespace Hdc {
namespace Base {
std::vector<std::string> GetDirFileNameFromPath(const std::string &path,
                                                const std::string &matchPreStr,
                                                const std::string &matchSufStr);
void ControlFilesByRegex(const std::string &path,
                         const std::string &matchPreStr,
                         const std::string &matchSufStr,
                         int maxFiles);
bool SaveLogToPath(const std::string &path, const std::string &str);
bool EnsureDirectoryExists(const std::string &directoryPath);
bool SaveCmdLogsToFile();
} // namespace Base

namespace {
constexpr char SUBSERVER_LIMIT_ENV[] = "OHOS_HDC_SUBSERVER_LOG_FILE";
constexpr char CMD_LOG_ENV[] = "OHOS_HDC_CMD_RECORD";
constexpr char SAFE_FILE_CONTENT[] = "hdc-base-file-fuzz\n";
constexpr int FILE_SIZE_BOUNDARY = 16;
constexpr int FILE_SIZE_LARGE = 1024;
constexpr size_t MAX_CONTROL_FILE_COUNT = 2;
constexpr size_t MAX_BINARY_FILE_SIZE = 256;
constexpr char LOWERCASE_LETTER_COUNT = 26;

std::string g_root;

std::string SafePath(const std::string &name)
{
    return g_root + name;
}

void RemoveFile(const std::string &path)
{
    uv_fs_t req {};
    (void)uv_fs_unlink(nullptr, &req, path.c_str(), nullptr);
    uv_fs_req_cleanup(&req);
}

void RemoveDirectory(const std::string &path)
{
    uv_fs_t req {};
    (void)uv_fs_rmdir(nullptr, &req, path.c_str(), nullptr);
    uv_fs_req_cleanup(&req);
}

bool CreateDirectory(const std::string &path)
{
    uv_fs_t req {};
    int result = uv_fs_mkdir(nullptr, &req, path.c_str(), 0750, nullptr);
    uv_fs_req_cleanup(&req);
    return result == 0 || result == UV_EEXIST;
}

bool WriteFile(const std::string &path, const std::string &content)
{
    uv_fs_t req {};
    int fd = uv_fs_open(nullptr, &req, path.c_str(), UV_FS_O_RDWR | UV_FS_O_CREAT | UV_FS_O_TRUNC, 0600, nullptr);
    uv_fs_req_cleanup(&req);
    if (fd < 0) {
        return false;
    }
    uv_buf_t buffer = uv_buf_init(const_cast<char *>(content.data()), static_cast<unsigned int>(content.size()));
    int written = uv_fs_write(nullptr, &req, fd, &buffer, 1, 0, nullptr);
    uv_fs_req_cleanup(&req);
    int closeResult = uv_fs_close(nullptr, &req, fd, nullptr);
    uv_fs_req_cleanup(&req);
    return written == static_cast<int>(content.size()) && closeResult == 0;
}

std::string GetEnvValue(const char *name)
{
    const char *value = getenv(name);
    return value == nullptr ? std::string() : std::string(value);
}

bool HasEnvValue(const char *name)
{
    return getenv(name) != nullptr;
}

void SetEnvValue(const char *name, const std::string &value)
{
    (void)setenv(name, value.c_str(), 1);
}

void RestoreEnvValue(const char *name, bool existed, const std::string &value)
{
    if (existed) {
        SetEnvValue(name, value);
    } else {
        (void)unsetenv(name);
    }
}

void InitLogger()
{
    static bool initialized = false;
    if (initialized) {
        return;
    }
    Base::SetLogLevel(LOG_OFF);
    Base::UpdateEnvCache();
    g_root = Base::GetTmpDir();
    if (g_root.empty()) {
        g_root = "/data/local/tmp/";
    }
    initialized = true;
}

void CleanupCommandLogArtifacts()
{
    const std::string cmdDir = SafePath("hdc_cmd");
    RemoveFile(cmdDir + "/" + CMD_LOG_FILE_NAME);
    RemoveDirectory(cmdDir);
    RemoveFile(cmdDir);
}

void CleanupSubserverArtifacts()
{
    bool existed = HasEnvValue(SUBSERVER_LIMIT_ENV);
    std::string oldValue = GetEnvValue(SUBSERVER_LIMIT_ENV);
    SetEnvValue(SUBSERVER_LIMIT_ENV, "0");
    Base::CleanupSubserverLogFiles();
    RestoreEnvValue(SUBSERVER_LIMIT_ENV, existed, oldValue);
}

void CleanupArtifacts()
{
    CleanupCommandLogArtifacts();
    CleanupSubserverArtifacts();
    RemoveFile(SafePath("hdc_fuzz_basefile_dir/hdc_fuzz_item_000.log"));
    RemoveFile(SafePath("hdc_fuzz_basefile_dir/hdc_fuzz_item_001.log"));
    RemoveFile(SafePath("hdc_fuzz_basefile_dir/hdc_fuzz_item_002.log"));
    RemoveFile(SafePath("hdc_fuzz_basefile_dir/hdc_fuzz_item_003.tmp"));
    RemoveFile(SafePath("hdc_fuzz_basefile_dir/other_000.log"));
    RemoveDirectory(SafePath("hdc_fuzz_basefile_dir"));
    RemoveDirectory(SafePath("hdc_fuzz_basefile_missing"));
    RemoveFile(SafePath("hdc_fuzz_basefile_regular"));
    RemoveFile(SafePath("hdc_fuzz_basefile_symlink"));
    RemoveFile(SafePath("hdc_fuzz_basefile_log"));
    RemoveFile(SafePath("hdc_fuzz_basefile_bin"));
    RemoveFile(SafePath("hdc_fuzz_basefile_empty"));
    (void)unsetenv(CMD_LOG_ENV);
    (void)unsetenv(SUBSERVER_LIMIT_ENV);
    Base::UpdateCmdLogSwitch();
}

void ExerciseCommandLogSwitch(const uint8_t *data, size_t size)
{
    bool existed = HasEnvValue(CMD_LOG_ENV);
    std::string oldValue = GetEnvValue(CMD_LOG_ENV);
    const std::string values[] = { "", "0", "1", "2", "10", "x" };
    (void)unsetenv(CMD_LOG_ENV);
    Base::UpdateCmdLogSwitch();
    (void)Base::GetCmdLogSwitch();
    for (const std::string &value : values) {
        SetEnvValue(CMD_LOG_ENV, value);
        Base::UpdateCmdLogSwitch();
        (void)Base::GetCmdLogSwitch();
    }
    if (size > 0) {
        SetEnvValue(CMD_LOG_ENV, std::string(1, static_cast<char>('0' + (data[0] & 1))));
        Base::UpdateCmdLogSwitch();
        (void)Base::GetCmdLogSwitch();
    }
    RestoreEnvValue(CMD_LOG_ENV, existed, oldValue);
    Base::UpdateCmdLogSwitch();
}

void ExerciseDirectoryAndSave()
{
    const std::string missingDir = SafePath("hdc_fuzz_basefile_missing");
    const std::string regularFile = SafePath("hdc_fuzz_basefile_regular");
    const std::string nestedDir = SafePath("hdc_fuzz_basefile_absent_parent/child");
    const std::string logFile = SafePath("hdc_fuzz_basefile_log");
    const std::string linkFile = SafePath("hdc_fuzz_basefile_symlink");

    RemoveDirectory(missingDir);
    (void)Base::EnsureDirectoryExists(missingDir);
    (void)Base::EnsureDirectoryExists(missingDir);
    (void)Base::EnsureDirectoryExists("");
    (void)Base::EnsureDirectoryExists(nestedDir);

    RemoveFile(regularFile);
    (void)WriteFile(regularFile, SAFE_FILE_CONTENT);
    (void)Base::EnsureDirectoryExists(regularFile);

    RemoveFile(logFile);
    (void)Base::SaveLogToPath(logFile, SAFE_FILE_CONTENT);
    (void)Base::SaveLogToPath(logFile, "");
    (void)Base::SaveLogToPath("", SAFE_FILE_CONTENT);
    (void)Base::SaveLogToPath(missingDir + "/child.log", SAFE_FILE_CONTENT);
    (void)Base::SaveLogToPath(missingDir, SAFE_FILE_CONTENT);

    RemoveFile(linkFile);
    uv_fs_t req {};
    (void)uv_fs_symlink(nullptr, &req, logFile.c_str(), linkFile.c_str(), 0, nullptr);
    uv_fs_req_cleanup(&req);
    (void)Base::SaveLogToPath(linkFile, SAFE_FILE_CONTENT);
}

void ExerciseFileSizes()
{
    const std::string missingFile = SafePath("hdc_fuzz_basefile_missing_file");
    const std::string regularFile = SafePath("hdc_fuzz_basefile_regular");
    RemoveFile(missingFile);
    (void)Base::IsFileSizeLessThan(missingFile, FILE_SIZE_BOUNDARY);
    (void)Base::IsFileSizeLessThan(regularFile, 0);
    (void)Base::IsFileSizeLessThan(regularFile, 1);
    (void)Base::IsFileSizeLessThan(regularFile, FILE_SIZE_LARGE);
}

void ExerciseDirectoryListingAndControl()
{
    const std::string directory = SafePath("hdc_fuzz_basefile_dir");
    RemoveDirectory(directory);
    (void)CreateDirectory(directory);
    const std::string directoryWithSeparator = directory + "/";
    const char *files[] = {
        "hdc_fuzz_item_000.log", "hdc_fuzz_item_001.log", "hdc_fuzz_item_002.log",
        "hdc_fuzz_item_003.tmp", "other_000.log",
    };
    for (const char *file : files) {
        (void)WriteFile(directoryWithSeparator + file, SAFE_FILE_CONTENT);
    }

    (void)Base::ListDirectoryFiles(directory);
    (void)Base::ListDirectoryFiles(SafePath("hdc_fuzz_basefile_absent_dir"));
    (void)Base::GetDirFileNameFromPath(directoryWithSeparator, "hdc_fuzz_item_", ".log");
    (void)Base::GetDirFileNameFromPath(directoryWithSeparator, "", "");
    (void)Base::GetDirFileNameFromPath(SafePath("hdc_fuzz_basefile_absent_dir") + "/", "x", "y");
    (void)Base::GetDirFileNameFromPath(directoryWithSeparator, "hdc_fuzz_item_", ".tmp");

    Base::ControlFilesByRegex(directoryWithSeparator, "hdc_fuzz_item_", ".log", MAX_CONTROL_FILE_COUNT);
    Base::ControlFilesByRegex(directoryWithSeparator, "hdc_fuzz_item_", ".log", 0);
    Base::ControlFilesByRegex(SafePath("hdc_fuzz_basefile_absent_dir") + "/", "x", "y", 0);
}

void ExerciseBinaryFileIO(const uint8_t *data, size_t size)
{
    const std::string path = SafePath("hdc_fuzz_basefile_bin");
    const std::string emptyPath = SafePath("hdc_fuzz_basefile_empty");
    const std::string missingPath = SafePath("hdc_fuzz_basefile_absent_parent/bin");
    const std::string directoryPath = SafePath("hdc_fuzz_basefile_dir");

    RemoveFile(path);
    RemoveFile(emptyPath);
    std::vector<uint8_t> content(data, data + std::min<size_t>(size, MAX_BINARY_FILE_SIZE));
    if (content.empty()) {
        content.push_back(0x5a);
    }

    (void)Base::WriteBinFile(emptyPath.c_str(), content.data(), 0, true);
    void *emptyBuffer = nullptr;
    int emptyBytes = Base::ReadBinFile(emptyPath.c_str(), &emptyBuffer, 0);
    if (emptyBytes >= 0) {
        delete[] static_cast<uint8_t *>(emptyBuffer);
    }

    (void)Base::WriteBinFile(path.c_str(), content.data(), content.size(), true);
    (void)Base::WriteBinFile(path.c_str(), content.data(), content.size(), false);
    const size_t expectedSize = content.size() * 2;
    std::vector<uint8_t> staticBuffer(expectedSize, 0);
    (void)Base::ReadBinFile(path.c_str(), reinterpret_cast<void **>(staticBuffer.data()), staticBuffer.size());
    std::vector<uint8_t> smallBuffer(std::max<size_t>(content.size() - 1, 1), 0);
    (void)Base::ReadBinFile(path.c_str(), reinterpret_cast<void **>(smallBuffer.data()), smallBuffer.size());
    void *dynamicBuffer = nullptr;
    int dynamicBytes = Base::ReadBinFile(path.c_str(), &dynamicBuffer, 0);
    if (dynamicBytes >= 0) {
        delete[] static_cast<uint8_t *>(dynamicBuffer);
    }

    (void)Base::ReadBinFile(SafePath("hdc_fuzz_basefile_no_such_file").c_str(), &dynamicBuffer, 0);
    (void)Base::ReadBinFile(directoryPath.c_str(), &dynamicBuffer, 0);
    (void)Base::WriteBinFile(missingPath.c_str(), content.data(), content.size(), true);
    (void)Base::WriteBinFile(directoryPath.c_str(), content.data(), content.size(), true);
    (void)Base::WriteBinFile("fuzz/../hdc_fuzz_parent_traversal", content.data(), content.size(), true);
}

void ExerciseProgramMutex()
{
    char mutexDir[BUF_SIZE_DEFAULT] = { 0 };
    size_t mutexDirSize = sizeof(mutexDir);
#ifdef HOST_OHOS
    if (uv_os_homedir(mutexDir, &mutexDirSize) < 0) {
        return;
    }
#else
    if (uv_os_tmpdir(mutexDir, &mutexDirSize) < 0) {
        return;
    }
#endif
    const std::string mutexPath = std::string(mutexDir) + Base::GetPathSep() + "." + SERVER_NAME + ".pid";
    mode_t oldMask = umask(0);
    int firstResult = Base::ProgramMutex(true);
    int secondResult = -1;
    if (firstResult == 0) {
        secondResult = Base::ProgramMutex(true);
    }
    umask(oldMask);
    if (firstResult == 0 && secondResult == 0) {
        RemoveFile(mutexPath);
    }
}

void ExerciseCommandLogs()
{
    CleanupCommandLogArtifacts();
    ServerCmdLog &log = ServerCmdLog::GetInstance();
    while (log.CmdLogStrSize() > 0) {
        (void)log.PopCmdLogStr();
    }
    log.PushCmdLogStr("fuzz command log one");
    log.PushCmdLogStr("fuzz command log two");
    log.PushCmdLogStr("");
    (void)Base::SaveCmdLogsToFile();
    CleanupCommandLogArtifacts();

    const std::string cmdDir = SafePath("hdc_cmd");
    RemoveDirectory(cmdDir);
    (void)WriteFile(cmdDir, SAFE_FILE_CONTENT);
    log.PushCmdLogStr("fuzz command log failure path");
    (void)Base::SaveCmdLogsToFile();
    while (log.CmdLogStrSize() > 0) {
        (void)log.PopCmdLogStr();
    }
    CleanupCommandLogArtifacts();
}

void ExerciseSubserverLogs(const uint8_t *data, size_t size)
{
    const std::string regularFile = SafePath("hdc_fuzz_basefile_regular");
    bool existed = HasEnvValue(SUBSERVER_LIMIT_ENV);
    std::string oldValue = GetEnvValue(SUBSERVER_LIMIT_ENV);

    (void)unsetenv(SUBSERVER_LIMIT_ENV);
    (void)Base::GenerateSubserverLogFileName();
    SetEnvValue(SUBSERVER_LIMIT_ENV, "");
    (void)Base::GenerateSubserverLogFileName();
    SetEnvValue(SUBSERVER_LIMIT_ENV, "0");
    (void)Base::GenerateSubserverLogFileName();
    SetEnvValue(SUBSERVER_LIMIT_ENV, "1");
    (void)Base::GenerateSubserverLogFileName();
    SetEnvValue(SUBSERVER_LIMIT_ENV, "20");
    (void)Base::GenerateSubserverLogFileName();
    SetEnvValue(SUBSERVER_LIMIT_ENV, "21");
    (void)Base::GenerateSubserverLogFileName();
    SetEnvValue(SUBSERVER_LIMIT_ENV, "-1");
    (void)Base::GenerateSubserverLogFileName();
    SetEnvValue(SUBSERVER_LIMIT_ENV, "invalid");
    (void)Base::GenerateSubserverLogFileName();

    SetEnvValue(SUBSERVER_LIMIT_ENV, "1");
    (void)Base::EnsureDirectoryExists(g_root + ".hdc_subserver");
    (void)WriteFile(g_root + ".hdc_subserver/unknown.log", SAFE_FILE_CONTENT);
    (void)Base::GenerateSubserverLogFileName();

    Base::InitSubserverLogging("");
    Base::InitSubserverLogging("../hdc_fuzz_escape.log");
    Base::InitSubserverLogging("/hdc_fuzz_absolute.log");
    Base::InitSubserverLogging("nested/hdc_fuzz.log");
    std::string validName = "hdc_fuzz_subserver_";
    validName += size > 1 ? static_cast<char>('a' + (data[1] % LOWERCASE_LETTER_COUNT)) : 'a';
    validName += ".log";
    Base::InitSubserverLogging(validName);

    SetEnvValue(SUBSERVER_LIMIT_ENV, "0");
    Base::CleanupSubserverLogFiles();
    RestoreEnvValue(SUBSERVER_LIMIT_ENV, existed, oldValue);
    (void)Base::EnsureDirectoryExists(regularFile);
}

bool FuzzBaseFileInternal(const uint8_t *data, size_t size)
{
    static const uint8_t emptyInput[1] = { 0 };
    if (data == nullptr) {
        data = emptyInput;
        size = 0;
    }
    InitLogger();
    CleanupArtifacts();

    ExerciseCommandLogSwitch(data, size);
    ExerciseDirectoryAndSave();
    ExerciseFileSizes();
    ExerciseDirectoryListingAndControl();
    ExerciseBinaryFileIO(data, size);
    ExerciseProgramMutex();
    ExerciseCommandLogs();
    (void)Base::CmdLogStringFormat(static_cast<uint32_t>(size), "fuzz command");
    ExerciseSubserverLogs(data, size);

    CleanupArtifacts();
    return true;
}
} // namespace

bool FuzzBaseFile(const uint8_t *data, size_t size)
{
    return FuzzBaseFileInternal(data, size);
}
} // namespace Hdc

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    return Hdc::FuzzBaseFile(data, size) ? 0 : 1;
}
