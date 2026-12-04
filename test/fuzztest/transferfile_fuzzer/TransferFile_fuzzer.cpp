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

#include "TransferFile_fuzzer.h"

#include <algorithm>
#include <cstring>
#include <new>
#include <string>
#include <vector>

#include <fcntl.h>
#include <uv.h>

#include "file.h"
#include "serial_struct.h"
#include "session.h"
#include "uv_status.h"

namespace Hdc {
namespace {
constexpr char SAFE_FILE[] = "/data/local/tmp/hdc_fuzz_transfer";
constexpr char SAFE_SECOND_FILE[] = "/data/local/tmp/hdc_fuzz_transfer_next";
constexpr char SAFE_DIRECTORY[] = "/data/local/tmp/";
constexpr char SAFE_LOCAL_DIR[] = "/data/local/tmp/hdc_fuzz_transfer_local";
constexpr char SAFE_LOCAL_NESTED[] = "/data/local/tmp/hdc_fuzz_transfer_local/nested";
constexpr char SAFE_LOCAL_DEEP[] = "/data/local/tmp/hdc_fuzz_transfer_local/nested/child/grand";
constexpr ssize_t INVALID_OPEN_FD = 1 << 20;
constexpr size_t DEFAULT_PAYLOAD_SIZE = 16;
constexpr int LOOP_ITERATIONS = 8;
constexpr int FUZZ_FILE_PERMISSION = 0600;
constexpr int FUZZ_FILE_UID = 1000;
constexpr int FUZZ_FILE_GID = 1000;
constexpr size_t INPUT_INDEX_PATH_MODE = 0;
constexpr size_t INPUT_INDEX_COMMAND_MODE = 1;
constexpr size_t INPUT_INDEX_FILE_SIZE = 2;
constexpr size_t INPUT_INDEX_OPTIONAL_NAME = 3;
constexpr size_t INPUT_INDEX_UPDATE_IF_NEW = 4;
constexpr size_t INPUT_INDEX_COMPRESS_TYPE = 5;
constexpr size_t INPUT_INDEX_HOLD_TIMESTAMP = 6;
constexpr size_t INPUT_INDEX_FEATURE = 7;
constexpr size_t INPUT_INDEX_TRANSFER_SIZE = 8;
constexpr size_t INPUT_INDEX_PAYLOAD_SIZE = 9;
constexpr size_t INVALID_OPTION_ARG_COUNT = 3;
constexpr size_t TRUNCATED_CONFIG_SIZE = 8;
constexpr uint8_t COMPRESS_TYPE_COUNT = 5;
constexpr uint8_t PAYLOAD_SIZE_RANGE = 32;

struct FuzzEnv {
    uv_loop_t loop {};
    LoopStatus *loopStatus = nullptr;
    HdcSessionBase *session = nullptr;
    TaskInformation *taskInfo = nullptr;
    HdcFile *file = nullptr;
};

FuzzEnv *g_env = nullptr;

uint8_t GetByte(const uint8_t *data, size_t size, size_t index, uint8_t defaultValue)
{
    return (data != nullptr && index < size) ? data[index] : defaultValue;
}

bool InitEnv()
{
    if (g_env != nullptr) {
        return true;
    }
    Base::SetLogLevel(LOG_OFF);
    FuzzEnv *env = new (std::nothrow) FuzzEnv();
    if (env == nullptr) {
        return false;
    }
    if (uv_loop_init(&env->loop) != 0) {
        delete env;
        return false;
    }
    env->loopStatus = new (std::nothrow) LoopStatus(&env->loop, "TransferFileFuzzLoop");
    env->session = new (std::nothrow) HdcSessionBase(false, 1);
    env->taskInfo = new (std::nothrow) TaskInformation();
    if (env->loopStatus == nullptr || env->session == nullptr || env->taskInfo == nullptr) {
        return false;
    }
    (void)memset_s(env->taskInfo, sizeof(TaskInformation), 0, sizeof(TaskInformation));
    env->taskInfo->taskType = TASK_FILE;
    env->taskInfo->sessionId = 0x5A17;
    env->taskInfo->channelId = 0x2B;
    env->taskInfo->runLoop = &env->loop;
    env->taskInfo->runLoopStatus = env->loopStatus;
    env->taskInfo->ownerSessionClass = env->session;
    env->taskInfo->hasInitial = true;
    env->taskInfo->serverOrDaemon = false;
    env->taskInfo->masterSlave = false;
    env->taskInfo->channelTask = false;
    env->taskInfo->closeRetryCount = 0;
    env->file = new (std::nothrow) HdcFile(env->taskInfo);
    if (env->file == nullptr) {
        return false;
    }
    env->taskInfo->taskClass = env->file;
    // Deliberately leaked because uv handles and the task live across fuzz
    // iterations.
    g_env = env;
    return true;
}

void RunLoop()
{
    for (int i = 0; i < LOOP_ITERATIONS; ++i) {
        (void)uv_run(&g_env->loop, UV_RUN_NOWAIT);
    }
}

void ResetFile(const char *path = SAFE_FILE)
{
    HdcFile *file = g_env->file;
    file->ResetCtx(&file->ctxNow, true);
    file->ctxNow.localPath = path;
    file->ctxNow.inputLocalPath = path;
    file->ctxNow.remotePath = SAFE_FILE;
    file->ctxNow.localName = "hdc_fuzz_transfer";
    file->ctxNow.localDirName = SAFE_DIRECTORY;
    file->ctxNow.loop = &g_env->loop;
    file->ctxNow.isSend = false;
    file->ctxNow.master = false;
    file->refCount = 0;
}

void CreateSafeFile(const char *path)
{
    uv_fs_t req {};
    int fd = uv_fs_open(nullptr, &req, path, O_RDWR | O_CREAT | O_TRUNC, FUZZ_FILE_PERMISSION, nullptr);
    uv_fs_req_cleanup(&req);
    if (fd < 0) {
        return;
    }
    uv_fs_t closeReq {};
    (void)uv_fs_close(nullptr, &closeReq, fd, nullptr);
    uv_fs_req_cleanup(&closeReq);
}

void RemoveSafeFile(const char *path)
{
    uv_fs_t req {};
    (void)uv_fs_unlink(nullptr, &req, path, nullptr);
    uv_fs_req_cleanup(&req);
}

void RemoveSafeDirectory(const char *path)
{
    uv_fs_t req {};
    (void)uv_fs_rmdir(nullptr, &req, path, nullptr);
    uv_fs_req_cleanup(&req);
}

void CloseContextFile()
{
    HdcFile *file = g_env->file;
    if (!file->ctxNow.isFdOpen || file->ctxNow.openFd < 0) {
        return;
    }
    uv_fs_t req {};
    (void)uv_fs_close(nullptr, &req, file->ctxNow.openFd, nullptr);
    uv_fs_req_cleanup(&req);
    file->ctxNow.isFdOpen = false;
    file->ctxNow.openFd = -1;
}

void InvokeFileOpen(ssize_t result, const char *path, bool master, bool isDir, bool fileModeSync)
{
    HdcFile *file = g_env->file;
    ResetFile(path);
    file->ctxNow.localPath = path;
    file->ctxNow.inputLocalPath = path;
    file->ctxNow.remotePath = path;
    file->ctxNow.localName = "hdc_fuzz_transfer";
    file->ctxNow.master = master;
    file->ctxNow.isDir = isDir;
    file->ctxNow.fileModeSync = fileModeSync;
    file->ctxNow.fileMode.perm = FUZZ_FILE_PERMISSION;
    file->ctxNow.fileMode.uId = FUZZ_FILE_UID;
    file->ctxNow.fileMode.gId = FUZZ_FILE_GID;
    file->refCount = 1;

    uv_fs_t *req = new (std::nothrow) uv_fs_t();
    if (req == nullptr) {
        return;
    }
    req->data = &file->ctxNow;
    req->result = result;
    req->loop = &g_env->loop;
    HdcTransferBase::OnFileOpen(req);
    RunLoop();
    CloseContextFile();
}

void ExerciseFileOpen()
{
    CreateSafeFile(SAFE_FILE);
    uv_fs_t req {};
    int fd = uv_fs_open(nullptr, &req, SAFE_FILE, O_RDONLY, FUZZ_FILE_PERMISSION, nullptr);
    uv_fs_req_cleanup(&req);
    if (fd >= 0) {
        InvokeFileOpen(fd, SAFE_FILE, true, false, false);
    }

    fd = uv_fs_open(nullptr, &req, SAFE_FILE, O_WRONLY | O_TRUNC, FUZZ_FILE_PERMISSION, nullptr);
    uv_fs_req_cleanup(&req);
    if (fd >= 0) {
        InvokeFileOpen(fd, SAFE_FILE, false, false, true);
    }

    InvokeFileOpen(INVALID_OPEN_FD, SAFE_FILE, true, true, false);
    InvokeFileOpen(-ENOENT, "/data/local/tmp/hdc_fuzz_transfer_missing", true, true, false);
    RemoveSafeFile(SAFE_FILE);
}

void CleanupLocalPathArtifacts()
{
    RemoveSafeDirectory(SAFE_LOCAL_DEEP);
    RemoveSafeDirectory("/data/local/tmp/hdc_fuzz_transfer_local/nested/child");
    RemoveSafeDirectory("/data/local/tmp/hdc_fuzz_transfer_local/nested/back/slash");
    RemoveSafeDirectory("/data/local/tmp/hdc_fuzz_transfer_local/nested/back");
    RemoveSafeDirectory(SAFE_LOCAL_NESTED);
    RemoveSafeDirectory(SAFE_LOCAL_DIR);
}

void ExerciseLocalPathChecks(HdcFile *file)
{
    ResetFile(SAFE_FILE);
    string localPath = SAFE_FILE;
    string optName = "single_file";
    string errStr;
    (void)file->CheckLocalPath(localPath, optName, errStr);

    ResetFile(SAFE_LOCAL_NESTED);
    localPath = SAFE_LOCAL_NESTED;
    optName = "dir/file";
    errStr.clear();
    (void)file->CheckLocalPath(localPath, optName, errStr);

    ResetFile(SAFE_FILE);
    localPath = SAFE_FILE;
    optName = "nested/file";
    errStr.clear();
    (void)file->CheckLocalPath(localPath, optName, errStr);
}

void ExerciseFilenameChecks(HdcFile *file)
{
    string localPath;
    string optName;
    string errStr;
    ResetFile(SAFE_LOCAL_NESTED);
    localPath = SAFE_LOCAL_NESTED;
    optName = "file";
    errStr.clear();
    file->ctxNow.targetDirNotExist = false;
    (void)file->CheckFilename(localPath, optName, errStr);

    ResetFile(SAFE_LOCAL_NESTED);
    localPath = SAFE_LOCAL_NESTED;
    optName = "child/grand/file";
    errStr.clear();
    (void)file->CheckFilename(localPath, optName, errStr);

    ResetFile(SAFE_LOCAL_NESTED);
    localPath = SAFE_LOCAL_NESTED;
    optName = "back\\slash\\file";
    errStr.clear();
    (void)file->CheckFilename(localPath, optName, errStr);

    ResetFile(SAFE_LOCAL_NESTED);
    localPath = SAFE_LOCAL_NESTED;
    optName = "first/child/file";
    errStr.clear();
    file->ctxNow.targetDirNotExist = true;
    (void)file->CheckFilename(localPath, optName, errStr);
}

void ExerciseFilenameModeChecks(HdcFile *file)
{
    string localPath = SAFE_LOCAL_NESTED;
    string optName = "child/grand/file";
    string errStr;
    ResetFile(SAFE_LOCAL_NESTED);
    file->ctxNow.targetDirNotExist = false;
    file->ctxNow.fileModeSync = true;
    HdcTransferBase::FileMode mode {};
    mode.perm = FUZZ_FILE_PERMISSION;
    mode.uId = FUZZ_FILE_UID;
    mode.gId = FUZZ_FILE_GID;
    file->ctxNow.dirModeMap["child"] = mode;
    file->ctxNow.dirModeMap["child/grand"] = mode;
    (void)file->CheckFilename(localPath, optName, errStr);

    ResetFile(SAFE_FILE);
    localPath = SAFE_FILE;
    optName = "child/file";
    errStr.clear();
    (void)file->CheckFilename(localPath, optName, errStr);
}

void ExerciseLocalPathValidation()
{
    HdcFile *file = g_env->file;
    CleanupLocalPathArtifacts();
    CreateSafeFile(SAFE_FILE);
    ExerciseLocalPathChecks(file);
    ExerciseFilenameChecks(file);
    ExerciseFilenameModeChecks(file);
    RemoveSafeFile(SAFE_FILE);
    CleanupLocalPathArtifacts();
}

void ExercisePaths(const uint8_t *data, size_t size)
{
    HdcFile *file = g_env->file;
    const char *paths[] = {
        SAFE_FILE,
        "/data/service/el1/public/hdc/file",
        "/data/service/el2/public/hdc_service/file",
        "/data/local/tmp/../tmp/hdc_fuzz_transfer",
        "/",
        "/mnt/debug/100/debug_hap/com.example.fuzz/data/storage",
    };
    for (const char *path : paths) {
        file->ctxNow.localPath = path;
        (void)file->CheckBlacklistPath(&file->ctxNow);
        (void)file->PathSimplify(path);
    }
    std::string appDir = "/mnt/debug/100/debug_hap/com.example.fuzz";
    std::string inside = appDir + "/data/storage";
    std::string resolvedPath = inside;
    (void)file->IsPathInsideSandbox(resolvedPath, appDir);
    (void)file->IsPathInsideSandbox("/mnt/debug/100/debug_hap/other", appDir);

    file->ctxNow.bundleName = "com.example.fuzz";
    file->ctxNow.inputLocalPath =
        (GetByte(data, size, INPUT_INDEX_PATH_MODE, 0) & 1) == 0 ? "data/storage" : "../../data";
    resolvedPath.clear();
    (void)file->CheckSandboxSubPath(&file->ctxNow, resolvedPath);
}

void ExerciseOptions(const uint8_t *data, size_t size)
{
    HdcFile *file = g_env->file;
    ResetFile();
    char optionZip[] = "-z";
    char optionSync[] = "-sync";
    char optionTimestamp[] = "-a";
    char optionMode[] = "-m";
    char optionCwd[] = "-cwd";
    char cwd[] = "/data/local/tmp/";
    char source[] = "/data/local/tmp/hdc_fuzz_source";
    char remote[] = "/data/local/tmp/hdc_fuzz_remote";
    char *argv[] = { optionZip, optionSync, optionTimestamp, optionMode, optionCwd, cwd, source, remote, nullptr };
    int argc = sizeof(argv) / sizeof(argv[0]) - 1;
    int srcArgvIndex = 0;
    (void)file->ParseMasterParameters(&file->ctxNow, argc, argv, srcArgvIndex);

    ResetFile();
    char invalidOption[] = "--invalid";
    char *invalidArgv[] = { invalidOption, source, remote, nullptr };
    srcArgvIndex = 0;
    (void)file->ParseMasterParameters(&file->ctxNow, INVALID_OPTION_ARG_COUNT, invalidArgv, srcArgvIndex);

    ResetFile();
    char bundleOption[] = "-b";
    char bundleName[] = "com.example.fuzz";
    char bundleSubPath[] = "data/storage";
    char *bundleArgv[] = { bundleOption, bundleName, bundleSubPath, nullptr };
    srcArgvIndex = 0;
    (void)file->ParseMasterParameters(&file->ctxNow, INVALID_OPTION_ARG_COUNT, bundleArgv, srcArgvIndex);

    std::string command = (GetByte(data, size, INPUT_INDEX_COMMAND_MODE, 0) & 1) == 0
                              ? "-z /data/local/tmp/hdc_fuzz_missing "
                                "/data/local/tmp/hdc_fuzz_remote"
                              : "-cwd /data/local/tmp/ /data/local/tmp/hdc_fuzz_missing "
                                "/data/local/tmp/hdc_fuzz_remote";
    ResetFile();
    (void)file->BeginTransfer(&file->ctxNow, command);
    RunLoop();
    CloseContextFile();
}

void ExerciseSerializedConfig(const uint8_t *data, size_t size)
{
    HdcFile *file = g_env->file;
    ResetFile();
    HdcTransferBase::TransferConfig config {};
    config.fileSize = GetByte(data, size, INPUT_INDEX_FILE_SIZE, 0);
    config.path = SAFE_FILE;
    config.optionalName =
        (GetByte(data, size, INPUT_INDEX_OPTIONAL_NAME, 0) & 1) == 0 ? "hdc_fuzz_transfer" : "dir/file";
    config.updateIfNew = (GetByte(data, size, INPUT_INDEX_UPDATE_IF_NEW, 0) & 1) != 0;
    config.compressType = GetByte(data, size, INPUT_INDEX_COMPRESS_TYPE, 0) % COMPRESS_TYPE_COUNT;
    config.holdTimestamp = (GetByte(data, size, INPUT_INDEX_HOLD_TIMESTAMP, 0) & 1) != 0;
    config.clientCwd = SAFE_DIRECTORY;
    string serialized = SerialStruct::SerializeToString(config);
    (void)file->ParseAndValidateOptions(reinterpret_cast<uint8_t *>(serialized.data()), serialized.size());
    (void)file->CheckBundleAndPath();
    (void)file->CheckLocalPathAndFilename();
    (void)file->HandleFileExistenceAndNewness();

    serialized.resize(std::min<size_t>(serialized.size(), TRUNCATED_CONFIG_SIZE));
    (void)file->ParseAndValidateOptions(reinterpret_cast<uint8_t *>(serialized.data()), serialized.size());
}

void ExerciseFeaturesAndFinish(const uint8_t *data, size_t size)
{
    HdcFile *file = g_env->file;
    ResetFile();
    uint8_t features[FEATURE_FLAG_MAX_SIZE] = {};
    features[0] = GetByte(data, size, INPUT_INDEX_FEATURE, 1);
    (void)file->CheckFeatures(&file->ctxNow, features, sizeof(features));
    (void)file->CheckFeatures(&file->ctxNow, nullptr, 0);
    (void)file->CheckFeatures(&file->ctxNow, features, 1);

    file->ctxNow.transferBegin = Base::GetRuntimeMSec();
    file->ctxNow.fileSize = GetByte(data, size, INPUT_INDEX_TRANSFER_SIZE, 0);
    file->ctxNow.indexIO = file->ctxNow.fileSize;
    file->TransferSummary(&file->ctxNow);

    uint8_t finish = 1;
    file->ctxNow.isDir = false;
    (void)file->CommandDispatch(CMD_FILE_FINISH, &finish, 1);
    finish = 0;
    (void)file->CommandDispatch(CMD_FILE_FINISH, &finish, 1);
}

void ExerciseFileMode()
{
    HdcFile *file = g_env->file;
    ResetFile();
    HdcTransferBase::FileMode mode {};
    mode.perm = FUZZ_FILE_PERMISSION;
    mode.uId = FUZZ_FILE_UID;
    mode.gId = FUZZ_FILE_GID;
    mode.context = "u:object_r:app_data_file:s0";
    mode.fullName = "dir/file";
    string serialized = SerialStruct::SerializeToString(mode);
    file->ctxNow.master = false;
    (void)file->FileModeSync(CMD_FILE_MODE, reinterpret_cast<uint8_t *>(serialized.data()), serialized.size());
    (void)file->FileModeSync(CMD_DIR_MODE, reinterpret_cast<uint8_t *>(serialized.data()), serialized.size());

    file->ctxNow.master = true;
    file->ctxNow.dirMode.push_back(mode);
    (void)file->FileModeSync(CMD_DIR_MODE, nullptr, 0);
    (void)file->FileModeSync(CMD_FILE_MODE, nullptr, 0);
}

void ExercisePayload(const uint8_t *data, size_t size)
{
    HdcFile *file = g_env->file;
    CreateSafeFile(SAFE_FILE);
    ResetFile();
    uv_fs_t openReq {};
    int fd = uv_fs_open(nullptr, &openReq, SAFE_FILE, O_RDWR | O_TRUNC, FUZZ_FILE_PERMISSION, nullptr);
    uv_fs_req_cleanup(&openReq);
    if (fd < 0) {
        RemoveSafeFile(SAFE_FILE);
        return;
    }

    size_t dataSize = DEFAULT_PAYLOAD_SIZE + GetByte(data, size, INPUT_INDEX_PAYLOAD_SIZE, 0) % PAYLOAD_SIZE_RANGE;
    std::vector<uint8_t> payload(HdcTransferBase::payloadPrefixReserve + dataSize, 0);
    HdcTransferBase::TransferPayload payloadHead {};
    payloadHead.index = 0;
    payloadHead.compressType = HdcTransferBase::COMPRESS_NONE;
    payloadHead.compressSize = dataSize;
    payloadHead.uncompressSize = dataSize;
    string head = SerialStruct::SerializeToString(payloadHead);
    if (head.size() < HdcTransferBase::payloadPrefixReserve) {
        (void)memcpy_s(payload.data(), payload.size(), head.data(), head.size());
    }
    if (dataSize > 0 && data != nullptr) {
        size_t copySize = std::min(dataSize, size);
        if (copySize > 0) {
            (void)memcpy_s(payload.data() + HdcTransferBase::payloadPrefixReserve, dataSize, data, copySize);
        }
    }

    file->ctxNow.openFd = fd;
    file->ctxNow.isFdOpen = true;
    file->ctxNow.master = false;
    file->ctxNow.fileSize = dataSize;
    file->ctxNow.indexIO = 0;
    (void)file->RecvIOPayload(&file->ctxNow, payload.data(), payload.size());
    RunLoop();
    CloseContextFile();
    RemoveSafeFile(SAFE_FILE);
}

void ExerciseOpenAndTransferNext()
{
    HdcFile *file = g_env->file;
    CreateSafeFile(SAFE_FILE);
    ResetFile();
    (void)file->BeginFileOperations();
    RunLoop();
    CloseContextFile();
    RemoveSafeFile(SAFE_FILE);

    CreateSafeFile(SAFE_SECOND_FILE);
    ResetFile();
    file->ctxNow.taskQueue.push_back("hdc_fuzz_transfer_next");
    file->TransferNext(&file->ctxNow);
    RunLoop();
    CloseContextFile();
    RemoveSafeFile(SAFE_SECOND_FILE);
}
} // namespace

bool FuzzTransferFile(const uint8_t *data, size_t size)
{
    if (!InitEnv()) {
        return false;
    }
    ExercisePaths(data, size);
    ExerciseOptions(data, size);
    ExerciseSerializedConfig(data, size);
    ExerciseFeaturesAndFinish(data, size);
    ExerciseFileMode();
    ExerciseFileOpen();
    ExerciseLocalPathValidation();
    ExerciseOpenAndTransferNext();
    ExercisePayload(data, size);
    return true;
}
} // namespace Hdc

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    return Hdc::FuzzTransferFile(data, size) ? 0 : 1;
}
