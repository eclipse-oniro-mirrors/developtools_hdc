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

#include "CommonData_fuzzer.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <cstring>
#include <fstream>
#include <list>
#include <new>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include <fcntl.h>
#include <uv.h>

#include "async_cmd.h"
#include "auth.h"
#include "base.h"
#include "compress.h"
#include "decompress.h"
#include "entry.h"
#include "file_descriptor.h"
#include "header.h"
#include "tlv.h"

namespace Hdc {
std::string DecimalToOctalString(size_t decimalNumber, int length);
std::optional<std::string> StripPrefix(const std::string &str, const std::string &prefix);
} // namespace Hdc

namespace Hdc {
namespace {
constexpr char WORK_ROOT[] = "/data/local/tmp/hdc_fuzz_common";
constexpr char SOURCE_DIR[] = "/data/local/tmp/hdc_fuzz_common/source";
constexpr char SOURCE_FILE[] = "/data/local/tmp/hdc_fuzz_common/source/input.txt";
constexpr char SOURCE_SUBDIR[] = "/data/local/tmp/hdc_fuzz_common/source/subdir";
constexpr char SOURCE_NESTED[] = "/data/local/tmp/hdc_fuzz_common/source/subdir/nested.txt";
constexpr char TAR_FILE[] = "/data/local/tmp/hdc_fuzz_common/payload.tar";
constexpr char EXTRACT_DIR[] = "/data/local/tmp/hdc_fuzz_common/extract";
constexpr char EXTRACT_FILE[] = "/data/local/tmp/hdc_fuzz_common/extract/input.txt";
constexpr char EXTRACT_SUBDIR[] = "/data/local/tmp/hdc_fuzz_common/extract/subdir";
constexpr char EXTRACT_NESTED[] = "/data/local/tmp/hdc_fuzz_common/extract/subdir/nested.txt";
constexpr char TAR_LINK[] = "/data/local/tmp/hdc_fuzz_common/payload-link";
constexpr char DEC_LINK[] = "/data/local/tmp/hdc_fuzz_common/extract-link";
constexpr char DEC_FILE[] = "/data/local/tmp/hdc_fuzz_common/extract-file";
constexpr char BAD_TAR[] = "/data/local/tmp/hdc_fuzz_common/bad.tar";
constexpr char TRUNCATED_TAR[] = "/data/local/tmp/hdc_fuzz_common/truncated.tar";
constexpr char INVALID_TYPE_TAR[] = "/data/local/tmp/hdc_fuzz_common/invalid-type.tar";
constexpr char TRAVERSAL_TAR[] = "/data/local/tmp/hdc_fuzz_common/traversal.tar";
constexpr char LARGE_FILE[] = "/data/local/tmp/hdc_fuzz_common/large.bin";
constexpr size_t LARGE_FILE_SIZE = 4097;
constexpr size_t TAR_CHUNK = HEADER_LEN;
constexpr size_t MAX_FUZZ_PAYLOAD = 1024;
constexpr size_t LONG_HEADER_NAME_LENGTH = 100;
constexpr size_t MAX_HEADER_NAME_LENGTH = 254;
constexpr size_t INVALID_HEADER_NAME_LENGTH = 255;
constexpr size_t TAR_SIZE_FIELD_LENGTH = 11;
constexpr size_t HEADER_NAME_PREFIX_LENGTH = 8;
constexpr size_t MAX_TLV_VALUE_SIZE = 32;
constexpr size_t TLV_HEADER_WORD_COUNT = 2;
constexpr size_t TLV_TRAILING_BYTE_SIZE = 2;
constexpr uint32_t TLV_TEST_TAG = 2;
constexpr uint32_t TLV_OVERSIZE_EXTRA_LENGTH = 2;
constexpr size_t PATH_CHUNK_MAX_SIZE = 64;
constexpr size_t ONE_FILE_MAX_COUNT = 2;
constexpr size_t LARGE_FILE_SIZE_MULTIPLIER = 2;
constexpr size_t TRUNCATED_TAR_SIZE = 100;
constexpr size_t FILE_IO_PAYLOAD_SIZE = 4;
constexpr size_t RSA_INPUT_SIZE = 4;
constexpr size_t RSA_OUTPUT_SIZE = 64;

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

bool WriteFile(const std::string &path, const std::vector<uint8_t> &content)
{
    uv_fs_t req {};
    int fd = uv_fs_open(nullptr, &req, path.c_str(), UV_FS_O_RDWR | UV_FS_O_CREAT | UV_FS_O_TRUNC, 0600, nullptr);
    uv_fs_req_cleanup(&req);
    if (fd < 0) {
        return false;
    }
    size_t written = 0;
    while (written < content.size()) {
        uv_buf_t buffer = uv_buf_init(reinterpret_cast<char *>(const_cast<uint8_t *>(content.data() + written)),
                                      static_cast<unsigned int>(content.size() - written));
        int result = uv_fs_write(nullptr, &req, fd, &buffer, 1, static_cast<int64_t>(written), nullptr);
        uv_fs_req_cleanup(&req);
        if (result <= 0) {
            (void)uv_fs_close(nullptr, &req, fd, nullptr);
            uv_fs_req_cleanup(&req);
            return false;
        }
        written += static_cast<size_t>(result);
    }
    int closeResult = uv_fs_close(nullptr, &req, fd, nullptr);
    uv_fs_req_cleanup(&req);
    return closeResult == 0;
}

bool WriteTextFile(const std::string &path, const std::string &content)
{
    return WriteFile(path, std::vector<uint8_t>(content.begin(), content.end()));
}

void InitLogger()
{
    static bool initialized = false;
    if (initialized) {
        return;
    }
    Base::SetLogLevel(LOG_OFF);
    initialized = true;
}

void CleanupArtifacts()
{
    RemoveFile(SOURCE_NESTED);
    RemoveFile(SOURCE_FILE);
    RemoveDirectory(SOURCE_SUBDIR);
    RemoveDirectory(SOURCE_DIR);
    RemoveFile(EXTRACT_NESTED);
    RemoveFile(EXTRACT_FILE);
    RemoveFile(EXTRACT_DIR + std::string("/payload.bin"));
    RemoveFile(EXTRACT_DIR + std::string("/large.bin"));
    RemoveDirectory(EXTRACT_SUBDIR);
    RemoveDirectory(EXTRACT_DIR + std::string("/newdir"));
    RemoveDirectory(EXTRACT_DIR);
    RemoveFile(TAR_FILE);
    RemoveFile(TAR_LINK);
    RemoveFile(DEC_LINK);
    RemoveFile(DEC_FILE);
    RemoveFile(BAD_TAR);
    RemoveFile(TRUNCATED_TAR);
    RemoveFile(INVALID_TYPE_TAR);
    RemoveFile(TRAVERSAL_TAR);
    RemoveFile(LARGE_FILE);
    RemoveDirectory(WORK_ROOT);
}

std::vector<uint8_t> HeaderBytes(Header &header)
{
    std::vector<uint8_t> bytes(TAR_CHUNK, 0);
    header.GetBytes(bytes.data(), static_cast<int>(bytes.size()));
    return bytes;
}

void ExerciseHeader(const uint8_t *data, size_t size)
{
    Header empty;
    (void)empty.Name();
    (void)empty.Size();
    (void)empty.FileType();
    (void)empty.IsInvalid();

    std::array<uint8_t, HEADER_LEN> raw {};
    Header invalidNull(nullptr, 0);
    Header invalidNegative(raw.data(), -1);
    Header invalidLarge(raw.data(), static_cast<int>(raw.size()) + 1);
    (void)Header(raw.data(), static_cast<int>(raw.size()));

    Header header;
    (void)header.UpdataName("short.txt");
    (void)header.Name();
    (void)header.UpdataName(std::string(LONG_HEADER_NAME_LENGTH, 'b'));
    (void)header.Name();
    (void)header.UpdataName(std::string(MAX_HEADER_NAME_LENGTH, 'c'));
    (void)header.UpdataName(std::string(INVALID_HEADER_NAME_LENGTH, 'd'));
    header.UpdataSize(0);
    (void)header.Size();
    (void)memcpy_s(header.size, sizeof(header.size), "00000000017", TAR_SIZE_FIELD_LENGTH);
    (void)header.Size();
    (void)memcpy_s(header.size, sizeof(header.size), "00000000018", TAR_SIZE_FIELD_LENGTH);
    (void)header.Size();

    const TypeFlage fileTypes[] = {
        TypeFlage::INVALID,
        TypeFlage::ORDINARYFILE,
        TypeFlage::DIRECTORY,
        TypeFlage::RESERVE,
    };
    for (TypeFlage fileType : fileTypes) {
        header.UpdataFileType(fileType);
        (void)header.FileType();
        (void)header.IsInvalid();
    }
    header.typeflage[0] = static_cast<uint8_t>('8');
    (void)header.FileType();
    header.UpdataFileType(TypeFlage::ORDINARYFILE);
    header.UpdataCheckSum();
    std::vector<uint8_t> encoded = HeaderBytes(header);
    (void)Header(encoded.data(), static_cast<int>(encoded.size()));
    header.GetBytes(raw.data(), HEADER_NAME_PREFIX_LENGTH);

    (void)DecimalToOctalString(static_cast<size_t>(size) + data[0], TAR_SIZE_FIELD_LENGTH);
    (void)StripPrefix("prefix/path", "prefix/");
    (void)StripPrefix("other/path", "prefix/");
}

void ExerciseTlvMalformed(const std::vector<uint8_t> &serialized, const std::set<uint32_t> &validTags)
{
    (void)TlvBuf(serialized.data(), static_cast<uint32_t>(serialized.size()), validTags);
    (void)TlvBuf(nullptr, 0);
    (void)TlvBuf(serialized.data(), 1);

    std::vector<uint8_t> duplicate(sizeof(uint32_t) * TLV_HEADER_WORD_COUNT + TLV_TRAILING_BYTE_SIZE, 0);
    uint32_t tag = 1;
    uint32_t valueLen = 1;
    (void)memcpy_s(duplicate.data(), duplicate.size(), &tag, sizeof(tag));
    (void)memcpy_s(duplicate.data() + sizeof(tag), duplicate.size() - sizeof(tag), &valueLen, sizeof(valueLen));
    duplicate[sizeof(uint32_t) * TLV_HEADER_WORD_COUNT] = 'a';
    (void)TlvBuf(duplicate.data(), static_cast<uint32_t>(duplicate.size()));

    std::vector<uint8_t> truncated(sizeof(uint32_t) * TLV_HEADER_WORD_COUNT - 1, 0);
    (void)TlvBuf(truncated.data(), static_cast<uint32_t>(truncated.size()));

    std::vector<uint8_t> invalidLength(sizeof(uint32_t) * TLV_HEADER_WORD_COUNT, 0);
    tag = TLV_TEST_TAG;
    valueLen = TLV_VALUE_MAX_LEN + TLV_OVERSIZE_EXTRA_LENGTH;
    (void)memcpy_s(invalidLength.data(), invalidLength.size(), &tag, sizeof(tag));
    (void)memcpy_s(invalidLength.data() + sizeof(tag), invalidLength.size() - sizeof(tag), &valueLen, sizeof(valueLen));
    (void)TlvBuf(invalidLength.data(), static_cast<uint32_t>(invalidLength.size()));
}

void ExerciseTlv(const uint8_t *data, size_t size)
{
    TlvBuf empty;
    empty.Display();
    (void)empty.GetBufSize();
    (void)empty.CopyToBuf(nullptr, 0);
    (void)empty.ContainInvalidTag();
    empty.Clear();

    TlvBuf tlvs;
    const uint32_t firstTag = 1;
    const uint32_t secondTag = 2;
    std::string firstValue(reinterpret_cast<const char *>(data), std::min<size_t>(size, MAX_TLV_VALUE_SIZE));
    if (firstValue.empty()) {
        firstValue = "a";
    }
    (void)tlvs.Append(firstTag, firstValue);
    (void)tlvs.Append(firstTag, firstValue);
    (void)tlvs.Append(secondTag, 0, nullptr);
    (void)tlvs.Append(secondTag, TLV_VALUE_MAX_LEN + 1, reinterpret_cast<const uint8_t *>(firstValue.data()));
    (void)tlvs.Append(secondTag, "second");
    tlvs.Display();

    uint32_t len = 0;
    uint8_t *value = nullptr;
    if (tlvs.FindTlv(firstTag, len, value)) {
        delete[] value;
    }
    std::string stringValue;
    (void)tlvs.FindTlv(secondTag, stringValue);
    (void)tlvs.FindTlv(UINT32_MAX, stringValue);
    uint32_t bufferSize = tlvs.GetBufSize();
    std::vector<uint8_t> buffer(bufferSize, 0);
    (void)tlvs.CopyToBuf(buffer.data(), bufferSize);
    (void)tlvs.CopyToBuf(buffer.data(), bufferSize - 1);

    std::set<uint32_t> validTags = { firstTag };
    TlvBuf validTlvs(validTags);
    (void)validTlvs.Append(firstTag, "valid");
    (void)validTlvs.ContainInvalidTag();
    (void)validTlvs.Append(secondTag, "invalid");
    (void)validTlvs.ContainInvalidTag();

    std::vector<uint8_t> serialized(bufferSize, 0);
    (void)tlvs.CopyToBuf(serialized.data(), static_cast<uint32_t>(serialized.size()));
    (void)TlvBuf(serialized.data(), static_cast<uint32_t>(serialized.size()));
    ExerciseTlvMalformed(serialized, validTags);
}

void WriteTarWithHeader(const std::string &path,
                        Header &header,
                        bool appendPayload,
                        const std::vector<uint8_t> &payload = {})
{
    std::vector<uint8_t> tar = HeaderBytes(header);
    if (appendPayload) {
        tar.insert(tar.end(), payload.begin(), payload.end());
    }
    (void)WriteFile(path, tar);
}

void ExerciseCompression(const uint8_t *data, size_t size)
{
    (void)CreateDirectory(WORK_ROOT);
    (void)CreateDirectory(SOURCE_DIR);
    (void)CreateDirectory(SOURCE_SUBDIR);

    size_t payloadSize = std::min(size, MAX_FUZZ_PAYLOAD);
    std::string payload(reinterpret_cast<const char *>(data), payloadSize);
    if (payload.empty()) {
        payload = "hdc-common-data";
    }
    (void)WriteTextFile(SOURCE_FILE, payload);
    (void)WriteTextFile(SOURCE_NESTED, payload.substr(0, std::min<size_t>(payload.size(), PATH_CHUNK_MAX_SIZE)));

    Compress compress;
    compress.UpdatePrefix(SOURCE_DIR);
    compress.UpdataMaxCount(PATH_CHUNK_MAX_SIZE);
    (void)compress.AddPath("/data/local/tmp/hdc_fuzz_common/missing");
    (void)compress.AddPath(SOURCE_DIR);
    (void)compress.SaveToFile(EXTRACT_DIR);
    (void)compress.SaveToFile(TAR_FILE);

    Compress limited;
    limited.UpdatePrefix(SOURCE_DIR);
    limited.UpdataMaxCount(1);
    (void)limited.AddPath(SOURCE_DIR);
    (void)limited.SaveToFile(TAR_FILE);

    Compress oneFile;
    (void)oneFile.UpdatePrefix(SOURCE_DIR);
    (void)oneFile.UpdataMaxCount(ONE_FILE_MAX_COUNT);
    (void)oneFile.AddEntry(SOURCE_FILE);
    (void)oneFile.SaveToFile(TAR_FILE);

    Decompress decompress(TAR_FILE);
    (void)decompress.CheckPath(EXTRACT_DIR);
    (void)decompress.DecompressToLocal(EXTRACT_DIR);
    (void)decompress.CheckPath(DEC_FILE);
    (void)decompress.DecompressToLocal(DEC_FILE);
}

void ExerciseEntries()
{
    Header ordinaryHeader;
    (void)ordinaryHeader.UpdataName("payload.bin");
    ordinaryHeader.UpdataSize(LARGE_FILE_SIZE);
    ordinaryHeader.UpdataFileType(TypeFlage::ORDINARYFILE);
    std::vector<uint8_t> largePayload(LARGE_FILE_SIZE + TAR_CHUNK, 'p');
    (void)WriteFile(LARGE_FILE, largePayload);

    std::ifstream payloadStream(LARGE_FILE, std::ios::binary);
    std::vector<uint8_t> ordinaryHeaderBytes = HeaderBytes(ordinaryHeader);
    Entry payloadEntry(ordinaryHeaderBytes.data(), HEADER_LEN);
    (void)payloadEntry.CopyPayload(EXTRACT_DIR + std::string("/"), payloadStream);

    std::ifstream invalidPayloadStream(LARGE_FILE, std::ios::binary);
    ordinaryHeader.UpdataSize(LARGE_FILE_SIZE * LARGE_FILE_SIZE_MULTIPLIER);
    ordinaryHeaderBytes = HeaderBytes(ordinaryHeader);
    Entry truncatedEntry(ordinaryHeaderBytes.data(), HEADER_LEN);
    (void)truncatedEntry.CopyPayload(EXTRACT_DIR + std::string("/"), invalidPayloadStream);

    Header directoryHeader;
    (void)directoryHeader.UpdataName("newdir");
    directoryHeader.UpdataSize(0);
    directoryHeader.UpdataFileType(TypeFlage::DIRECTORY);
    std::ifstream directoryStream;
    std::vector<uint8_t> directoryHeaderBytes = HeaderBytes(directoryHeader);
    Entry directoryEntry(directoryHeaderBytes.data(), HEADER_LEN);
    (void)directoryEntry.CopyPayload(EXTRACT_DIR + std::string("/"), directoryStream);

    Entry sourceEntry("", SOURCE_FILE);
    std::ofstream directTar(TAR_FILE, std::ios::binary | std::ios::trunc);
    (void)sourceEntry.WriteToTar(directTar);
    Entry sourceDirectory("", SOURCE_SUBDIR);
    (void)sourceDirectory.WriteToTar(directTar);
    directTar.close();

    Entry missingEntry("", "/data/local/tmp/hdc_fuzz_common/missing-entry");
    std::ofstream missingTar(BAD_TAR, std::ios::binary | std::ios::trunc);
    (void)missingEntry.WriteToTar(missingTar);
    missingTar.close();
}

void ExerciseMemoryEntry()
{
    std::vector<uint8_t> memoryPayload(FILE_IO_PAYLOAD_SIZE, 0);
    for (size_t index = 0; index < memoryPayload.size(); ++index) {
        memoryPayload[index] = static_cast<uint8_t>(index + 1);
    }
    Header memoryHeader;
    (void)memoryHeader.UpdataName("memory.bin");
    memoryHeader.UpdataSize(memoryPayload.size());
    memoryHeader.UpdataFileType(TypeFlage::ORDINARYFILE);
    std::vector<uint8_t> memoryHeaderBytes = HeaderBytes(memoryHeader);
    Entry memoryEntry(memoryHeaderBytes.data(), HEADER_LEN);
    memoryEntry.AddData(memoryPayload.data(), memoryPayload.size());
    memoryEntry.AddData(memoryPayload.data(), memoryPayload.size());
    std::ofstream ignoredOutput;
    std::ifstream ignoredInput;
    (void)memoryEntry.ReadAndWriteData(ignoredInput, ignoredOutput, nullptr, 0, 0);
}

void ExerciseEntryAndCompression(const uint8_t *data, size_t size)
{
    ExerciseCompression(data, size);
    ExerciseEntries();
    ExerciseMemoryEntry();
}

void ExerciseDecompressErrors()
{
    (void)WriteFile(TRUNCATED_TAR, std::vector<uint8_t>(TRUNCATED_TAR_SIZE, 0));
    Decompress truncated(TRUNCATED_TAR);
    (void)truncated.CheckPath(EXTRACT_DIR);
    (void)truncated.DecompressToLocal(EXTRACT_DIR);
    Decompress missing("/data/local/tmp/hdc_fuzz_common/missing.tar");
    (void)missing.CheckPath(EXTRACT_DIR);
    Decompress directoryTarball(SOURCE_DIR);
    (void)directoryTarball.CheckPath(EXTRACT_DIR);

    Header invalidType;
    (void)invalidType.UpdataName("unknown");
    invalidType.UpdataSize(0);
    invalidType.UpdataFileType(TypeFlage::INVALID);
    WriteTarWithHeader(INVALID_TYPE_TAR, invalidType, false);
    Decompress invalidTypeTar(INVALID_TYPE_TAR);
    (void)invalidTypeTar.DecompressToLocal(EXTRACT_DIR);

    Header traversal;
    (void)traversal.UpdataName("../escape");
    traversal.UpdataSize(1);
    traversal.UpdataFileType(TypeFlage::ORDINARYFILE);
    WriteTarWithHeader(TRAVERSAL_TAR, traversal, true, std::vector<uint8_t>(TAR_CHUNK, 't'));
    Decompress traversalTar(TRAVERSAL_TAR);
    (void)traversalTar.DecompressToLocal(EXTRACT_DIR);

    (void)WriteTextFile(DEC_FILE, "not-a-directory");
    Decompress regularDestination(INVALID_TYPE_TAR);
    (void)regularDestination.CheckPath(DEC_FILE);
    (void)regularDestination.CheckPath("/data/local/tmp/hdc_fuzz_common/missing/child");

    uv_fs_t req {};
    RemoveFile(DEC_LINK);
    (void)uv_fs_symlink(nullptr, &req, EXTRACT_DIR, DEC_LINK, 0, nullptr);
    uv_fs_req_cleanup(&req);
    (void)regularDestination.CheckPath(DEC_LINK);
    RemoveFile(TAR_LINK);
    (void)uv_fs_symlink(nullptr, &req, INVALID_TYPE_TAR, TAR_LINK, 0, nullptr);
    uv_fs_req_cleanup(&req);
    Decompress linkTar(TAR_LINK);
    (void)linkTar.CheckPath(EXTRACT_DIR);
}

void ExerciseDescriptorPipeWrite(HdcFileDescriptor &descriptor)
{
    int pipeFds[2] = { -1, -1 };
    if (pipe(pipeFds) == 0) {
        descriptor.fdIO = pipeFds[1];
        CtxFileIO context {};
        context.bufIO = new (std::nothrow) uint8_t[FILE_IO_PAYLOAD_SIZE] { 0x01, 0x02, 0x03, 0x04 };
        context.size = FILE_IO_PAYLOAD_SIZE;
        context.thisClass = &descriptor;
        if (context.bufIO != nullptr) {
            descriptor.CtxFileIOWrite(&context);
        }
        Base::CloseFd(pipeFds[0]);
        Base::CloseFd(pipeFds[1]);
    }
}

void ExerciseFileDescriptor()
{
    static std::atomic<bool> exercised = false;
    bool expected = false;
    if (!exercised.compare_exchange_strong(expected, true)) {
        return;
    }

    int callbacks = 0;
    auto readCallback = [](const void *, uint8_t *, const int) { return true; };
    auto finishCallback = [&callbacks](const void *, const bool, const string) {
        ++callbacks;
        return true;
    };
    HdcFileDescriptor descriptor(nullptr, -1, &callbacks, readCallback, finishCallback, false);
    (void)descriptor.Write(nullptr, 0);
    (void)descriptor.Write(nullptr, 1);
    (void)descriptor.ReadyForRelease();
    descriptor.StopWorkOnThread(true, [&callbacks]() { ++callbacks; });

    errno = EINTR;
    int interruptCount = 0;
    (void)descriptor.HandleWriteRetry(-1, interruptCount);
    errno = EAGAIN;
    (void)descriptor.HandleWriteRetry(-1, interruptCount);
    errno = EINVAL;
    (void)descriptor.HandleWriteRetry(-1, interruptCount);

    ExerciseDescriptorPipeWrite(descriptor);

    CtxFileIO *queued = new (std::nothrow) CtxFileIO();
    if (queued != nullptr) {
        queued->bufIO = new (std::nothrow) uint8_t[1] { 0 };
        queued->size = 1;
        queued->thisClass = &descriptor;
        descriptor.PushWrite(queued);
        CtxFileIO *popped = descriptor.PopWrite();
        delete[] popped->bufIO;
        delete popped;
    }
    descriptor.fdIO = -1;
}

void ExerciseAsyncCmd()
{
    uv_loop_t loop;
    if (uv_loop_init(&loop) != 0) {
        return;
    }
    int callbackCount = 0;
    AsyncCmd command;
    command.fd = -1;
    auto callback = [&callbackCount](bool, int64_t, const string) {
        ++callbackCount;
        return true;
    };
    (void)command.Initial(&loop, callback, AsyncCmd::OPTION_COMMAND_ONETIME);
    command.pid = 0;
    (void)command.DoRelease();
    (void)command.ReadyForRelease();

    command.refCount = 1;
    (void)command.ReadyForRelease();
    command.refCount = 0;
    (void)command.ReadyForRelease();
    uint8_t bytes[] = { 'a', 'b', 'c' };
    (void)AsyncCmd::ChildReadCallback(&command, bytes, static_cast<int>(sizeof(bytes)));
    command.options = 0;
    (void)AsyncCmd::ChildReadCallback(&command, bytes, static_cast<int>(sizeof(bytes)));
    command.refCount = 1;
    (void)AsyncCmd::FinishShellProc(&command, true, "done");
    command.fd = -1;
    (void)uv_loop_close(&loop);
}

void ExerciseAuth()
{
    (void)HdcAuth::GenerateKey("/data/local/tmp/hdc_fuzz_common/key");
    (void)HdcAuth::PostUIConfirm("fuzz-key");
    std::array<unsigned char, RSA_OUTPUT_SIZE> output {};
    std::array<unsigned char, RSA_INPUT_SIZE> input {};
    (void)HdcAuth::RsaPubkeyEncryptPsk(nullptr, 0, output.data(), output.size(), "invalid");
    (void)HdcAuth::RsaPubkeyEncryptPsk(input.data(), input.size(), output.data(), output.size(), "invalid");
    std::list<void *> keys;
    HdcAuth::FreeKey(true, &keys);
    HdcAuth::FreeKey(false, &keys);
}

bool FuzzCommonDataInternal(const uint8_t *data, size_t size)
{
    static const uint8_t emptyInput[1] = { 0 };
    if (data == nullptr) {
        data = emptyInput;
        size = 0;
    }

    InitLogger();
    CleanupArtifacts();
    ExerciseHeader(data, size);
    ExerciseTlv(data, size);
    ExerciseEntryAndCompression(data, size);
    ExerciseDecompressErrors();
    ExerciseFileDescriptor();
    ExerciseAsyncCmd();
    ExerciseAuth();
    CleanupArtifacts();
    return true;
}
} // namespace

bool FuzzCommonData(const uint8_t *data, size_t size)
{
    return FuzzCommonDataInternal(data, size);
}
} // namespace Hdc

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    return Hdc::FuzzCommonData(data, size) ? 0 : 1;
}
