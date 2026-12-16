 /*
 * Copyright (C) 2021 Huawei Device Co., Ltd.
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
#include "base.h"
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <fcntl.h>
#include <new>
#include <cstring>
#include <dirent.h>
#include <iomanip>
#include <random>
#include <sstream>
#include <sys/stat.h>
#include <thread>
#include <vector>
#ifdef HDC_HILOG
#include "hilog/log.h"
#endif
#include <sys/wait.h>
#include <fstream>

#include "hdc_log.h"

using namespace std::chrono;

namespace Hdc {
namespace Base {
    bool g_isBackgroundServer = false;
    bool g_encryptTCPSwitch = false;
    string g_tempDir = "";
    uint16_t g_logFileCount = MAX_LOG_FILE_COUNT;
    bool g_heartbeatSwitch = true;
    constexpr int DEF_FILE_PERMISSION = 0750;
    constexpr int LOG_FILE_PERMISSION = 0664; // owner/group rw, other r
    constexpr int OPEN_FILE_PERMISSION = 0666; // open() default mode, umask applies
    std::atomic<bool> g_isServer = false;   // default false for client

    // global variables for subserver feature (spawn-sub command)
    [[maybe_unused]] static bool g_isSubserver = false;
    static std::string g_subserverLogFileName = "";
    static std::vector<std::string> g_subserverLogFileNames;

    constexpr int EXEC_FAILED_ERROR_CODE = 100; // 100 means exec run failed
    uint8_t GetLogLevel()
    {
        return g_logLevel.load(std::memory_order_relaxed);
    }
#ifndef HDC_HILOG
    std::atomic<bool> g_logCache = true;
#endif
    std::atomic<uint8_t> g_logLevel {LOG_DEBUG};  // Startup configuration may override the existing default.
    void SetLogLevel(const uint8_t logLevel)
    {
        g_logLevel.store(logLevel, std::memory_order_relaxed);
    }

    uint8_t GetLogLevelByEnv()
    {
        char *env = getenv(ENV_SERVER_LOG.c_str());
        if (!env) {
            return GetLogLevel();
        }
        size_t len = strlen(env);

        size_t maxLen = 1;
        if (len > maxLen) {
            WRITE_LOG(LOG_WARN, "OHOS_HDC_LOG_LEVEL %s is not in (0, 6] range", env);
            return GetLogLevel();
        }

        for (size_t i = 0; i < len; i++) {
            if (isdigit(env[i]) == 0) {
                WRITE_LOG(LOG_WARN, "OHOS_HDC_LOG_LEVEL %s is not digit", env);
                return GetLogLevel();
            }
        }

        uint8_t logLevel = static_cast<uint8_t>(atoi(env));
        if (logLevel < 0 || logLevel > LOG_LAST) {
            WRITE_LOG(LOG_WARN, "OHOS_HDC_LOG_LEVEL %d is not in (0, 6] range", logLevel);
        } else {
            return logLevel;
        }

        return GetLogLevel();
    }

// Commenting the code will optimize and tune all log codes, and the compilation volume will be greatly reduced
#define ENABLE_DEBUGLOG
#ifdef ENABLE_DEBUGLOG
    void GetLogDebugFunctionName(string &debugInfo, int line, string &threadIdString)
    {
        string tmpString = GetFileNameAny(debugInfo);
        debugInfo = StringFormat("%s:%d", tmpString.c_str(), line);
        if (!IsLoggable(LOG_DEBUG)) {
            debugInfo = "";
            threadIdString = "";
        } else {
            debugInfo = "[" + debugInfo + "]";
            threadIdString = StringFormat("[%x]", std::hash<std::thread::id> {}(std::this_thread::get_id()));
        }
    }

    void GetLogLevelAndTime(uint8_t logLevel, string &logLevelString, string &timeString)
    {
        system_clock::time_point timeNow = system_clock::now();          // now time
        system_clock::duration sinceUnix0 = timeNow.time_since_epoch();  // since 1970
        time_t sSinceUnix0 = duration_cast<seconds>(sinceUnix0).count();
        std::tm *tim = std::localtime(&sSinceUnix0);
        switch (logLevel) {
            case LOG_FATAL:
                logLevelString = "F";
                break;
            case LOG_INFO:
                logLevelString = "I";
                break;
            case LOG_WARN:
                logLevelString = "W";
                break;
            case LOG_DEBUG:  // will reduce performance
                logLevelString = "D";
                break;
            default:  // all, just more IO/Memory information
                logLevelString = "A";
                break;
        }
        string msTimeSurplus;
        if (IsLoggable(LOG_DEBUG)) {
            const auto sSinceUnix0Rest = duration_cast<milliseconds>(sinceUnix0).count() % TIME_BASE;
            msTimeSurplus = StringFormat(".%03llu", sSinceUnix0Rest);
        }
        timeString = msTimeSurplus;
        if (tim != nullptr) {
            char buffer[TIME_BUF_SIZE];
            (void)strftime(buffer, TIME_BUF_SIZE, "%Y-%m-%d %H:%M:%S", tim);
            timeString = StringFormat("%s%s", buffer, msTimeSurplus.c_str());
        }
    }

    bool CompareLogFileName(const string &a, const string &b)
    {
        return strcmp(a.c_str(), b.c_str()) > 0;
    }

    void GetTimeString(string &timeString)
    {
        system_clock::time_point timeNow = system_clock::now();
        system_clock::duration sinceUnix0 = timeNow.time_since_epoch();
        time_t sinceUnix0Time = duration_cast<seconds>(sinceUnix0).count();
        std::tm timeTm = {};
        localtime_r(&sinceUnix0Time, &timeTm);

        const auto sinceUnix0Rest = duration_cast<milliseconds>(sinceUnix0).count() % TIME_BASE;
        string msTimeSurplus = StringFormat("%03llu", sinceUnix0Rest);
        timeString = msTimeSurplus;
        char buffer[TIME_BUF_SIZE] = {0};
        if (strftime(buffer, TIME_BUF_SIZE, "%Y%m%d-%H%M%S", &timeTm) > 0) {
            timeString = StringFormat("%s%s", buffer, msTimeSurplus.c_str());
        }
    }

#ifndef HDC_HILOG
    void LogToPath(const char *path, const char *str)
    {
        // logfile, not thread-safe
#ifdef HDC_DEBUG_UART
        // make a log path print.
        static std::once_flag firstLog;
        std::call_once(firstLog, [path]() { printf("log at %s\n", path); });
        // better than open log file every time.
        static FILE* file = nullptr;
        if (file == nullptr) {
            file = fopen(path, "w");
            if (file == nullptr) {
                return;
            }
        }
        if (fprintf(file, "%s", str) > 0 && fflush(file)) {
            // make ci happy
        }
        if (fclose(file) != 0) {
            WRITE_LOG(LOG_WARN, "fclose failed");
        }
#else
        // Subserver creates log file only once during process startup.
        // If the log file is deleted later, subserver won't recreate it
        static int flags = HDC_IO_FS_O_RDWR | HDC_IO_FS_O_APPEND | (!g_isSubserver ? HDC_IO_FS_O_CREAT : 0);
        HdcFsRequest req;
        mode_t mode = (S_IWUSR | S_IRUSR);
        int fd = HdcFsOpen(nullptr, &req, path, flags, mode, nullptr);
        if (fd < 0) {
            if (!g_isSubserver) {
                char buffer[BUF_SIZE_DEFAULT] = { 0 };
                HdcStrerrorR(static_cast<int>(req.result), buffer, BUF_SIZE_DEFAULT);
                HdcFsReqCleanup(&req);
                PrintMessage("LogToPath HdcFsOpen %s error %s", path, buffer);
            }
            return;
        }
        string text(str);
        HdcBuffer wbf = HdcBufInit(const_cast<char *>(str), text.size());
        HdcFsReqCleanup(&req);
        HdcFsWrite(nullptr, &req, fd, &wbf, 1, -1, nullptr);
        HdcFsClose(nullptr, &req, fd, nullptr);
#endif
    }

    bool CreateLogDir()
    {
        string errMsg;
        if (!TryCreateDirectory(GetLogDirName(), errMsg)) {
            // Warning: no log dir, so the log here can not save into the log file.
            WRITE_LOG(LOG_WARN, "[E002102]Create hdc_logs directory failed, the logs could not be saved into files.");
            return false;
        }
        return true;
    }

    string GetCompressLogFileName(string fileName)
    {
        // example: hdc-20230228-123456789.log.tgz
        return fileName + LOG_FILE_COMPRESS_SUFFIX;
    }

    uint32_t GetLogOverCount(vector<string> files, uint64_t limitDirSize)
    {
        WRITE_LOG(LOG_DEBUG, "GetLogDirSize, file size: %zu", files.size());
        if (files.size() == 0) {
            return 0;
        }
        uint64_t totalSize = 0;
        uint32_t overCount = 0;
        int value = -1;
        for (auto name : files) {
            HdcFsRequest req;
            string last = GetLogDirName() + name;
            string utfName = UnicodeToUtf8(last.c_str(), false);
            value = HdcFsStat(nullptr, &req, utfName.c_str(), nullptr);
            HdcFsReqCleanup(&req);
            if (value != 0) {
                constexpr int bufSize = BUF_SIZE_DEFAULT;
                char buf[bufSize] = { 0 };
                HdcStrerrorR(value, buf, bufSize);
                HdcFsReqCleanup(&req);
                if (GetCaller() == Caller::SERVER) {
                    WRITE_LOG(LOG_FATAL, "GetLogDirSize error file %s not exist %s",
                        Hdc::MaskString(utfName).c_str(), buf);
                } else {
                    WRITE_LOG(LOG_FATAL, "GetLogDirSize error file %s not exist %s", utfName.c_str(), buf);
                }
            }
            if (req.result == 0) {
                totalSize += req.statbuf.stSize;
            }
            HdcFsReqCleanup(&req);
            if (totalSize > limitDirSize) {
                overCount++;
            }
        }
        WRITE_LOG(LOG_INFO, "overCount: %u", overCount);
        return overCount;
    }

    bool CompressLogFile(string fileName)
    {
        bool retVal = false;
        string full = GetLogDirName() + fileName;
        if (access(full.c_str(), F_OK) != 0) {
            WRITE_LOG(LOG_FATAL, "CompressLogFile file %s not exist", (GetCaller() == Caller::SERVER) ?
                Hdc::MaskString(full).c_str() : full.c_str());
            return retVal;
        }
        WRITE_LOG(LOG_DEBUG, "compress log file, fileName: %s", (GetCaller() == Caller::SERVER) ?
            Hdc::MaskString(fileName).c_str() : fileName.c_str());
        char currentDir[BUF_SIZE_DEFAULT];
        getcwd(currentDir, sizeof(currentDir));
        pid_t pc = fork();  // create process
        chdir(GetLogDirName().c_str());
        if (pc < 0) {
            WRITE_LOG(LOG_FATAL, "fork subprocess failed.");
        } else if (pc == 0) {
            if ((execlp(GetTarToolName().c_str(), GetTarToolName().c_str(), GetTarParams().c_str(),
                GetCompressLogFileName(fileName).c_str(), fileName.c_str(), nullptr)) == -1) {
                WRITE_LOG(LOG_FATAL, "CompressLogFile execlp failed.");
                _exit(EXEC_FAILED_ERROR_CODE);
            }
        } else {
            int status;
            waitpid(pc, &status, 0);
            if (WIFEXITED(status)) {
                int exitCode = WEXITSTATUS(status);
                WRITE_LOG(LOG_DEBUG, "subprocess exited with status %d", exitCode);
                // Only exit code 0 means the archive was produced: tar missing
                // (EXEC_FAILED_ERROR_CODE) or failing also reaches here, and the
                // caller unlinks the original log as soon as we return true.
                retVal = (exitCode == 0);
                if (!retVal) {
                    WRITE_LOG(LOG_FATAL, "compress subprocess exitCode:%d filename:%s", exitCode,
                        (GetCaller() == Caller::CLIENT) ? fileName.c_str()
                                                        : Hdc::MaskString(fileName).c_str());
                }
            } else {
                WRITE_LOG(LOG_FATAL, "compress log file failed, filename:%s, error: %s", (GetCaller() == Caller::CLIENT)
                    ? fileName.c_str() : Hdc::MaskString(fileName).c_str(), strerror(errno));
            }
        }
        chdir(currentDir);
        return retVal;
    }

    void CompressLogFiles()
    {
        vector<string> files = GetDirFileName();
        WRITE_LOG(LOG_DEBUG, "search log dir files, get files count: %d", files.size());
        if (files.size() == 0) {
            return;
        }
        for (auto name : files) {
            if (name.find(LOG_FILE_NAME) != string::npos) {
                continue;
            }
            if (name.find(LOG_FILE_COMPRESS_SUFFIX) != string::npos) {
                continue;
            }
            if ((name.find(LOG_FILE_SUFFIX) != string::npos && CompressLogFile(name))) {
                string full = GetLogDirName() + name;
                if (unlink(full.c_str()) != 0) {
                    WRITE_LOG(LOG_INFO, "Failed to unlink file or symlink, error is :%s", strerror(errno));
                }
            }
        }
    }

    void UpdateLogLimitFileCountCache()
    {
        char *env = getenv(ENV_SERVER_LOG_LIMIT.c_str());
        size_t maxLen = 5;
        if (!env || strlen(env) > maxLen) {
            g_logFileCount = MAX_LOG_FILE_COUNT;
            return;
        }
        int limitCount = atoi(env);
        if (limitCount <= 0) {
            g_logFileCount = MAX_LOG_FILE_COUNT;
        } else {
            g_logFileCount = static_cast<uint16_t>(limitCount);
        }
    }

    uint16_t GetLogLimitFileCount()
    {
        return g_logFileCount;
    }

    vector<string> GetDirFileName()
    {
        vector<string> files;
        DIR* dir = opendir(GetLogDirName().c_str());
        if (dir == nullptr) {
            WRITE_LOG(LOG_WARN, "open log dir failed");
            return files;
        }

        struct dirent* entry;
        while ((entry = readdir(dir)) != nullptr) {
            string fileName = entry->d_name;
            if (strncmp(fileName.c_str(), LOG_FILE_NAME_PREFIX.c_str(), LOG_FILE_NAME_PREFIX.size()) == 0) {
                files.push_back(fileName);
            }
        }
        closedir(dir);
        return files;
    }

    inline string GetLogDirName()
    {
        string tmpDir = GetTmpDir();
        if (tmpDir.empty()) {
            return "";
        }
        if (g_isSubserver) [[unlikely]] {
            return tmpDir + ".hdc_subserver" + GetPathSep();
        }
        return tmpDir;
    }

    string GetLogNameWithTime()
    {
        string timeStr;
        GetTimeString(timeStr);
        // example: hdc-20230228-123456789.log
        return LOG_FILE_NAME_PREFIX + timeStr + LOG_FILE_SUFFIX;
    }

    void RemoveOlderLogFiles()
    {
        if (g_isSubserver) {
            // CleanupSubserverLogFiles remove subserver's old logs
            return;
        }
        vector<string> files = GetDirFileName();
        uint16_t logLimitSize = MAX_LOG_FILE_COUNT;
        if (files.size() <= logLimitSize) {
            return;
        }
        // Sort file names by time, with newer ones coming first
        sort(files.begin(), files.end(), CompareLogFileName);
        uint32_t deleteCount = files.size() - static_cast<uint32_t>(logLimitSize);
        WRITE_LOG(LOG_INFO, "will delete log file, count: %u", deleteCount);
        uint32_t beginCount = files.size() - deleteCount;
        for (auto name = files.begin() + beginCount; name != files.end(); name++) {
            string deleteFile = GetLogDirName() + *name;
            if (GetCaller() == Caller::CLIENT) {
                WRITE_LOG(LOG_INFO, "delete: %s", deleteFile.c_str());
            } else {
                WRITE_LOG(LOG_INFO, "delete: %s", Hdc::MaskString(deleteFile).c_str());
            }
            if (unlink(deleteFile.c_str()) != 0) {
                WRITE_LOG(LOG_INFO, "Failed to unlink file or symlink, error is :%s", strerror(errno));
            }
        }
    }

    void LogToFile(const char *str)
    {
        string path = "";
        if (!g_isSubserver) [[likely]] {
            path = GetLogDirName() + LOG_FILE_NAME;
        } else {
            path = GetLogDirName() + g_subserverLogFileName;
        }
        RollLogFile(path.c_str());
        LogToPath(path.c_str(), str);
    }

    void InitSubserverLogging(const std::string& logFileName)
    {
        g_isSubserver = true;

        if (logFileName.empty()) {
            return;
        }
        if (!CheckPathTraversal(logFileName)) {
            PrintMessage("InitSubserverLogging rejected: invalid log file name");
            return;
        }
        // confinement: only a plain file NAME is accepted. An absolute path (or
        // any name with a separator) passes CheckPathTraversal but would be
        // concatenated behind GetLogDirName() — in subserver mode that prefix
        // is empty, so logs would land at the literal path, outside the
        // subserver log directory (the property InitSubserverLogging_* tests pin)
        if (logFileName.find(GetPathSep()) != std::string::npos) {
            PrintMessage("InitSubserverLogging rejected: file name only, no path");
            return;
        }
        g_subserverLogFileName = logFileName;

        string dirPath = GetTmpDir() + ".hdc_subserver";
        string filePath = dirPath + GetPathSep() + logFileName;

        string errMsg;
        if (!TryCreateDirectory(dirPath, errMsg)) {
            PrintMessage("InitSubserverLogging create dir failed: %s", errMsg.c_str());
            return;
        }

        HdcFsRequest req;
        int flags = HDC_IO_FS_O_RDWR | HDC_IO_FS_O_APPEND | HDC_IO_FS_O_CREAT | HDC_IO_FS_O_NOFOLLOW;
        mode_t mode = (S_IWUSR | S_IRUSR);
        int fd = HdcFsOpen(nullptr, &req, filePath.c_str(), flags, mode, nullptr);
        if (fd < 0) {
            char buffer[BUF_SIZE_DEFAULT] = { 0 };
            HdcStrerrorR(static_cast<int>(req.result), buffer, BUF_SIZE_DEFAULT);
            HdcFsReqCleanup(&req);
            PrintMessage("InitSubserverLogging HdcFsOpen %s error %s", filePath.c_str(), buffer);
            return;
        }
        HdcFsClose(nullptr, &req, fd, nullptr);
        HdcFsReqCleanup(&req);
        PrintMessage("InitSubserverLogging create log file succ: %s", filePath.c_str());
    }

    void LogToCache(const char *str)
    {
        string path = GetLogDirName() + LOG_CACHE_NAME;
        LogToPath(path.c_str(), str);
    }

    void TruncateSubserverLogFile(const char *path)
    {
        HdcFsRequest openReq;
        int fd = HdcFsOpen(nullptr, &openReq, path, HDC_IO_FS_O_RDWR, 0, nullptr);
        HdcFsReqCleanup(&openReq);

        if (fd < 0) {
            char buffer[BUF_SIZE_DEFAULT] = { 0 };
            HdcStrerrorR(fd, buffer, BUF_SIZE_DEFAULT);
            PrintMessage("RollLogFile open %s failed %s", path, buffer);
            return;
        }

        HdcFsRequest truncateReq;
        int rc = HdcFsFtruncate(nullptr, &truncateReq, fd, 0, nullptr);
        if (rc != 0) {
            char buffer[BUF_SIZE_DEFAULT] = { 0 };
            HdcStrerrorR(rc, buffer, BUF_SIZE_DEFAULT);
            PrintMessage("RollLogFile truncate %s failed %s", path, buffer);
        }
        HdcFsReqCleanup(&truncateReq);

        HdcFsRequest closeReq;
        HdcFsClose(nullptr, &closeReq, fd, nullptr);
        HdcFsReqCleanup(&closeReq);
    }

    void RollLogFile(const char *path)
    {
        // Here cannot use WRITE_LOG, because WRITE_LOG will call RollLogFile again.
        int value = -1;
        HdcFsRequest fs;
        value = HdcFsStat(nullptr, &fs, path, nullptr);
        HdcFsReqCleanup(&fs);
        if (value != 0) {
            if (!g_isSubserver) {
                constexpr int bufSize = 1024;
                char buf[bufSize] = { 0 };
                HdcStrerrorR(value, buf, bufSize);
                PrintMessage("RollLogFile error log file %s not exist %s", path, buf);
            }
            return;
        }
        uint64_t size = fs.statbuf.stSize;
        if (size < MAX_LOG_FILE_SIZE) {
            return;
        }
        if (g_isSubserver) {
            // truncate current log file when size exceeds limit, do not create new file.
            TruncateSubserverLogFile(path);
            return;
        }
        string last = GetLogDirName() + GetLogNameWithTime();
        value = HdcFsRename(nullptr, &fs, path, last.c_str(), nullptr);
        PrintMessage("rename %s to %s", path, last.c_str());
        if (value != 0) {
            constexpr int bufSize = 1024;
            char buf[bufSize] = { 0 };
            HdcStrerrorR(value, buf, bufSize);
            HdcFsReqCleanup(&fs);
            PrintMessage("RollLogFile error rename %s to %s %s", path, last.c_str(), buf);
            return;
        }
        HdcFsReqCleanup(&fs);
        // creat thread
        RemoveOlderLogFiles();
    }

    void ChmodLogFile()
    {
        string path = GetLogDirName() + LOG_FILE_NAME;
        HdcFsRequest req = {};
        int rc = HdcFsChmod(nullptr, &req, path.c_str(), LOG_FILE_PERMISSION, nullptr);
        if (rc < 0) {
            char buffer[BUF_SIZE_DEFAULT] = { 0 };
            HdcStrerrorR(rc, buffer, BUF_SIZE_DEFAULT);
            if (GetCaller() == Caller::SERVER) {
                WRITE_LOG(LOG_FATAL, "HdcFsChmod %s failed %s", Hdc::MaskString(path).c_str(), buffer);
            } else {
                WRITE_LOG(LOG_FATAL, "HdcFsChmod %s failed %s", path.c_str(), buffer);
            }
        }
        HdcFsReqCleanup(&req);
    }
#endif

#ifndef HDC_HILOG
static void EchoLog(string &buf)
{
    if (g_isBackgroundServer) {
        return;
    }
    printf("%s", buf.c_str());
    fflush(stdout);
}
#endif

    void PrintLogEx(const char *functionName, int line, uint8_t logLevel, const char *msg, ...)
    {
        if (!IsLoggable(logLevel)) {
            return;
        }

        char buf[BUF_SIZE_DEFAULT4] = { 0 }; // only 4k to avoid stack overflow in 32bit or L0
        va_list vaArgs;
        va_start(vaArgs, msg);
        const int retSize = vsnprintf_s(buf, sizeof(buf), sizeof(buf) - 1, msg, vaArgs);
        va_end(vaArgs);
        if (retSize < 0) {
            return;
        }

#ifdef HDC_HILOG
        // final system-log emission goes through the OS adapter (adapter/include/hdc_log.h)
        string tmpPath = functionName;
        string filePath = GetFileNameAny(tmpPath);
        Adapter::LogOutput(static_cast<int>(logLevel), filePath.c_str(), line, buf);
#else
        string logLevelString;
        string threadIdString;
        string sep = "\n";
        string timeString;
        if (string(buf).back() == '\n') {
            sep = "\r\n";
        }
        string debugInfo = functionName;
        GetLogDebugFunctionName(debugInfo, line, threadIdString);
        GetLogLevelAndTime(logLevel, logLevelString, timeString);
        string logBuf = StringFormat("[%s][%s]%s%s %s%s", logLevelString.c_str(), timeString.c_str(),
                                     threadIdString.c_str(), debugInfo.c_str(), buf, sep.c_str());
        EchoLog(logBuf);

        if (!g_logCache || g_isSubserver) {
            LogToFile(logBuf.c_str());
        } else {
            LogToCache(logBuf.c_str());
        }
#endif
        return;
    }
#else   // else ENABLE_DEBUGLOG.If disabled, the entire output code will be optimized by the compiler
    void PrintLogEx(const char *functionName, int line, uint8_t logLevel, char *msg, ...)
    {
    }
#endif  // ENABLE_DEBUGLOG

    void PrintMessage(const char *fmt, ...)
    {
        va_list ap;
        va_start(ap, fmt);
        if (vfprintf(stdout, fmt, ap) > 0) {
            fprintf(stdout, "\n");
        }
        va_end(ap);
    }

    void PrintMessageAndWriteLog(const char *fmt, ...)
    {
        va_list ap;
        va_start(ap, fmt);
        if (vfprintf(stdout, fmt, ap) > 0) {
            fprintf(stdout, "\n");
        }
        WRITE_LOG(LOG_WARN, fmt);
        va_end(ap);
    }

    // if can linkwith -lstdc++fs, use std::filesystem::path(path).filename();
    string GetFileNameAny(string &path)
    {
        string tmpString = path;
        size_t tmpNum = tmpString.rfind('/');
        if (tmpNum == std::string::npos) {
            tmpNum = tmpString.rfind('\\');
            if (tmpNum == std::string::npos) {
                return tmpString;
            }
        }
        tmpString = tmpString.substr(tmpNum + 1, tmpString.size() - tmpNum);
        return tmpString;
    }

    void SetTcpOptions(HdcTcp *tcpHandle, int bufMaxSize)
    {
        if (!tcpHandle) {
            return;
        }
        HdcTcpKeepalive(tcpHandle, 1, GLOBAL_TIMEOUT);
        // if MAX_SIZE_IOBUF==5k,bufMaxSize at least 40k. It must be set to io 8 times is more appropriate,
        // otherwise asynchronous IO is too fast, a lot of IO is wasted on IOloop, transmission speed will decrease

        HdcRecvBufferSize(reinterpret_cast<HdcHandle *>(tcpHandle), &bufMaxSize);
        HdcSendBufferSize(reinterpret_cast<HdcHandle *>(tcpHandle), &bufMaxSize);
    }

    void ReallocBuf(uint8_t **origBuf, int *nOrigSize, size_t sizeWanted)
    {
        if (*nOrigSize > 0) {
            return;
        }
        if (sizeWanted <= 0 || sizeWanted >= HDC_BUF_MAX_BYTES) {
            WRITE_LOG(LOG_WARN, "ReallocBuf failed, sizeWanted:%zu", sizeWanted);
            return;
        }
        *origBuf = new(std::nothrow) uint8_t[sizeWanted];
        if (!*origBuf) {
            WRITE_LOG(LOG_WARN, "ReallocBuf failed, origBuf is null. sizeWanted:%zu", sizeWanted);
            return;
        }
        *nOrigSize = sizeWanted;
    }

    // As an HdcWriteCb it must keep the same as prototype
    void SendCallback(HdcWriteRequest *req, int status)
    {
        StartTraceScope("Base::SendCallback");
        if (status < 0) {
            constexpr int bufSize = 1024;
            char buf[bufSize] = { 0 };
            HdcStrerrorR(status, buf, bufSize);
            WRITE_LOG(LOG_WARN, "SendCallback failed,status:%d %s", status, buf);
        }
        delete[] static_cast<uint8_t *>(req->data);
        delete req;
    }

    // xxx must keep sync with HdcLoopClose/HdcWalk etc.
    bool TryCloseLoop(HdcLoop *ptrLoop, const char *callerName)
    {
        // HDC_IO_RUN_DEFAULT: Runs the event loop until the reference count drops to zero. Always returns zero.
        // HDC_IO_RUN_ONCE:    Poll for new events once. Note that this function blocks if there are no pending events.
        //                 Returns zero when done (no active handles or requests left), or non-zero if more events are
        //                 expected meaning you should run the event loop again sometime in the future).
        // HDC_IO_RUN_NOWAIT:  Poll for new events once but don't block if there are no pending events.
        uint8_t closeRetry = 0;
        bool ret = false;
        constexpr int maxRetry = 3;
        for (closeRetry = 0; closeRetry < maxRetry; ++closeRetry) {
            if (HdcLoopClose(ptrLoop) == HDC_IO_EBUSY) {
                if (closeRetry >= 2) { // 2:try 2 times close,the 3rd try shows uv loop cannot close.
                    WRITE_LOG(LOG_WARN, "%s close busy,try:%d", callerName, closeRetry);
                }

                if (ptrLoop->activeHandles >= 2) { // 2:at least 2 handles for read & write.
                    WRITE_LOG(LOG_DEBUG, "TryCloseLoop issue");
                }
                auto clearLoopTask = [](HdcHandle *handle, void* /* arg */) -> void { TryCloseHandle(handle); };
                HdcWalk(ptrLoop, clearLoopTask, nullptr);
                // If all processing ends, Then return0,this call will block
                if (!ptrLoop->activeHandles) {
                    ret = true;
                    break;
                }
                if (!HdcRun(ptrLoop, HDC_IO_RUN_ONCE)) {
                    ret = true;
                    break;
                }
                usleep(10000); // 10000:sleep for 10s
            } else {
                WRITE_LOG(LOG_DEBUG, "Try close loop success");
                ret = true;
                break;
            }
        }
        return ret;
    }

    // xxx must keep sync with HdcLoopClose/HdcWalk etc.
    bool TryCloseChildLoop(HdcLoop *ptrLoop, const char *callerName)
    {
        // HDC_IO_RUN_DEFAULT: Runs the event loop until the reference count drops to zero. Always returns zero.
        // HDC_IO_RUN_ONCE:    Poll for new events once. Note that this function blocks if there are no pending events.
        //                 Returns zero when done (no active handles or requests left), or non-zero if more events are
        //                 expected meaning you should run the event loop again sometime in the future).
        // HDC_IO_RUN_NOWAIT:  Poll for new events once but don't block if there are no pending events.
        uint8_t closeRetry = 0;
        bool ret = false;
        constexpr int maxRetry = 3;
        for (closeRetry = 0; closeRetry < maxRetry; ++closeRetry) {
            if (HdcLoopClose(ptrLoop) == HDC_IO_EBUSY) {
                if (closeRetry >= 2) { // 2:try 2 times close,the 3rd try shows uv loop cannot close.
                    WRITE_LOG(LOG_WARN, "%s close busy,try:%d", callerName, closeRetry);
                }

                if (ptrLoop->activeHandles >= 2) { // 2:at least 2 handles for read & write.
                    WRITE_LOG(LOG_DEBUG, "TryCloseLoop issue");
                }
                auto clearLoopTask = [](HdcHandle *handle, void* /* arg */) -> void { TryCloseHandle(handle); };
                HdcWalk(ptrLoop, clearLoopTask, nullptr);
                int r = 0;
                int count = 0;
                do {
                    count++;
                    r = HdcRun(ptrLoop, HDC_IO_RUN_NOWAIT);
                    HdcSleep(MILL_SECONDS); //10 millseconds
                } while (r != 0 && count <= COUNT);
            } else {
                WRITE_LOG(LOG_DEBUG, "Try close loop success");
                ret = true;
                break;
            }
        }
        return ret;
    }

    // Some handles may not be initialized or activated yet or have been closed, skip the closing process
    void TryCloseHandle(const HdcHandle *handle)
    {
        TryCloseHandle(handle, nullptr);
    }

    void TryCloseHandle(const HdcHandle *handle, HdcCloseCb closeCallBack)
    {
        TryCloseHandle(handle, false, closeCallBack);
    }

    void TryCloseHandle(const HdcHandle *handle, bool alwaysCallback, HdcCloseCb closeCallBack)
    {
        bool hasCallClose = false;
        if (handle->loop && !HdcIsClosing(handle)) {
            DispUvStreamInfo(reinterpret_cast<const HdcStream *>(handle), "before uv handle close");
            HdcClose(const_cast<HdcHandle *>(handle), closeCallBack);
            hasCallClose = true;
        }
        if (!hasCallClose && alwaysCallback) {
            closeCallBack(const_cast<HdcHandle *>(handle));
        }
    }

    void DispUvStreamInfo(const HdcStream *handle, const char *prefix)
    {
        HdcHandleType type = handle->type;
        string name = "unknown";
        if (type == HDC_IO_TCP) {
            name = "tcp";
        } else if (type == HDC_IO_NAMED_PIPE) {
            name = "named_pipe";
        } else {
            // Not a stream (idle/timer/async/...): no write queue to report, and a bare type
            // number identifies nothing. This fired on every non-stream handle teardown.
            return;
        }

        size_t bufNotSended = HdcStreamGetWriteQueueSize(handle);
        if (bufNotSended != 0) {
            WRITE_LOG(LOG_DEBUG, "%s, the uv handle type is %s, has %zu bytes data",
                      prefix, name.c_str(), bufNotSended);
        }
    }
    int SendToStream(HdcStream *handleStream, const uint8_t *buf, const int bufLen)
    {
        StartTraceScope("Base::SendToStream");
        if (bufLen <= 0 || bufLen > static_cast<int>(HDC_BUF_MAX_BYTES)) {
            return ERR_BUF_ALLOC;
        }
        if (handleStream == nullptr) {
            WRITE_LOG(LOG_WARN, "SendToStream handleStream is nullptr");
            return ERR_PARAM_NULLPTR;
        }
        uint8_t *pDynBuf = new uint8_t[bufLen];
        if (!pDynBuf) {
            WRITE_LOG(LOG_WARN, "SendToStream, alloc failed, size:%d", bufLen);
            return ERR_BUF_ALLOC;
        }
        if (memcpy_s(pDynBuf, bufLen, buf, bufLen)) {
            WRITE_LOG(LOG_WARN, "SendToStream, memory copy failed, size:%d", bufLen);
            delete[] pDynBuf;
            return ERR_BUF_COPY;
        }
        int rc = SendToStreamEx(handleStream, pDynBuf, bufLen, nullptr,
                                reinterpret_cast<void *>(SendCallback), reinterpret_cast<void *>(pDynBuf));
        if (rc < 0) {
            WRITE_LOG(LOG_WARN, "SendToStreamEx failed rc:%d bufLen:%d", rc, bufLen);
            delete[] pDynBuf;
        }
        return rc;
    }

    // handleSend is used for pipe thread sending, set nullptr for tcp, and dynamically allocated by malloc when buf
    // is required
    int SendToStreamEx(HdcStream *handleStream, const uint8_t *buf, const int bufLen, HdcStream *handleSend,
                       const void *finishCallback, const void *pWriteReqData)
    {
        StartTraceScope("Base::SendToStreamEx");
        int ret = ERR_GENERIC;
        HdcWriteRequest *reqWrite = new(std::nothrow) HdcWriteRequest();
        if (!reqWrite) {
            WRITE_LOG(LOG_WARN, "SendToStreamEx, new write_t failed, size:%d", bufLen);
            return ERR_BUF_ALLOC;
        }
        HdcBuffer bfr;
        while (true) {
            reqWrite->data = const_cast<void *>(pWriteReqData);
            bfr.base = reinterpret_cast<char *>(const_cast<uint8_t *>(buf));
            bfr.len = bufLen;
            if (!HdcIsWritable(handleStream)) {
                WRITE_LOG(LOG_WARN, "SendToStreamEx, HdcIsWritable false, size:%d", bufLen);
                delete reqWrite;
                break;
            }
            // daemon_lite: libuv uv_write2 (send_handle over the stream) has no
            // posix_io counterpart and no daemon-side caller passes handleSend,
            // so both branches funnel into HdcWrite; see LIBUV_POSIX_REPLACEMENT.md.
            (void)handleSend;
            ret = HdcWrite(reqWrite, handleStream, &bfr, 1,
                           reinterpret_cast<HdcWriteCb>(const_cast<void *>(finishCallback)));
            if (ret < 0) {
                WRITE_LOG(LOG_WARN, "SendToStreamEx, HdcWrite false, size:%d", bufLen);
                delete reqWrite;
                ret = ERR_IO_FAIL;
                break;
            }
            ret = bufLen;
            break;
        }
        return ret;
    }

    int SendToPollFd(int fd, const uint8_t *buf, const int bufLen)
    {
        if (buf == nullptr || bufLen <= 0 || bufLen > static_cast<int>(HDC_BUF_MAX_BYTES)) {
            return ERR_BUF_ALLOC;
        }
        uint8_t *pDynBuf = new(std::nothrow) uint8_t[bufLen];
        if (!pDynBuf) {
            WRITE_LOG(LOG_WARN, "SendToPollFd, alloc failed, size:%d", bufLen);
            return ERR_BUF_ALLOC;
        }
        if (memcpy_s(pDynBuf, bufLen, buf, bufLen)) {
            WRITE_LOG(LOG_WARN, "SendToPollFd, memory copy failed, size:%d", bufLen);
            delete[] pDynBuf;
            return ERR_BUF_COPY;
        }
        int ret = Base::WriteToFd(fd, pDynBuf, bufLen);
        delete[] pDynBuf;
        if (ret <= 0) {
            hdc_strerrno(buf);
            WRITE_LOG(LOG_WARN, "SendToPollFd, send %d bytes to fd %d failed [%d][%s]", bufLen, fd, ret, buf);
        }
        return ret;
    }

    uint64_t GetRuntimeMSec()
    {
        struct timespec times = { 0, 0 };
        long time;
        clock_gettime(CLOCK_MONOTONIC, &times);
        time = times.tv_sec * TIME_BASE + times.tv_nsec / (TIME_BASE * TIME_BASE);
        return time;
    }

    uint32_t GetRandomU32()
    {
        return GetSecureRandom();
    }

    uint64_t GetRandom(const uint64_t min, const uint64_t max)
    {
#ifdef HARMONY_PROJECT
        uint64_t ret = 0;
        int result = HdcRandom(nullptr, nullptr, &ret, sizeof(ret), 0, nullptr);
        if (result != 0) {
            WRITE_LOG(LOG_FATAL, "HdcRandom failed, error code: %d", result);
            ret = min;
        } else {
            ret = std::clamp(ret, min, max);
        }
#else
        uint64_t ret;
        std::random_device rd;
        std::mt19937 gen(rd());
        std::uniform_int_distribution<uint64_t> dis(min, max);
        ret = dis(gen);
#endif
        return ret;
    }

    uint32_t GetSecureRandom(void)
    {
        uint32_t result = static_cast<uint32_t>(GetRandom());
        std::ifstream randomFile("/dev/random", std::ios::binary);
        do {
            if (!randomFile.is_open()) {
                break;
            }
            randomFile.read(reinterpret_cast<char*>(&result), sizeof(result));
        } while (0);
        randomFile.close();
        return result;
    }

    string GetRandomString(const uint16_t expectedLen)
    {
        srand(static_cast<unsigned int>(GetRandom()));
        string ret = string(expectedLen, '0');
        std::stringstream val;
        for (auto i = 0; i < expectedLen; ++i) {
            val << std::hex << (rand() % BUF_SIZE_MICRO);
        }
        ret = val.str();
        return ret;
    }

    string GetSecureRandomString(const uint16_t expectedLen)
    {
        string ret = string(expectedLen, '0');
        std::ifstream randomFile("/dev/random", std::ios::binary);
        do {
            if (!randomFile.is_open()) {
                WRITE_LOG(LOG_FATAL, "open /dev/random failed");
                break;
            }
            std::stringstream val;
            unsigned char tmpByte;
            for (auto i = 0; i < expectedLen; ++i) {
                randomFile.read(reinterpret_cast<char*>(&tmpByte), 1);
                val << std::hex << (tmpByte % BUF_SIZE_MICRO);
            }
            ret = val.str();
        } while (0);
        randomFile.close();

        return ret;
    }

    int GetRandomNum(const int min, const int max)
    {
        return static_cast<int>(GetRandom(min, max));
    }

    int ConnectKey2IPPort(const char *connectKey, char *outIP, uint16_t *outPort, size_t outSize)
    {
        char bufString[BUF_SIZE_TINY] = "";
        if (strncpy_s(bufString, sizeof(bufString), connectKey, strlen(connectKey))) {
            return ERR_BUF_COPY;
        }
        char *p = strrchr(bufString, ':');
        if (!p) {
            return ERR_PARM_FORMAT;
        }
        *p = '\0';
        if (!strlen(bufString) || strlen(bufString) > 40) { // 40 : bigger than length of ipv6
            return ERR_PARM_SIZE;
        }
        long wPort;
        if (!StringToLong(std::string(p + 1), wPort)) {
            return ERR_PARM_FORMAT;
        }
        if (wPort <= 0 || wPort > MAX_IP_PORT) {
            return ERR_PARM_FORMAT;
        }
        if (EOK != strcpy_s(outIP, outSize, bufString)) {
            return ERR_BUF_COPY;
        }
        *outPort = static_cast<uint16_t>(wPort);
        return RET_SUCCESS;
    }

    // After creating the session worker thread, execute it on the main thread
    void FinishWorkThread(HdcWorkRequest *req, int /* status */)
    {
        // This is operated in the main thread
        delete req;
    }

    // at the finish of pFuncAfterThread must free HdcWorkRequest*
    // clang-format off
    int StartWorkThread(HdcLoop *loop, HdcWorkCb pFuncWorkThread,
                        HdcAfterWorkCb pFuncAfterThread, void *pThreadData)
    {
        HdcWorkRequest *workThread = new(std::nothrow) HdcWorkRequest();
        if (!workThread) {
            return -1;
        }
        workThread->data = pThreadData;
        // Propagate the queue result: posix_io HdcSubmit really can fail
        // (-EBUSY when jobs hit the work limit, pthread_create failure on
        // low-memory devices). Hiding it made every caller's success check dead.
        int ret = HdcQueueWork(loop, workThread, pFuncWorkThread, pFuncAfterThread);
        if (ret != 0) {
            delete workThread;
            return ret;
        }
        return 0;
    }
    // clang-format on

    char **SplitCommandToArgs(const char *cmdStringLine, int *slotIndex)
    {
        constexpr int extraBufSize = 2;
        char **argv;
        char *temp = nullptr;
        int argc = 0;
        char a = 0;
        size_t i = 0;
        size_t j = 0;
        size_t len = 0;
        bool isQuoted = false;
        bool isText = false;
        bool isSpace = false;

        len = strlen(cmdStringLine);
        if (len < 1) {
            return nullptr;
        }
        i = ((len + extraBufSize) / extraBufSize) * sizeof(void *) + sizeof(void *);
        argv = reinterpret_cast<char **>(new(std::nothrow) char[i + (len + extraBufSize) * sizeof(char)]);
        if (argv == nullptr) {
            WRITE_LOG(LOG_FATAL, "SplitCommandToArgs new argv failed");
            return nullptr;
        }
        temp = reinterpret_cast<char *>((reinterpret_cast<uint8_t *>(argv)) + i);
        argc = 0;
        argv[argc] = temp;
        isQuoted = false;
        isText = false;
        isSpace = true;
        i = 0;
        j = 0;

        while ((a = cmdStringLine[i]) != 0) {
            if (isQuoted) {
                if (a == '\"') {
                    isQuoted = false;
                } else {
                    temp[j] = a;
                    ++j;
                }
            } else {
                switch (a) {
                    case '\"':
                        isQuoted = true;
                        isText = true;
                        if (isSpace) {
                            argv[argc] = temp + j;
                            ++argc;
                        }
                        isSpace = false;
                        break;
                    case ' ':
                    case '\t':
                    case '\n':
                    case '\r':
                        if (isText) {
                            temp[j] = '\0';
                            ++j;
                        }
                        isText = false;
                        isSpace = true;
                        break;
                    default:
                        isText = true;
                        if (isSpace) {
                            argv[argc] = temp + j;
                            ++argc;
                        }
                        temp[j] = a;
                        ++j;
                        isSpace = false;
                        break;
                }
            }
            ++i;
        }
        temp[j] = '\0';
        argv[argc] = nullptr;

        (*slotIndex) = argc;
        return argv;
    }

    // bufLen == 0: alloc buffer in heap, need free it later
    // >0: read max nBuffLen bytes to *buff
    // ret value: <0 or bytes read
    int ReadBinFile(const char *pathName, void **buf, const size_t bufLen)
    {
        uint8_t *pDst = nullptr;
        int byteIO = 0;
        HdcFsRequest req;
        int ret = HdcFsStat(nullptr, &req, pathName, nullptr);
        if (ret < 0) {
            char buffer[BUF_SIZE_DEFAULT] = { 0 };
            HdcStrerrorR(static_cast<int>(req.result), buffer, BUF_SIZE_DEFAULT);
            HdcFsReqCleanup(&req);
            if (GetCaller() == Caller::CLIENT) {
                WRITE_LOG(LOG_FATAL, "ReadBinFile HdcFsStat %s error %s", pathName, buffer);
            } else {
                WRITE_LOG(LOG_FATAL, "ReadBinFile HdcFsStat %s error %s",
                          Hdc::MaskString(string(pathName)).c_str(), buffer);
            }
            return -1;
        }
        size_t nFileSize = req.statbuf.stSize;
        size_t readMax = 0;
        uint8_t dynamicBuf = 0;
        ret = -3;  // -3:error for ReadBinFile
        if (bufLen == 0) {
            dynamicBuf = 1;
            constexpr size_t maxFileSize = 10 * 1024 * 1024; // 10MB
            if (nFileSize > maxFileSize) {
                HdcFsReqCleanup(&req);
                return -1;
            }
            pDst = new uint8_t[nFileSize + 1]();  // tail \0
            if (!pDst) {
                HdcFsReqCleanup(&req);
                return -1;
            }
            readMax = nFileSize;
        } else {
            if (nFileSize > bufLen) {
                HdcFsReqCleanup(&req);
                return -2;  // -2:error for bufLen
            }
            readMax = nFileSize;
            pDst = reinterpret_cast<uint8_t *>(buf);  // The first address of the static array is the array address
        }

        string srcPath(pathName);
        string resolvedPath = CanonicalizeSpecPath(srcPath);
        HdcBuffer rbf = HdcBufInit(reinterpret_cast<char *>(pDst), readMax);
        HdcFsReqCleanup(&req);
        int fd = HdcFsOpen(nullptr, &req, resolvedPath.c_str(), O_RDONLY, 0, nullptr);
        if (fd < 0) {
            char buffer[BUF_SIZE_DEFAULT] = { 0 };
            HdcStrerrorR(static_cast<int>(req.result), buffer, BUF_SIZE_DEFAULT);
            if (GetCaller() == Caller::CLIENT) {
                WRITE_LOG(LOG_FATAL, "ReadBinFile HdcFsOpen %s error %s", resolvedPath.c_str(), buffer);
            } else {
                WRITE_LOG(LOG_FATAL, "ReadBinFile HdcFsOpen %s error %s",
                          Hdc::MaskString(resolvedPath).c_str(), buffer);
            }
            goto ReadFileFromPath_Finish;
        }
        HdcFsReqCleanup(&req);
        byteIO = HdcFsRead(nullptr, &req, fd, &rbf, 1, 0, nullptr);
        HdcFsClose(nullptr, nullptr, fd, nullptr);
        if (byteIO < 0 || static_cast<size_t>(byteIO) != readMax) {
            char buffer[BUF_SIZE_DEFAULT] = { 0 };
            HdcStrerrorR(static_cast<int>(req.result), buffer, BUF_SIZE_DEFAULT);
            if (GetCaller() == Caller::CLIENT) {
                WRITE_LOG(LOG_FATAL, "ReadBinFile HdcFsRead %s error %s byteIO:%d readMax:%llu",
                          resolvedPath.c_str(), buffer, byteIO, readMax);
            } else {
                WRITE_LOG(LOG_FATAL, "ReadBinFile HdcFsRead %s error %s byteIO:%d readMax:%llu",
                          Hdc::MaskString(resolvedPath).c_str(), buffer, byteIO, readMax);
            }
            goto ReadFileFromPath_Finish;
        }
        ret = 0;
    ReadFileFromPath_Finish:
        if (ret) {
            if (dynamicBuf) {
                delete[] pDst;
            }
        } else {
            if (dynamicBuf) {
                *buf = pDst;
            }
            ret = byteIO;
        }
        return ret;
    }

    int WriteBinFile(const char *pathName, const uint8_t *buf, const size_t bufLen, bool newFile)
    {
        string resolvedPath;
        string srcPath(pathName);
        int flags = 0;
        if (newFile) {
            flags = HDC_IO_FS_O_RDWR | HDC_IO_FS_O_CREAT | HDC_IO_FS_O_TRUNC;
            // no std::fs supoort, else std::filesystem::canonical,-lstdc++fs
            if (srcPath.find("..") != string::npos) {
                return ERR_FILE_PATH_CHECK;
            }
            resolvedPath = srcPath.c_str();
        } else {
            flags = HDC_IO_FS_O_RDWR | HDC_IO_FS_O_CREAT | HDC_IO_FS_O_APPEND;
            resolvedPath = CanonicalizeSpecPath(srcPath);
        }
        HdcFsRequest req;
        mode_t mode = (S_IWUSR | S_IRUSR);
        int fd = HdcFsOpen(nullptr, &req, resolvedPath.c_str(), flags, mode, nullptr);
        if (fd < 0) {
            char buffer[BUF_SIZE_DEFAULT] = { 0 };
            HdcStrerrorR(static_cast<int>(req.result), buffer, BUF_SIZE_DEFAULT);
            HdcFsReqCleanup(&req);
            if (GetCaller() == Caller::CLIENT) {
                WRITE_LOG(LOG_FATAL, "WriteBinFile HdcFsOpen %s error %s", resolvedPath.c_str(), buffer);
            } else {
                WRITE_LOG(LOG_FATAL, "WriteBinFile HdcFsOpen %s error %s",
                          Hdc::MaskString(resolvedPath).c_str(), buffer);
            }
            return ERR_FILE_OPEN;
        }
        HdcBuffer wbf = HdcBufInit(reinterpret_cast<char *>(const_cast<uint8_t *>(buf)), bufLen);
        HdcFsReqCleanup(&req);
        int bytesDone = HdcFsWrite(nullptr, &req, fd, &wbf, 1, 0, nullptr);
        HdcFsClose(nullptr, &req, fd, nullptr);
        if (bytesDone < 0 ||  static_cast<size_t>(bytesDone) != bufLen) {
            char buffer[BUF_SIZE_DEFAULT] = { 0 };
            HdcStrerrorR(static_cast<int>(req.result), buffer, BUF_SIZE_DEFAULT);
            HdcFsReqCleanup(&req);
            if (GetCaller() == Caller::CLIENT) {
                WRITE_LOG(LOG_FATAL, "WriteBinFile HdcFsWrite %s error %s bytesDone:%d bufLen:%llu",
                          resolvedPath.c_str(), buffer, bytesDone, bufLen);
            } else {
                WRITE_LOG(LOG_FATAL, "WriteBinFile HdcFsWrite %s error %s bytesDone:%d bufLen:%llu",
                          Hdc::MaskString(resolvedPath).c_str(), buffer, bytesDone, bufLen);
            }
            return ERR_BUF_SIZE;
        }
        return RET_SUCCESS;
    }

    void CloseIdleCallback(HdcHandle *handle)
    {
        delete reinterpret_cast<HdcIdle *>(handle);
    };

    void CloseTimerCallback(HdcHandle *handle)
    {
        delete reinterpret_cast<HdcTimer *>(handle);
    };

    // return value: <0 error; 0 can start new server instance; >0 server already exists
    int ProgramMutex(bool checkOrNew)
    {
        char bufPath[BUF_SIZE_DEFAULT] = "";
        char buf[BUF_SIZE_DEFAULT] = "";
        char pidBuf[BUF_SIZE_TINY] = "";
        size_t size = sizeof(buf);
        if (HdcOsTmpdir(buf, &size) < 0) {
            WRITE_LOG(LOG_FATAL, "Tmppath failed");
            return ERR_API_FAIL;
        }
        if (snprintf_s(bufPath, sizeof(bufPath), sizeof(bufPath) - 1, "%s%c.%s.pid",
                       buf, Base::GetPathSep(), SERVER_NAME.c_str()) < 0) {
            return ERR_BUF_OVERFLOW;
        }
        int pid = static_cast<int>(getpid());
        if (snprintf_s(pidBuf, sizeof(pidBuf), sizeof(pidBuf) - 1, "%d", pid) < 0) {
            return ERR_BUF_OVERFLOW;
        }
        if (GetCaller() == Caller::CLIENT) {
            WRITE_LOG(LOG_DEBUG, "bufPath:%s pidBuf:%s", bufPath, pidBuf);
        } else {
            WRITE_LOG(LOG_DEBUG, "bufPath:%s pidBuf:%s", Hdc::MaskString(string(bufPath)).c_str(), pidBuf);
        }
        // no need to CanonicalizeSpecPath, else not work
        umask(0);
        HdcFsRequest req;
        int fd = HdcFsOpen(nullptr, &req, bufPath, O_RDWR | O_CREAT, OPEN_FILE_PERMISSION, nullptr);
        if (fd < 0) {
            char buffer[BUF_SIZE_DEFAULT] = { 0 };
            HdcStrerrorR(static_cast<int>(req.result), buffer, BUF_SIZE_DEFAULT);
            HdcFsReqCleanup(&req);
            if (GetCaller() == Caller::CLIENT) {
                WRITE_LOG(LOG_DEBUG, "Open mutex file %s failed!!! %s", bufPath, buffer);
            } else {
                WRITE_LOG(LOG_DEBUG, "Open mutex file %s failed!!! %s",
                          Hdc::MaskString(string(bufPath)).c_str(), buffer);
            }
            return ERR_FILE_OPEN;
        }
        struct flock fl;
        fl.l_type = F_WRLCK;
        fl.l_start = 0;
        fl.l_whence = SEEK_SET;
        fl.l_len = 0;
        int retChild = fcntl(fd, F_SETLK, &fl);
        if (retChild == -1) {
            if (GetCaller() == Caller::CLIENT) {
                WRITE_LOG(LOG_DEBUG, "File \"%s\" locked. proc already exit!!!\n", bufPath);
            } else {
                WRITE_LOG(LOG_DEBUG, "File \"%s\" locked. proc already exit!!!\n",
                          Hdc::MaskString(string(bufPath)).c_str());
            }
            HdcFsClose(nullptr, &req, fd, nullptr);
            return 1;
        }
        int rc = 0;
        HdcFsReqCleanup(&req);
        rc = HdcFsFtruncate(nullptr, &req, fd, 0, nullptr);
        if (rc == -1) {
            char buffer[BUF_SIZE_DEFAULT] = { 0 };
            HdcStrerrorR(static_cast<int>(req.result), buffer, BUF_SIZE_DEFAULT);
            HdcFsClose(nullptr, &req, fd, nullptr);
            if (GetCaller() == Caller::CLIENT) {
                WRITE_LOG(LOG_FATAL, "ftruncate file %s failed!!! %s", bufPath, buffer);
            } else {
                WRITE_LOG(LOG_FATAL, "ftruncate file %s failed!!! %s",
                          Hdc::MaskString(string(bufPath)).c_str(), buffer);
            }
            return ERR_FILE_STAT;
        }
        HdcBuffer wbf = HdcBufInit(pidBuf, strlen(pidBuf));
        HdcFsReqCleanup(&req);
        rc = HdcFsWrite(nullptr, &req, fd, &wbf, 1, 0, nullptr);
        if (rc == -1) {
            char buffer[BUF_SIZE_DEFAULT] = { 0 };
            HdcStrerrorR(static_cast<int>(req.result), buffer, BUF_SIZE_DEFAULT);
            HdcFsClose(nullptr, &req, fd, nullptr);
            if (GetCaller() == Caller::CLIENT) {
                WRITE_LOG(LOG_FATAL, "write file %s failed!!! %s", bufPath, buffer);
            } else {
                WRITE_LOG(LOG_FATAL, "write file %s failed!!! %s", Hdc::MaskString(string(bufPath)).c_str(), buffer);
            }
            return ERR_FILE_WRITE;
        }
        if (GetCaller() == Caller::CLIENT) {
            WRITE_LOG(LOG_DEBUG, "Write mutext to %s, pid:%s", bufPath, pidBuf);
        } else {
            WRITE_LOG(LOG_DEBUG, "Write mutext to %s, pid:%s", Hdc::MaskString(string(bufPath)).c_str(), pidBuf);
        }
        if (checkOrNew) {
            // close it for check only
            HdcFsClose(nullptr, &req, fd, nullptr);
        }
        // Do not close the file descriptor, the process will be mutext effect under no-Win32 OS
        return RET_SUCCESS;
    }

    void SplitString(const string &origString, const string &seq, vector<string> &resultStrings)
    {
        string::size_type p1 = 0;
        string::size_type p2 = origString.find(seq);

        while (p2 != string::npos) {
            if (p2 == p1) {
                ++p1;
                p2 = origString.find(seq, p1);
                continue;
            }
            resultStrings.push_back(origString.substr(p1, p2 - p1));
            p1 = p2 + seq.size();
            p2 = origString.find(seq, p1);
        }

        if (p1 != origString.size()) {
            resultStrings.push_back(origString.substr(p1));
        }
    }

    string GetShellPath()
    {
        struct stat filecheck;
        string shellPath = "/bin/sh";
        if (stat(shellPath.c_str(), &filecheck) < 0) {
            shellPath = "/system/bin/sh";
            if (stat(shellPath.c_str(), &filecheck) < 0) {
                shellPath = "";
            }
        }
        return shellPath;
    }

    // Not supported on some platforms, Can only be achieved manually
    uint64_t HostToNet(uint64_t val)
    {
        if (htonl(1) == 1) {
            return val;
        }
        int offset = 32;
        return ((static_cast<uint64_t>(htonl(val))) << offset) + htonl(val >> offset);
    }

    uint64_t NetToHost(uint64_t val)
    {
        if (htonl(1) == 1) {
            return val;
        }
        int offset = 32;
        return ((static_cast<uint64_t>(ntohl(val))) << offset) + ntohl(val >> offset);
    }

    char GetPathSep()
    {
        const char sep = '/';
        return sep;
    }

    string GetFullFilePath(string &s)
    {  // cannot use s.rfind(std::filesystem::path::preferred_separator
        // remove last sep, and update input
        while (s.back() == GetPathSep()) {
            s.pop_back();
        }

        size_t i = s.rfind(GetPathSep(), s.length());
        if (i != string::npos) {
            return (s.substr(i + 1, s.length() - i));
        }
        return s;
    }

    string GetPathWithoutFilename(const string &s)
    {
        size_t i = s.rfind(GetPathSep(), s.length());
        if (i != string::npos) {
            return (s.substr(0, i + 1));
        }
        return s;
    }

    string GetHdcAbsolutePath()
    {
        char path[BUF_SIZE_DEFAULT4] = { 0 };
        size_t nPathSize = sizeof(path);
        int ret = HdcExepath(path, &nPathSize);
        if (ret < 0) {
            char buf[BUF_SIZE_DEFAULT] = { 0 };
            HdcErrNameR(ret, buf, BUF_SIZE_DEFAULT);
            WRITE_LOG(LOG_WARN, "uvexepath ret:%d error:%s", ret, buf);
            return "";
        }

        return string(path);
    }

    int CreateSocketPair(int *fds)
    {
        return socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds);
    }

    void CloseSocketPair(int *fds)
    {
        CloseFd(fds[0]);
        CloseFd(fds[1]);
    }

    int StringEndsWith(string s, string sub)
    {
        return s.rfind(sub) == (s.length() - sub.length()) ? 1 : 0;
    }

    const char *GetFileType(mode_t mode)
    {
        switch (mode & S_IFMT) {
            case S_IFDIR:
                return "directory";
            case S_IFLNK:
                return "symlink";
            case S_IFREG:
                return "regular file";
            case S_IFBLK:
                return "block device";
            case S_IFCHR:
                return "character device";
            case S_IFIFO:
                return "FIFO/pipe";
            case S_IFSOCK:
                return "socket";
            default:
                return "Unknown";
        }
    }

    void BuildErrorString(const char *localPath, const char *op, const char *err, string &str)
    {
        // avoid to use stringstream
        str = op;
        str += " ";
        str += localPath;
        str += " failed, ";
        str += err;
    }

    // Both absolute and relative paths support
    bool CheckDirectoryOrPath(const char *localPath, bool pathOrDir, bool readWrite, string &errStr, mode_t &fm)
    {
        if (pathOrDir) {  // filepath
            HdcFsRequest req;
            mode_t mode;
            fm = mode_t(~S_IFMT);
            int r = HdcFsLstat(nullptr, &req, localPath, nullptr);
            if (r) {
                constexpr int bufSize = 1024;
                char buf[bufSize] = { 0 };
                HdcStrerrorR(static_cast<int>(req.result), buf, bufSize);
                BuildErrorString(localPath, "lstat", buf, errStr);
            }

            mode = req.statbuf.stMode;
            HdcFsReqCleanup(&req);

            if ((r == 0) && (mode & S_IFDIR)) {
                fm = S_IFDIR;
            } else if ((r == 0) && (mode & S_IFREG)) {  // is file
                HdcFsAccess(nullptr, &req, localPath, readWrite ? R_OK : W_OK, nullptr);
                if (req.result) {
                    const char *op = readWrite ? "access R_OK" : "access W_OK";
                    constexpr int bufSize = 1024;
                    char buf[bufSize] = { 0 };
                    HdcStrerrorR(static_cast<int>(req.result), buf, bufSize);
                    BuildErrorString(localPath, op, buf, errStr);
                }
                HdcFsReqCleanup(&req);
                if (req.result == 0) {
                    return true;
                }
            } else if (r == 0) {
                const char *type = GetFileType(mode);
                errStr = "Not support ";
                errStr += type;
                errStr += ": ";
                errStr += localPath;
            }
        } else {  // dir
            errStr = "Not support dir: ";
            errStr += localPath;
        }
        return false;
    }

    bool TryCreateDirectory(const string &path, string &err)
    {
        HdcFsRequest req;
        int r = HdcFsLstat(nullptr, &req, path.c_str(), nullptr);
        HdcFsReqCleanup(&req);
        if (r < 0) {
            r = HdcFsMkdir(nullptr, &req, path.c_str(), DEF_FILE_PERMISSION, nullptr);
            if (GetCaller() == Caller::CLIENT) {
                WRITE_LOG(LOG_DEBUG, "path not exist create dir = %s", path.c_str());
            } else {
                WRITE_LOG(LOG_DEBUG, "path not exist create dir = %s", Hdc::MaskString(path).c_str());
            }
            HdcFsReqCleanup(&req);
            if (r < 0) {
                constexpr int bufSize = 1024;
                char buf[bufSize] = { 0 };
                HdcStrerrorR(static_cast<int>(req.result), buf, bufSize);
                if (GetCaller() == Caller::CLIENT) {
                    WRITE_LOG(LOG_WARN, "create dir %s failed %s", path.c_str(), buf);
                } else {
                    WRITE_LOG(LOG_WARN, "create dir %s failed %s", Hdc::MaskString(path).c_str(), buf);
                }
                err = "[E005005] Error create directory: " + string(buf) + ", path:" + Hdc::MaskString(path);
                return false;
            }
        } else {
            mode_t mode = req.statbuf.stMode;
            if (!((mode & S_IFMT) == S_IFDIR)) {
                if (GetCaller() == Caller::CLIENT) {
                    WRITE_LOG(LOG_WARN, "%s exist, not directory", path.c_str());
                } else {
                    WRITE_LOG(LOG_WARN, "%s exist, not directory", Hdc::MaskString(path).c_str());
                }
                err = "File exists, path:" + Hdc::MaskString(path);
                return false;
            }
        }
        return true;
    }

    bool CheckDirectoryOrPath(const char *localPath, bool pathOrDir, bool readWrite)
    {
        string strUnused;
        mode_t mode = mode_t(~S_IFMT);
        return CheckDirectoryOrPath(localPath, pathOrDir, readWrite, strUnused, mode);
    }

    // mbedtls base64 (ex EVP_EncodeBlock); the caller must provide a bufOut of at
    // least ((length + 2) / 3) * 4 + 1 bytes — mbedtls_base64_encode requires
    // the NUL slot (it writes *p = 0 after the encoded data) and rejects a
    // buffer of exactly the encoded size with MBEDTLS_ERR_BASE64_BUFFER_TOO_SMALL.
    // The return value is the length of the string after Base64 (NUL excluded).
    int Base64EncodeBuf(const uint8_t *input, const int length, uint8_t *bufOut)
    {
        const int scaleOfEncode = 4;
        const int scaleOfSource = 3;
        size_t bufSize = ((length + (scaleOfEncode - 2)) / scaleOfSource) * scaleOfEncode + 1;
#if defined(HDC_SUPPORT_OPENHITLS)
        uint32_t outLen = static_cast<uint32_t>(bufSize);
        if (BSL_BASE64_Encode(input, static_cast<uint32_t>(length),
            reinterpret_cast<char *>(bufOut), &outLen) != 0) {
            return 0;
        }
        return static_cast<int>(outLen);
#elif defined(HDC_SUPPORT_MBEDTLS)
        size_t outLen = 0;
        if (mbedtls_base64_encode(bufOut, bufSize, &outLen, input,
            static_cast<size_t>(length)) != 0) {
            return 0;
        }
        return static_cast<int>(outLen);
#endif
    }

    vector<uint8_t> Base64Encode(const uint8_t *input, const int length)
    {
        vector<uint8_t> retVec;
        if (input == nullptr || length <= 0) {
            return retVec;
        }
        static constexpr int base64LengthOverflowThreshold = 2;
        if (length > INT_MAX / base64LengthOverflowThreshold) {
            return retVec;
        }
        // Base64 size calc: (length + 2) / 3 * 4, plus 256 extra buffer
        int base64Size = ((length + 2) / 3) * 4 + 256;

        uint8_t *pBuf = new (std::nothrow) uint8_t[base64Size]();
        if (pBuf == nullptr) {
            return retVec;
        }
        int childRet = Base64EncodeBuf(input, length, pBuf);
        if (childRet > 0) {
            retVec.insert(retVec.begin(), pBuf, pBuf + childRet);
        }
        delete[] pBuf;
        return retVec;
    }

    inline int CalcDecodeLength(const uint8_t *b64input)
    {
        if (b64input == nullptr) {
            return 0;
        }
        int len = strlen(reinterpret_cast<char *>(const_cast<uint8_t *>(b64input)));
        if (len < LAST_EQUAL_NUM) {
            return 0;
        }
        int padding = 0;
        if (b64input[len - 1] == '=' && b64input[len - LAST_EQUAL_NUM] == '=') {
            // last two chars are =
            padding = 2;  // 2 : last two chars
        } else if (b64input[len - 1] == '=') {
            // last char is =
            padding = 1;
        }
        return static_cast<int>(len * DECODE_SCALE - padding);
    }

    // return -1 error; >0 decode size
    int Base64DecodeBuf(const uint8_t *input, const int length, uint8_t *bufOut)
    {
        int nRetLen = CalcDecodeLength(input);
        if (!nRetLen) {
            return 0;
        }

        // ex EVP_DecodeBlock; the decoded length (padding excluded) is returned,
        // matching the CalcDecodeLength contract above. length is the output
        // capacity upper bound: actual writes are bounded by the decoded size,
        // which the caller's buffer must already hold.
#if defined(HDC_SUPPORT_OPENHITLS)
        uint32_t outLen = static_cast<uint32_t>(length);
        if (BSL_BASE64_Decode(reinterpret_cast<const char *>(input), static_cast<uint32_t>(length),
            bufOut, &outLen) != 0) {
            return 0;
        }
        return static_cast<int>(outLen);
#elif defined(HDC_SUPPORT_MBEDTLS)
        size_t outLen = 0;
        if (mbedtls_base64_decode(bufOut, static_cast<size_t>(length), &outLen, input,
            static_cast<size_t>(length)) != 0) {
            return 0;
        }
        return static_cast<int>(outLen);
#endif
    }

    string Base64Decode(const uint8_t *input, const int length)
    {
        string retString;
        uint8_t *pBuf = nullptr;
        while (true) {
            if (static_cast<uint32_t>(length) > HDC_BUF_MAX_BYTES) {
                break;
            }
            // must less than length
            if (!(pBuf = new uint8_t[length]())) {
                break;
            }
            int childRet = Base64DecodeBuf(input, length, pBuf);
            if (childRet <= 0) {
                break;
            }
            retString.assign(reinterpret_cast<char *>(pBuf), childRet);
            break;
        }
        if (pBuf) {
            delete[] pBuf;
        }
        return retString;
    }

    void ReverseBytes(void *start, int size)
    {
        uint8_t *istart = static_cast<uint8_t *>(start);
        uint8_t *iend = istart + size;
        std::reverse(istart, iend);
    }

    string Convert2HexStr(uint8_t arr[], int length)
    {
        std::stringstream ss;
        const int byteHexStrLen = 2;
        for (int i = 0; i < length; i++) {
            ss << std::hex << std::setw(byteHexStrLen) << std::setfill('0') <<
                static_cast<int>(arr[i]);
            if (i < length - 1) {
                ss << ":";
            }
        }
        string result = ss.str();
        transform(result.begin(), result.end(), result.begin(), ::toupper);
        return result;
    }

    // clang-format off
    const string StringFormat(const char * const formater, ...)
    {
        va_list vaArgs;
        va_start(vaArgs, formater);
        string ret = StringFormat(formater, vaArgs);
        va_end(vaArgs);
        return ret;
    }

    const string StringFormat(const char * const formater, va_list &vaArgs)
    {
        std::vector<char> args(GetMaxBufSizeStable());
        const int retSize = vsnprintf_s(
            args.data(), GetMaxBufSizeStable(), (args.size() >= 1) ? (args.size() - 1) : 0, formater, vaArgs);
        if (retSize < 0) {
            return std::string("");
        } else {
            return std::string(args.data(), retSize);
        }
    }
    // clang-format on

    string GetVersion()
    {
        const uint8_t a = 'a';
        uint8_t major = (HDC_VERSION_NUMBER >> 28) & 0xff;
        uint8_t minor = (HDC_VERSION_NUMBER << 4 >> 24) & 0xff;
        uint8_t version = (HDC_VERSION_NUMBER << 12 >> 24) & 0xff;
        uint8_t fix = (HDC_VERSION_NUMBER << 20 >> 28) & 0xff;  // max 16, tail is p
        string ver = StringFormat("%x.%x.%x%c", major, minor, version, a + fix);
        return "Ver: " + ver;
    }

    bool IdleUvTask(HdcLoop *loop, void *data, HdcIdleCb cb)
    {
        HdcIdle *idle = new(std::nothrow) HdcIdle();
        if (idle == nullptr) {
            return false;
        }
        idle->data = data;
        if (HdcIdleInit(loop, idle) != 0) {
            delete idle;
            return false;
        }
        if (HdcIdleStart(idle, cb) != 0) {
            delete idle;
            return false;
        }
        // delete by callback
        return true;
    }

    bool TimerUvTask(HdcLoop *loop, void *data, HdcTimerCb cb, int repeatTimeout)
    {
        HdcTimer *timer = new(std::nothrow) HdcTimer();
        if (timer == nullptr) {
            return false;
        }
        timer->data = data;
        if (HdcTimerInit(loop, timer) != 0) {
            delete timer;
            return false;
        }
        if (HdcTimerStart(timer, cb, 0, repeatTimeout) != 0) {
            delete timer;
            return false;
        }
        // delete by callback
        return true;
    }

    // callback, uint8_t flag, string msg, const void * data
    bool DelayDo(HdcLoop *loop, const int delayMs, const uint8_t flag, string msg, void *data,
                 std::function<void(const uint8_t, string &, const void *)> cb)
    {
        if (loop == nullptr) {
            WRITE_LOG(LOG_FATAL, "DelayDo invalid param, loop is null");
            return false;
        }
        struct DelayDoParam {
            HdcTimer handle;
            uint8_t flag;
            string msg;
            void *data;
            std::function<void(const uint8_t, string &, const void *)> cb;
        };
        auto funcDelayDo = [](HdcTimer *handle) -> void {
            DelayDoParam *st = static_cast<DelayDoParam *>(handle->data);
            st->cb(st->flag, st->msg, st->data);
            HdcClose(reinterpret_cast<HdcHandle *>(handle), [](HdcHandle *handle) {
                DelayDoParam *st = static_cast<DelayDoParam *>(handle->data);
                delete st;
            });
        };
        DelayDoParam *st = new(std::nothrow) DelayDoParam();
        if (st == nullptr) {
            return false;
        }
        st->cb = cb;
        st->flag = flag;
        st->msg = msg;
        st->data = data;
        st->handle.data = st;
        int ret = HdcTimerInit(loop, &st->handle);
        if (ret != 0) {
            WRITE_LOG(LOG_FATAL, "DelayDo HdcTimerInit failed:%d", ret);
            delete st;
            return false;
        }
        ret = HdcTimerStart(&st->handle, funcDelayDo, delayMs, 0);
        if (ret != 0) {
            WRITE_LOG(LOG_FATAL, "DelayDo HdcTimerStart failed:%d", ret);
            delete st;
            return false;
        }
        return true;
    }

    string ReplaceAll(string str, const string from, const string to)
    {
        string::size_type startPos = 0;
        while ((startPos = str.find(from, startPos)) != string::npos) {
            str.replace(startPos, from.length(), to);
            startPos += to.length();  // Handles case where 'to' is a substring of 'from'
        }
        return str;
    }

    string CanonicalizeSpecPath(string &src)
    {
        char resolvedPath[PATH_MAX] = { 0 };
        if (realpath(src.c_str(), resolvedPath) == nullptr) {
            if (GetCaller() == Caller::CLIENT) {
                WRITE_LOG(LOG_FATAL, "realpath %s failed", src.c_str());
            } else {
                WRITE_LOG(LOG_FATAL, "realpath %s failed", Hdc::MaskString(src).c_str());
            }
            return "";
        }
        string res(resolvedPath);
        return res;
    }

    string UnicodeToUtf8(const char *src, bool reverse)
    {
        string rc(src);
        return rc;
    }

    uint8_t CalcCheckSum(const uint8_t *data, int len)
    {
        uint8_t ret = 0;
        for (int i = 0; i < len; ++i) {
            ret += data[i];
        }
        return ret;
    }

    HdcSocket DuplicateUvSocket(HdcTcp *tcp)
    {
        HdcSocket dupFd = -1;
        HdcFileFd fdOs;
        if (HdcFileno(reinterpret_cast<const HdcHandle *>(tcp), &fdOs) < 0) {
            return ERR_API_FAIL;
        }
        dupFd = fcntl(HdcOpenOsfhandle(fdOs), F_DUPFD_CLOEXEC, HdcOpenOsfhandle(fdOs));
        return dupFd;
    }

    string GetCwd()
    {
        int value = -1;
        char path[PATH_MAX] = "";
        size_t size = sizeof(path);
        string res;
        value = HdcCwd(path, &size);
        if (value < 0) {
            constexpr int bufSize = 1024;
            char buf[bufSize] = { 0 };
            HdcStrerrorR(value, buf, bufSize);
            WRITE_LOG(LOG_FATAL, "get path failed: %s", buf);
            return res;
        }
        size_t len = 0;
        len = strlen(path);
        if (len < 1 || len >= PATH_MAX - 1) {
            WRITE_LOG(LOG_FATAL, "get path failed: buffer space max");
            return res;
        }
        if (path[len - 1] != Base::GetPathSep()) {
            path[len] = Base::GetPathSep();
        }
        res = path;
        return res;
    }

    void UpdateTmpDirCache()
    {
        g_tempDir = "/data/local/tmp/";
    }

    string GetTmpDir()
    {
        return g_tempDir;
    }

#ifndef HDC_HILOG
    void SetLogCache(bool enable)
    {
        g_logCache = enable;
    }

    void RemoveLogFile()
    {
        if (g_isSubserver) {
            return;
        }
        if (g_logCache) {
            string path = GetLogDirName() + LOG_FILE_NAME;
            string bakName = GetLogNameWithTime();
            string bakPath = GetLogDirName() + bakName;
            string cachePath = GetLogDirName() + LOG_CACHE_NAME;
            if (rename(path.c_str(), bakPath.c_str()) != 0) {
                WRITE_LOG(LOG_FATAL, "rename log file failed.");
            }
            if (rename(cachePath.c_str(), path.c_str()) != 0) {
                WRITE_LOG(LOG_FATAL, "rename log cache file failed.");
            }
            g_logCache = false;
            std::thread removeThread(RemoveOlderLogFiles);
            removeThread.detach();
        }
    }

    void RemoveLogCache()
    {
        string cachePath = GetLogDirName() + LOG_CACHE_NAME;
        (void)unlink(cachePath.c_str());
    }
#endif

    bool IsRoot()
    {
        if (getuid() == 0) {
            return true;
        }
        return false;
    }

    bool IsAbsolutePath(string &path)
    {
        bool ret = false;
        ret = path[0] == '/';
        return ret;
    }

    int CloseFd(int &fd)
    {
        int rc = 0;
        if (fd > 0) {
#ifdef HDC_HILOG
            if (fdsan_get_owner_tag(fd) != 0) {
                fdsan_close_with_tag(fd, fdsan_create_owner_tag(FDSAN_OWNER_TYPE_FILE, FDSAN_TAG));
            } else {
                rc = close(fd);
            }
#else
            rc = close(fd);
#endif
            if (rc < 0) {
                char buffer[BUF_SIZE_DEFAULT] = { 0 };
                strerror_r(errno, buffer, BUF_SIZE_DEFAULT);
                WRITE_LOG(LOG_WARN, "close fd: %d failed errno:%d %s", fd, errno, buffer);
            } else {
                fd = -1;
            }
        }
        return rc;
    }

void CloseOpenFd(void)
{
    pid_t pid = getpid();
    char procPath[PATH_MAX];

    int ret = sprintf_s(procPath, sizeof(procPath), "/proc/%d/fd", pid);
    if (ret < 0) {
        WRITE_LOG(LOG_FATAL, "get procPath failed, pid is %d", pid);
        return;
    }

    DIR *dir = opendir("/proc/self/fd");
    if (dir == nullptr) {
        WRITE_LOG(LOG_FATAL, "open /proc/self/fd failed errno:%d", errno);
        return;
    }
    char path[PATH_MAX] = { 0 };
    char target[PATH_MAX] = { 0 };
    struct dirent *dp = nullptr;
    while ((dp = readdir(dir)) != nullptr) {
        if (dp->d_type != DT_LNK) {
            continue;
        }
        ret = sprintf_s(path, sizeof(path), "/proc/self/fd/%s", dp->d_name);
        if (ret < 0) {
            WRITE_LOG(LOG_FATAL, "get path failed, dp->d_name is %s", dp->d_name);
            break;
        }
        int len = readlink(path, target, sizeof(target));
        errno = 0;
        int fd = static_cast<int>(strtol(dp->d_name, nullptr, 10));
        if (strncmp(procPath, target, len) != 0 && errno == 0) {
            CloseFd(fd);
        }
    }
    closedir(dir);
    return;
}

    void InitProcess(void)
    {
        umask(0);
        signal(SIGPIPE, SIG_IGN);
        signal(SIGCHLD, SIG_IGN);
        signal(SIGALRM, SIG_IGN);
        signal(SIGTTIN, SIG_IGN);
        signal(SIGTTOU, SIG_IGN);
    }

    void DeInitProcess(void)
    {
        mode_t writePermission = 022;
        umask(writePermission);
        signal(SIGPIPE, SIG_DFL);
        signal(SIGCHLD, SIG_DFL);
        signal(SIGALRM, SIG_DFL);
        signal(SIGTTIN, SIG_DFL);
        signal(SIGTTOU, SIG_DFL);
    }

    int ReadFromFd(int fd, void *buf, size_t count)
    {
        return TEMP_FAILURE_RETRY(read(fd, buf, count));
    }

    int WriteToFd(int fd, const void *buf, size_t count)
    {
        return TEMP_FAILURE_RETRY(write(fd, buf, count));
    }

    bool IsValidIpv4(const std::string& ip)
    {
        std::vector<int> segments;
        std::stringstream ss(ip);
        std::string segment;
        const int ipCount = 4;
        const int maxValue = 255;

        // Split the string into four parts
        while (std::getline(ss, segment, '.')) {
            if (segments.size() >= ipCount) {
                return false;
            }
            if (!IsDigitString(segment)) {
                return false;
            }
            int num = static_cast<int>(strtol(segment.c_str(), nullptr, 10));
            if (num < 0 || num > maxValue) {
                return false;
            }
            if (segment.size() > 1 && segment[0] == '0' && segment != "0") {
                return false;
            }
            segments.push_back(num);
        }
        // Must have exactly four parts
        return segments.size() == ipCount;
    }

    bool StringToLong(const std::string& str, long int &value)
    {
        if (str.empty()) {
            WRITE_LOG(LOG_DEBUG, "empty string");
            return false;
        }
        constexpr int base = 10;
        char *endptr = nullptr;
        errno = 0;
        value = strtol(str.c_str(), &endptr, base);
        if (*endptr != '\0') {
            WRITE_LOG(LOG_DEBUG, "invalid string");
            return false;
        }
        if (errno == ERANGE) {
            WRITE_LOG(LOG_DEBUG, "an underflow or overflow occurs");
            return false;
        }
        return true;
    }

    // (removed with the P1 dead-code round: StringToInt — lite-added helper
    // with zero callers, the L2 tree never had it)

    // Trim from both sides and paired
    string &ShellCmdTrim(string &cmd)
    {
        const string pairedQuot("\"\"");
        if (cmd.empty()) {
            return cmd;
        }
        cmd = Trim(cmd);
        if (cmd.length() < pairedQuot.length()) {
            return cmd;
        }
        if (*cmd.begin() == '"' && cmd.back() == '"') {
            cmd.erase(cmd.begin());
            cmd.pop_back();
        }
        return cmd;
    }

    void TrimSubString(string &str, string substr)
    {
        std::string::size_type pos = 0;
        while ((pos = str.find(substr, pos)) != std::string::npos) {
            str.erase(pos, substr.length());
        }
    }
    // first 16 bytes is tag
    // second 16 bytes is length
    // flow the value
    bool TlvAppend(string &tlv, string tag, string val)
    {
        if (tag.empty()) {
            return false;
        }
        unsigned int tlen = tag.length();
        if (tlen < TLV_TAG_LEN) {
            tag.append(TLV_TAG_LEN - tlen, ' ');
        }
        tlv.append(tag);
        string vallen = std::to_string(val.length());
        unsigned int vlen = vallen.length();
        if (vlen < TLV_VAL_LEN) {
            vallen.append(TLV_VAL_LEN - vlen, ' ');
        }
        tlv.append(vallen);
        tlv.append(val);
        return true;
    }
    bool TlvToStringMap(string tlv, std::map<string, string> &tlvmap)
    {
        if (tlv.length() < TLV_MIN_LEN) {
            return false;
        }
        while (tlv.length() >= TLV_MIN_LEN) {
            string tag = tlv.substr(0, TLV_TAG_LEN);
            TrimSubString(tag, " ");
            tlv.erase(0, TLV_TAG_LEN);

            string vallen = tlv.substr(0, TLV_VAL_LEN);
            TrimSubString(vallen, " ");
            int len = atoi(vallen.c_str());
            if (len < 0) {
                return false;
            }
            tlv.erase(0, TLV_VAL_LEN);

            if (tlv.length() < static_cast<uint32_t>(len)) {
                return false;
            }
            string val = tlv.substr(0, len);
            tlv.erase(0, len);

            tlvmap[tag] = val;
        }
        return true;
    }

    // NOTE: This function relies on the caller to guarantee that
    // the input parameter is not null and to check the opened handle state.
    FILE *Fopen(const char *fileName, const char *mode)
    {
        // unix paltform open file with default char
        return fopen(fileName, mode);
    }

    FILE *FopenNoFollow(const char *fileName, const char *mode)
    {
        if (fileName == nullptr || mode == nullptr) {
            return nullptr;
        }
        size_t modeLen = strlen(mode);
        if (modeLen == 0) {
            WRITE_LOG(LOG_WARN, "FopenNoFollow mode is empty");
            return nullptr;
        }
        const int idxBase = 0;
        const int idxSecond = 1;
        const int idxThird = 2;
        int flags = O_NOFOLLOW;
        if (mode[idxBase] == 'r') {
            flags |= (modeLen > idxSecond && mode[idxSecond] == '+') ||
                     (modeLen > idxThird && mode[idxSecond] == 'b' && mode[idxThird] == '+') ? O_RDWR : O_RDONLY;
        } else if (mode[idxBase] == 'w') {
            flags |= ((modeLen > idxSecond && mode[idxSecond] == '+') ||
                      (modeLen > idxThird && mode[idxSecond] == 'b' && mode[idxThird] == '+') ?
                      O_RDWR : O_WRONLY) | O_CREAT | O_TRUNC;
        } else if (mode[idxBase] == 'a') {
            flags |= ((modeLen > idxSecond && mode[idxSecond] == '+') ||
                      (modeLen > idxThird && mode[idxSecond] == 'b' && mode[idxThird] == '+') ?
                      O_RDWR : O_WRONLY) | O_CREAT | O_APPEND;
        } else {
            return  nullptr;
        }
        char resolvedPath[PATH_MAX] = { 0 };
        if (realpath(fileName, resolvedPath) == nullptr) {
            WRITE_LOG(LOG_FATAL, "realpath %s failed", Hdc::MaskString(fileName).c_str());
            return nullptr;
        }
        int fd = open(resolvedPath, flags, S_IRUSR | S_IWUSR);
        if (fd < 0) {
            WRITE_LOG(LOG_FATAL, "open file %s failed", Hdc::MaskString(fileName).c_str());
            return nullptr;
        }
        FILE *file = fdopen(fd, mode);
        if (file == nullptr) {
            close(fd);
            WRITE_LOG(LOG_FATAL, "fdopen file %s failed", Hdc::MaskString(fileName).c_str());
        }
        return file;
    }

    std::set<uint32_t> g_deletedSessionIdSet;
    std::queue<uint32_t> g_deletedSessionIdQueue;
    std::mutex g_deletedSessionIdRecordMutex;
    void AddDeletedSessionId(uint32_t sessionId)
    {
        std::lock_guard<std::mutex> lock(g_deletedSessionIdRecordMutex);
        std::string sessionIdMaskStr = Hdc::MaskSessionIdToString(sessionId);
        if (g_deletedSessionIdSet.find(sessionId) != g_deletedSessionIdSet.end()) {
            WRITE_LOG(LOG_INFO, "SessionId:%s is already in the cache", sessionIdMaskStr.c_str());
            return;
        }
        WRITE_LOG(LOG_INFO, "AddDeletedSessionId:%s", sessionIdMaskStr.c_str());
        g_deletedSessionIdSet.insert(sessionId);
        g_deletedSessionIdQueue.push(sessionId);

        // Delete old records and only save MAX_DELETED_SESSION_ID_RECORD_COUNT records
        if (g_deletedSessionIdQueue.size() > MAX_DELETED_SESSION_ID_RECORD_COUNT) {
            uint32_t id = g_deletedSessionIdQueue.front();
            std::string idMaskStr = Hdc::MaskSessionIdToString(id);
            WRITE_LOG(LOG_INFO, "g_deletedSessionIdQueue size:%u, g_deletedSessionIdSet size:%u, pop session id:%s",
                g_deletedSessionIdQueue.size(), g_deletedSessionIdSet.size(), idMaskStr.c_str());
            g_deletedSessionIdQueue.pop();
            g_deletedSessionIdSet.erase(id);
        }
    }

    bool IsSessionDeleted(uint32_t sessionId)
    {
        std::lock_guard<std::mutex> lock(g_deletedSessionIdRecordMutex);
        if (g_deletedSessionIdSet.find(sessionId) != g_deletedSessionIdSet.end()) {
            return true;
        }
        return false;
    }

    bool CheckBundleName(const string &bundleName)
    {
        if (bundleName.empty()) {
            WRITE_LOG(LOG_WARN, "bundleName is empty");
            return false;
        }
        size_t length = bundleName.size();
        if (length < BUNDLE_MIN_SIZE) {
            WRITE_LOG(LOG_WARN, "bundleName length:%zu is less than %d", length, BUNDLE_MIN_SIZE);
            return false;
        }

        if (length > BUNDLE_MAX_SIZE) {
            WRITE_LOG(LOG_WARN, "bundleName length:%zu is bigger than %d", length, BUNDLE_MAX_SIZE);
            return false;
        }
        // Bundle name must consist of 0-9, a-Z, '_', '.'
        // ROM: std::regex drags in ~29KB of template machinery; a plain loop
        // validates the same character set.
        auto isBundleChar = [](char c) {
            return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '.';
        };
        if (std::all_of(bundleName.begin(), bundleName.end(), isBundleChar)) {
            return true;
        }
        if (GetCaller() == Caller::CLIENT) {
            WRITE_LOG(LOG_WARN, "bundleName:%s contains invalid characters", bundleName.c_str());
        } else {
            WRITE_LOG(LOG_WARN, "bundleName:%s contains invalid characters", Hdc::MaskString(bundleName).c_str());
        }
        return false;
    }

    // Determine whether the command can be printed.
    // Commands that are frequently called will not be printed.
    // Return true to indicate that this command can print.
    bool CanPrintCmd(const uint16_t command)
    {
        switch (command) {
            case CMD_APP_DATA:
            case CMD_FILE_DATA:
            case CMD_SHELL_DATA:
            case CMD_UNITY_BUGREPORT_DATA:
                return false;
            default:
                return true;
        }
        return true;
    }

    void UpdateEnvCache()
    {
        UpdateTmpDirCache();
#ifndef HDC_HILOG
        UpdateLogLimitFileCountCache();
#endif
        UpdateHeartbeatSwitchCache();
        UpdateEncrpytTCPCache();
    }

    const HdcFeatureSet& GetSupportFeature(void)
    {
        //hdc support feature lists
        static HdcFeatureSet feature {
            FEATURE_HEARTBEAT,
            FEATURE_ENCRYPT_TCP,
        };

        return feature;
    }

    std::string FeatureToString(const HdcFeatureSet& feature)
    {
        std::string result;
        for (unsigned long i = 0; i < feature.size(); i++) {
            result += feature[i];
            if (i == (feature.size() - 1)) {
                break;
            }
            result += ",";
        }
        return result;
    }

    void StringToFeatureSet(const std::string featureStr, HdcFeatureSet& features)
    {
        return SplitString(featureStr, ",", features);
    }

    bool IsSupportFeature(const HdcFeatureSet& features, std::string feature)
    {
        return std::find(std::begin(features), std::end(features), feature) != std::end(features);
    }

    void UpdateHeartbeatSwitchCache()
    {
        char *env = getenv(ENV_SERVER_HEARTBEAT.c_str());
        if (!env || strlen(env) > 1) {
            g_heartbeatSwitch = true;
            return;
        }
        g_heartbeatSwitch = strncmp(env, "1", 1);
    }

    bool GetheartbeatSwitch()
    {
        WRITE_LOG(LOG_WARN, "turn %s heartbeatSwitch", g_heartbeatSwitch ? "On" : "Off");
        return g_heartbeatSwitch;
    }

    void UpdateEncrpytTCPCache()
    {
        char *envValue = getenv(ENV_ENCRYPT_CHANNEL.c_str());
        if (!envValue || strlen(envValue) > 1) {
            g_encryptTCPSwitch = false;
            return;
        }
        g_encryptTCPSwitch = !strncmp(envValue, "1", 1);
    }

    bool GetEncrpytTCPSwitch()
    {
        WRITE_LOG(LOG_WARN, "turn %s encryptTCPSwitch", g_encryptTCPSwitch ? "On" : "Off");
        return g_encryptTCPSwitch;
    }

    bool WriteToFile(const std::string& fileName, const std::string &content, std::ios_base::openmode mode)
    {
        std::ofstream fileStream(fileName.c_str(), mode);
        if (!fileStream.is_open()) {
            if (GetCaller() == Caller::CLIENT) {
                WRITE_LOG(LOG_FATAL, "open %s error", fileName.c_str());
            } else {
                WRITE_LOG(LOG_FATAL, "open %s error", Hdc::MaskString(fileName).c_str());
            }
            return false;
        }
        bool ret = true;
        fileStream.write(content.data(), content.length());
        if (fileStream.fail()) {
            if (GetCaller() == Caller::CLIENT) {
                WRITE_LOG(LOG_FATAL, "write %s error", fileName.c_str());
            } else {
                WRITE_LOG(LOG_FATAL, "write %s error", Hdc::MaskString(fileName).c_str());
            }
            ret = false;
        }
        fileStream.flush();
        fileStream.close();
        return ret;
    }

    void TimeoutHandler(int /* signum */)
    {
        _exit(1);
    }

    void SetIsServerFlag(bool isServer)
    {
        g_isServer = isServer;
    }

    static uint32_t GetSubserverLogFileLimit()
    {
        const char* envKey = "OHOS_HDC_SUBSERVER_LOG_FILE";
        char* env = getenv(envKey);

        if (env == nullptr || strlen(env) == 0) {
            return 0;
        }

        char* endptr = nullptr;
        long value = strtol(env, &endptr, 10);
        if (*endptr != '\0' || value < 0) {
            return 0;
        }

        static constexpr uint32_t maxLimit = 20;
        if (value > maxLimit) {
            return maxLimit;
        }
        return static_cast<uint32_t>(value);
    }

    // (removed with the P1 dead-code round: GenerateSubserverLogFileName —
    // lite-added subserver-log helper with zero callers; the subserver is a
    // host-side feature. CleanupSubserverLogFiles/GetSubserverLogFileLimit are
    // kept (declared in base.h) for potential future use.)

    vector<string> ListDirectoryFiles(const string& dirPath)
    {
        vector<string> files;
        DIR* dir = opendir(dirPath.c_str());
        if (dir == nullptr) {
            return files;
        }
        struct dirent* entry;
        while ((entry = readdir(dir)) != nullptr) {
            string fileName = entry->d_name;
            if (fileName != "." && fileName != "..") {
                files.push_back(fileName);
            }
        }
        closedir(dir);
        return files;
    }

    void RemoveOldLogFiles(const string& dirPath, uint32_t limit)
    {
        while (g_subserverLogFileNames.size() > limit) {
            string oldestFile = g_subserverLogFileNames.front();
            g_subserverLogFileNames.erase(g_subserverLogFileNames.begin());
            string fullPath = dirPath + GetPathSep() + oldestFile;
            unlink(fullPath.c_str());
        }
    }

    void RemoveUnknownFiles(const string& dirPath, const vector<string>& files)
    {
        for (const string& file : files) {
            if (std::find(g_subserverLogFileNames.begin(), g_subserverLogFileNames.end(), file)
                == g_subserverLogFileNames.end()) {
                string fullPath = dirPath + GetPathSep() + file;
                unlink(fullPath.c_str());
            }
        }
    }

    void CleanupSubserverLogFiles()
    {
        string dirPath = GetTmpDir() + ".hdc_subserver";
        uint32_t limit = GetSubserverLogFileLimit();

        vector<string> files = ListDirectoryFiles(dirPath);
        RemoveOldLogFiles(dirPath, limit);
        RemoveUnknownFiles(dirPath, files);

        if (limit == 0) {
            HdcFsRequest req;
            HdcFsRmdir(nullptr, &req, dirPath.c_str(), nullptr);
            HdcFsReqCleanup(&req);
            g_subserverLogFileNames.clear();
        }
    }

    Caller GetCaller()
    {
        return Caller::DAEMON;
    }
    bool CheckPathTraversal(const std::string &path)
    {
        std::string normalizedPath = path;
        std::replace(normalizedPath.begin(), normalizedPath.end(), '/', GetPathSep());
        std::replace(normalizedPath.begin(), normalizedPath.end(), '\\', GetPathSep());
        std::istringstream iss(normalizedPath);
        std::string component;
        while (std::getline(iss, component, GetPathSep())) {
            if (component == "..") {
                WRITE_LOG(LOG_WARN, "path traversal detected: %s", Hdc::MaskString(path).c_str());
                return false;
            }
        }
        return true;
    }
} // namespace Base
} // namespace Hdc
