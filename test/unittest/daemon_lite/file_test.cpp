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

#include "file_ut.h"

using namespace testing::ext;
using namespace testing;

namespace Hdc {

class HdcFileTest : public Test {
public:
    static void SetUpTestCase(void);
    static void TearDownTestCase(void);
    void SetUp();
    void TearDown();

    class MockHdcFile : public HdcFile {
    public:
        explicit MockHdcFile(HTaskInfo hTaskInfo) : HdcFile(hTaskInfo) {}
    };

private:
    HTaskInfo BuildPTask()
    {
        HTaskInfo hTaskInfo = new(std::nothrow) TaskInformation();
        if (hTaskInfo == nullptr) {
            return nullptr;
        }
        // loop/status live in fixture members: they must not point at this function's stack
        // locals — those die once BuildPTask returns and runLoop/runLoopStatus dangle (same fix
        // as transfer_test)
        HdcLoopInit(&loopTask);
        loopStatus = new (std::nothrow) LoopStatus(&loopTask, "not support");
        if (loopStatus == nullptr) {
            delete hTaskInfo;
            return nullptr;
        }
        HdcSessionBase *unittest = new (std::nothrow) HdcSessionBase(false);
        if (unittest == nullptr) {
            delete loopStatus;
            loopStatus = nullptr;
            delete hTaskInfo;
            return nullptr;
        }
        hTaskInfo->ownerSessionClass = unittest;
        hTaskInfo->channelId = 0;
        hTaskInfo->sessionId = 0;
        hTaskInfo->runLoop = &loopTask;
        hTaskInfo->runLoopStatus = loopStatus;
        hTaskInfo->serverOrDaemon = false;
        hTaskInfo->masterSlave = false;
        hTaskInfo->closeRetryCount = 0;
        hTaskInfo->channelTask = false;
        hTaskInfo->isCleared = false;
        hTaskInfo->taskType = TASK_FILE;
        hTaskInfo->hasInitial = true;
        HdcFile *ptrTask = nullptr;
        ptrTask = new (std::nothrow) HdcFile(hTaskInfo);
        if (ptrTask == nullptr) {
            delete loopStatus;
            loopStatus = nullptr;
            delete hTaskInfo;
            delete unittest;
            return nullptr;
        }
        hTaskInfo->taskClass = ptrTask;
        return hTaskInfo;
    }

    HTaskInfo hTaskInfo;
    MockHdcFile *mockHdcdFile;
    HdcLoop loopTask{};
    LoopStatus *loopStatus = nullptr;
};

void HdcFileTest::SetUpTestCase()
{
#ifdef UT_DEBUG
    Hdc::Base::SetLogLevel(LOG_ALL);
#else
    Hdc::Base::SetLogLevel(LOG_OFF);
#endif
}
void HdcFileTest::TearDownTestCase() {}
void HdcFileTest::SetUp()
{
    hTaskInfo = BuildPTask();
    mockHdcdFile = new (std::nothrow) MockHdcFile(hTaskInfo);
}
void HdcFileTest::TearDown()
{
    delete mockHdcdFile;
    mockHdcdFile = nullptr;
    delete loopStatus;
    loopStatus = nullptr;
}

HWTEST_F(HdcFileTest, TestStopTask, TestSize.Level0)
{
    mockHdcdFile->StopTask();
    ASSERT_EQ(mockHdcdFile->singalStop, true);
}

HWTEST_F(HdcFileTest, TestBegintarnsfer, TestSize.Level0)
{
    HdcFile::CtxFile context;
    // case 1: argc < CMD_ARG1_COUNT
    std::string command = "-cwd";
    bool result = mockHdcdFile->BeginTransfer(&context, command);
    EXPECT_FALSE(result);
    // case 2: argv == nullptr
    command = "";
    result = mockHdcdFile->BeginTransfer(&context, command);
    EXPECT_FALSE(result);
}

HWTEST_F(HdcFileTest, TestCheckDenylistPath, TestSize.Level0)
{
    HdcFile::CtxFile context;
    // case 1: path not in denylist
    context.localPath = "/data/service/el1/public/validpath";
    ASSERT_EQ(mockHdcdFile->CheckDenylistPath(&context), true);

    // case 2: path in denylist
    context.localPath = "/data/service/el1/public/hdc";
    ASSERT_EQ(mockHdcdFile->CheckDenylistPath(&context), false);

    // case 3: path in denylist
    context.localPath = "/data/service/el1/public/../public/hdc";
    ASSERT_EQ(mockHdcdFile->CheckDenylistPath(&context), false);

    // case 4: path in denylist
    context.localPath = "/data/service/../service/el1/public/hdc";
    ASSERT_EQ(mockHdcdFile->CheckDenylistPath(&context), false);

    // case 5: path in denylist
    context.localPath = "/data/service/el1/public/../../../service/el1/public/hdc";
    ASSERT_EQ(mockHdcdFile->CheckDenylistPath(&context), false);
}

HWTEST_F(HdcFileTest, TestParseMasterParameters, TestSize.Level0)
{
    HdcFile::CtxFile context;
    int argc = 0, srcArgvIndex = 0;
    char arg0[] = "-b";
    char arg1[] = "-z";
    char arg2[] = "-sync";
    char arg3[] = "-a";
    char arg4[] = "-m";
    char *argBase[] = {arg0, arg1, arg2, arg3, arg4};
    char argFirst[] = "-cwd";
    char argRemotePath[] = "D:\\";
    char argBundleName[] = "com.example.myapplication";
    char argLocalPath[] = "data/local/tmp/test.txt";
    // case 1: -b Parameter ok
    argc = 5;
    char *argvB[] = {argFirst, argRemotePath, argBase[0], argBundleName, argLocalPath};
    bool result = mockHdcdFile->ParseMasterParameters(&context, argc, argvB, srcArgvIndex);
    EXPECT_TRUE(result);
    EXPECT_EQ(context.bundleName, "com.example.myapplication");
    EXPECT_EQ(srcArgvIndex, argc - 1);
    // case 2: -b MissingParameter
    argc = 4;
    srcArgvIndex = 0;
    char *argvBInvalid[] = {argFirst, argRemotePath, argBase[0], argLocalPath};
    result = mockHdcdFile->ParseMasterParameters(&context, argc, argvBInvalid, srcArgvIndex);
    EXPECT_FALSE(result);
    EXPECT_EQ(srcArgvIndex, argc);
    int i = 1;
    int numArgs = sizeof(argBase) / sizeof(argBase[0]);
    for (i = 1; i < numArgs; i++)
    {
        argc = 4;
        srcArgvIndex = 0;
        // case: argBase Parameter ok
        char *argv[] = {argFirst, argRemotePath, argBase[i], argLocalPath};
        result = mockHdcdFile->ParseMasterParameters(&context, argc, argv, srcArgvIndex);
        EXPECT_TRUE(result);
        EXPECT_EQ(srcArgvIndex, argc - 1);

        argc = 3;
        srcArgvIndex = 0;
        // case: argBase MissingParameter
        char *argvInvalid[] = {argFirst, argRemotePath, argBase[i]};
        result = mockHdcdFile->ParseMasterParameters(&context, argc, argvInvalid, srcArgvIndex);
        EXPECT_FALSE(result);
        EXPECT_EQ(srcArgvIndex, argc);
    }
}

HWTEST_F(HdcFileTest, TestCheckSandboxSubPath, TestSize.Level0)
{
    HdcFile::CtxFile context;
    // case 1: application path
    string resolvedPath;
    context.bundleName = "com.example.myapplication";
    context.inputLocalPath = "data/storage/el2/base/";
    ASSERT_EQ(mockHdcdFile->CheckSandboxSubPath(&context, resolvedPath), true);
    std::stringstream ss;
    ss << "/mnt/debug/100/debug_hap/com.example.myapplication/data/storage/el2/";
    ASSERT_EQ(resolvedPath, ss.str());
}

HWTEST_F(HdcFileTest, TestSetMasterParameters, TestSize.Level0)
{
    HdcFile::CtxFile context;
    char arg0[] = "-b";
    char arg1[] = "-z";
    char arg2[] = "-sync";
    char arg3[] = "-a";
    char arg4[] = "-m";
    char *argBase[] = {arg0, arg1, arg2, arg3, arg4};
    char argFirst[] = "-cwd";
    char argRemotePath[] = "D:\\";
    char argBundleName[] = "com.example.myapplication";
    char argLocalPath[] = "data/local/tmp/test.txt";
    char argInvalidBundlePath[] = "../../../../test.txt";
    std::filesystem::path testPath = "/mnt/debug/100/debug_hap/com.example.myapplication/data/local/tmp/";
    if (!std::filesystem::exists(testPath))
    {
        std::filesystem::create_directories(testPath);
    }
    ASSERT_TRUE(std::filesystem::exists(testPath));
    // case 1: -b Parameter ok
    int argc = 5;
    context.transferConfig.clientCwd = argRemotePath;
    char *argvB[] = {argFirst, argRemotePath, argBase[0], argBundleName, argLocalPath};
    std::stringstream ss;
    ss << "/mnt/debug/100/debug_hap/com.example.myapplication/data/local/tmp//test.txt";
    EXPECT_EQ(mockHdcdFile->SetMasterParameters(&context, argc, argvB), true);
    EXPECT_EQ(context.bundleName, "com.example.myapplication");
    EXPECT_EQ(context.localPath, ss.str());
    EXPECT_EQ(context.localName, "test.txt");
    // case 2: -b serverOrDaemon == true
    hTaskInfo->serverOrDaemon = true;
    EXPECT_EQ(mockHdcdFile->SetMasterParameters(&context, argc, argvB), false);
    // case 3: -b InvalidBundlePath
    hTaskInfo->serverOrDaemon = false;
    char *argvBInvalidBundlePath[] = {argFirst, argRemotePath, argBase[0], argBundleName, argInvalidBundlePath};
    EXPECT_EQ(mockHdcdFile->SetMasterParameters(&context, argc, argvBInvalidBundlePath), false);
    // case 4: -b MissingParameter
    argc = 4;
    char *argvBInvalid[] = {argFirst, argRemotePath, argBase[0], argLocalPath};
    EXPECT_EQ(mockHdcdFile->SetMasterParameters(&context, argc, argvBInvalid), false);
    context.bundleName = "";
    context.transferConfig.reserve1 = "";

    int i = 1;
    int numArgs = sizeof(argBase) / sizeof(argBase[0]);
    for (i = 1; i < numArgs; i++)
    {
        argc = 4;
        // case: argBase Parameter ok
        char *argv[] = {argFirst, argRemotePath, argBase[i], argLocalPath};
        EXPECT_EQ(mockHdcdFile->SetMasterParameters(&context, argc, argv), true);
        argc = 3;
        // case: argBase MissingParameter
        char *argvInvalid[] = {argFirst, argRemotePath, argBase[i]};
        EXPECT_EQ(mockHdcdFile->SetMasterParameters(&context, argc, argvInvalid), false);
    }
}

HWTEST_F(HdcFileTest, TestIsPathInsideSandbox, TestSize.Level0)
{
    {
        // case 1: inside the sandbox path
        const string path = "data/storage/el2/base/com.example.myapplication/data/file.txt";
        const string appDir = "data/storage/el2/base/com.example.myapplication";
        ASSERT_TRUE(mockHdcdFile->IsPathInsideSandbox(path, appDir));
    }

    {
        // case 2: outside the sandbox path
        const string path = "data/storage/el2/base/com.example.yourapplication/file.txt";
        const string appDir = "data/storage/el2/base/com.example.myapplication";
        ASSERT_FALSE(mockHdcdFile->IsPathInsideSandbox(path, appDir));
    }

    {
        // case 3: path shorter than the sandbox path
        const string path = "data/local/tmp/file.txt";
        const string appDir = "data/storage/el2/base/com.example.myapplication";
        ASSERT_FALSE(mockHdcdFile->IsPathInsideSandbox(path, appDir));
    }
}


HWTEST_F(HdcFileTest, TestSetMasterParametersOnDaemon, TestSize.Level0)
{
    HdcFile::CtxFile context;
    char arg0[] = "-b";
    char argFirst[] = "-cwd";
    char argRemotePath[] = "D:\\";
    char argBundleName[] = "com.example.myapplication";
    char argLocalPath[] = "data/local/tmp/test.txt";
    char argInvalidBundlePath[] = "../../../../test.txt";
    std::filesystem::path testPath = "/mnt/debug/100/debug_hap/com.example.myapplication/data/local/tmp/";
    if (!std::filesystem::exists(testPath))
    {
        std::filesystem::create_directories(testPath);
    }
    ASSERT_TRUE(std::filesystem::exists(testPath));

    {
        // case 1: normal
        int argc = 5;
        context.sandboxMode = true;
        context.transferConfig.reserve1 = "com.example.myapplication";
        char *argvB[] = {argFirst, argRemotePath, arg0, argBundleName, argLocalPath};
        EXPECT_EQ(mockHdcdFile->SetMasterParametersOnDaemon(&context, argc, argvB, argc), true);
    }

    {
        // case 1: Invalid bundle name
        int argc = 5;
        context.sandboxMode = true;
        context.transferConfig.reserve1 = "com.example.test";
        char *argvB[] = {argFirst, argRemotePath, arg0, argBundleName, argInvalidBundlePath};
        EXPECT_EQ(mockHdcdFile->SetMasterParametersOnDaemon(&context, argc, argvB, argc), false);
    }
}

HWTEST_F(HdcFileTest, TestParseAndValidateOptions, TestSize.Level0)
{
    HdcFile::CtxFile ctxNow;
    ctxNow.transferConfig.fileSize = 102400;
    ctxNow.transferConfig.path = "data/local/tmp/file.txt";
    ctxNow.transferConfig.reserve1 = "com.example.myapplication";

    // case 1: application path
    string s = SerialStruct::SerializeToString(ctxNow.transferConfig);
    bool result = mockHdcdFile->ParseAndValidateOptions(reinterpret_cast<uint8_t*>(s.data()), s.size());
    ASSERT_TRUE(result);
}

HWTEST_F(HdcFileTest, TestCheckBundleAndPath, TestSize.Level0)
{
    HdcFile::CtxFile ctxNow;
    hTaskInfo->serverOrDaemon = true;
    bool result = mockHdcdFile->CheckBundleAndPath();
    ASSERT_TRUE(result);
}

// CheckBundleAndPath: daemon mode (serverOrDaemon=false), must not crash
HWTEST_F(HdcFileTest, TestCheckBundleAndPath_DaemonMode, TestSize.Level0)
{
    HdcFile::CtxFile ctxNow;
    hTaskInfo->serverOrDaemon = false;
    EXPECT_NO_FATAL_FAILURE((void)mockHdcdFile->CheckBundleAndPath());
}

// CheckBundleAndPath: two consecutive calls must not crash (covers the re-entry branch)
HWTEST_F(HdcFileTest, TestCheckBundleAndPath_Twice, TestSize.Level0)
{
    hTaskInfo->serverOrDaemon = true;
    EXPECT_NO_FATAL_FAILURE((void)mockHdcdFile->CheckBundleAndPath());
    EXPECT_NO_FATAL_FAILURE((void)mockHdcdFile->CheckBundleAndPath());
}

// ====== Incremental UT cases (2026) ======

// BeginTransfer: argc < CMD_ARG1_COUNT -> false
HWTEST_F(HdcFileTest, BeginTransfer_TooFewArgs, TestSize.Level0)
{
    HdcFile::CtxFile context;
    EXPECT_FALSE(mockHdcdFile->BeginTransfer(&context, "single"));
}

// BeginTransfer: unknown option -> SetMasterParameters fails -> false
HWTEST_F(HdcFileTest, BeginTransfer_UnknownOption, TestSize.Level0)
{
    HdcFile::CtxFile context;
    EXPECT_FALSE(mockHdcdFile->BeginTransfer(&context, "-x local remote"));
}

// BeginTransfer: denylisted path -> false
HWTEST_F(HdcFileTest, BeginTransfer_DenylistPath, TestSize.Level0)
{
    HdcFile::CtxFile context;
    EXPECT_FALSE(mockHdcdFile->BeginTransfer(&context, "/data/service/el1/public/hdc test.txt"));
}

// CheckDenylistPath: the second denylist entry
HWTEST_F(HdcFileTest, CheckDenylistPath_SecondDenylist, TestSize.Level0)
{
    HdcFile::CtxFile context;
    context.localPath = "/data/service/el2/public/hdc_service";
    ASSERT_FALSE(mockHdcdFile->CheckDenylistPath(&context));
}

// CheckDenylistPath: empty path -> true
HWTEST_F(HdcFileTest, CheckDenylistPath_EmptyPath, TestSize.Level0)
{
    HdcFile::CtxFile context;
    context.localPath = "";
    ASSERT_TRUE(mockHdcdFile->CheckDenylistPath(&context));
}

// CheckDenylistPath: legitimate long path -> true
HWTEST_F(HdcFileTest, CheckDenylistPath_ValidLongPath, TestSize.Level0)
{
    HdcFile::CtxFile context;
    context.localPath = "/data/local/tmp/sub/dir/file.txt";
    ASSERT_TRUE(mockHdcdFile->CheckDenylistPath(&context));
}

// containsDenylistedSubstring: hit
HWTEST_F(HdcFileTest, ContainsDenylistedSubstring_Match, TestSize.Level0)
{
    std::unordered_set<std::string> denylist = {"/bad/path"};
    EXPECT_TRUE(mockHdcdFile->containsDenylistedSubstring("/bad/path/file", denylist));
}

// containsDenylistedSubstring: miss
HWTEST_F(HdcFileTest, ContainsDenylistedSubstring_NoMatch, TestSize.Level0)
{
    std::unordered_set<std::string> denylist = {"/bad/path"};
    EXPECT_FALSE(mockHdcdFile->containsDenylistedSubstring("/good/path/file", denylist));
}

// ParseMasterParameters: -z compression option
HWTEST_F(HdcFileTest, ParseMasterParameters_ZipOption, TestSize.Level0)
{
    HdcFile::CtxFile context;
    char argFirst[] = "-cwd";
    char argRemote[] = "D:\\";
    char argZip[] = "-z";
    char argLocal[] = "data/local/tmp/test.txt";
    char *argv[] = {argFirst, argRemote, argZip, argLocal};
    int srcArgvIndex = 0;
    EXPECT_TRUE(mockHdcdFile->ParseMasterParameters(&context, 4, argv, srcArgvIndex));
    EXPECT_EQ(context.transferConfig.compressType, HdcFile::COMPRESS_LZ4);
}

// ParseMasterParameters: -sync option
HWTEST_F(HdcFileTest, ParseMasterParameters_SyncOption, TestSize.Level0)
{
    HdcFile::CtxFile context;
    char argFirst[] = "-cwd";
    char argRemote[] = "D:\\";
    char argSync[] = "-sync";
    char argLocal[] = "data/local/tmp/test.txt";
    char *argv[] = {argFirst, argRemote, argSync, argLocal};
    int srcArgvIndex = 0;
    EXPECT_TRUE(mockHdcdFile->ParseMasterParameters(&context, 4, argv, srcArgvIndex));
    EXPECT_TRUE(context.transferConfig.updateIfNew);
}

// ParseMasterParameters: -m mode-sync option
HWTEST_F(HdcFileTest, ParseMasterParameters_ModeSyncOption, TestSize.Level0)
{
    HdcFile::CtxFile context;
    char argFirst[] = "-cwd";
    char argRemote[] = "D:\\";
    char argM[] = "-m";
    char argLocal[] = "data/local/tmp/test.txt";
    char *argv[] = {argFirst, argRemote, argM, argLocal};
    int srcArgvIndex = 0;
    EXPECT_TRUE(mockHdcdFile->ParseMasterParameters(&context, 4, argv, srcArgvIndex));
    EXPECT_TRUE(context.fileModeSync);
}

// ParseMasterParameters: -a timestamp option
HWTEST_F(HdcFileTest, ParseMasterParameters_TstmpOption, TestSize.Level0)
{
    HdcFile::CtxFile context;
    char argFirst[] = "-cwd";
    char argRemote[] = "D:\\";
    char argA[] = "-a";
    char argLocal[] = "data/local/tmp/test.txt";
    char *argv[] = {argFirst, argRemote, argA, argLocal};
    int srcArgvIndex = 0;
    EXPECT_TRUE(mockHdcdFile->ParseMasterParameters(&context, 4, argv, srcArgvIndex));
    EXPECT_TRUE(context.transferConfig.holdTimestamp);
}

// ParseMasterParameters: remote argument
HWTEST_F(HdcFileTest, ParseMasterParameters_RemoteParameter, TestSize.Level0)
{
    HdcFile::CtxFile context;
    char argRemote[] = "remote";
    char argPath1[] = "data/local/tmp/test.txt";
    char argPath2[] = "/data/test";
    char *argv[] = {argRemote, argPath1, argPath2};
    int srcArgvIndex = 0;
    EXPECT_TRUE(mockHdcdFile->ParseMasterParameters(&context, 3, argv, srcArgvIndex));
    EXPECT_EQ(srcArgvIndex, 1);
}

// ParseMasterParameters: unknown option -> false
HWTEST_F(HdcFileTest, ParseMasterParameters_UnknownOption, TestSize.Level0)
{
    HdcFile::CtxFile context;
    char argUnknown[] = "-x";
    char argPath1[] = "local";
    char argPath2[] = "remote";
    char *argv[] = {argUnknown, argPath1, argPath2};
    int srcArgvIndex = 0;
    EXPECT_FALSE(mockHdcdFile->ParseMasterParameters(&context, 3, argv, srcArgvIndex));
}

// ParseMasterParameters: argc == srcArgvIndex -> no path -> false
HWTEST_F(HdcFileTest, ParseMasterParameters_NoLocalRemote, TestSize.Level0)
{
    HdcFile::CtxFile context;
    char argZip[] = "-z";
    char *argv[] = {argZip};
    int srcArgvIndex = 0;
    EXPECT_FALSE(mockHdcdFile->ParseMasterParameters(&context, 1, argv, srcArgvIndex));
}

// SetMasterParameters: server mode without remote -> false
HWTEST_F(HdcFileTest, SetMasterParameters_ServerNoRemote, TestSize.Level0)
{
    HdcFile::CtxFile context;
    hTaskInfo->serverOrDaemon = true;
    char argZip[] = "-z";
    char argLocal[] = "data/local/tmp/test.txt";
    char *argv[] = {argZip, argLocal};
    EXPECT_FALSE(mockHdcdFile->SetMasterParameters(&context, 2, argv));
}

// IsPathInsideSandbox: path.size() == appDir.size()
HWTEST_F(HdcFileTest, IsPathInsideSandbox_EqualLength, TestSize.Level0)
{
    const string path = "/mnt/debug/100/debug_hap/com.example.app";
    const string appDir = "/mnt/debug/100/debug_hap/com.example.app";
    EXPECT_TRUE(mockHdcdFile->IsPathInsideSandbox(path, appDir));
}

// IsPathInsideSandbox: two empty strings
HWTEST_F(HdcFileTest, IsPathInsideSandbox_EmptyStrings, TestSize.Level0)
{
    EXPECT_TRUE(mockHdcdFile->IsPathInsideSandbox("", ""));
}

// PathSimplify: normal path
HWTEST_F(HdcFileTest, PathSimplify_NormalPath, TestSize.Level0)
{
    EXPECT_EQ(mockHdcdFile->PathSimplify("/a/b/c"), "/a/b/c");
}

// PathSimplify: ../ traversal
HWTEST_F(HdcFileTest, PathSimplify_DotDotTraversal, TestSize.Level0)
{
    EXPECT_EQ(mockHdcdFile->PathSimplify("/a/b/../c"), "/a/c");
}

// PathSimplify: empty path -> "/"
HWTEST_F(HdcFileTest, PathSimplify_EmptyPath, TestSize.Level0)
{
    EXPECT_EQ(mockHdcdFile->PathSimplify(""), "/");
}

// PathSimplify: . segments are dropped
HWTEST_F(HdcFileTest, PathSimplify_DotPath, TestSize.Level0)
{
    EXPECT_EQ(mockHdcdFile->PathSimplify("/a/./b"), "/a/b");
}

// PathSimplify: consecutive ../ going out of bounds must not crash
HWTEST_F(HdcFileTest, PathSimplify_ExcessiveDotDot, TestSize.Level0)
{
    EXPECT_EQ(mockHdcdFile->PathSimplify("/a/../../../b"), "/b");
}

// CheckSandboxSubPath: path traversal -> false
HWTEST_F(HdcFileTest, CheckSandboxSubPath_TraversalFail, TestSize.Level0)
{
    HdcFile::CtxFile context;
    context.bundleName = "com.example.test";
    context.inputLocalPath = "../../etc/passwd";
    string resolvedPath;
    EXPECT_FALSE(mockHdcdFile->CheckSandboxSubPath(&context, resolvedPath));
}

// ValidateAndSetPaths: non-sandbox mode works normally
HWTEST_F(HdcFileTest, ValidateAndSetPaths_NoSandbox, TestSize.Level0)
{
    HdcFile::CtxFile context;
    char argLocal[] = "data/local/tmp/test.txt";
    char argRemote[] = "/data/test";
    char *argv[] = {argLocal, argRemote};
    int srcArgvIndex = 0;
    EXPECT_TRUE(mockHdcdFile->ValidateAndSetPaths(&context, 2, argv, srcArgvIndex));
    EXPECT_EQ(context.localPath, "data/local/tmp/test.txt");
    EXPECT_EQ(context.remotePath, "/data/test");
}

// ValidateAndSetPaths: argc == srcArgvIndex -> false
HWTEST_F(HdcFileTest, ValidateAndSetPaths_NoPaths, TestSize.Level0)
{
    HdcFile::CtxFile context;
    char argZip[] = "-z";
    char *argv[] = {argZip};
    int srcArgvIndex = 1;
    EXPECT_FALSE(mockHdcdFile->ValidateAndSetPaths(&context, 1, argv, srcArgvIndex));
}

// CheckBundleAndPath: invalid bundle in daemon mode -> false
HWTEST_F(HdcFileTest, CheckBundleAndPath_DaemonInvalidBundle, TestSize.Level0)
{
    hTaskInfo->serverOrDaemon = false;
    mockHdcdFile->ctxNow.bundleName = "xx";
    EXPECT_FALSE(mockHdcdFile->CheckBundleAndPath());
}

// CheckBundleAndPath: empty bundle in daemon mode -> true
HWTEST_F(HdcFileTest, CheckBundleAndPath_DaemonEmptyBundle, TestSize.Level0)
{
    hTaskInfo->serverOrDaemon = false;
    mockHdcdFile->ctxNow.bundleName = "";
    EXPECT_TRUE(mockHdcdFile->CheckBundleAndPath());
}

// CheckBundleAndPath: server mode -> true
HWTEST_F(HdcFileTest, CheckBundleAndPath_ServerMode, TestSize.Level0)
{
    hTaskInfo->serverOrDaemon = true;
    mockHdcdFile->ctxNow.bundleName = "com.example.test";
    EXPECT_TRUE(mockHdcdFile->CheckBundleAndPath());
}

// CommandDispatch: unknown command -> default -> true
HWTEST_F(HdcFileTest, CommandDispatch_UnknownCommand, TestSize.Level0)
{
    uint8_t payload = 0;
    EXPECT_TRUE(mockHdcdFile->CommandDispatch(static_cast<uint16_t>(99999), &payload, 1));
}

// CommandDispatch: short CMD_FILE_INIT command -> false
HWTEST_F(HdcFileTest, CommandDispatch_FileInitShort, TestSize.Level0)
{
    uint8_t payload[] = "x";
    EXPECT_FALSE(mockHdcdFile->CommandDispatch(CMD_FILE_INIT, payload, 1));
}

// StopTask: verifies singalStop gets set
HWTEST_F(HdcFileTest, StopTask_SetsSignalStop, TestSize.Level0)
{
    mockHdcdFile->singalStop = false;
    mockHdcdFile->StopTask();
    EXPECT_TRUE(mockHdcdFile->singalStop);
}

// SetMasterParametersOnDaemon: non-sandbox + single path (srcArgvIndex+1==argc branch,
// localPath takes argv[srcArgvIndex])
HWTEST_F(HdcFileTest, SetMasterParametersOnDaemon_NonSandboxSinglePath, TestSize.Level0)
{
    HdcFile::CtxFile context;
    context.sandboxMode = false;
    char argLocal[] = "data/local/tmp/test.txt";
    char argRemote[] = "/remote";
    char *argv[] = {argLocal, argRemote};
    EXPECT_TRUE(mockHdcdFile->SetMasterParametersOnDaemon(&context, 2, argv, 1));
    EXPECT_EQ(context.localPath, "/remote");
}

// SetMasterParametersOnDaemon: invalid bundle in sandbox mode -> false
HWTEST_F(HdcFileTest, SetMasterParametersOnDaemon_SandboxInvalidBundle, TestSize.Level0)
{
    HdcFile::CtxFile context;
    context.sandboxMode = true;
    context.transferConfig.reserve1 = "invalid_bundle";
    char argLocal[] = "data/local/tmp/test.txt";
    char argRemote[] = "/remote";
    char *argv[] = {argLocal, argRemote};
    EXPECT_FALSE(mockHdcdFile->SetMasterParametersOnDaemon(&context, 2, argv, 0));
}

}