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
#include "daemon.h"
#include "connect_validation.h"
#include "crypt_params_key.h"  // CRYPT_PARAM_RSA_MD_ID/MGF1_ID/SALTLEN for the PSS ctrl below
#ifndef TEST_HASH
#include "hdc_hash_gen_lite.h"
#endif
#include "serial_struct.h"
#include <fstream>
#include <unistd.h>
#include <sys/wait.h>

namespace {
static const std::vector<std::string> multiBytes = {
    "\xC2\x85",
    "\xE2\x80\xA8",
    "\xE2\x80\xA9"
};

std::string SanitizeHostname(const std::string& hostname)
{
    std::string result;
    const size_t len = hostname.length();
    result.reserve(len);
    for (size_t i = 0; i < len;) {
        bool isReplaced = false;
        for (const auto& seq : multiBytes) {
            if (i + seq.length() <= len && hostname.compare(i, seq.length(), seq) == 0) {
                result += ' ';
                i += seq.length();
                isReplaced = true;
                break;
            }
        }
        if (isReplaced) {
            continue;
        }
        unsigned char currentByte = static_cast<unsigned char>(hostname[i]);
        if (currentByte <= 0x1F || currentByte == 0x7F) {
            result += ' ';
        } else {
            result += hostname[i];
        }
        i++;
    }

    constexpr size_t maxHostnameLength = 95;
    if (result.length() > maxHostnameLength) {
        constexpr size_t ellipsisLength = 3;
        constexpr uint8_t continuationMask = 0xC0;
        constexpr uint8_t continuationByte = 0x80;
        size_t cutLen = maxHostnameLength - ellipsisLength;
        while (cutLen > 0 && (static_cast<unsigned char>(result[cutLen]) & continuationMask) == continuationByte) {
            --cutLen;
        }
        result = result.substr(0, cutLen) + "...";
    }
    return result;
}

// G.CNS.02: key/pubkey material is masked with only its first half before it
// goes into a log line; the divisor is named instead of a bare /2.
constexpr size_t MASK_KEY_HALF_DIV = 2;

}

namespace Hdc {
#ifdef USE_CONFIG_UV_THREADS
HdcDaemon::HdcDaemon(bool serverOrDaemonIn, size_t uvThreadSize)
    : HdcSessionBase(serverOrDaemonIn, uvThreadSize)
#else
HdcDaemon::HdcDaemon(bool serverOrDaemonIn)
    : HdcSessionBase(serverOrDaemonIn, -1)
#endif
{
    clsTCPServ = nullptr;
    clsUSBServ = nullptr;
#ifdef HDC_SUPPORT_UART
    clsUARTServ = nullptr;
#endif
    authEnable = false;
}

HdcDaemon::~HdcDaemon()
{
    WRITE_LOG(LOG_DEBUG, "~HdcDaemon");
}

void HdcDaemon::ClearInstanceResource()
{
    TryStopInstance();
    Base::TryCloseLoop(&loopMain, "HdcDaemon::~HdcDaemon");
#ifdef HDC_SUPPORT_TCP
    if (clsTCPServ) {
        delete (HdcDaemonTCP *)clsTCPServ;
        clsTCPServ = nullptr;
    }
#endif
    if (clsUSBServ) {
        Adapter::UsbServDestroy(clsUSBServ);
        clsUSBServ = nullptr;
    }
#ifdef HDC_SUPPORT_UART
    if (clsUARTServ) {
        Adapter::UartServDestroy(clsUARTServ);
        clsUARTServ = nullptr;
    }
#endif
    WRITE_LOG(LOG_DEBUG, "~HdcDaemon finish");
}

void HdcDaemon::TryStopInstance()
{
    ClearSessions();
#ifdef HDC_SUPPORT_TCP
    if (clsTCPServ) {
        WRITE_LOG(LOG_DEBUG, "Stop TCP");
        ((HdcDaemonTCP *)clsTCPServ)->Stop();
    }
#endif
    if (clsUSBServ) {
        WRITE_LOG(LOG_DEBUG, "Stop USB");
        Adapter::UsbServStop(clsUSBServ);
    }
#ifdef HDC_SUPPORT_UART
    if (clsUARTServ) {
        WRITE_LOG(LOG_DEBUG, "Stop UART");
        Adapter::UartServStop(clsUARTServ);
    }
#endif
    // workaround temply remove MainLoop instance clear
    ReMainLoopForInstanceClear();
    WRITE_LOG(LOG_DEBUG, "Stop loopmain");
}

bool HdcDaemon::GetAuthByPassValue()
{
    int connectValidationStatus = HdcValidation::GetConnectValidationParam();
    if ((connectValidationStatus == VALIDATION_HDC_DAEMON
        || connectValidationStatus == VALIDATION_HDC_HOST_AND_DAEMON)) {
        WRITE_LOG(LOG_INFO, "If the connection verification function is enabled on the device side, "
            "authentication is required.");
        return true;
    }

    // enable security
    string secure;
#ifdef CONFIG_HDC_OSPM_AUTH_DISABLE
    WRITE_LOG(LOG_INFO, "Get param secure failed caused by hdc ospm auth disable");
    return false;
#endif
    if (!Adapter::PropertyGet("const.hdc.secure", secure)) {
        WRITE_LOG(LOG_INFO, "Get param secure failed");
        return true;
    }
    if (Base::Trim(secure) != "1") {
        WRITE_LOG(LOG_INFO, "Authentication is not required in root mode");
        return false;
    }

    string oemmode;
    if (!Adapter::PropertyGet("const.boot.oemmode", oemmode)) {
        WRITE_LOG(LOG_INFO, "Get param oemmode failed");
        return true;
    }
    if (Base::Trim(oemmode) != "rd") {
        WRITE_LOG(LOG_INFO, "The device is locked, Authentication is required");
        return true;
    }

    string authbypass;
    if (!Adapter::PropertyGet("persist.hdc.auth_bypass", authbypass)) {
        WRITE_LOG(LOG_INFO, "Get param auth_bypass failed");
        return true;
    }
    if (Base::Trim(authbypass) == "1") {
        WRITE_LOG(LOG_INFO, "Auth bypass, allow access");
        return false;
    }

    return true;
}

#ifdef HDC_SUPPORT_UART
void HdcDaemon::InitMod([[maybe_unused]] bool bEnableTCP, bool bEnableUSB, [[maybe_unused]] bool bEnableUART)
#else
void HdcDaemon::InitMod([[maybe_unused]] bool bEnableTCP, bool bEnableUSB)
#endif
{
    WRITE_LOG(LOG_DEBUG, "HdcDaemon InitMod");
#ifdef HDC_SUPPORT_UART
    WRITE_LOG(LOG_DEBUG, "bEnableTCP:%d,bEnableUSB:%d", bEnableTCP, bEnableUSB);
#endif
#ifdef HDC_SUPPORT_TCP
    if (bEnableTCP) {
        // tcp
        clsTCPServ = new(std::nothrow) HdcDaemonTCP(false, this);
        if (clsTCPServ == nullptr) {
            WRITE_LOG(LOG_FATAL, "InitMod new clsTCPServ failed");
            return;
        }
        ((HdcDaemonTCP *)clsTCPServ)->Initial();
    }
#endif
    if (bEnableUSB) {
        // usb (adapter-created transport, see adapter/include/hdc_usb.h)
        clsUSBServ = Adapter::UsbServCreate(this);
        if (clsUSBServ == nullptr) {
            WRITE_LOG(LOG_FATAL, "InitMod new clsUSBServ failed");
            return;
        }
        Adapter::UsbServInitial(clsUSBServ);
    }
#ifdef HDC_SUPPORT_UART
    WRITE_LOG(LOG_DEBUG, "bEnableUART:%d", bEnableUART);
    if (bEnableUART) {
        // UART (adapter-created transport, see adapter/include/hdc_uart.h)
        clsUARTServ = Adapter::UartServCreate(this);
        if (clsUARTServ == nullptr) {
            WRITE_LOG(LOG_FATAL, "InitMod new clsUARTServ failed");
            return;
        }
        Adapter::UartServInitial(clsUARTServ);
    }
#endif
    authEnable = GetAuthByPassValue();
}

// clang-format off
bool HdcDaemon::RedirectToTask(HTaskInfo hTaskInfo, HSession /* hSession */, const uint32_t /* channelId */,
                               const uint16_t command, uint8_t *payload, const int payloadSize)
{
    StartTraceScope("HdcDaemon::RedirectToTask");
    bool ret = true;
    hTaskInfo->ownerSessionClass = this;
    switch (command) {
        case CMD_UNITY_EXECUTE:
        case CMD_UNITY_REMOUNT:
        case CMD_UNITY_REBOOT:
        case CMD_UNITY_RUNMODE:
        case CMD_UNITY_ROOTRUN:
        case CMD_UNITY_BUGREPORT_INIT:
        case CMD_UNITY_EXECUTE_EX:
            ret = TaskCommandDispatch<HdcDaemonUnity>(hTaskInfo, TYPE_UNITY, command, payload, payloadSize);
            break;
        case CMD_SHELL_INIT:
        case CMD_SHELL_DATA:
            ret = TaskCommandDispatch<HdcShell>(hTaskInfo, TYPE_SHELL, command, payload, payloadSize);
            break;
        case CMD_FILE_CHECK:
        case CMD_FILE_DATA:
        case CMD_FILE_FINISH:
        case CMD_FILE_INIT:
        case CMD_FILE_BEGIN:
        case CMD_FILE_MODE:
        case CMD_DIR_MODE:
            ret = TaskCommandDispatch<HdcFile>(hTaskInfo, TASK_FILE, command, payload, payloadSize);
            break;
        // One-way function, so fewer options
        case CMD_APP_CHECK:
        case CMD_APP_DATA:
        case CMD_APP_UNINSTALL:
            ret = TaskCommandDispatch<HdcDaemonApp>(hTaskInfo, TASK_APP, command, payload, payloadSize);
            break;
        default:
        // ignore unknown command
            break;
    }
    return ret;
}
// clang-format on

bool HdcDaemon::ShowPermitDialog()
{
    pid_t pid;
    int fds[2];
    if (pipe(fds) != 0) {
        WRITE_LOG(LOG_FATAL, "pipe failed %s", strerror(errno));
        return false;
    }

    if ((pid = fork()) == -1) {
        WRITE_LOG(LOG_FATAL, "fork failed %s", strerror(errno));
        close(fds[0]);  // pipe was already created: leaking 2 fds per failed
        close(fds[1]);  // spawn exhausted the fd table on EAGAIN-prone boards
        return false;
    }
    if (pid == 0) {
        Base::DeInitProcess();
        // close the child read channel
        close(fds[0]);
        // redirect the child write channel
        dup2(fds[1], STDOUT_FILENO);
        dup2(fds[1], STDERR_FILENO);

        setsid();
        setpgid(pid, pid);

        int ret = execl("/system/bin/hdcd_user_permit", "hdcd_user_permit", NULL);
        if (ret < 0) {
            // if execl failed need return false
            WRITE_LOG(LOG_FATAL, "start user_permit failed %d: %s", ret, strerror(errno));
            _exit(0);
        }
    } else {
            Base::CloseFd(fds[1]);
            waitpid(pid, nullptr, 0);
            char buf[1024] = { 0 };
            int nbytes = read(fds[0], buf, sizeof(buf) - 1);
            WRITE_LOG(LOG_FATAL, "user_permit put %d bytes: %s", nbytes, buf);
            close(fds[0]);
    }

    return true;
}

UserPermit HdcDaemon::PostUIConfirm(string hostname, string pubkey)
{
    // clear result first
    if (!Adapter::PropertySet("persist.hdc.daemon.auth_result", "auth_result_none")) {
        WRITE_LOG(LOG_FATAL, "debug auth result failed, so refuse this connect");
        return REFUSE;
    }
    hostname = SanitizeHostname(hostname);
    // then write para for setting
    if (!Adapter::PropertySet("persist.hdc.client.hostname", hostname.c_str())) {
        WRITE_LOG(LOG_FATAL, "set param(%s) failed", Hdc::MaskString(hostname).c_str());
        return REFUSE;
    }

    uint8_t sha256Result[SHA256_DIGEST_LENGTH] = { 0 };
    uint32_t sha256Len = sizeof(sha256Result);
    if (CRYPT_EAL_Md(CRYPT_MD_SHA256, reinterpret_cast<const uint8_t *>(pubkey.c_str()), pubkey.length(),
        sha256Result, &sha256Len) != 0) {
        WRITE_LOG(LOG_FATAL, "sha256 pubkey failed");
        return REFUSE;
    }

    string hex = Base::Convert2HexStr(sha256Result, SHA256_DIGEST_LENGTH);
    if (!Adapter::PropertySet("persist.hdc.client.pubkey_sha256", hex.c_str())) {
        WRITE_LOG(LOG_DEBUG, "Failed to set pubkey prop.");
        return REFUSE;
    }

    if (!ShowPermitDialog()) {
        WRITE_LOG(LOG_FATAL, "show dialog failed, so refuse this connect.");
        return REFUSE;
    }

    string authResult;
    if (!Adapter::PropertyGet("persist.hdc.daemon.auth_result", authResult)) {
        WRITE_LOG(LOG_FATAL, "user refuse [%s] this developer [%s]",
            authResult.c_str(), Hdc::MaskString(hostname).c_str());
        return REFUSE;
    }
    WRITE_LOG(LOG_FATAL, "user permit_result [%s] for this developer [%s]",
        authResult.c_str(), Hdc::MaskString(hostname).c_str());
    string prifix = "auth_result:";
    string result = authResult.substr(prifix.length());
    if (result == "1") {
        return ALLOWONCE;
    }
    if (result == "2") {
        return ALLOWFORVER;
    }
    return REFUSE;
}

bool HdcDaemon::GetHostPubkeyInfo(const string& buf, string& hostname, string& pubkey)
{
    // "\f" asicc is 0x0C
    char separator = '\x0C';

    size_t tmp = buf.find(separator);
    if (tmp == string::npos) {
        WRITE_LOG(LOG_FATAL, "get hostname or pubkey failed");
        return false;
    }
    hostname = buf.substr(0, tmp);
    pubkey = buf.substr(tmp + 1);
    WRITE_LOG(LOG_INFO, "hostname is [%s], pubkey is [%s]", Hdc::MaskString(hostname).c_str(),
        Hdc::MaskString(pubkey.substr(0, pubkey.size() / MASK_KEY_HALF_DIV)).c_str());

    return (!hostname.empty() && !pubkey.empty());
}

void HdcDaemon::ClearKnownHosts()
{
    char const *keyfile = "/data/service/el1/public/hdc/hdc_keys";

    if (!authEnable || HandDaemonAuthBypass()) {
        WRITE_LOG(LOG_INFO, "not enable secure, noneed clear keyfile");
        return;
    }

    string authcancel;
    if (!Adapter::PropertyGet("persist.hdc.daemon.auth_cancel", authcancel)) {
        WRITE_LOG(LOG_FATAL, "get param auth_cancel failed");
        return;
    }
    if (authcancel != "true") {
        WRITE_LOG(LOG_FATAL, "param auth_cancel is not true: %s", authcancel.c_str());
        return;
    }
    if (!Adapter::PropertySet("persist.hdc.daemon.auth_cancel", "false")) {
        WRITE_LOG(LOG_FATAL, "set param auth_cancel failed");
    }

    std::ofstream keyofs(keyfile, std::ios::out | std::ios::trunc);
    if (!keyofs.is_open()) {
        WRITE_LOG(LOG_FATAL, "open keyfile %s error", keyfile);
        return;
    }

    keyofs.flush();
    keyofs.close();

    WRITE_LOG(LOG_FATAL, "clear keyfile %s over", keyfile);

    return;
}

void HdcDaemon::UpdateKnownHosts(const string& key)
{
    char const *keyfile = "/data/service/el1/public/hdc/hdc_keys";

    std::ofstream keyofs(keyfile, std::ios::app);
    if (!keyofs.is_open()) {
        WRITE_LOG(LOG_FATAL, "open keyfile %s error", keyfile);
        return;
    }

    string keytmp = key + "\n";
    keyofs.write(keytmp.c_str(), keytmp.length());
    keyofs.flush();
    keyofs.close();

    WRITE_LOG(LOG_FATAL, "save new key [%s] into keyfile %s over",
              Hdc::MaskString(key.substr(0, key.size() / MASK_KEY_HALF_DIV)).c_str(), keyfile);

    return;
}

bool HdcDaemon::AlreadyInKnownHosts(const string& key)
{
    char const *keyfile = "/data/service/el1/public/hdc/hdc_keys";

    std::ifstream keyifs(keyfile);
    if (!keyifs.is_open()) {
        WRITE_LOG(LOG_FATAL, "open keyfile %s error", keyfile);
        return false;
    }

    std::string keys((std::istreambuf_iterator<char>(keyifs)), std::istreambuf_iterator<char>());
    // the length of pubkey is 625
    const int keyLength = 625;
    if (key.size() == keyLength && keys.find(key) != string::npos) {
        keyifs.close();
        return true;
    }

    WRITE_LOG(LOG_FATAL, "key [%s] not in keyfile %s",
              Hdc::MaskString(key.substr(0, key.size() / MASK_KEY_HALF_DIV)).c_str(), keyfile);

    keyifs.close();
    return false;
}

bool HdcDaemon::HandDaemonAuthInit(HSession hSession, const uint32_t channelId, SessionHandShake &handshake)
{
    hSession->tokenRSA = Base::GetSecureRandomString(SHA1_DIGEST_LENGTH);
    handshake.authType = AUTH_PUBLICKEY;
    /*
     * If we know client support RSA_3072_SHA512 in AUTH_NONE phase
     * Then told client that the server also support RSA_3072_SHA512 auth
     * Notice, before here is "handshake.buf = hSession->tokenRSA", but the server not use it
    */
    if (hSession->verifyType == AuthVerifyType::RSA_3072_SHA512) {
        handshake.buf.clear();
        Base::TlvAppend(handshake.buf, TAG_AUTH_TYPE, std::to_string(AuthVerifyType::RSA_3072_SHA512));
        WRITE_LOG(LOG_INFO, "client support RSA_3072_SHA512 auth for %s session",
            Hdc::MaskSessionIdToString(hSession->sessionId).c_str());
#ifdef HDC_SUPPORT_ENCRYPT_TCP
        if (hSession->connType == CONN_TCP && hSession->supportEncrypt) {
            Base::TlvAppend(handshake.buf, TAG_ENCRYPT_TCP, "1");
            WRITE_LOG(LOG_INFO, "notify host encrypt-tcp negotiated for %s session",
                Hdc::MaskSessionIdToString(hSession->sessionId).c_str());
        }
#endif
    }
    string bufString = SerialStruct::SerializeToString(handshake);
    Send(hSession->sessionId, channelId, CMD_KERNEL_HANDSHAKE,
        reinterpret_cast<uint8_t *>(const_cast<char *>(bufString.c_str())),
        bufString.size());

    InitSessionAuthInfo(hSession->sessionId, hSession->tokenRSA);
    return true;
}

bool HdcDaemon::HandConnectValidationPubkey(HSession hSession, const uint32_t channelId, SessionHandShake &handshake)
{
    string hostname;
    string pubkey;
    // parse recv pubkey
    if (!GetHostPubkeyInfo(handshake.buf, hostname, pubkey)) {
        WRITE_LOG(LOG_FATAL, "get pubkey failed for %u", hSession->sessionId);
        return false;
    }

    if (HdcValidation::CheckAuthPubKeyIsValid(pubkey)) {
        SendAuthMsg(handshake, channelId, hSession, pubkey);
    } else {
        string notifymsg = "[E000010]:Auth failed, cannt login the device.";
        WRITE_LOG(LOG_FATAL, "%s", notifymsg.c_str());
        HandleAuthFailed(handshake, channelId, hSession, notifymsg);
        LogMsg(hSession->sessionId, channelId, MSG_INFO, "Please remove public key and private key, then try again");
        return false;
    }
    return true;
}

bool HdcDaemon::HandDaemonAuthPubkey(HSession hSession, const uint32_t channelId, SessionHandShake &handshake)
{
    int connectValidationStatus = HdcValidation::GetConnectValidationParam();
    if (connectValidationStatus == VALIDATION_HDC_DAEMON
        || connectValidationStatus == VALIDATION_HDC_HOST_AND_DAEMON) {
        return HandConnectValidationPubkey(hSession, channelId, handshake);
    }
    bool ret = false;
    string hostname;
    string pubkey;
    std::string sessionIdMaskStr = Hdc::MaskSessionIdToString(hSession->sessionId);

    do {
        if (!GetHostPubkeyInfo(handshake.buf, hostname, pubkey)) {
            WRITE_LOG(LOG_FATAL, "get pubkey failed for %s", sessionIdMaskStr.c_str());
            break;
        }
        if (AlreadyInKnownHosts(pubkey) || ShouldAutoAcceptPubkeyForEncrypt(hSession)) {
            ret = true;
            break;
        }

        UserPermit permit = ConfirmPubkeyWithUser(hostname, pubkey, handshake, channelId, hSession);
        if (permit == ALLOWONCE) {
            WRITE_LOG(LOG_FATAL, "user allow onece for %s", sessionIdMaskStr.c_str());
            ret = true;
        } else if (permit == ALLOWFORVER) {
            WRITE_LOG(LOG_FATAL, "user allow forever for %s", sessionIdMaskStr.c_str());
            UpdateKnownHosts(pubkey);
            ret = true;
        } else {
            WRITE_LOG(LOG_FATAL, "user refuse for %s", sessionIdMaskStr.c_str());
            ret = false;
        }
    } while (0);

    if (ret) {
        SendAuthMsg(handshake, channelId, hSession, pubkey);
    } else {
        string notifymsg = "[E000003]:The device unauthorized.\r\n"\
                            "The user denied the access for the device.\r\n"\
                             "Please execute 'hdc kill' and redo your command,\r\n"\
                             "then check for a confirmation dialog on your device.";
        HandleAuthFailed(handshake, channelId, hSession, notifymsg);
    }
    return true;
}

// Extracted from HandDaemonAuthPubkey (G.FUD.05 function-size rule): fire the
// "device unauthorized" notice thread, then surface the user confirmation
// dialog and return its verdict.
UserPermit HdcDaemon::ConfirmPubkeyWithUser(const string &hostname, const string &pubkey,
                                            SessionHandShake &handshake, uint32_t channelId, HSession hSession)
{
    // Capture by VALUE only (mirror of the L2 notice thread): &handshake and
    // &hSession live on this stack frame, which is gone once we return into
    // PostUIConfirm's dialog wait — the detached thread would dereference
    // dangling references. The session is re-queried by id under the session
    // map lock; if it was freed meanwhile the notice is simply dropped.
    const uint32_t sessionId = hSession->sessionId;
    SessionHandShake handshakeCopy = handshake;
    std::thread notifymsg([this, sessionId, channelId, handshakeCopy]() {
        std::string confirmmsg = "[E000002]:The device unauthorized.\r\n"\
                                 "This server's public key is not set.\r\n"\
                                 "Please check for a confirmation dialog on your device.\r\n"\
                                 "Otherwise try 'hdc kill' if that seems wrong.";
        HSession hs = this->AdminSession(OP_QUERY, sessionId, nullptr);
        if (hs == nullptr) {
            WRITE_LOG(LOG_WARN, "unauthorized-notice: session already freed sessionId:%s",
                Hdc::MaskSessionIdToString(sessionId).c_str());
            return;
        }
        SessionHandShake hsHandshake = handshakeCopy;  // non-const copy for the ref param
        this->HandleAuthFailed(hsHandshake, channelId, hs, confirmmsg);
    });
    notifymsg.detach();
    return PostUIConfirm(hostname, pubkey);
}

// RSASSA-PSS / SHA-512 verify, any salt length accepted (ex
// EVP_PKEY_CTX_set_rsa_padding(RSA_PKCS1_PSS_PADDING) +
// set_rsa_pss_saltlen(RSA_PSS_SALTLEN_AUTO)). OpenHiTLS's
// CRYPT_CTRL_SET_RSA_EMSA_PSS requires an explicit BSL_Param list —
// val==NULL returns CRYPT_NULL_INPUT (rsa_ctrl.c RsaSetPss), which is
// what silently kept PSS unset and failed every host auth. saltLen
// AUTO(-3) makes the verify recover the salt length from the signature
// (the Windows host signs with RSA_PSS_SALTLEN_DIGEST, src/common/auth.cpp).
static bool SetRsaPssPadding(CRYPT_EAL_PkeyCtx *pubkey, const string &sessionIdMaskStr)
{
    int32_t pssMdId = CRYPT_MD_SHA512;
    int32_t pssMgfId = CRYPT_MD_SHA512;  // MGF1 hash = signature hash (OpenSSL default)
    int32_t pssSaltLen = CRYPT_RSA_SALTLEN_TYPE_AUTOLEN;
    BSL_Param pssParam[] = {
        {CRYPT_PARAM_RSA_MD_ID, BSL_PARAM_TYPE_INT32, &pssMdId, sizeof(pssMdId), 0},
        {CRYPT_PARAM_RSA_MGF1_ID, BSL_PARAM_TYPE_INT32, &pssMgfId, sizeof(pssMgfId), 0},
        {CRYPT_PARAM_RSA_SALTLEN, BSL_PARAM_TYPE_INT32, &pssSaltLen, sizeof(pssSaltLen), 0},
        BSL_PARAM_END
    };
    if (CRYPT_EAL_PkeyCtrl(pubkey, CRYPT_CTRL_SET_RSA_EMSA_PSS, pssParam, 0) != 0) {
        WRITE_LOG(LOG_FATAL, "set PSS padding failed for session %s", sessionIdMaskStr.c_str());
        return false;
    }
    return true;
}

/*
 * tokenSignBase64 is Base64 encode of the signing from server
 * token is the source data same of server for signing
 */
bool HdcDaemon::RsaSignVerify(HSession hSession, CRYPT_EAL_PkeyCtx *pubkey, const string &tokenSignBase64,
                              const string &token)
{
    unsigned char tokenSha512[SHA512_DIGEST_LENGTH];
    std::string sessionIdMaskStr = Hdc::MaskSessionIdToString(hSession->sessionId);
    try {
        // Base64 divides every 3 bytes(8 bits) of the original data into 4 segments(6 bits),
        const int scaleOfEncrypt = 4;
        const int scaleOfDecrypt = 3;
        // Invalid base64 format
        const int base64BlockSize = 4; // base64 string must be a multiple of 4
        if (tokenSignBase64.empty() || tokenSignBase64.length() % base64BlockSize != 0) {
            WRITE_LOG(LOG_FATAL, "Invalid base64 format for session %s", sessionIdMaskStr.c_str());
            return false;
        }
        size_t maxDecodedLen = (tokenSignBase64.length() / scaleOfEncrypt * scaleOfDecrypt);
        std::unique_ptr<unsigned char[]> tokenRsaSign = std::make_unique<unsigned char[]>(maxDecodedLen);
        // Get the real token sign. Base64DecodeBuf returns the decoded length —
        // it must be captured here and passed to PkeyVerify below. (L1 bugfix:
        // tokenRsaSignLen used to stay 0, so the RSA_3072_SHA512 verify was
        // called with sigLen=0 and EVERY host auth failed with E000010.)
        int tokenRsaSignLen = Base::Base64DecodeBuf(reinterpret_cast<const uint8_t *>(tokenSignBase64.c_str()),
            static_cast<int>(tokenSignBase64.length()), tokenRsaSign.get());
        if (tokenRsaSignLen <= 0) {
            WRITE_LOG(LOG_FATAL, "base64 decode token sign failed for session %s", sessionIdMaskStr.c_str());
            return false;
        }
        uint32_t sha512Len = sizeof(tokenSha512);
        if (CRYPT_EAL_Md(CRYPT_MD_SHA512, reinterpret_cast<const uint8_t *>(token.c_str()), token.size(),
            tokenSha512, &sha512Len) != 0) {  // SHA-512, not SHA-384
            WRITE_LOG(LOG_FATAL, "sha512 token failed for session %s", sessionIdMaskStr.c_str());
            return false;
        }
        if (!SetRsaPssPadding(pubkey, sessionIdMaskStr)) {
            return false;
        }
        // ex EVP_PKEY_verify(ctx, sig, sigLen, digest, digestLen): tokenSha512 is
        // the already-computed SHA-512 of the token, so it must go through
        // PkeyVerifyData (method CRYPT_RSA_VerifyData, digest input). The plain
        // PkeyVerify (CRYPT_RSA_Verify) hashes `data` with the md id AGAIN before
        // verifying — passing the digest there double-hashed and never matched.
        if (CRYPT_EAL_PkeyVerifyData(pubkey, tokenSha512, sizeof(tokenSha512),
            tokenRsaSign.get(), static_cast<uint32_t>(tokenRsaSignLen)) != 0) {  // sigLen = decoded length
            WRITE_LOG(LOG_FATAL, "verify failed for session %s", sessionIdMaskStr.c_str());
            return false;
        }
    } catch (std::exception &e) {
        WRITE_LOG(LOG_FATAL, "sign verify failed for session %s with exception %s",
            sessionIdMaskStr.c_str(), e.what());
        return false;
    }

    WRITE_LOG(LOG_FATAL, "sign verify success for session %s", sessionIdMaskStr.c_str());
    return true;
}

bool HdcDaemon::AuthVerifyRsaSign(HSession hSession, const string &tokenSign, const string &token,
                                  CRYPT_EAL_PkeyCtx *pubkey)
{
    bool signRet = false;
    if (pubkey == nullptr) {
        WRITE_LOG(LOG_FATAL, "pubkey is null for session %s",
            Hdc::MaskSessionIdToString(hSession->sessionId).c_str());
        return false;
    }
    do {
        // the length of vaild sign result for BASE64 can't bigger than  pubkey modulus size * 2
        if (tokenSign.size() > (static_cast<size_t>(CRYPT_EAL_PkeyGetKeyLen(pubkey)) * (size_t)2)) {
            WRITE_LOG(LOG_FATAL, "invalid base64 sign size %zd for session %s", tokenSign.size(),
                Hdc::MaskSessionIdToString(hSession->sessionId).c_str());
            break;
        }
        // padding(PSS) / saltlen(AUTO) / signature md(SHA512) are applied inside
        // RsaSignVerify via mbedtls_pk_verify_ext
        signRet = RsaSignVerify(hSession, pubkey, tokenSign, token);
    } while (0);

    return signRet;
}

bool HdcDaemon::AuthVerify(HSession hSession, const string &encryptToken, const string &token, const string &pubkey)
{
    CRYPT_EAL_PkeyCtx *key = nullptr;
    bool verifyResult = false;
    std::string sessionIdMaskStr = Hdc::MaskSessionIdToString(hSession->sessionId);

    do {
        // ex PEM_read_bio_RSA_PUBKEY: parse the PEM SubjectPublicKeyInfo directly
        // from memory (armor strip + base64 + fixed-shape DER walk, see auth.cpp)
        key = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_RSA);
        if (key == nullptr || !HdcAuth::ParsePemRsaPubkey(pubkey, key)) {
            WRITE_LOG(LOG_FATAL, "rsa failed for session %s", sessionIdMaskStr.c_str());
            break;
        }
        if (hSession->verifyType == AuthVerifyType::RSA_3072_SHA512) {
            verifyResult = AuthVerifyRsaSign(hSession, encryptToken, token, key);
        } else {
            verifyResult = AuthVerifyRsa(hSession, encryptToken, token, key);
        }
    } while (0);

    if (key != nullptr) {
        CRYPT_EAL_PkeyFreeCtx(key);
    }

    return verifyResult;
}

bool HdcDaemon::AuthVerifyRsa(HSession hSession, const string &encryptToken, const string &token,
                              CRYPT_EAL_PkeyCtx *pubkey)
{
    unsigned char tokenDecode[BUF_SIZE_DEFAULT] = { 0 };

    // for rsa encrypt, the length of encryptToken can't bigger than BUF_SIZE_DEFAULT
    // Base64 divides every 3 bytes(8 bits) of the original data into 4 segments(6 bits),
    // each of which is then mapped to a new character.
    const int scaleOfEncrypt = 4;
    const int scaleOfDecode = 3;
    if (encryptToken.length() > BUF_SIZE_DEFAULT / scaleOfDecode * scaleOfEncrypt) {
        WRITE_LOG(LOG_FATAL, "invalid encryptToken, length is %zd", encryptToken.length());
        return false;
    }
    int tbytes = Base::Base64DecodeBuf(reinterpret_cast<const uint8_t *>(encryptToken.c_str()),
        static_cast<int>(encryptToken.length()), tokenDecode);
    if (tbytes <= 0) {
        WRITE_LOG(LOG_FATAL, "base64 decode pubkey failed");
        return false;
    }
    // ex RSA_public_decrypt(PKCS1) + compare: the client "signs" the raw token with
    // RSA_private_encrypt(PKCS1), i.e. the v1.5 block over raw data. OpenHiTLS has
    // no MD_NONE flavor: with NO_PADDING the verify recovers the raw block and
    // compares it against the expected payload (same recover+compare semantics).
    if (tbytes != static_cast<int>(CRYPT_EAL_PkeyGetKeyLen(pubkey))) {
        WRITE_LOG(LOG_FATAL, "invalid sign size %d for session %s", tbytes,
            Hdc::MaskSessionIdToString(hSession->sessionId).c_str());
        return false;
    }
    if (CRYPT_EAL_PkeyCtrl(pubkey, CRYPT_CTRL_SET_NO_PADDING, nullptr, 0) != 0) {
        WRITE_LOG(LOG_FATAL, "set NO_PADDING failed for session %s",
            Hdc::MaskSessionIdToString(hSession->sessionId).c_str());
        return false;
    }
    if (CRYPT_EAL_PkeyVerify(pubkey, CRYPT_MD_SHA512, reinterpret_cast<const uint8_t *>(token.c_str()),
        token.size(), tokenDecode, static_cast<uint32_t>(tbytes)) != 0) {
        WRITE_LOG(LOG_FATAL, "decrypt failed for session %s",
            Hdc::MaskSessionIdToString(hSession->sessionId).c_str());
        return false;
    }
    return true;
}

bool HdcDaemon::HandDaemonAuthSignature(HSession hSession, const uint32_t channelId, SessionHandShake &handshake)
{
    // When Host is first connected to the device, the signature authentication is inevitable, and the
    // certificate verification must be triggered.
    //
    // When the certificate is verified, the client sends a public key to the device, triggered the system UI
    // jump out dialog, and click the system, the system will store the Host public key certificate in the
    // device locally, and the signature authentication will be correct when the subsequent connection is
    // connected.
    string token = GetSessionAuthToken(hSession->sessionId);
    string pubkey = GetSessionAuthPubkey(hSession->sessionId);
    if (!AuthVerify(hSession, handshake.buf, token, pubkey)) {
        WRITE_LOG(LOG_FATAL, "auth failed for session %s",
            Hdc::MaskSessionIdToString(hSession->sessionId).c_str());
        // Next auth
        HandleAuthFailed(handshake, channelId, hSession, "[E000010]:Auth failed, cannt login the device.");
        return true;
    }

    WRITE_LOG(LOG_FATAL, "auth success for session %s",
        Hdc::MaskSessionIdToString(hSession->sessionId).c_str());

    UpdateSessionAuthOk(hSession->sessionId);
    SendAuthOkMsg(handshake, channelId, hSession);
    return true;
}

bool HdcDaemon::HandDaemonAuthBypass(void)
{
    // persist.hdc.auth_bypass 1 is bypass orelse(0 or not set) not bypass
    string authbypass;
    Adapter::PropertyGet("persist.hdc.auth_bypass", authbypass);
    return Base::Trim(authbypass) == "1";
}

bool HdcDaemon::ShouldSkipAuthBypassForEncrypt(HSession hSession)
{
#ifdef HDC_SUPPORT_ENCRYPT_TCP
    if (hSession->connType == CONN_TCP && hSession->supportEncrypt) {
        WRITE_LOG(LOG_INFO, "encrypt-tcp negotiated, skip auth bypass for %s",
            Hdc::MaskSessionIdToString(hSession->sessionId).c_str());
        return true;
    }
#endif
    return false;
}

bool HdcDaemon::ShouldAutoAcceptPubkeyForEncrypt(HSession hSession)
{
#ifdef HDC_SUPPORT_ENCRYPT_TCP
    if (!authEnable && hSession->connType == CONN_TCP && hSession->supportEncrypt) {
        WRITE_LOG(LOG_INFO, "auto-accept host pubkey for encrypt-tcp in bypass mode for %s",
            Hdc::MaskSessionIdToString(hSession->sessionId).c_str());
        return true;
    }
#endif
    return false;
}

bool HdcDaemon::HandDaemonAuth(HSession hSession, const uint32_t channelId, SessionHandShake &handshake)
{
    int connectValidationStatus = HdcValidation::GetConnectValidationParam();
    bool connectstatus = (connectValidationStatus == VALIDATION_HDC_DAEMON
        || connectValidationStatus == VALIDATION_HDC_HOST_AND_DAEMON);

    if (!connectstatus && !authEnable && !ShouldSkipAuthBypassForEncrypt(hSession)) {
        WRITE_LOG(LOG_INFO, "not enable secure, allow access for %s",
            Hdc::MaskSessionIdToString(hSession->sessionId).c_str());
        UpdateSessionAuthOk(hSession->sessionId);
        SendAuthOkMsg(handshake, channelId, hSession);
        return true;
    } else if (handshake.version < "Ver: 3.0.0b") {
        WRITE_LOG(LOG_INFO, "session %s client version %s is too low,authType %d",
            Hdc::MaskSessionIdToString(hSession->sessionId).c_str(),
            handshake.version.c_str(), handshake.authType);
        AuthRejectLowClient(handshake, channelId, hSession);
        return true;
    } else if (connectstatus && !hSession->supportConnValidation) {
        WRITE_LOG(LOG_INFO, "session %s client is not support connect validation",
                  Hdc::MaskSessionIdToString(hSession->sessionId).c_str());
        AuthRejectNotSupportConnValidation(handshake, channelId, hSession);
        return true;
    } else if (GetSessionAuthStatus(hSession->sessionId) == AUTH_OK) {
        WRITE_LOG(LOG_INFO, "session %u already auth ok", hSession->sessionId);
        return true;
    }

    if (handshake.authType == AUTH_NONE) {
        return HandDaemonAuthInit(hSession, channelId, handshake);
    } else if (GetSessionAuthStatus(hSession->sessionId) == AUTH_NONE
        && GetSessionAuthToken(hSession->sessionId).size() > 0
        && handshake.authType == AUTH_PUBLICKEY) {
        return HandDaemonAuthPubkey(hSession, channelId, handshake);
    } else if (GetSessionAuthStatus(hSession->sessionId) == AUTH_PUBLICKEY && handshake.authType == AUTH_SIGNATURE) {
        return HandDaemonAuthSignature(hSession, channelId, handshake);
#ifdef HDC_SUPPORT_ENCRYPT_TCP
    } else if (GetSessionAuthStatus(hSession->sessionId) == AUTH_PUBLICKEY && handshake.authType == AUTH_SSL_TLS_PSK) {
        return DaemonSSLHandshake(hSession, channelId, handshake);
#endif
    } else {
        WRITE_LOG(LOG_FATAL, "invalid auth state %d for session %s", handshake.authType,
            Hdc::MaskSessionIdToString(hSession->sessionId).c_str());
        return false;
    }
}

/*
 * For daemon, if server add new capability, we can parse it here
 */
void HdcDaemon::GetServerCapability(HSession &hSession, SessionHandShake &handshake)
{
    /*
     * Check if server support RSA_3072_SHA512 for auth
     * if the value not contain RSA_3072_SHA512, We treat it not support
    */
    std::map<string, string> tlvMap;
    hSession->verifyType = AuthVerifyType::RSA_ENCRYPT;
    if (!Base::TlvToStringMap(handshake.buf, tlvMap)) {
        WRITE_LOG(LOG_INFO, "maybe old version client for %s session",
            Hdc::MaskSessionIdToString(hSession->sessionId).c_str());
        return;
    }
    auto it = tlvMap.find(TAG_AUTH_TYPE);
    if (it != tlvMap.end() && it->second == std::to_string(AuthVerifyType::RSA_3072_SHA512)) {
        hSession->verifyType = AuthVerifyType::RSA_3072_SHA512;
    }
    WRITE_LOG(LOG_INFO, "client auth type is %u for %s session", hSession->verifyType,
        Hdc::MaskSessionIdToString(hSession->sessionId).c_str());

    // Get server support features
    ParsePeerSupportFeatures(hSession, tlvMap);
}

void HdcDaemon::DaemonSessionHandshakeInit(HSession &hSession, SessionHandShake &handshake)
{
    // daemon handshake 1st packet
    uint32_t unOld = hSession->sessionId;
    hSession->sessionId = handshake.sessionId;
    hSession->connectKey = handshake.connectKey;
    hSession->handshakeOK = false;
    AdminSession(OP_UPDATE, unOld, hSession);
#ifdef HDC_SUPPORT_UART
    if (hSession->connType == CONN_SERIAL and clsUARTServ!= nullptr) {
        WRITE_LOG(LOG_DEBUG, " HdcDaemon::DaemonSessionHandshake %s",
            handshake.ToDebugString().c_str());
        if (clsUARTServ != nullptr) {
            Adapter::UartServOnNewHandshakeOK(clsUARTServ, hSession->sessionId);
        }
    } else
#endif // HDC_SUPPORT_UART
    if (clsUSBServ != nullptr && hSession->connType == CONN_USB) {
        Adapter::UsbServOnNewHandshakeOK(clsUSBServ, hSession->sessionId);
    }

    handshake.sessionId = 0;
    handshake.connectKey = "";
    // Get server capability
    GetServerCapability(hSession, handshake);
}

// host(  ) ---(TLS handshake client hello )--> hdcd(  ) step 1
// host(  ) <--(TLS handshake server hello )--- hdcd(  ) step 2
// host(ok) ---(TLS handshake change cipher)--> hdcd(  ) step 3
// host(ok) <--(TLS handshake change cipher)--- hdcd(ok) step 4
#ifdef HDC_SUPPORT_ENCRYPT_TCP
bool HdcDaemon::DaemonSSLHandshake(HSession hSession, const uint32_t channelId, SessionHandShake &handshake)
{
    uint8_t *payload = reinterpret_cast<uint8_t*>(handshake.buf.data());
    int payloadSize = static_cast<int>(handshake.buf.size());
    if (!hSession->classSSL) {
        WRITE_LOG(LOG_WARN, "DaemonSSLHandshake classSSL is nullptr");
        return false;
    }
    HdcSSLBase *hssl = static_cast<HdcSSLBase *>(hSession->classSSL);
    if (!hssl) {
        WRITE_LOG(LOG_WARN, "hssl is null");
        return false;
    }
    if (payloadSize > 0) {
        int retw = hssl->DoBIOWrite(payload, payloadSize);
        if (retw != payloadSize) {
            WRITE_LOG(LOG_WARN, "BIO_write failed, payloadsize is %d", payloadSize);
            return false;
        }
    }
    vector<uint8_t> buf;
    int ret = hssl->PerformHandshake(buf);
    if (ret == RET_SUCCESS) { // SSL handshake step 2 and step 4
        if (buf.size() == 0) { // no handshake data
            WRITE_LOG(LOG_WARN, "SSL PerformHandshake failed, buffer data size is 0");
            return false;
        }
        handshake.buf.assign(buf.begin(), buf.end());
        string bufString = SerialStruct::SerializeToString(handshake);
        Send(hSession->sessionId, channelId, CMD_KERNEL_HANDSHAKE,
             reinterpret_cast<uint8_t *>(const_cast<char *>(bufString.c_str())), bufString.size());
    }
    if (hssl->SetHandshakeLabel(hSession)) {
        std::this_thread::sleep_for(std::chrono::milliseconds(SSL_HANDSHAKE_FINISHED_WAIT_TIME));
        UpdateSessionAuthOk(hSession->sessionId);
        SendAuthOkMsg(handshake, channelId, hSession);
        if (!hssl->ClearPsk()) {
            WRITE_LOG(LOG_WARN, "clear Pre Shared Key failed");
            ret = ERR_GENERIC;
        }
    }
    fill(buf.begin(), buf.end(), 0);
    return ret == RET_SUCCESS;
}
#endif

bool HdcDaemon::DaemonSessionHandshake(HSession hSession, const uint32_t channelId, uint8_t *payload, int payloadSize)
{
    StartTraceScope("HdcDaemon::DaemonSessionHandshake");
    // session handshake step2
    string s = string(reinterpret_cast<char *>(payload), payloadSize);
    SessionHandShake handshake;
    std::string sessionIdMaskStr = Hdc::MaskSessionIdToString(hSession->sessionId);
    SerialStruct::ParseFromString(handshake, s);
#ifdef HDC_DEBUG
    WRITE_LOG(LOG_DEBUG, "session %s try to handshake", hSession->ToDebugString().c_str());
#endif
    // banner to check is parse ok...
    if (handshake.banner != HANDSHAKE_MESSAGE) {
        hSession->availTailIndex = 0;
        WRITE_LOG(LOG_FATAL, "Recv server-hello failed");
        return false;
    }
    if (handshake.authType == AUTH_NONE) {
        if (GetSessionAuthStatus(handshake.sessionId) != AUTH_NONE) {
            WRITE_LOG(LOG_FATAL, "session %s is already, But now session is %s, refused!",
                Hdc::MaskSessionIdToString(handshake.sessionId).c_str(), sessionIdMaskStr.c_str());
            return false;
        }
        DaemonSessionHandshakeInit(hSession, handshake);
    }
    if (!HandDaemonAuth(hSession, channelId, handshake)) {
        WRITE_LOG(LOG_FATAL, "auth failed");
        return false;
    }
    string version = Base::GetVersion() + HDC_MSG_HASH;

    WRITE_LOG(LOG_DEBUG, "receive hs version = %s", handshake.version.c_str());

    if (!handshake.version.empty() && handshake.version != version) {
        WRITE_LOG(LOG_FATAL, "DaemonSessionHandshake failed! version not match [%s] vs [%s]",
            handshake.version.c_str(), version.c_str());
#ifdef HDC_CHECK_CHECK
        hSession->availTailIndex = 0;
        handshake.banner = HANDSHAKE_FAILED;
        string failedString = SerialStruct::SerializeToString(handshake);
        Send(hSession->sessionId, channelId, CMD_KERNEL_HANDSHAKE, (uint8_t *)failedString.c_str(),
             failedString.size());
        return false;
#endif
    }
    if (handshake.version.empty()) {
        handshake.version = Base::GetVersion();
        WRITE_LOG(LOG_FATAL, "set version if check mode = %s", handshake.version.c_str());
    }
    // handshake auth OK.Can append the sending device information to HOST
#ifdef HDC_DEBUG
    WRITE_LOG(LOG_INFO, "session %s handshakeOK send back CMD_KERNEL_HANDSHAKE", sessionIdMaskStr.c_str());
#endif
    return true;
}

bool HdcDaemon::IsExpectedParam(const string& param, const string& expect)
{
    string out;
    Adapter::PropertyGet(param.c_str(), out);
    return (out.empty() || out == expect); // default empty
}

bool HdcDaemon::CheckControl(const uint16_t command)
{
    bool ret = false; // default no debug
    switch (command) { // this switch is match RedirectToTask function
        case CMD_UNITY_EXECUTE:
        case CMD_UNITY_EXECUTE_EX:
        case CMD_UNITY_REMOUNT:
        case CMD_UNITY_REBOOT:
        case CMD_UNITY_RUNMODE:
        case CMD_UNITY_ROOTRUN:
        case CMD_UNITY_BUGREPORT_INIT:
        case CMD_SHELL_INIT:
        case CMD_SHELL_DATA: {
            ret = IsExpectedParam("persist.hdc.control.shell", "true");
            break;
        }
        case CMD_FILE_CHECK:
        case CMD_FILE_DATA:
        case CMD_FILE_FINISH:
        case CMD_FILE_INIT:
        case CMD_FILE_BEGIN:
        case CMD_FILE_MODE:
        case CMD_DIR_MODE:
        case CMD_APP_CHECK:
        case CMD_APP_DATA:
        case CMD_APP_UNINSTALL: {
            ret = IsExpectedParam("persist.hdc.control.file", "true");
            break;
        }
        default:
            ret = true; // other ECHO_RAW and so on
    }
    return ret;
}

bool HdcDaemon::CheckAuthStatus(HSession hSession, const uint32_t channelId, const uint16_t command)
{
    if (authEnable && (GetSessionAuthStatus(hSession->sessionId) != AUTH_OK) &&
        command != CMD_KERNEL_HANDSHAKE && command != CMD_KERNEL_CHANNEL_CLOSE && command != CMD_SSL_HANDSHAKE) {
        string authmsg = GetSessionAuthmsg(hSession->sessionId);
        WRITE_LOG(LOG_WARN, "session %s auth failed: %s for command %u",
                  Hdc::MaskSessionIdToString(hSession->sessionId).c_str(), authmsg.c_str(), command);
        if (!authmsg.empty()) {
            LogMsg(hSession->sessionId, channelId, MSG_FAIL, authmsg.c_str());
        }
        uint8_t count = 1;
        Send(hSession->sessionId, channelId, CMD_KERNEL_CHANNEL_CLOSE, &count, 1);
        return false;
    }
    return true;
}

bool HdcDaemon::FetchCommand(HSession hSession, const uint32_t channelId, const uint16_t command, uint8_t *payload,
                             const int payloadSize)
{
    StartTraceScope("HdcDaemon::FetchCommand");
    bool isNotIntercepted = CheckControl(command);
    bool ret = true;
    if (!CheckAuthStatus(hSession, channelId, command)) {
        return true;
    }
    if (command != CMD_UNITY_BUGREPORT_DATA && command != CMD_SHELL_DATA &&
        command != CMD_FILE_DATA && command != CMD_APP_DATA) {
        WRITE_LOG(LOG_DEBUG, "FetchCommand channelId:%u command:%u", channelId, command);
    }
    switch (command) {
        case CMD_KERNEL_HANDSHAKE: {
            // session handshake step2
            ret = DaemonSessionHandshake(hSession, channelId, payload, payloadSize);
            break;
        }
        case CMD_KERNEL_CHANNEL_CLOSE: {  // Daemon is only cleaning up the Channel task
            ClearOwnTasks(hSession, channelId);
            if (payloadSize >= 1 && *payload != 0) {
                --(*payload);
                Send(hSession->sessionId, channelId, CMD_KERNEL_CHANNEL_CLOSE, payload, 1);
            }
            ret = true;
            break;
        }
        case CMD_HEARTBEAT_MSG: {
            // heartbeat msg
            std::string str = hSession->heartbeat.HandleRecvHeartbeatMsg(payload, payloadSize);
            WRITE_LOG(LOG_INFO, "recv %s for session %s", str.c_str(),
                Hdc::MaskSessionIdToString(hSession->sessionId).c_str());
            break;
        }
        default:
            ret = true;
            if (isNotIntercepted) {
                ret = DispatchTaskData(hSession, channelId, command, payload, payloadSize);
            } else {
                LogMsg(hSession->sessionId, channelId, MSG_FAIL, "debugging is not allowed");
                uint8_t count = 1;
                Send(hSession->sessionId, channelId, CMD_KERNEL_CHANNEL_CLOSE, &count, 1);
            }
            break;
    }
    return ret;
}

bool HdcDaemon::RemoveInstanceTask(const uint8_t op, HTaskInfo hTask)
{
    bool ret = true;

    if (!hTask->taskClass) {
        WRITE_LOG(LOG_FATAL, "RemoveInstanceTask taskClass is null channelId:%u", hTask->channelId);
        return ret;
    }

    switch (hTask->taskType) {
        case TYPE_UNITY:
            ret = DoTaskRemove<HdcDaemonUnity>(hTask, op);
            break;
        case TYPE_SHELL:
            ret = DoTaskRemove<HdcShell>(hTask, op);
            break;
        case TASK_FILE:
            ret = DoTaskRemove<HdcTransferBase>(hTask, op);
            break;
        case TASK_APP:
            ret = DoTaskRemove<HdcDaemonApp>(hTask, op);
            break;
        default:
            ret = false;
            break;
    }
    return ret;
}

bool HdcDaemon::ServerCommand(const uint32_t sessionId, const uint32_t channelId, const uint16_t command,
                              uint8_t *bufPtr, const int size)
{
    return Send(sessionId, channelId, command, reinterpret_cast<uint8_t *>(bufPtr), size) > 0;
}

void HdcDaemon::NotifyInstanceSessionFree(HSession hSession, bool freeOrClear)
{
    if (!freeOrClear) {
        WRITE_LOG(LOG_WARN, "NotifyInstanceSessionFree freeOrClear false");
        return;  // ignore step 1
    }
    if (clsUSBServ != nullptr) {
        Adapter::UsbServOnSessionFreeFinally(clsUSBServ, hSession);
    }
}

void HdcDaemon::InitSessionAuthInfo(uint32_t sessionid, string token)
{
    HdcDaemonAuthInfo info = {
        AUTH_NONE,
        token
    };
    mapAuthStatusMutex.lock();
    mapAuthStatus[sessionid] = info;
    mapAuthStatusMutex.unlock();
}
void HdcDaemon::UpdateSessionAuthOk(uint32_t sessionid)
{
    HdcDaemonAuthInfo info;
    mapAuthStatusMutex.lock();
    info = mapAuthStatus[sessionid];
    info.authtype = AUTH_OK;
    info.token = "";
    info.pubkey = "";
    mapAuthStatus[sessionid] = info;
    mapAuthStatusMutex.unlock();
}
void HdcDaemon::UpdateSessionAuthPubkey(uint32_t sessionid, string pubkey)
{
    HdcDaemonAuthInfo info;
    mapAuthStatusMutex.lock();
    info = mapAuthStatus[sessionid];
    info.authtype = AUTH_PUBLICKEY;
    info.pubkey = pubkey;
    mapAuthStatus[sessionid] = info;
    mapAuthStatusMutex.unlock();
}
void HdcDaemon::UpdateSessionAuthmsg(uint32_t sessionid, string authmsg)
{
    HdcDaemonAuthInfo info;
    mapAuthStatusMutex.lock();
    info = mapAuthStatus[sessionid];
    info.authtype = AUTH_FAIL;
    info.authmsg = authmsg;
    mapAuthStatus[sessionid] = info;
    mapAuthStatusMutex.unlock();
}
void HdcDaemon::DeleteSessionAuthStatus(uint32_t sessionid)
{
    mapAuthStatusMutex.lock();
    mapAuthStatus.erase(sessionid);
    mapAuthStatusMutex.unlock();
}
HdcSessionBase::AuthType HdcDaemon::GetSessionAuthStatus(uint32_t sessionid)
{
    HdcDaemonAuthInfo info;
    info.authtype = AUTH_NONE;

    mapAuthStatusMutex.lock();
    if (mapAuthStatus.count(sessionid) > 0) {
        info = mapAuthStatus[sessionid];
    }
    mapAuthStatusMutex.unlock();

    return info.authtype;
}
string HdcDaemon::GetSessionAuthToken(uint32_t sessionid)
{
    HdcDaemonAuthInfo info;

    mapAuthStatusMutex.lock();
    if (mapAuthStatus.count(sessionid) > 0) {
        info = mapAuthStatus[sessionid];
    }
    mapAuthStatusMutex.unlock();

    return info.token;
}
string HdcDaemon::GetSessionAuthPubkey(uint32_t sessionid)
{
    HdcDaemonAuthInfo info;

    mapAuthStatusMutex.lock();
    if (mapAuthStatus.count(sessionid) > 0) {
        info = mapAuthStatus[sessionid];
    }
    mapAuthStatusMutex.unlock();

    return info.pubkey;
}
string HdcDaemon::GetSessionAuthmsg(uint32_t sessionid)
{
    HdcDaemonAuthInfo info;

    mapAuthStatusMutex.lock();
    if (mapAuthStatus.count(sessionid) > 0) {
        info = mapAuthStatus[sessionid];
    }
    mapAuthStatusMutex.unlock();

    return info.authmsg;
}
void HdcDaemon::SendAuthOkMsg(SessionHandShake &handshake, uint32_t channelid,
                              HSession hSession, string msg, string daemonAuthResult)
{
    char hostname[BUF_SIZE_MEDIUM] = { 0 };
    if (gethostname(hostname, BUF_SIZE_MEDIUM) != 0) {
        WRITE_LOG(LOG_FATAL, "get hostname failed %s", strerror(errno));
    }
    if (handshake.version < "Ver: 3.0.0b") {
        if (msg.empty()) {
            msg = hostname;
        }
        handshake.buf = msg;
        hSession->handshakeOK = true;
    } else {
        string emgmsg;
        Base::TlvAppend(emgmsg, TAG_EMGMSG, msg);
        Base::TlvAppend(emgmsg, TAG_DEVNAME, hostname);
        Base::TlvAppend(emgmsg, TAG_DAEOMN_AUTHSTATUS, daemonAuthResult);

        int connectValidationStatus = HdcValidation::GetConnectValidationParam();
        bool connectstatus = (connectValidationStatus == VALIDATION_HDC_DAEMON
            || connectValidationStatus == VALIDATION_HDC_HOST_AND_DAEMON);
        if (!connectstatus || hSession->supportConnValidation) {
            AddFeatureTagToEmgmsg(emgmsg);
            hSession->handshakeOK = true;
        }
        handshake.buf = emgmsg;
    }

    handshake.authType = AUTH_OK;
    string bufString = SerialStruct::SerializeToString(handshake);
    Send(hSession->sessionId, channelid, CMD_KERNEL_HANDSHAKE,
        reinterpret_cast<uint8_t *>(const_cast<char *>(bufString.c_str())), bufString.size());
    uint8_t count = 1;
    Send(hSession->sessionId, channelid, CMD_KERNEL_CHANNEL_CLOSE, &count, 1);
}
void HdcDaemon::SendAuthSignMsg(SessionHandShake &handshake,
    uint32_t channelId, uint32_t sessionid, string pubkey, string token)
{
    UpdateSessionAuthPubkey(sessionid, pubkey);
    handshake.authType = AUTH_SIGNATURE;
    handshake.buf = token;
    string bufString = SerialStruct::SerializeToString(handshake);
    Send(sessionid, channelId, CMD_KERNEL_HANDSHAKE,
        reinterpret_cast<uint8_t *>(const_cast<char *>(bufString.c_str())), bufString.size());
}
void HdcDaemon::SendAuthMsg(SessionHandShake &handshake, const uint32_t channelId,
    HSession &hSession, string pubkey)
{
#ifdef HDC_SUPPORT_ENCRYPT_TCP
    if (hSession->connType == CONN_TCP && hSession->supportEncrypt) {
        SendAuthEncryptPsk(handshake, channelId, hSession, pubkey);
        return;
    }
#endif
    SendAuthSignMsg(handshake, channelId, hSession->sessionId, pubkey, hSession->tokenRSA);
}
#ifdef HDC_SUPPORT_ENCRYPT_TCP
void HdcDaemon::SendAuthEncryptPsk(SessionHandShake &handshake, const uint32_t channelId,
    HSession &hSession, string pubkey)
{
    UpdateSessionAuthPubkey(hSession->sessionId, pubkey);
    handshake.authType = AUTH_SSL_TLS_PSK;
    if (!hSession->classSSL) {
        SSLInfoPtr hSSLInfo = new (std::nothrow) HdcSSLInfo();
        if (!hSSLInfo) {
            WRITE_LOG(LOG_FATAL, "SendAuthEncryptPsk new HdcSSLInfo failed");
            return;
        }
        HdcSSLBase::SetSSLInfo(hSSLInfo, hSession);
        hSession->classSSL = new (std::nothrow) HdcDaemonSSL(hSSLInfo); // long lifetime with session.
        delete hSSLInfo;
        if (!hSession->classSSL) {
            WRITE_LOG(LOG_FATAL, "SendAuthEncryptPsk new HdcDaemonSSL failed");
            return;
        }
    }
    HdcSSLBase *hssl = static_cast<HdcSSLBase *>(hSession->classSSL);
    if (!hssl) {
        WRITE_LOG(LOG_WARN, "hssl is null");
        return;
    }
    if (!hssl->GenPsk()) {
        WRITE_LOG(LOG_WARN, "gen psk failed");
        return;
    }
    std::unique_ptr<unsigned char[]> payload(std::make_unique<unsigned char[]>(BUF_SIZE_DEFAULT2));
    int payloadSize = hssl->GetPskEncrypt(payload.get(), BUF_SIZE_DEFAULT2, pubkey);
    if (payloadSize <= 0) {
        WRITE_LOG(LOG_WARN, "RsaPubkeyEncrpt failed");
        return;
    }

    handshake.buf = string(reinterpret_cast<const char*>(payload.get()), payloadSize);
    string bufString = SerialStruct::SerializeToString(handshake);
    Send(hSession->sessionId, channelId, CMD_KERNEL_HANDSHAKE,
         reinterpret_cast<uint8_t *>(const_cast<char *>(bufString.c_str())), bufString.size());
    hssl->InitSSL();
}
#endif
void HdcDaemon::HandleAuthFailed(SessionHandShake &handshake, uint32_t channelid, HSession hSession, string msg)
{
    SendAuthOkMsg(handshake, channelid, hSession, msg, DAEOMN_UNAUTHORIZED);
    LogMsg(hSession->sessionId, channelid, MSG_FAIL, msg.c_str());
    UpdateSessionAuthmsg(hSession->sessionId, msg);
}
void HdcDaemon::AuthRejectLowClient(SessionHandShake &handshake, uint32_t channelid, HSession hSession)
{
    string msg = "[E000001]:The sdk hdc.exe version is too low, please upgrade to the latest version.";
    HandleAuthFailed(handshake, channelid, hSession, msg);
}
void HdcDaemon::AddFeatureTagToEmgmsg(string &emgmsg)
{
    Base::TlvAppend(emgmsg, TAG_FEATURE_SHELL_OPT, "enable");
    // told server, we support features
    Base::TlvAppend(emgmsg, TAG_SUPPORT_FEATURE, Base::FeatureToString(Base::GetSupportFeature()));
}
void HdcDaemon::AuthRejectNotSupportConnValidation(SessionHandShake &handshake, uint32_t channelid, HSession hSession)
{
    string msg = "[E000006]:The current computer has not obtained the permission to debug the control device.";
    HandleAuthFailed(handshake, channelid, hSession, msg);
}
}  // namespace Hdc
