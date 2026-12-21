/*
 * Copyright (C) 2026 Huawei Device Co., Ltd.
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
#ifndef HDC_DAEMON_USB_H
#define HDC_DAEMON_USB_H
#include "usb.h"

namespace Hdc {
struct UvData;  // write-request side-car defined in hdc_usb_small.cpp

class HdcDaemonUSB : public HdcUSBBase {
public:
    HdcDaemonUSB(const bool serverOrDaemonIn, void *ptrMainBase);
    virtual ~HdcDaemonUSB();
    int Initial();
    void Stop();
    int SendUSBRaw(HSession hSession, uint8_t *data, const int length) override;
    void OnNewHandshakeOK(const uint32_t sessionId);
    void OnSessionFreeFinally(const HSession hSession);

private:
    struct CtxUvFileCommonIo {
        void *thisClass;
        void *data;
        uint8_t *buf;
        int bufSizeMax;
        int bufSize;
        bool atPollQueue;
        HdcFsRequest req;
    };
    // Outcome of dispatching one non-empty USB payload in OnUSBRead.
    enum UsbPayloadState {
        USB_PAYLOAD_PROCEED,    // keep the read loop going
        USB_PAYLOAD_BREAK_OK,   // stop the loop; the read already succeeded
        USB_PAYLOAD_BREAK_FAIL, // stop the loop; the read failed
        USB_PAYLOAD_PAUSED,     // write queue full: packet parked, loop paused
    };
    static void OnUSBRead(HdcFsRequest *req);
    static void WatchEPTimer(HdcTimer *handle);
    static void UvWriteCallback(HdcWriteRequest *req, int status);
    static bool IsUSBBulkClosing(const HUSB hUSB);
    static bool HandleUsbReadError(HdcDaemonUSB *thisClass, ssize_t bytesIOBytes);
    static UsbPayloadState HandleUsbPayload(HdcDaemonUSB *thisClass, uint8_t *bufPtr, ssize_t bytesIOBytes,
                                            uint32_t &sessionId, int &childRet);
    // OnUSBRead split (G.FUD.05): consume one received chunk and re-arm the
    // EP read; false means the caller must tear the USB channel down
    static bool ProcessUsbRead(HdcDaemonUSB *thisClass, HUSB hUSB, uint8_t *bufPtr, ssize_t bytesIOBytes);
    int ConnectEPPoint(HUSB hUSB);
    // open ep0 + (re)send FFS descriptors until accepted + publish ready props
    bool InitControlEp(const struct UsbFunctionfsDescV2 &descUsbFfs);
    int DispatchToWorkThread(uint32_t sessionId, uint8_t *readBuf, int readBytes);
    int AvailablePacket(uint8_t *ioBuf, int ioBytes, uint32_t *sessionId);
    void CloseEndpoint(HUSB hUSB, bool closeCtrlEp = false);
    string GetDevPath(const std::string &path);
    bool ReadyForWorkThread(HSession hSession) override;
    int LoopUSBRead(HUSB hUSB, int readMaxWanted);
    HSession PrepareNewSession(uint32_t sessionId);
    bool JumpAntiquePacket(const uint8_t &buf, ssize_t bytes) const;
    int SendUSBIOSync(HSession hSession, HUSB hMainUSB, const uint8_t *data, const int length);
    int CloseBulkEp(bool bulkInOut, int bulkFd, HdcLoop *loop);
    void ResetOldSession(uint32_t sessionId, bool isSoftReset = false);
    int GetMaxPacketSize();
    int UsbToHdcProtocol(HdcStream *stream, uint8_t *appendData, int dataSize) override;
    void FillUsbV2Head(struct UsbFunctionfsDescV2 &descUsbFfs);
    int UsbToStream(HdcStream *stream, const uint8_t *buf, const int size);
    int SubmitUsbStreamWrite(HdcStream *stream, const uint8_t *buf, const int size, HdcWriteRequest *reqWrite,
                             UvData *uvData);
    int ParkDispatchPacket(const uint8_t *buf, int size);
    bool ResumeDispatch();
    void DropPausedPacket();
    void FreeUsbStreamBuf(const uint8_t *buf);

    HdcUSB usbHandle = {};
    string basePath;                // usb device's base path
    std::atomic<uint32_t> currentSessionId = 0;  // USB mode,limit only one session
    HdcTimer checkEP;             // server-use
    mutex mutexUsbFfs;
    bool isAlive = false;
    // Dispatch backpressure: packet parked when the child-loop write queue hits
    // its high-water mark; the read pump stays paused until it drains.
    bool dispatchPaused = false;
    uint8_t *pausedPacket = nullptr;
    int pausedPacketSize = 0;
    int64_t pausedSinceMs = 0;
    bool descSent = false;
    int controlEp = 0;  // EP0
    CtxUvFileCommonIo ctxRecv = {};
    int saveNextReadSize = 0;
#ifndef CONFIG_USE_JEMALLOC_DFX_INIF
    CircleBuffer cirbuf;
#endif
};
}  // namespace Hdc
#endif
