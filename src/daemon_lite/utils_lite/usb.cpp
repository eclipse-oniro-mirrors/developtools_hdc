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
#include "usb.h"


namespace Hdc {
HdcUSBBase::HdcUSBBase(const bool serverOrDaemonIn, void *ptrMainBase)
{
    serverOrDaemon = serverOrDaemonIn;
    clsMainBase = ptrMainBase;
    modRunning = true;
}

HdcUSBBase::~HdcUSBBase()
{
}

void HdcUSBBase::ReadUSB(HdcStream *stream, ssize_t nread, const HdcBuffer *buf)
{
    StartTraceScope("HdcUSBBase::ReadUSB");
    HSession hSession = static_cast<HSession>(stream->data);
    HdcSessionBase *hSessionBase = static_cast<HdcSessionBase *>(hSession->classInstance);
    CALLSTAT_GUARD(hSession->childLoopStatus, stream->loop, "HdcUSBBase::ReadUSB");
    if (nread <= 0) {
    }
    if (hSessionBase->FetchIOBuf(hSession, hSession->ioBuf, nread) < 0) {
        WRITE_LOG(LOG_FATAL, "ReadUSB FetchIOBuf error sessionId:%s",
            Hdc::MaskSessionIdToString(hSession->sessionId).c_str());
        hSessionBase->FreeSession(hSession->sessionId);
    }
}

bool HdcUSBBase::ReadyForWorkThread(HSession hSession)
{
    // Server-end USB IO is handed over to each sub-thread, only the daemon is still read by the main IO to distribute
    // to each sub-thread by DataPipe.
    std::string sessionIdMaskStr = Hdc::MaskSessionIdToString(hSession->sessionId);
    HdcTcp *stream = &hSession->dataPipe[STREAM_WORK];
    if (HdcTcpInit(&hSession->childLoop, stream) ||
        HdcTcpOpen(stream, hSession->dataFd[STREAM_WORK])) {
        WRITE_LOG(LOG_FATAL, "USBBase ReadyForWorkThread init child TCP failed, sid:%s", sessionIdMaskStr.c_str());
        return false;
    }
    stream->data = hSession;
    HdcSessionBase *pSession = static_cast<HdcSessionBase *>(hSession->classInstance);
    Base::SetTcpOptions(stream);
    if (HdcReadStart(reinterpret_cast<HdcStream *>(stream), pSession->AllocCallback, ReadUSB)) {
        WRITE_LOG(LOG_FATAL, "USBBase ReadyForWorkThread child TCP read failed, sid:%s", sessionIdMaskStr.c_str());
        return false;
    }
    WRITE_LOG(LOG_INFO, "USBBase ReadyForWorkThread finish dataFd[STREAM_WORK]:%d, sid:%s",
        hSession->dataFd[STREAM_WORK], sessionIdMaskStr.c_str());
    return true;
};

USBHead* HdcUSBBase::BuildPacketHeader(uint32_t sessionId, uint8_t option, uint32_t dataSize)
{
    USBHead* head = new USBHead;
    head->sessionId = htonl(sessionId);
    head->flag[0] = usbPacketFlag[0];
    head->flag[1] = usbPacketFlag[1];
    head->option = option;
    head->dataSize = htonl(dataSize);
    return head;
}

// USB big data stream, block transmission, mainly to prevent accidental data packets from writing through EP port,
// inserting the send queue causes the program to crash
int HdcUSBBase::SendUSBBlock(HSession hSession, uint8_t *data, const int length)
{
    int childRet = 0;
    int ret = ERR_IO_FAIL;
    StartTraceScope("HdcUSBBase::SendUSBBlock");
    std::lock_guard<std::mutex> lock(hSession->hUSB->lockSendUsbBlock);
    USBHead* header = BuildPacketHeader(hSession->sessionId, USB_OPTION_HEADER, length);
    do {
        if (hSession->hUSB->wMaxPacketSizeSend == 0) {
            WRITE_LOG(LOG_FATAL, "SendUSBBlock: wMaxPacketSizeSend is 0, invalid USB configuration");
            break;
        }
        if ((SendUSBRaw(hSession, reinterpret_cast<uint8_t*>(header), sizeof(USBHead))) <= 0) {
            WRITE_LOG(LOG_FATAL, "SendUSBRaw index failed");
            break;
        }
        if ((childRet = SendUSBRaw(hSession, data, length)) <= 0) {
            WRITE_LOG(LOG_FATAL, "SendUSBRaw body failed");
            break;
        }
        if (childRet > 0 && (childRet % hSession->hUSB->wMaxPacketSizeSend == 0)) {
            // win32 send ZLP will block winusb driver and LIBUSB_TRANSFER_ADD_ZERO_PACKET not effect
            // so, we send dummy packet to prevent zero packet generate
            USBHead* dummy = BuildPacketHeader(hSession->sessionId, 0, 0);
            if ((SendUSBRaw(hSession, reinterpret_cast<uint8_t*>(dummy), sizeof(USBHead))) <= 0) {
                WRITE_LOG(LOG_FATAL, "SendUSBRaw dummy failed");
                delete dummy;
                break;
            }
            delete dummy;
        }
        ret = length;
    } while (false);
    delete header;
    return ret;
}

bool HdcUSBBase::IsUsbPacketHeader(uint8_t *ioBuf, int ioBytes)
{
    StartTraceScope("HdcUSBBase::IsUsbPacketHeader");
    if (ioBytes != sizeof(USBHead)) {
        return false;
    }
    USBHead *usbPayloadHeader = reinterpret_cast<struct USBHead *>(ioBuf);
    uint32_t maybeSize = ntohl(usbPayloadHeader->dataSize);
    if (memcmp(usbPayloadHeader->flag, usbPacketFlag.c_str(), usbPacketFlag.size())) {
        return false;
    }

    if ((maybeSize == 0) || (usbPayloadHeader->option & USB_OPTION_HEADER)) {
        return true;
    }
    return false;
}

void HdcUSBBase::PreSendUsbSoftReset(HSession hSession, uint32_t sessionIdOld)
{
    StartTraceScope("HdcUSBBase::PreSendUsbSoftReset");
    HUSB hUSB = hSession->hUSB;
    if (hSession->serverOrDaemon && !hUSB->resetIO) {
        std::lock_guard<std::mutex> lock(hUSB->lockSendUsbBlock);
        WRITE_LOG(LOG_WARN, "SendToHdcStream check, sessionId not matched");
        USBHead* header = BuildPacketHeader(sessionIdOld, USB_OPTION_RESET, 0);
        if (SendUSBRaw(hSession, reinterpret_cast<uint8_t*>(header), sizeof(USBHead)) <= 0) {
            WRITE_LOG(LOG_FATAL, "PreSendUsbSoftReset send failed");
        }
        hUSB->resetIO = true;
        delete header;
    }
}

int HdcUSBBase::CheckPacketOption(HSession hSession, uint8_t *appendData, int dataSize)
{
    HUSB hUSB = hSession->hUSB;
    // special short packet
    USBHead *header = reinterpret_cast<USBHead *>(appendData);
    header->sessionId = ntohl(header->sessionId);
    header->dataSize = ntohl(header->dataSize);
    if (header->sessionId != hSession->sessionId) {
        // Only server do it here, daemon 'SendUsbSoftReset' no use
        // hilog + ctrl^C to reproduction scene
        //
        // Because the USB-reset API does not work on all platforms, the last session IO data may be
        // recveived, we need to ignore it.
        WRITE_LOG(LOG_WARN, "CheckPacketOption softreset header->sessionId:%s sessionId:%s",
            Hdc::MaskSessionIdToString(header->sessionId).c_str(),
            Hdc::MaskSessionIdToString(hSession->sessionId).c_str());
        PreSendUsbSoftReset(hSession, header->sessionId);
        return 0;
    }
    if (header->option & USB_OPTION_HEADER) {
        // header packet
        hUSB->payloadSize = header->dataSize;
    }
    // soft ZLP
    return hUSB->payloadSize;
}

// return value: <0 error; = 0 all finish; >0 need size
int HdcUSBBase::SendToHdcStream(HSession hSession, HdcStream *stream, uint8_t *appendData, int dataSize)
{
    StartTraceScope("HdcUSBBase::SendToHdcStream");
    int childRet = 0;
    HUSB hUSB = hSession->hUSB;
    if (IsUsbPacketHeader(appendData, dataSize)) {
        return CheckPacketOption(hSession, appendData, dataSize);
    }
    if (hUSB->payloadSize <= static_cast<uint32_t>(childRet)) {
        // last session data
        WRITE_LOG(LOG_WARN, "SendToHdcStream softreset dataSize:%d payloadSize:%u childRet:%d",
            dataSize, hUSB->payloadSize, childRet);
        PreSendUsbSoftReset(hSession, 0);  // 0 == reset current
        return 0;
    }
    if ((childRet = UsbToHdcProtocol(stream, appendData, dataSize)) < 0) {
        if (childRet == ERR_IO_PAUSED) {
            // write queue high-water mark: the packet is parked upstream,
            // payloadSize is intentionally not consumed
            return ERR_IO_PAUSED;
        }
        WRITE_LOG(LOG_FATAL, "Error usb send to stream dataSize:%d", dataSize);
        return ERR_IO_FAIL;
    }
    hUSB->payloadSize -= static_cast<uint32_t>(childRet);
    return hUSB->payloadSize;
}

}
