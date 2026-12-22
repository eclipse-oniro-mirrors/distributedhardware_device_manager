/*
 * Copyright (c) 2023-2025 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef OHOS_DM_DEVICE_STATE_MANAGER_REFACTOR_H
#define OHOS_DM_DEVICE_STATE_MANAGER_REFACTOR_H

#include <atomic>
#include <condition_variable>
#include <map>
#include <memory>
#include <mutex>
#include <queue>
#include <string>
#include <thread>
#include <vector>

#include "dm_timer.h"
#include "hichain_auth_connector.h"
#include "hichain_connector.h"
#include "idevice_manager_service_listener.h"
#include "multiple_user_connector.h"
#include "softbus_connector.h"
#include "deviceprofile_connector.h"
#include "ffrt.h"

namespace OHOS {
namespace DistributedHardware {
#define OFFLINE_TIMEOUT 300
struct StateTimerInfo {
    std::string timerName;
    std::string peerUdid;
    int32_t peerUserId;
    int32_t localUserId;
    bool isStart;
};

class NotifyEvent {
public:
    NotifyEvent(int32_t eventId, const std::string &deviceId) : eventId_(eventId), deviceId_(deviceId) {};
    ~NotifyEvent() {};

    int32_t GetEventId() const
    {
        return eventId_;
    };
    std::string GetDeviceId() const
    {
        return deviceId_;
    };
private:
    int32_t eventId_;
    std::string deviceId_;
};

typedef struct NotifyTask {
    std::thread queueThread_;
    std::condition_variable queueCond_;
    std::condition_variable queueFullCond_;
    std::mutex queueMtx_;
    std::queue<std::shared_ptr<NotifyEvent>> queue_;
    std::atomic<bool> threadRunning_ { false };
} NotifyTask;

class DmDeviceStateManager final : public ISoftbusStateCallback,
                                   public std::enable_shared_from_this<DmDeviceStateManager> {
public:
    DmDeviceStateManager(std::shared_ptr<SoftbusConnector> softbusConnector,
                         std::shared_ptr<IDeviceManagerServiceListener> listener,
                         std::shared_ptr<HiChainConnector> hiChainConnector,
                         std::shared_ptr<HiChainAuthConnector> hiChainAuthConnector);
    ~DmDeviceStateManager();

    void SaveOnlineDeviceInfo(const DmDeviceInfo &info);
    void DeleteOfflineDeviceInfo(const DmDeviceInfo &info);
    void HandleDeviceStatusChange(DmDeviceState devState, DmDeviceInfo &devInfo,
        std::vector<ProcessInfo> &processInfoVec, const std::string &peerUdid, const bool isOnline);
    void OnDbReady(const std::string &pkgName, const std::string &uuid);
    int32_t RegisterSoftbusStateCallback();
    void OnDeviceOnline(std::string deviceId, int32_t authForm);
#ifdef CAR_DEVICE_ENABLE
    void OnDeviceOnline(std::string deviceId, int32_t authForm, const PeerDevInfo &peerDevInfo);
#endif
    void OnDeviceOffline(std::string deviceId, const bool isOnline);
    void DeleteOffLineTimer(const std::string &peerUdid);
#ifdef CAR_DEVICE_ENABLE
    struct OfflineHandleParam {
        int32_t userId;
        std::string localAccountId;
        std::string trustDeviceId;
        std::string requestDeviceId;
        DmDeviceState devState;
        bool isOnline;
    };
    void HandleDeviceStatusChange(DmDeviceState devState, DmDeviceInfo &devInfo, const bool isOnline);
    void HandleOnline(DmDeviceState devState, DmDeviceInfo &devInfo, const bool isOnline);
    void HandleOffline(DmDeviceState devState, DmDeviceInfo &devInfo, const bool isOnline);
    void HandleOfflineForUser(DmDeviceInfo &devInfo, const OfflineHandleParam &param);
    std::string GetUdidHashByNetworkId(const std::string &networkId, std::string &peerUdid);
    void SetOnlineProcessInfo(const uint32_t &bindType, ProcessInfo &processInfo,
        DmDeviceInfo &devInfo, const std::string &requestDeviceId, const std::string &trustDeviceId,
        DmDeviceState devState, const bool isOnline);
#endif
private:
    void StartEventThread();
    void StopEventThread();
    void RegisterOffLineTimer(const DmDeviceInfo &deviceInfo);
    void StartOffLineTimer(const std::string &peerUdid);
    void DeleteTimeOutGroup(const std::string &timerName);
    void DeleteCredential(const DmOfflineParam &offlineParam, const std::string &peerUdid, int32_t localUserId);
    int32_t DeleteSkCredAndAcl(const std::vector<DmAclIdParam> &acls);
    void DeleteCredential(const DmAclIdParam &acl);
    void ProcessDeviceStateChange(const DmDeviceState devState, const DmDeviceInfo &devInfo,
        std::vector<ProcessInfo> &processInfoVec, const bool isOnline);
    void HandleDeviceOnline(std::string deviceId, int32_t authForm);
    void SaveOnlineDeviceInfos(const DmDeviceInfo &devInfo, const std::string &deviceId,
        const std::string &uuid);
    void EraseDeviceFromInfos(std::map<std::string, DmDeviceInfo> &deviceInfos, const std::string &deviceId,
        const std::string &logTag);
    void HandleDeviceOnlineState(const DmDeviceInfo &devInfo, std::vector<ProcessInfo> &processInfoVec,
        const bool isOnline);
    void HandleDeviceOfflineState(const DmDeviceInfo &devInfo, std::vector<ProcessInfo> &processInfoVec,
        const std::string &peerUdid, const bool isOnline);
    void RegisterStateTimerEntry(const std::string &peerUdid, int32_t peerUserId, int32_t localUserId);
    std::map<std::string, StateTimerInfo>::iterator FindStateTimerInfo(const std::string &timerName);
    bool IsDeviceOnlineAndAclActive(const StateTimerInfo &timerInfo);
    void RemoveTimeOutGroupByTimerInfo(std::map<std::string, StateTimerInfo>::iterator iter,
        StateTimerInfo &timerInfo);
    void DeleteCredentialByCredId(int32_t userId, const std::string &credId);
    void UpdateOrDeleteCredentialByAppList(const DmAclIdParam &acl, std::vector<std::string> &appList);
#ifdef CAR_DEVICE_ENABLE
    void HandleDeviceInfoChanged(DmDeviceInfo &devInfo, DmDeviceState devState, const bool isOnline);
    std::vector<ProcessInfo> GetForegroundProcessInfos();
    void ProcessOnlineUserBind(int32_t userId, const std::string &trustDeviceId,
        const std::string &requestDeviceId, DmDeviceInfo &devInfo, DmDeviceState devState,
        const bool isOnline);
    void FillOfflineProcessInfos(const uint32_t bindType, int32_t itemUserId, int32_t itemBindLevel,
        ProcessInfo processInfo, DmDeviceInfo &devInfo, std::vector<ProcessInfo> &processInfoVec);
    bool ClassifyOnlineProcessInfo(const uint32_t &bindType, ProcessInfo &processInfo, DmDeviceInfo &devInfo,
        const std::string &requestDeviceId, const std::string &trustDeviceId,
        std::vector<ProcessInfo> &processInfoVec);
    void FillAclProcessInfos(const std::string &requestDeviceId, const std::string &trustDeviceId,
        const ProcessInfo &processInfo, std::vector<ProcessInfo> &processInfoVec);
#endif
private:
    ffrt::mutex timerMapMutex_;
    ffrt::mutex remoteDeviceInfosMutex_;
    std::shared_ptr<SoftbusConnector> softbusConnector_;
    std::shared_ptr<IDeviceManagerServiceListener> listener_;
    std::map<std::string, DmDeviceInfo> remoteDeviceInfos_;
    std::map<std::string, DmDeviceInfo> stateDeviceInfos_;
    std::map<std::string, StateTimerInfo> stateTimerInfoMap_;
    std::shared_ptr<DmTimer> timer_;
    std::shared_ptr<HiChainConnector> hiChainConnector_;
    std::shared_ptr<HiChainAuthConnector> hiChainAuthConnector_;
    std::string decisionSoName_;
    NotifyTask eventTask_;
    std::mutex notifyEventInfosMutex_;
    std::map<std::string, DmDeviceInfo> notifyEventInfos_;
};
} // namespace DistributedHardware
} // namespace OHOS
#endif // OHOS_DM_DEVICE_STATE_MANAGER_REFACTOR_H
