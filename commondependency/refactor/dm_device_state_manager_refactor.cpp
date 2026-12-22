/*
 * Copyright (c) 2022-2025 Huawei Device Co., Ltd.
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

#include "dm_device_state_manager_refactor.h"

#include <pthread.h>
#include <securec.h>

#include <algorithm>
#include <chrono>
#include <set>
#include <unordered_set>
#include <vector>

#include "dm_anonymous.h"
#include "dm_constants.h"
#include "dm_crypto.h"
#include "dm_device_info.h"
#include "dm_log.h"
#include "deviceprofile_connector.h"

namespace OHOS {
namespace DistributedHardware {
namespace {
const uint32_t DM_EVENT_QUEUE_CAPACITY = 20;
const uint32_t DM_EVENT_WAIT_TIMEOUT = 2;
const uint32_t AUTH_ONCE_STATE_TIMER_MAX = 500;
constexpr const char* THREAD_LOOP = "ThreadLoop";
constexpr const char* STATE_TIMER_PREFIX = "deviceManagerTimer:stateTimer_";
constexpr const char* FILED_AUTHORIZED_APP_LIST = "authorizedAppList";

void ClearSensitiveString(std::string &sensitiveStr)
{
    if (!sensitiveStr.empty()) {
        (void)memset_s(const_cast<char *>(sensitiveStr.data()), sensitiveStr.size(), 0, sensitiveStr.size());
    }
    sensitiveStr.clear();
}

void ClearAppList(std::vector<std::string> &appList)
{
    for (auto &item : appList) {
        ClearSensitiveString(item);
    }
    appList.clear();
}

std::string GetLocalUdidString()
{
    char localUdid[DEVICE_UUID_LENGTH] = {0};
    if (GetDevUdid(localUdid, DEVICE_UUID_LENGTH) != 0) {
        LOGE("GetDevUdid failed.");
        return "";
    }
    return std::string(localUdid);
}

std::string BuildStateTimerKey(const std::string &peerUdid, int32_t peerUserId, int32_t localUserId)
{
    return peerUdid + "_" + std::to_string(peerUserId) + "_" + std::to_string(localUserId);
}

std::string BuildStateTimerName(const std::string &peerUdid, int32_t peerUserId, int32_t localUserId)
{
    std::string sha256UdidHash = Crypto::Sha256(peerUdid);
    return std::string(STATE_TIMER_PREFIX) + sha256UdidHash + "_" + std::to_string(peerUserId) +
        "_" + std::to_string(localUserId);
}

void RemoveTokenIdsFromAppList(const std::unordered_set<int64_t> &tokenIds, std::vector<std::string> &appList)
{
    for (auto tokenId : tokenIds) {
        auto iter = std::find(appList.begin(), appList.end(), std::to_string(tokenId));
        if (iter != appList.end()) {
            appList.erase(iter);
        }
    }
}
} // namespace

DmDeviceStateManager::DmDeviceStateManager(std::shared_ptr<SoftbusConnector> softbusConnector,
    std::shared_ptr<IDeviceManagerServiceListener> listener, std::shared_ptr<HiChainConnector> hiChainConnector,
    std::shared_ptr<HiChainAuthConnector> hiChainAuthConnector)
    : softbusConnector_(softbusConnector), listener_(listener), hiChainConnector_(hiChainConnector),
    hiChainAuthConnector_(hiChainAuthConnector), decisionSoName_("libdevicemanagerext_decision.z.so")
{
    StartEventThread();
    LOGI("constructor");
}

DmDeviceStateManager::~DmDeviceStateManager()
{
    LOGI("destructor");
    if (softbusConnector_ != nullptr) {
        softbusConnector_->UnRegisterSoftbusStateCallback();
    }
    StopEventThread();
}

int32_t DmDeviceStateManager::RegisterSoftbusStateCallback()
{
    if (softbusConnector_ != nullptr) {
        return softbusConnector_->RegisterSoftbusStateCallback(shared_from_this());
    }
    return DM_OK;
}

void DmDeviceStateManager::SaveOnlineDeviceInfo(const DmDeviceInfo &info)
{
    LOGI("begin, deviceId = %{public}s", GetAnonyString(std::string(info.deviceId)).c_str());
    std::string udid;
    if (SoftbusConnector::GetUdidByNetworkId(info.networkId, udid) == DM_OK) {
        std::string uuid;
        DmDeviceInfo saveInfo = info;
        SoftbusConnector::GetUuidByNetworkId(info.networkId, uuid);
        {
            std::lock_guard<ffrt::mutex> mutexLock(remoteDeviceInfosMutex_);
            remoteDeviceInfos_[uuid] = saveInfo;
            stateDeviceInfos_[udid] = saveInfo;
        }
        LOGI("complete, networkId = %{public}s, udid = %{public}s, uuid = %{public}s",
             GetAnonyString(std::string(info.networkId)).c_str(),
             GetAnonyString(udid).c_str(), GetAnonyString(uuid).c_str());
    }
}

void DmDeviceStateManager::DeleteOfflineDeviceInfo(const DmDeviceInfo &info)
{
    LOGI("begin, deviceId = %{public}s", GetAnonyString(std::string(info.deviceId)).c_str());
    {
        std::lock_guard<ffrt::mutex> mutexLock(remoteDeviceInfosMutex_);
        EraseDeviceFromInfos(remoteDeviceInfos_, info.deviceId, "remoteDeviceInfos");
        EraseDeviceFromInfos(stateDeviceInfos_, info.deviceId, "stateDeviceInfos");
    }
    std::lock_guard<std::mutex> mutexLock(notifyEventInfosMutex_);
    EraseDeviceFromInfos(notifyEventInfos_, info.deviceId, "notifyEventInfos_");
}

void DmDeviceStateManager::EraseDeviceFromInfos(std::map<std::string, DmDeviceInfo> &deviceInfos,
    const std::string &deviceId, const std::string &logTag)
{
    for (auto iter : deviceInfos) {
        if (std::string(iter.second.deviceId) == deviceId) {
            deviceInfos.erase(iter.first);
            LOGI("Delete %{public}s complete", logTag.c_str());
            break;
        }
    }
}

void DmDeviceStateManager::OnDeviceOnline(std::string deviceId, int32_t authForm)
{
    HandleDeviceOnline(deviceId, authForm);
}

#ifdef CAR_DEVICE_ENABLE
void DmDeviceStateManager::OnDeviceOnline(std::string deviceId, int32_t authForm, const PeerDevInfo &peerDevInfo)
{
    (void)peerDevInfo;
    HandleDeviceOnline(deviceId, authForm);
}
#endif

void DmDeviceStateManager::HandleDeviceOnline(std::string deviceId, int32_t authForm)
{
    CHECK_NULL_VOID(softbusConnector_);
    std::string uuid = "";
    DmDeviceInfo devInfo = softbusConnector_->GetDeviceInfoByDeviceId(deviceId, uuid);
    if (devInfo.deviceId[0] == '\0') {
        LOGE("deviceId is empty.");
        return;
    }
    LOGI("deviceId: %{public}s, uuid: %{public}s", GetAnonyString(deviceId).c_str(), GetAnonyString(uuid).c_str());
    devInfo.authForm = static_cast<DmAuthForm>(authForm);
    SaveOnlineDeviceInfos(devInfo, deviceId, uuid);
    std::vector<ProcessInfo> processInfoVec = softbusConnector_->GetProcessInfo();
    ProcessDeviceStateChange(DEVICE_STATE_ONLINE, devInfo, processInfoVec, true);
    softbusConnector_->ClearProcessInfo();
}

void DmDeviceStateManager::SaveOnlineDeviceInfos(const DmDeviceInfo &devInfo, const std::string &deviceId,
    const std::string &uuid)
{
    std::lock_guard<ffrt::mutex> mutexLock(remoteDeviceInfosMutex_);
    if (stateDeviceInfos_.find(deviceId) == stateDeviceInfos_.end()) {
        stateDeviceInfos_[deviceId] = devInfo;
    }
    if (remoteDeviceInfos_.find(uuid) == remoteDeviceInfos_.end()) {
        remoteDeviceInfos_[uuid] = devInfo;
    }
}

void DmDeviceStateManager::OnDeviceOffline(std::string deviceId, const bool isOnline)
{
    LOGI("deviceId = %{public}s", GetAnonyString(deviceId).c_str());
    CHECK_NULL_VOID(softbusConnector_);
    DmDeviceInfo devInfo;
    {
        std::lock_guard<ffrt::mutex> mutexLock(remoteDeviceInfosMutex_);
        if (stateDeviceInfos_.find(deviceId) == stateDeviceInfos_.end()) {
            LOGE("not find deviceId");
            return;
        }
        devInfo = stateDeviceInfos_[deviceId];
    }
    std::vector<ProcessInfo> processInfoVec = softbusConnector_->GetProcessInfo();
    ProcessDeviceStateChange(DEVICE_STATE_OFFLINE, devInfo, processInfoVec, isOnline);
    softbusConnector_->ClearProcessInfo();
}

#ifdef CAR_DEVICE_ENABLE
std::string DmDeviceStateManager::GetUdidHashByNetworkId(const std::string &networkId, std::string &peerUdid)
{
    if (softbusConnector_ == nullptr) {
        LOGE("softbusConnector_ is nullpter!");
        return "";
    }
    int32_t ret = softbusConnector_->GetUdidByNetworkId(networkId.c_str(), peerUdid);
    if (ret != DM_OK) {
        LOGE("GetUdidByNetworkId failed ret: %{public}d", ret);
        return "";
    }
    return softbusConnector_->GetDeviceUdidHashByUdid(peerUdid);
}

void DmDeviceStateManager::HandleDeviceStatusChange(DmDeviceState devState, DmDeviceInfo &devInfo,
    const bool isOnline)
{
    if (devState == DEVICE_STATE_ONLINE) {
        HandleOnline(devState, devInfo, isOnline);
    } else if (devState == DEVICE_STATE_OFFLINE) {
        HandleOffline(devState, devInfo, isOnline);
    } else {
        HandleDeviceInfoChanged(devInfo, devState, isOnline);
    }
}

void DmDeviceStateManager::HandleDeviceInfoChanged(DmDeviceInfo &devInfo, DmDeviceState devState,
    const bool isOnline)
{
    std::string peerUdid = "";
    std::string udidHash = GetUdidHashByNetworkId(devInfo.networkId, peerUdid);
    if (memcpy_s(devInfo.deviceId, DM_MAX_DEVICE_ID_LEN, udidHash.c_str(), udidHash.length()) != 0) {
        LOGE("get deviceId: %{public}s failed", GetAnonyString(udidHash).c_str());
    } else {
        std::vector<ProcessInfo> processInfoVec = GetForegroundProcessInfos();
        HandleDeviceStatusChange(devState, devInfo, processInfoVec, peerUdid, isOnline);
    }
    ClearSensitiveString(udidHash);
}

std::vector<ProcessInfo> DmDeviceStateManager::GetForegroundProcessInfos()
{
    std::vector<int32_t> foregroundUserIds;
    MultipleUserConnector::GetForegroundUserIds(foregroundUserIds);
    std::vector<ProcessInfo> processInfoVec;
    for (const auto &it : foregroundUserIds) {
        std::string localAccountId = MultipleUserConnector::GetAccountIdByUserId(it);
        ProcessInfo processInfo;
        processInfo.pkgName = std::string(DM_PKG_NAME);
        processInfo.userId = it;
        processInfo.accountId = localAccountId;
        processInfoVec.push_back(processInfo);
    }
    return processInfoVec;
}

void DmDeviceStateManager::HandleOnline(DmDeviceState devState, DmDeviceInfo &devInfo, const bool isOnline)
{
    LOGI("networkId: %{public}s.", GetAnonyString(devInfo.networkId).c_str());
    CHECK_NULL_VOID(softbusConnector_);
    std::string trustDeviceId = "";
    if (softbusConnector_->GetUdidByNetworkId(devInfo.networkId, trustDeviceId) != DM_OK) {
        LOGE("get udid failed.");
        return;
    }
    std::string udisHash = softbusConnector_->GetDeviceUdidHashByUdid(trustDeviceId);
    if (memcpy_s(devInfo.deviceId, DM_MAX_DEVICE_ID_LEN, udisHash.c_str(), udisHash.length()) != 0) {
        LOGE("get deviceId: %{public}s failed", GetAnonyString(udisHash).c_str());
        return;
    }
    ClearSensitiveString(udisHash);
    std::string requestDeviceId = GetLocalUdidString();
    if (requestDeviceId.empty()) {
        return;
    }
    std::vector<int32_t> foregroundUserIds;
    MultipleUserConnector::GetForegroundUserIds(foregroundUserIds);
    for (const auto &it : foregroundUserIds) {
        ProcessOnlineUserBind(it, trustDeviceId, requestDeviceId, devInfo, devState, isOnline);
    }
    ClearSensitiveString(trustDeviceId);
    ClearSensitiveString(requestDeviceId);
}

void DmDeviceStateManager::ProcessOnlineUserBind(int32_t userId, const std::string &trustDeviceId,
    const std::string &requestDeviceId, DmDeviceInfo &devInfo, DmDeviceState devState, const bool isOnline)
{
    std::string localAccountId = MultipleUserConnector::GetAccountIdByUserId(userId);
    uint32_t bindType = DeviceProfileConnector::GetInstance().CheckBindType(trustDeviceId, requestDeviceId,
        userId, localAccountId, devInfo);
    LOGI("The online device bind type is %{public}" PRIu32" ", bindType);
    ProcessInfo processInfo;
    processInfo.pkgName = std::string(DM_PKG_NAME);
    processInfo.userId = userId;
    processInfo.accountId = localAccountId;
    SetOnlineProcessInfo(bindType, processInfo, devInfo, requestDeviceId, trustDeviceId, devState, isOnline);
}

void DmDeviceStateManager::SetOnlineProcessInfo(const uint32_t &bindType, ProcessInfo &processInfo,
    DmDeviceInfo &devInfo, const std::string &requestDeviceId, const std::string &trustDeviceId,
    DmDeviceState devState, const bool isOnline)
{
    std::vector<ProcessInfo> processInfoVec;
    if (!ClassifyOnlineProcessInfo(bindType, processInfo, devInfo, requestDeviceId, trustDeviceId,
        processInfoVec)) {
        return;
    }
    LOGI("HandleOnline success deviceId: %{public}s, authForm: %{public}d.",
        GetAnonyString(devInfo.deviceId).c_str(), devInfo.authForm);
    HandleDeviceStatusChange(devState, devInfo, processInfoVec, trustDeviceId, isOnline);
}

bool DmDeviceStateManager::ClassifyOnlineProcessInfo(const uint32_t &bindType, ProcessInfo &processInfo,
    DmDeviceInfo &devInfo, const std::string &requestDeviceId, const std::string &trustDeviceId,
    std::vector<ProcessInfo> &processInfoVec)
{
    if (bindType == IDENTICAL_ACCOUNT_TYPE) {
        devInfo.authForm = DmAuthForm::IDENTICAL_ACCOUNT;
        processInfoVec.push_back(processInfo);
    } else if (bindType == DEVICE_PEER_TO_PEER_TYPE) {
        devInfo.authForm = DmAuthForm::PEER_TO_PEER;
        processInfoVec.push_back(processInfo);
    } else if (bindType == DEVICE_ACROSS_ACCOUNT_TYPE) {
        devInfo.authForm = DmAuthForm::ACROSS_ACCOUNT;
        processInfoVec.push_back(processInfo);
    } else if (bindType == APP_PEER_TO_PEER_TYPE || bindType == SERVICE_PEER_TO_PEER_TYPE) {
        FillAclProcessInfos(requestDeviceId, trustDeviceId, processInfo, processInfoVec);
        devInfo.authForm = DmAuthForm::PEER_TO_PEER;
    } else if (bindType == APP_ACROSS_ACCOUNT_TYPE || bindType == SERVICE_ACROSS_ACCOUNT_TYPE) {
        FillAclProcessInfos(requestDeviceId, trustDeviceId, processInfo, processInfoVec);
        devInfo.authForm = DmAuthForm::ACROSS_ACCOUNT;
    } else if (bindType == SHARE_TYPE) {
        devInfo.authForm = DmAuthForm::SHARE;
        processInfoVec.push_back(processInfo);
    } else if (bindType == INVALIED_TYPE) {
        LOGE("bindType is invaild.");
        return false;
    }
    return true;
}

void DmDeviceStateManager::FillAclProcessInfos(const std::string &requestDeviceId,
    const std::string &trustDeviceId, const ProcessInfo &processInfo, std::vector<ProcessInfo> &processInfoVec)
{
    processInfoVec = DeviceProfileConnector::GetInstance().GetProcessInfoFromAcl(requestDeviceId,
        trustDeviceId, processInfo);
    std::set<ProcessInfo> processInfoSet(processInfoVec.begin(), processInfoVec.end());
    processInfoVec.assign(processInfoSet.begin(), processInfoSet.end());
}

void DmDeviceStateManager::HandleOfflineForUser(DmDeviceInfo &devInfo, const OfflineHandleParam &param)
{
    ProcessInfo processInfo;
    processInfo.pkgName = std::string(DM_PKG_NAME);
    processInfo.userId = param.userId;
    processInfo.accountId = param.localAccountId;
    uint32_t bindType = DeviceProfileConnector::GetInstance().CheckBindType(param.trustDeviceId,
        param.requestDeviceId, param.userId, param.localAccountId, devInfo);
    LOGI("The offline device bind type is %{public}" PRIu32"", bindType);
    std::map<int32_t, int32_t> userIdAndBindLevel =
        DeviceProfileConnector::GetInstance().GetUserIdAndBindLevel(param.userId, param.localAccountId,
            param.requestDeviceId, param.trustDeviceId, devInfo);
    if (userIdAndBindLevel.empty() || userIdAndBindLevel.find(processInfo.userId) == userIdAndBindLevel.end()) {
        userIdAndBindLevel[processInfo.userId] = INVALIED_TYPE;
    }
    std::vector<ProcessInfo> processInfoVec;
    for (const auto &item : userIdAndBindLevel) {
        LOGI("userId: %{public}d, BindLevel: %{public}" PRIu32, item.first, item.second);
        FillOfflineProcessInfos(bindType, item.first, item.second, processInfo, devInfo, processInfoVec);
        HandleDeviceStatusChange(param.devState, devInfo, processInfoVec, param.trustDeviceId, param.isOnline);
    }
}

void DmDeviceStateManager::FillOfflineProcessInfos(const uint32_t bindType, int32_t itemUserId,
    int32_t itemBindLevel, ProcessInfo processInfo, DmDeviceInfo &devInfo,
    std::vector<ProcessInfo> &processInfoVec)
{
    if (static_cast<uint32_t>(itemBindLevel) == INVALIED_TYPE) {
        LOGI("The offline device is identical account bind type.");
        devInfo.authForm = DmAuthForm::IDENTICAL_ACCOUNT;
        processInfo.userId = itemUserId;
        processInfoVec.push_back(processInfo);
    } else if (static_cast<uint32_t>(itemBindLevel) == USER && bindType == SHARE_TYPE) {
        LOGI("The offline device is device bind level and share bind type.");
        devInfo.authForm = DmAuthForm::SHARE;
        processInfo.userId = itemUserId;
        processInfoVec.push_back(processInfo);
    } else if (static_cast<uint32_t>(itemBindLevel) == USER && bindType != SHARE_TYPE) {
        LOGI("The offline device is device bind type.");
        devInfo.authForm = DmAuthForm::PEER_TO_PEER;
        processInfo.userId = itemUserId;
        processInfoVec.push_back(processInfo);
    } else if (static_cast<uint32_t>(itemBindLevel) == SERVICE ||
        static_cast<uint32_t>(itemBindLevel) == APP) {
        LOGI("The offline device is PEER_TO_PEER_TYPE bind type, %{public}" PRIu32, itemBindLevel);
        CHECK_NULL_VOID(listener_);
        std::set<ProcessInfo> processInfoSet = listener_->GetAlreadyOnlineProcess();
        processInfoVec.assign(processInfoSet.begin(), processInfoSet.end());
    }
}

void DmDeviceStateManager::HandleOffline(DmDeviceState devState, DmDeviceInfo &devInfo, const bool isOnline)
{
    std::string trustDeviceId = GetUdidByNetWorkId(std::string(devInfo.networkId));
    LOGI("deviceStateMgr Udid: %{public}s", GetAnonyString(trustDeviceId).c_str());
    if (trustDeviceId == "") {
        LOGE("not get udid in deviceStateMgr.");
        return;
    }
    CHECK_NULL_VOID(softbusConnector_);
    std::string udisHash = softbusConnector_->GetDeviceUdidHashByUdid(trustDeviceId);
    if (memcpy_s(devInfo.deviceId, DM_MAX_DEVICE_ID_LEN, udisHash.c_str(), udisHash.length()) != 0) {
        return;
    }
    ClearSensitiveString(udisHash);
    std::string requestDeviceId = GetLocalUdidString();
    if (requestDeviceId.empty()) {
        return;
    }
    std::vector<int32_t> foregroundUserIds;
    MultipleUserConnector::GetForegroundUserIds(foregroundUserIds);
    for (const auto &it : foregroundUserIds) {
        std::string localAccountId = MultipleUserConnector::GetAccountIdByUserId(it);
        OfflineHandleParam param = {it, localAccountId, trustDeviceId, requestDeviceId, devState, isOnline};
        HandleOfflineForUser(devInfo, param);
    }
    ClearSensitiveString(trustDeviceId);
    ClearSensitiveString(requestDeviceId);
}
#endif

void DmDeviceStateManager::HandleDeviceStatusChange(DmDeviceState devState, DmDeviceInfo &devInfo,
    std::vector<ProcessInfo> &processInfoVec, const std::string &peerUdid, const bool isOnline)
{
    LOGI("Handle device status change: devState=%{public}d, deviceId=%{public}s.", devState,
        GetAnonyString(devInfo.deviceId).c_str());
    switch (devState) {
        case DEVICE_STATE_ONLINE:
            HandleDeviceOnlineState(devInfo, processInfoVec, isOnline);
            break;
        case DEVICE_STATE_OFFLINE:
            HandleDeviceOfflineState(devInfo, processInfoVec, peerUdid, isOnline);
            break;
        case DEVICE_INFO_CHANGED:
            ChangeDeviceInfo(devInfo);
            ProcessDeviceStateChange(devState, devInfo, processInfoVec, isOnline);
            break;
        default:
            LOGE("unknown device state = %{public}d", devState);
            break;
    }
}

void DmDeviceStateManager::HandleDeviceOnlineState(const DmDeviceInfo &devInfo,
    std::vector<ProcessInfo> &processInfoVec, const bool isOnline)
{
    RegisterOffLineTimer(devInfo);
    SaveOnlineDeviceInfo(devInfo);
    // need implement in the future
    // DmDistributedHardwareLoad::GetInstance().LoadDistributedHardwareFwk();
    ProcessDeviceStateChange(DEVICE_STATE_ONLINE, devInfo, processInfoVec, isOnline);
}

void DmDeviceStateManager::HandleDeviceOfflineState(const DmDeviceInfo &devInfo,
    std::vector<ProcessInfo> &processInfoVec, const std::string &peerUdid, const bool isOnline)
{
    StartOffLineTimer(peerUdid);
    DeleteOfflineDeviceInfo(devInfo);
    if (softbusConnector_ != nullptr) {
        std::string udid;
        softbusConnector_->GetUdidByNetworkId(devInfo.networkId, udid);
        softbusConnector_->EraseUdidFromMap(udid);
    }
    ProcessDeviceStateChange(DEVICE_STATE_OFFLINE, devInfo, processInfoVec, isOnline);
}

void DmDeviceStateManager::ProcessDeviceStateChange(const DmDeviceState devState, const DmDeviceInfo &devInfo,
    std::vector<ProcessInfo> &processInfoVec, const bool isOnline)
{
    LOGI("begin, devState = %{public}d networkId: %{public}s.", devState, GetAnonyString(devInfo.networkId).c_str());
    CHECK_NULL_VOID(softbusConnector_);
    CHECK_NULL_VOID(listener_);
    std::string localUdid = GetLocalUdidString();
    if (localUdid.empty()) {
        return;
    }
    std::unordered_set<int64_t> remoteTokenIds;
    std::string udid = softbusConnector_->GetDeviceUdidByUdidHash(devInfo.deviceId);
    DeviceProfileConnector::GetInstance().GetRemoteTokenIds(localUdid, udid, remoteTokenIds);
    ClearSensitiveString(localUdid);
    ClearSensitiveString(udid);
    std::unordered_set<int64_t> remoteServiceIds;
    LOGI("remoteServiceIds size: %{public}zu", remoteServiceIds.size());
    for (const auto &item : processInfoVec) {
        if (item.pkgName.empty()) {
            continue;
        }
        LOGI("pkgName = %{public}s", item.pkgName.c_str());
        if (!remoteServiceIds.empty() && devState == DEVICE_STATE_ONLINE) {
            std::vector<int64_t> remoteServiceIdVec(remoteServiceIds.begin(), remoteServiceIds.end());
            listener_->OnDeviceStateChange(item, devState, devInfo, remoteServiceIdVec);
        } else {
            listener_->OnDeviceStateChange(item, devState, devInfo, isOnline);
        }
    }
}

void DmDeviceStateManager::OnDbReady(const std::string &pkgName, const std::string &uuid)
{
    LOGI("function is called with pkgName: %{public}s and uuid = %{public}s",
         pkgName.c_str(), GetAnonyString(uuid).c_str());
    if (pkgName.empty() || uuid.empty()) {
        LOGE("On db ready pkgName is empty or uuid is empty");
        return;
    }
    DmDeviceInfo saveInfo;
    {
        std::lock_guard<ffrt::mutex> mutexLock(remoteDeviceInfosMutex_);
        auto iter = remoteDeviceInfos_.find(uuid);
        if (iter == remoteDeviceInfos_.end()) {
            LOGE("complete not find uuid: %{public}s", GetAnonyString(uuid).c_str());
            return;
        }
        saveInfo = iter->second;
    }
    CHECK_NULL_VOID(listener_);
    DmDeviceState state = DEVICE_INFO_READY;
    ProcessInfo processInfo;
    processInfo.pkgName = pkgName;
    processInfo.userId = MultipleUserConnector::GetFirstForegroundUserId();
    listener_->OnDeviceStateChange(processInfo, state, saveInfo, true);
}

void DmDeviceStateManager::RegisterOffLineTimer(const DmDeviceInfo &deviceInfo)
{
    CHECK_NULL_VOID(softbusConnector_);
    std::string peerUdid;
    int32_t ret = softbusConnector_->GetUdidByNetworkId(deviceInfo.networkId, peerUdid);
    if (ret != DM_OK) {
        LOGE("fail to get udid by networkId: %{public}s", GetAnonyString(deviceInfo.networkId).c_str());
        return;
    }
    int32_t localUserId = MultipleUserConnector::GetCurrentAccountUserID();
    LOGI("Register offline timer for udid: %{public}s, localUserId: %{public}d",
        GetAnonyString(peerUdid).c_str(), localUserId);
    std::unordered_set<int32_t> peerUserIds =
        DeviceProfileConnector::GetInstance().GetActiveAuthOncePeerUserId(peerUdid, localUserId);
    if (peerUserIds.empty()) {
        LOGE("fail to get peerUserId by peerUdid:%{public}s and localUserId:%{public}d",
            GetAnonyString(peerUdid).c_str(), localUserId);
        return;
    }
    std::lock_guard<ffrt::mutex> mutexLock(timerMapMutex_);
    if (timer_ == nullptr) {
        timer_ = std::make_shared<DmTimer>();
    }
    for (const auto &peerUserId : peerUserIds) {
        RegisterStateTimerEntry(peerUdid, peerUserId, localUserId);
    }
}

void DmDeviceStateManager::RegisterStateTimerEntry(const std::string &peerUdid, int32_t peerUserId,
    int32_t localUserId)
{
    std::string key = BuildStateTimerKey(peerUdid, peerUserId, localUserId);
    auto iter = stateTimerInfoMap_.find(key);
    if (iter != stateTimerInfoMap_.end()) {
        timer_->DeleteTimer(iter->second.timerName);
        stateTimerInfoMap_.erase(iter);
    }
    if (stateTimerInfoMap_.size() > AUTH_ONCE_STATE_TIMER_MAX) {
        LOGW("stateTimerInfoMap_ size more than limit, peerUdid:%{public}s, peerUserId:%{public}d,"
            " localUserId:%{public}d", GetAnonyString(peerUdid).c_str(), peerUserId, localUserId);
        return;
    }
    std::string timerName = BuildStateTimerName(peerUdid, peerUserId, localUserId);
    StateTimerInfo stateTimer = {
        .timerName = timerName,
        .peerUdid = peerUdid,
        .peerUserId = peerUserId,
        .localUserId = localUserId,
        .isStart = false,
    };
    stateTimerInfoMap_[key] = stateTimer;
}

void DmDeviceStateManager::StartOffLineTimer(const std::string &peerUdid)
{
    std::unordered_set<AuthOnceAclInfo, AuthOnceAclInfoHash> authOnceAclInfos =
        DeviceProfileConnector::GetInstance().GetAuthOnceAclInfos(peerUdid);
    if (authOnceAclInfos.empty()) {
        LOGE("fail to get peerUserId and localUserId by peerUdid:%{public}s", GetAnonyString(peerUdid).c_str());
        return;
    }
    std::lock_guard<ffrt::mutex> mutexLock(timerMapMutex_);
    if (timer_ == nullptr) {
        timer_ = std::make_shared<DmTimer>();
    }
    for (const auto &item : authOnceAclInfos) {
        LOGI("Start offline timer for peerUdid:%{public}s, peerUserId:%{public}d, localUserId:%{public}d",
            GetAnonyString(peerUdid).c_str(), item.peerUserId, item.localUserId);
        std::string key = BuildStateTimerKey(peerUdid, item.peerUserId, item.localUserId);
        auto iter = stateTimerInfoMap_.find(key);
        if (iter == stateTimerInfoMap_.end() || iter->second.isStart) {
            continue;
        }
        timer_->StartTimer(iter->second.timerName, OFFLINE_TIMEOUT, [this] (std::string name) {
            DmDeviceStateManager::DeleteTimeOutGroup(name);
        });
        iter->second.isStart = true;
    }
}

void DmDeviceStateManager::DeleteTimeOutGroup(const std::string &timerName)
{
    LOGI("start timerName:%{public}s", timerName.c_str());
    std::lock_guard<ffrt::mutex> mutexLock(timerMapMutex_);
    if (hiChainConnector_ == nullptr || softbusConnector_ == nullptr) {
        LOGW("hiChainConnector_ or softbusConnector_ is nullptr");
        return;
    }
    auto iter = FindStateTimerInfo(timerName);
    if (iter == stateTimerInfoMap_.end()) {
        LOGW("not found by timerName:%{public}s", timerName.c_str());
        return;
    }
    StateTimerInfo timerInfo = iter->second;
    if (IsDeviceOnlineAndAclActive(timerInfo)) {
        LOGW("device is online and status is acive peerUdid:%{public}s, peerUserId:%{public}d,"
            " localUserId:%{public}d", GetAnonyString(timerInfo.peerUdid).c_str(), timerInfo.peerUserId,
            timerInfo.localUserId);
        iter->second.isStart = false;
        return;
    }
    RemoveTimeOutGroupByTimerInfo(iter, timerInfo);
}

std::map<std::string, StateTimerInfo>::iterator DmDeviceStateManager::FindStateTimerInfo(
    const std::string &timerName)
{
    auto iter = stateTimerInfoMap_.begin();
    for (; iter != stateTimerInfoMap_.end(); iter++) {
        if (iter->second.timerName == timerName) {
            break;
        }
    }
    return iter;
}

bool DmDeviceStateManager::IsDeviceOnlineAndAclActive(const StateTimerInfo &timerInfo)
{
    bool isOnline = softbusConnector_->CheckIsOnline(timerInfo.peerUdid);
    bool isActive = DeviceProfileConnector::GetInstance().AuthOnceAclIsActive(timerInfo.peerUdid,
        timerInfo.peerUserId, timerInfo.localUserId);
    return isOnline && isActive;
}

void DmDeviceStateManager::RemoveTimeOutGroupByTimerInfo(std::map<std::string, StateTimerInfo>::iterator iter,
    StateTimerInfo &timerInfo)
{
    LOGI("remove hichain group with peerUdid:%{public}s, peerUserId:%{public}d, localUserId:%{public}d",
        GetAnonyString(timerInfo.peerUdid).c_str(), timerInfo.peerUserId, timerInfo.localUserId);
    hiChainConnector_->DeleteTimeOutGroup(timerInfo.peerUdid, timerInfo.localUserId);
    DeleteGroupByDP(timerInfo.peerUdid, timerInfo.peerUserId, timerInfo.localUserId);
    DmOfflineParam offlineParam;
    uint32_t allAclCnt = DeviceProfileConnector::GetInstance().DeleteTimeOutAcl(timerInfo.peerUdid,
        timerInfo.peerUserId, timerInfo.localUserId, offlineParam);
    if (allAclCnt > 0 && allAclCnt == static_cast<uint32_t>(offlineParam.needDelAclInfos.size())) {
        DeleteCredential(offlineParam, timerInfo.peerUdid, timerInfo.localUserId);
    }
    DeleteSkCredAndAcl(offlineParam.needDelAclInfos);
    stateTimerInfoMap_.erase(iter);
    ClearSensitiveString(timerInfo.peerUdid);
}

void DmDeviceStateManager::DeleteCredential(const DmOfflineParam &offlineParam, const std::string &peerUdid,
    int32_t localUserId)
{
    if (offlineParam.skIdVec.empty()) {
        CHECK_NULL_VOID(hiChainAuthConnector_);
        hiChainAuthConnector_->DeleteCredential(peerUdid, localUserId, offlineParam.peerUserId);
    }
}

int32_t DmDeviceStateManager::DeleteSkCredAndAcl(const std::vector<DmAclIdParam> &acls)
{
    LOGI("start.");
    int32_t ret = DM_OK;
    if (acls.empty()) {
        return ret;
    }
    CHECK_NULL_RETURN(hiChainAuthConnector_, ERR_DM_POINT_NULL);
    for (auto item : acls) {
        ret = DeviceProfileConnector::GetInstance().DeleteSessionKey(item.userId, item.skId);
        if (ret != DM_OK) {
            LOGE("DeleteSessionKey err, userId:%{public}d, skId:%{public}d, ret:%{public}d", item.userId, item.skId,
                ret);
        }
        DeleteCredential(item);
        DeviceProfileConnector::GetInstance().DeleteAccessControlById(item.accessControlId);
    }
    return ret;
}

void DmDeviceStateManager::DeleteCredential(const DmAclIdParam &acl)
{
    LOGI("by acl start.");
    CHECK_NULL_VOID(hiChainAuthConnector_);
    JsonObject credJson;
    int32_t ret = hiChainAuthConnector_->QueryCredInfoByCredId(acl.userId, acl.credId, credJson);
    if (ret != DM_OK || !credJson.Contains(acl.credId)) {
        LOGE("err, ret:%{public}d", ret);
        return;
    }
    if (!credJson[acl.credId].Contains(FILED_AUTHORIZED_APP_LIST)) {
        DeleteCredentialByCredId(acl.userId, acl.credId);
        return;
    }
    std::vector<std::string> appList;
    credJson[acl.credId][FILED_AUTHORIZED_APP_LIST].Get(appList);
    RemoveTokenIdsFromAppList(acl.tokenIds, appList);
    UpdateOrDeleteCredentialByAppList(acl, appList);
}

void DmDeviceStateManager::DeleteCredentialByCredId(int32_t userId, const std::string &credId)
{
    int32_t ret = hiChainAuthConnector_->DeleteCredential(userId, credId);
    if (ret != DM_OK) {
        LOGE("DeletecredId err, ret:%{public}d", ret);
    }
}

void DmDeviceStateManager::UpdateOrDeleteCredentialByAppList(const DmAclIdParam &acl,
    std::vector<std::string> &appList)
{
    if (appList.empty()) {
        DeleteCredentialByCredId(acl.userId, acl.credId);
        ClearAppList(appList);
        return;
    }
    int32_t ret = hiChainAuthConnector_->UpdateCredential(acl.credId, acl.userId, appList);
    if (ret != DM_OK) {
        LOGE("UpdateCredential err, ret:%{public}d", ret);
    }
    ClearAppList(appList);
}

void DmDeviceStateManager::DeleteOffLineTimer(const std::string &peerUdid)
{
    int32_t localUserId = MultipleUserConnector::GetCurrentAccountUserID();
    if (timer_ == nullptr || peerUdid.empty()) {
        return;
    }
    std::unordered_set<int32_t> peerUserIds =
        DeviceProfileConnector::GetInstance().GetActiveAuthOncePeerUserId(peerUdid, localUserId);
    if (peerUserIds.empty()) {
        LOGE("fail to get peerUserId by peerUdid and localUserId");
        return;
    }
    std::lock_guard<ffrt::mutex> mutexLock(timerMapMutex_);
    for (const auto &peerUserId : peerUserIds) {
        std::string key = BuildStateTimerKey(peerUdid, peerUserId, localUserId);
        auto iter = stateTimerInfoMap_.find(key);
        if (iter == stateTimerInfoMap_.end()) {
            continue;
        }
        timer_->DeleteTimer(iter->second.timerName);
        stateTimerInfoMap_.erase(iter);
    }
}

void DmDeviceStateManager::StartEventThread()
{
    LOGD("begin");
    eventTask_.threadRunning_.store(true);
    eventTask_.queueThread_ = std::thread([this]() { this->ThreadLoop(); });
    LOGD("complete");
}

void DmDeviceStateManager::StopEventThread()
{
    LOGI("begin");
    eventTask_.threadRunning_.store(false);
    eventTask_.queueCond_.notify_all();
    eventTask_.queueFullCond_.notify_all();
    if (eventTask_.queueThread_.joinable()) {
        eventTask_.queueThread_.join();
    }
    LOGI("complete");
}
} // namespace DistributedHardware
} // namespace OHOS
