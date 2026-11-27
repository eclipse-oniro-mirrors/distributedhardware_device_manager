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

#ifndef OHOS_HICHAIN_CONNECTOR_REFACTOR_H
#define OHOS_HICHAIN_CONNECTOR_REFACTOR_H

#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

#include "device_auth.h"
#include "device_auth_defines.h"
#include "dm_device_info.h"
#include "hichain_connector_callback.h"
#include "json_object.h"
#include "dm_single_instance.h"

namespace OHOS {
namespace DistributedHardware {
struct GroupInfo {
    std::string groupName;
    std::string groupId;
    std::string groupOwner;
    int32_t groupType {0};
    int32_t groupVisibility {0};
    std::string userId;

    GroupInfo() : groupName(""), groupId(""), groupOwner(""),
        groupType(0), groupVisibility(0), userId("")
    {
    }
};

enum class AuthFormPriority {
    PRIORITY_PEER_TO_PEER = 0,
    PRIORITY_ACROSS_ACCOUNT = 1,
    PRIORITY_IDENTICAL_ACCOUNT = 2,
};

void FromJson(const JsonItemObject &jsonObject, GroupInfo &groupInfo);

class HiChainConnector {
public:
    static bool onTransmit(int64_t requestId, const uint8_t *data,
        uint32_t dataLen);
    static void onFinish(int64_t requestId, int operationCode,
        const char *returnData);
    static void onError(int64_t requestId, int operationCode,
        int errorCode, const char *errorReturn);
    static char *onRequest(int64_t requestId, int operationCode,
        const char *reqParams);

    HiChainConnector();
    ~HiChainConnector();

    int32_t RegisterHiChainCallback(
        std::shared_ptr<IHiChainConnectorCallback> callback);
    int32_t UnRegisterHiChainCallback();
    int32_t CreateGroup(int64_t requestId,
        const std::string &groupName);
    int32_t CreateGroup(int64_t requestId, int32_t authType,
        const std::string &userId, JsonObject &jsonOutObj);
    int32_t AddMember(const std::string &deviceId,
        const std::string &connectInfo);
    int32_t DelMemberFromGroup(const std::string &groupId,
        const std::string &deviceId);
    int32_t DeleteGroup(std::string &groupId);
    int32_t DeleteGroup(const int32_t userId,
        std::string &groupId);
    int32_t DeleteGroup(int64_t requestId_,
        const std::string &userId, const int32_t authType);
    bool IsDevicesInP2PGroup(const std::string &hostDevice,
        const std::string &peerDevice);
    int32_t GetRelatedGroups(const std::string &deviceId,
        std::vector<GroupInfo> &groupList);
    bool GetGroupInfo(const std::string &queryParams,
        std::vector<GroupInfo> &groupList);
    bool GetGroupInfo(const int32_t userId,
        const std::string &queryParams,
        std::vector<GroupInfo> &groupList);
    bool GetGroupInfoExt(const int32_t userId,
        const std::string &queryParams,
        std::vector<GroupInfo> &groupList);
    bool GetGroupInfoCommon(const int32_t userId,
        const std::string &queryParams, const char* pkgName,
        std::vector<GroupInfo> &groupList);
    DmAuthForm GetGroupType(const std::string &deviceId);
    int32_t DeleteTimeOutGroup(const std::string &peerUdid,
        int32_t userId);
    int32_t RegisterHiChainGroupCallback(
        const std::shared_ptr<IDmGroupResCallback> &callback);
    int32_t UnRegisterHiChainGroupCallback();
    int32_t getRegisterInfo(const std::string &queryParams,
        std::string &returnJsonStr);
    int32_t addMultiMembers(const int32_t groupType,
        const std::string &userId,
        const JsonObject &jsonDeviceList);
    int32_t deleteMultiMembers(const int32_t groupType,
        const std::string &userId,
        const JsonObject &jsonDeviceList);
    std::vector<std::string> GetTrustedDevices(
        const std::string &localDeviceUdid);
    int32_t addMultiMembersExt(
        const std::string &credentialInfo);
    void DeleteAllGroup(int32_t userId);
    void DeleteAllGroup(int32_t userId,
        const std::string &remoteUdid);
    int32_t GetRelatedGroups(int32_t userId,
        const std::string &deviceId,
        std::vector<GroupInfo> &groupList);
    int32_t GetRelatedGroupsExt(const std::string &deviceId,
        std::vector<GroupInfo> &groupList);
    int32_t GetRelatedGroupsExt(int32_t userId,
        const std::string &deviceId,
        std::vector<GroupInfo> &groupList);
    int32_t DeleteGroupExt(const std::string &groupId);
    int32_t DeleteGroupExt(int32_t userId,
        const std::string &groupId);
    int32_t GetRelatedGroupsCommon(const std::string &deviceId,
        const char* pkgName,
        std::vector<GroupInfo> &groupList);
    int32_t GetRelatedGroupsCommon(int32_t userId,
        const std::string &deviceId, const char* pkgName,
        std::vector<GroupInfo> &groupList);
    void DeleteAllGroupByUdid(const std::string &udid);
    int32_t DeleteGroupByACL(
        std::vector<std::pair<int32_t, std::string>> &delACLInfoVec,
        std::vector<int32_t> &userIdVec);
    bool IsNeedDelete(std::string &groupName, int32_t userId,
        std::vector<std::pair<int32_t, std::string>> &delACLInfoVec);
    void DeleteHoDevice(const std::string &peerUdid,
        const std::vector<int32_t> &foreGroundUserIds,
        const std::vector<int32_t> &backGroundUserIds);

private:
    int64_t GenRequestId();
    int32_t SyncGroups(std::string deviceId,
        std::vector<std::string> &remoteGroupIdList);
    int32_t GetSyncGroupList(
        std::vector<GroupInfo> &groupList,
        std::vector<std::string> &syncGroupList);
    std::string GetConnectPara(std::string deviceId,
        std::string reqDeviceId);
    bool IsGroupCreated(std::string groupName,
        GroupInfo &groupInfo);

private:
    const DeviceGroupManager *deviceGroupManager_ = nullptr;
    DeviceAuthCallback deviceAuthCallback_ {};
    static std::shared_ptr<IHiChainConnectorCallback>
        hiChainConnectorCallback_;
    static std::shared_ptr<IDmGroupResCallback>
        hiChainResCallback_;
    static int32_t networkStyle_;
};
} // namespace DistributedHardware
} // namespace OHOS
#endif // OHOS_HICHAIN_CONNECTOR_REFACTOR_H