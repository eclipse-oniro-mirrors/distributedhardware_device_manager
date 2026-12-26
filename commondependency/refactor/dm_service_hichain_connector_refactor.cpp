/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include "dm_service_hichain_connector_refactor.h"

#include <cstdlib>
#include <ctime>
#include <functional>
#include <securec.h>

#include "dm_anonymous.h"
#include "dm_constants.h"
#include "dm_crypto.h"
#include "dm_dfx_constants.h"
#include "dm_hisysevent.h"
#include "dm_log.h"
#include "dm_random.h"
#include "dm_radar_helper.h"
#include "json_object.h"
#include "multiple_user_connector.h"
#include "parameter.h"
#include "unistd.h"

namespace OHOS {
namespace DistributedHardware {
const int32_t CREDENTIAL_NETWORK = 1;
const int32_t DELAY_TIME_MS = 10000; // 10ms
const int32_t FIELD_EXPIRE_TIME_VALUE = 7;
const int32_t SAME_ACCOUNT = 1;

constexpr const char* DM_CREATE_GROUP_SUCCESS = "DM_CREATE_GROUP_SUCCESS";
constexpr const char* DM_CREATE_GROUP_FAILED = "DM_CREATE_GROUP_FAILED";
constexpr const char* DM_CREATE_GROUP_SUCCESS_MSG = "dm create group success.";
constexpr const char* DM_CREATE_GROUP_FAILED_MSG = "dm create group failed.";

constexpr const char* FIELD_CREDENTIAL = "credential";
constexpr const char* FIELD_OPERATION_CODE = "operationCode";
constexpr const char* FIELD_META_NODE_TYPE = "metaNodeType";
constexpr const char* FIELD_TYPE = "TType";
constexpr const char* DM_SERVICE = "ohos.distributedhardware.devicemanagerservice";

namespace {
constexpr int32_t CREATE_GROUP_ACTION = 0;
constexpr int32_t DELETE_GROUP_ACTION = 1;

bool TryGetStringField(const JsonItemObject &jsonObject, const char *key, std::string &value)
{
    if (!jsonObject.Contains(key) || !jsonObject.At(key).IsString()) {
        return false;
    }
    value = jsonObject.At(key).Get<std::string>();
    return true;
}

bool TryGetInt32Field(const JsonItemObject &jsonObject, const char *key, int32_t &value)
{
    if (!jsonObject.Contains(key) || !jsonObject.At(key).IsNumberInteger()) {
        return false;
    }
    value = jsonObject.At(key).Get<int32_t>();
    return true;
}

bool GetCurrentOsAccountUserId(int32_t &userId)
{
    userId = MultipleUserConnector::GetCurrentAccountUserID();
    if (userId < 0) {
        LOGE("get current process account user id failed");
        return false;
    }
    return true;
}

std::string BuildGroupQueryParams(int32_t groupType)
{
    JsonObject jsonObject;
    jsonObject[FIELD_GROUP_TYPE] = groupType;
    return jsonObject.Dump();
}

const DmGroupInfo *FindGroupByUserId(const std::vector<DmGroupInfo> &groupList, const std::string &userId)
{
    for (const auto &groupInfo : groupList) {
        if (groupInfo.userId == userId) {
            return &groupInfo;
        }
    }
    return nullptr;
}

bool HasOtherGroupOwners(const std::vector<DmGroupInfo> &groupList, const std::string &userId)
{
    for (const auto &groupInfo : groupList) {
        if (groupInfo.userId != userId) {
            return true;
        }
    }
    return false;
}

bool CopyDeviceList(const JsonObject &source, JsonObject &destination)
{
    if (!source.Contains(FIELD_DEVICE_LIST)) {
        return false;
    }
    std::string deviceListStr = source[FIELD_DEVICE_LIST].Dump();
    JsonObject deviceList(JsonCreateType::JSON_CREATE_TYPE_ARRAY);
    deviceList.Parse(deviceListStr);
    destination.Insert(FIELD_DEVICE_LIST, deviceList);
    return true;
}

void ClearSensitiveString(std::string &value)
{
    if (value.empty()) {
        return;
    }
    (void)memset_s(const_cast<char*>(value.data()), value.size(), 0, value.size());
    value.clear();
}
} // namespace

//LCOV_EXCL_START
void FromJson(const JsonItemObject &jsonObject, DmGroupInfo &groupInfo)
{
    std::string stringValue;
    if (TryGetStringField(jsonObject, FIELD_GROUP_NAME, stringValue)) {
        groupInfo.groupName = stringValue;
    }
    if (TryGetStringField(jsonObject, FIELD_GROUP_ID, stringValue)) {
        groupInfo.groupId = stringValue;
    }
    if (TryGetStringField(jsonObject, FIELD_GROUP_OWNER, stringValue)) {
        groupInfo.groupOwner = stringValue;
    }
    if (TryGetStringField(jsonObject, FIELD_USER_ID, stringValue)) {
        groupInfo.userId = stringValue;
    }

    int32_t intValue = 0;
    if (TryGetInt32Field(jsonObject, FIELD_GROUP_TYPE, intValue)) {
        groupInfo.groupType = intValue;
    }
    if (TryGetInt32Field(jsonObject, FIELD_GROUP_VISIBILITY, intValue)) {
        groupInfo.groupVisibility = intValue;
    }
}

std::shared_ptr<IDmServiceGroupResCallback> DmServiceHiChainConnector::hiChainResCallback_ = nullptr;
int32_t DmServiceHiChainConnector::networkStyle_ = CREDENTIAL_NETWORK;
bool g_createGroupFlag = false;
bool g_deleteGroupFlag = false;
bool g_groupIsRedundance = false;

DmServiceHiChainConnector::DmServiceHiChainConnector()
{
    LOGI("constructor");
    InitDeviceAuthService();
    deviceAuthCallback_ = {.onTransmit = nullptr,
                           .onSessionKeyReturned = nullptr,
                           .onFinish = DmServiceHiChainConnector::OnFinish,
                           .onError = DmServiceHiChainConnector::OnError,
                           .onRequest = nullptr};
    deviceGroupManager_ = GetGmInstance();
    if (deviceGroupManager_ == nullptr) {
        LOGE("[HICHAIN]failed to init group manager.");
        return;
    }
    int32_t ret = deviceGroupManager_->regCallback(DM_SERVICE, &deviceAuthCallback_);
    if (ret != HC_SUCCESS) {
        LOGE("[HICHAIN]fail to register callback to hachain with ret:%{public}d.", ret);
        return;
    }
    LOGI("success.");
}

DmServiceHiChainConnector::~DmServiceHiChainConnector()
{
    DestroyDeviceAuthService();
    LOGI("start");
}

void DmServiceHiChainConnector::NotifyGroupResult(int64_t requestId, int32_t operationCode,
    const std::string &data)
{
    if (networkStyle_ != CREDENTIAL_NETWORK || hiChainResCallback_ == nullptr) {
        return;
    }
    if (operationCode == GroupOperationCode::GROUP_CREATE) {
        hiChainResCallback_->OnGroupResult(requestId, CREATE_GROUP_ACTION, data);
        g_createGroupFlag = true;
        return;
    }
    if (operationCode == GroupOperationCode::GROUP_DISBAND) {
        if (!g_groupIsRedundance) {
            hiChainResCallback_->OnGroupResult(requestId, DELETE_GROUP_ACTION, data);
        }
        g_deleteGroupFlag = true;
    }
}

void DmServiceHiChainConnector::OnFinish(int64_t requestId, int operationCode, const char *returnData)
{
    std::string data = (returnData != nullptr) ? std::string(returnData) : "";
    LOGI("reqId:%{public}" PRId64 ", operation:%{public}d", requestId, operationCode);
    if (operationCode == GroupOperationCode::GROUP_CREATE) {
        LOGI("Create group success");
        if (!DmRadarHelper::GetInstance().ReportAuthCreateGroupCb(
            "onFinish", static_cast<int32_t>(StageRes::STAGE_SUCC))) {
            LOGE("ReportAuthCreateGroupCb failed");
        }
        SysEventWrite(std::string(DM_CREATE_GROUP_SUCCESS), DM_HISYEVENT_BEHAVIOR,
            std::string(DM_CREATE_GROUP_SUCCESS_MSG));
    } else if (operationCode == GroupOperationCode::GROUP_DISBAND) {
        LOGI("Disband group success");
    }
    NotifyGroupResult(requestId, operationCode, data);
    ClearSensitiveString(data);
}

void DmServiceHiChainConnector::OnError(int64_t requestId, int operationCode, int errorCode,
    const char *errorReturn)
{
    std::string data = (errorReturn != nullptr) ? std::string(errorReturn) : "";
    LOGI("reqId:%{public}" PRId64 ", operation:%{public}d, errorCode:%{public}d.",
        requestId, operationCode, errorCode);
    if (operationCode == GroupOperationCode::GROUP_CREATE) {
        LOGE("Create group failed");
        if (!DmRadarHelper::GetInstance().ReportAuthCreateGroupCb(
            "onError", static_cast<int32_t>(StageRes::STAGE_FAIL))) {
            LOGE("ReportAuthCreateGroupCb failed");
        }
        SysEventWrite(std::string(DM_CREATE_GROUP_FAILED), DM_HISYEVENT_BEHAVIOR,
            std::string(DM_CREATE_GROUP_FAILED_MSG));
    } else if (operationCode == GroupOperationCode::GROUP_DISBAND) {
        LOGE("Disband group failed");
    }
    NotifyGroupResult(requestId, operationCode, data);
    ClearSensitiveString(data);
}

std::string DmServiceHiChainConnector::GetJsonStr(const JsonObject &jsonObj, const std::string &key)
{
    if (!IsString(jsonObj, key)) {
        LOGE("User string key not exist!");
        return "";
    }
    return jsonObj[key].Get<std::string>();
}

int32_t DmServiceHiChainConnector::GetJsonInt(const JsonObject &jsonObj, const std::string &key)
{
    if (!IsInt32(jsonObj, key)) {
        LOGE("User string key not exist!");
        return ERR_DM_FAILED;
    }
    return jsonObj[key].Get<int32_t>();
}
//LCOV_EXCL_STOP

int32_t DmServiceHiChainConnector::QueryGroupInfo(int32_t userId, const std::string &queryParams,
    const char *pkgName, std::string &groupInfoJson)
{
    if (deviceGroupManager_ == nullptr) {
        LOGE("deviceGroupManager_ is null");
        return ERR_DM_FAILED;
    }
    char *groupVec = nullptr;
    uint32_t num = 0;
    int32_t ret = deviceGroupManager_->getGroupInfo(userId, pkgName, queryParams.c_str(), &groupVec, &num);
    if (ret != 0) {
        LOGE("[HICHAIN]fail to get group info with ret:%{public}d.", ret);
        deviceGroupManager_->destroyInfo(&groupVec);
        return ERR_DM_FAILED;
    }
    if (groupVec == nullptr) {
        LOGE("[HICHAIN]return groups info point is nullptr");
        return ERR_DM_FAILED;
    }
    if (num == 0) {
        LOGE("[HICHAIN]return groups info number is zero.");
        deviceGroupManager_->destroyInfo(&groupVec);
        return ERR_DM_FAILED;
    }
    LOGI("groupNum(%{public}u)", num);
    groupInfoJson = std::string(groupVec);
    deviceGroupManager_->destroyInfo(&groupVec);
    return DM_OK;
}

bool DmServiceHiChainConnector::GetGroupInfoCommon(const int32_t userId, const std::string &queryParams,
    const char* pkgName, std::vector<DmGroupInfo> &groupList)
{
    std::string relatedGroups;
    if (QueryGroupInfo(userId, queryParams, pkgName, relatedGroups) != DM_OK) {
        return false;
    }
    JsonObject jsonObject(relatedGroups);
    if (jsonObject.IsDiscarded()) {
        LOGE("returnGroups parse error");
        return false;
    }
    if (!jsonObject.IsArray()) {
        LOGE("json string is not array.");
        return false;
    }
    std::vector<DmGroupInfo> groupInfos;
    jsonObject.Get(groupInfos);
    if (groupInfos.empty()) {
        LOGE("group failed, groupInfos is empty.");
        return false;
    }
    groupList = groupInfos;
    return true;
}

bool DmServiceHiChainConnector::GetGroupInfo(const int32_t userId, const std::string &queryParams,
    std::vector<DmGroupInfo> &groupList)
{
    return GetGroupInfoCommon(userId, queryParams, DM_SERVICE, groupList);
}

bool DmServiceHiChainConnector::GetGroupInfo(const std::string &queryParams,
    std::vector<DmGroupInfo> &groupList)
{
    int32_t userId = -1;
    if (!GetCurrentOsAccountUserId(userId)) {
        return false;
    }
    return GetGroupInfo(userId, queryParams, groupList);
}

//LCOV_EXCL_START
int32_t DmServiceHiChainConnector::GetGroupIdExt(const std::string &userId, const int32_t groupType,
    std::string &groupId, std::string &groupOwner)
{
    std::vector<DmGroupInfo> groupList;
    if (!GetGroupInfo(BuildGroupQueryParams(groupType), groupList)) {
        LOGE("failed to get device join groups");
        return ERR_DM_FAILED;
    }
    const DmGroupInfo *groupInfo = FindGroupByUserId(groupList, userId);
    if (groupInfo == nullptr) {
        return ERR_DM_FAILED;
    }
    LOGI("groupinfo.groupId:%{public}s", GetAnonyString(groupInfo->groupId).c_str());
    groupId = groupInfo->groupId;
    groupOwner = groupInfo->groupOwner;
    return DM_OK;
}

int32_t DmServiceHiChainConnector::ParseRemoteCredentialExt(const std::string &credentialInfo,
    std::string &params, std::string &groupOwner)
{
    LOGI("start.");
    JsonObject jsonObject(credentialInfo);
    if (jsonObject.IsDiscarded()) {
        LOGE("CredentialInfo string not a json type.");
        return ERR_DM_FAILED;
    }
    int32_t authType = GetJsonInt(jsonObject, AUTH_TYPE);
    if (authType != SAME_ACCOUNT) {
        LOGE("Failed to get userId.");
        return ERR_DM_FAILED;
    }
    int32_t groupType = IDENTICAL_ACCOUNT_GROUP;
    std::string userId = GetJsonStr(jsonObject, FIELD_USER_ID);
    std::string groupId;
    if (GetGroupIdExt(userId, groupType, groupId, groupOwner) != DM_OK) {
        LOGE("Failed to get groupid");
        return ERR_DM_FAILED;
    }
    JsonObject jsonObj;
    jsonObj[FIELD_GROUP_TYPE] = groupType;
    jsonObj[FIELD_GROUP_ID] = groupId;
    jsonObj[FIELD_USER_ID] = userId;
    jsonObj[FIELD_CREDENTIAL_TYPE] = GetJsonInt(jsonObject, FIELD_CREDENTIAL_TYPE);
    jsonObj[FIELD_OPERATION_CODE] = GetJsonInt(jsonObject, FIELD_OPERATION_CODE);
    jsonObj[FIELD_META_NODE_TYPE] = GetJsonStr(jsonObject, FIELD_TYPE);
    if (!CopyDeviceList(jsonObject, jsonObj)) {
        LOGE("Credentialdata or authType string key not exist!");
        return ERR_DM_FAILED;
    }
    params = jsonObj.Dump();
    return DM_OK;
}

int32_t DmServiceHiChainConnector::AddMultiMembersExt(const std::string &credentialInfo)
{
    if (deviceGroupManager_ == nullptr) {
        LOGE("deviceGroupManager_ is nullptr.");
        return ERR_DM_INPUT_PARA_INVALID;
    }
    std::string addParams;
    std::string groupOwner;
    if (ParseRemoteCredentialExt(credentialInfo, addParams, groupOwner) != DM_OK) {
        LOGE("AddMultiMembers ParseRemoteCredentialExt failed!");
        return ERR_DM_FAILED;
    }
    int32_t osAccountUserId = -1;
    if (!GetCurrentOsAccountUserId(osAccountUserId)) {
        return ERR_DM_FAILED;
    }
    int32_t ret = deviceGroupManager_->addMultiMembersToGroup(osAccountUserId, groupOwner.c_str(),
        addParams.c_str());
    if (ret != DM_OK) {
        LOGE("[HICHAIN]fail to add member to hichain group with ret:%{public}d.", ret);
        ClearSensitiveString(addParams);
        return ret;
    }
    ClearSensitiveString(addParams);
    return DM_OK;
}
//LCOV_EXCL_STOP

bool DmServiceHiChainConnector::IsRedundanceGroup(const std::string &userId,
    int32_t authType, std::vector<DmGroupInfo> &groupList)
{
    int32_t osAccountUserId = -1;
    if (!GetCurrentOsAccountUserId(osAccountUserId)) {
        return false;
    }
    if (!GetGroupInfo(osAccountUserId, BuildGroupQueryParams(authType), groupList)) {
        return false;
    }
    return HasOtherGroupOwners(groupList, userId);
}

bool DmServiceHiChainConnector::WaitForGroupOperation(const bool &flag, const char *operation)
{
    int32_t tickTimes = 0;
    while (!flag) {
        usleep(DELAY_TIME_MS);
        if (++tickTimes > SERVICE_INIT_TRY_MAX_NUM) {
            LOGE("failed to %{public}s because timeout!", operation);
            return false;
        }
    }
    return true;
}

//LCOV_EXCL_START
int32_t DmServiceHiChainConnector::DeleteGroup(std::string &groupId)
{
    int64_t requestId = GenRandLongLong(MIN_REQUEST_ID, MAX_REQUEST_ID);
    JsonObject jsonObj;
    jsonObj[FIELD_GROUP_ID] = groupId;
    std::string disbandParams = jsonObj.Dump();
    int32_t userId = -1;
    if (!GetCurrentOsAccountUserId(userId)) {
        return ERR_DM_FAILED;
    }
    int32_t ret = deviceGroupManager_->deleteGroup(userId, requestId, DM_SERVICE, disbandParams.c_str());
    ClearSensitiveString(disbandParams);
    if (ret != 0) {
        LOGE("[HICHAIN]fail to delete group with ret:%{public}d.", ret);
        return ERR_DM_FAILED;
    }
    return DM_OK;
}

void DmServiceHiChainConnector::DeleteRedundanceGroup(std::string &userId)
{
    g_deleteGroupFlag = false;
    DeleteGroup(userId);
    (void)WaitForGroupOperation(g_deleteGroupFlag, "delete group");
}
//LCOV_EXCL_STOP

void DmServiceHiChainConnector::DealRedundanceGroup(const std::string &userId, int32_t authType)
{
    g_groupIsRedundance = false;
    std::vector<DmGroupInfo> groupList;
    if (!IsRedundanceGroup(userId, authType, groupList)) {
        return;
    }
    LOGI("IsRedundanceGroup");
    g_groupIsRedundance = true;
    for (const auto &groupInfo : groupList) {
        if (groupInfo.userId != userId) {
            std::string groupOwner = groupInfo.userId;
            DeleteRedundanceGroup(groupOwner);
        }
    }
    g_groupIsRedundance = false;
}

int32_t DmServiceHiChainConnector::CreateGroup(int64_t requestId, int32_t authType,
    const std::string &userId, JsonObject &jsonOutObj)
{
    LOGI("start.");
    if (deviceGroupManager_ == nullptr) {
        LOGE("group manager is null, requestId %{public}" PRId64, requestId);
        return ERR_DM_INPUT_PARA_INVALID;
    }
    DealRedundanceGroup(userId, authType);
    networkStyle_ = CREDENTIAL_NETWORK;
    LOGI("requestId %{public}" PRId64, requestId);
    char localDeviceId[DEVICE_UUID_LENGTH] = {0};
    GetDevUdid(localDeviceId, DEVICE_UUID_LENGTH);
    JsonObject jsonObj;
    jsonObj[FIELD_GROUP_TYPE] = authType;
    jsonObj[FIELD_USER_ID] = userId;
    jsonObj.Insert(FIELD_CREDENTIAL, jsonOutObj);
    jsonObj[FIELD_DEVICE_ID] = std::string(localDeviceId);
    jsonObj[FIELD_USER_TYPE] = 0;
    jsonObj[FIELD_GROUP_VISIBILITY] = GROUP_VISIBILITY_PUBLIC;
    jsonObj[FIELD_EXPIRE_TIME] = FIELD_EXPIRE_TIME_VALUE;
    g_createGroupFlag = false;
    int32_t osAccountUserId = -1;
    if (!GetCurrentOsAccountUserId(osAccountUserId)) {
        return ERR_DM_FAILED;
    }
    std::string createParams = jsonObj.Dump();
    int32_t ret = deviceGroupManager_->createGroup(osAccountUserId, requestId, DM_SERVICE,
        createParams.c_str());
    ClearSensitiveString(createParams);
    if (ret != DM_OK) {
        LOGE("[HICHAIN]fail to create group with ret:%{public}d, requestId:%{public}" PRId64, ret, requestId);
        return ERR_DM_CREATE_GROUP_FAILED;
    }
    if (!WaitForGroupOperation(g_createGroupFlag, "create group")) {
        return ERR_DM_CREATE_GROUP_FAILED;
    }
    return DM_OK;
}

int32_t DmServiceHiChainConnector::DeleteGroup(int64_t requestId, const std::string &userId,
    const int32_t authType)
{
    networkStyle_ = CREDENTIAL_NETWORK;
    JsonObject jsonObj;
    jsonObj[FIELD_GROUP_TYPE] = authType;
    std::string queryParams = jsonObj.Dump();
    std::vector<DmGroupInfo> groupList;
    if (!GetGroupInfo(queryParams, groupList)) {
        LOGE("failed to get device join groups");
        return ERR_DM_FAILED;
    }
    LOGI("groupList count = %{public}zu", groupList.size());
    const DmGroupInfo *groupInfo = FindGroupByUserId(groupList, userId);
    if (groupInfo == nullptr) {
        LOGE("input userId is exist in groupList!");
        return ERR_DM_FAILED;
    }
    jsonObj[FIELD_GROUP_ID] = groupInfo->groupId;
    std::string disbandParams = jsonObj.Dump();
    g_deleteGroupFlag = false;
    int32_t osAccountUserId = -1;
    if (!GetCurrentOsAccountUserId(osAccountUserId)) {
        return ERR_DM_FAILED;
    }
    int32_t ret = deviceGroupManager_->deleteGroup(osAccountUserId, requestId, DM_SERVICE,
        disbandParams.c_str());
    ClearSensitiveString(disbandParams);
    if (ret != 0) {
        LOGE("[HICHAIN]fail to delete hichain group with ret:%{public}d.", ret);
        return ERR_DM_FAILED;
    }
    if (!WaitForGroupOperation(g_deleteGroupFlag, "delete group")) {
        return ERR_DM_FAILED;
    }
    return DM_OK;
}

int32_t DmServiceHiChainConnector::RegisterHiChainGroupCallback(
    const std::shared_ptr<IDmServiceGroupResCallback> &callback)
{
    hiChainResCallback_ = callback;
    return DM_OK;
}

int32_t DmServiceHiChainConnector::UnRegisterHiChainGroupCallback()
{
    hiChainResCallback_ = nullptr;
    return DM_OK;
}

//LCOV_EXCL_START
int32_t DmServiceHiChainConnector::GetGroupId(const std::string &userId,
    const int32_t groupType, std::string &groupId)
{
    std::vector<DmGroupInfo> groupList;
    if (!GetGroupInfo(BuildGroupQueryParams(groupType), groupList)) {
        LOGE("failed to get device join groups");
        return ERR_DM_FAILED;
    }
    const DmGroupInfo *groupInfo = FindGroupByUserId(groupList, userId);
    if (groupInfo == nullptr) {
        return ERR_DM_FAILED;
    }
    LOGI("groupinfo.groupId:%{public}s", GetAnonyString(groupInfo->groupId).c_str());
    groupId = groupInfo->groupId;
    return DM_OK;
}

int32_t DmServiceHiChainConnector::ParseRemoteCredential(const int32_t groupType,
    const std::string &userId, const JsonObject &jsonDeviceList, std::string &params,
    int32_t &osAccountUserId)
{
    if (userId.empty() || !jsonDeviceList.Contains(FIELD_DEVICE_LIST)) {
        LOGE("userId or deviceList is empty");
        return ERR_DM_INPUT_PARA_INVALID;
    }
    std::string groupId;
    if (GetGroupId(userId, groupType, groupId) != DM_OK) {
        LOGE("failed to get groupid");
        return ERR_DM_FAILED;
    }
    JsonObject jsonObj;
    jsonObj[FIELD_GROUP_ID] = groupId;
    jsonObj[FIELD_GROUP_TYPE] = groupType;
    if (!CopyDeviceList(jsonDeviceList, jsonObj)) {
        LOGE("failed to copy deviceList");
        return ERR_DM_FAILED;
    }
    params = jsonObj.Dump();
    if (!GetCurrentOsAccountUserId(osAccountUserId)) {
        return ERR_DM_FAILED;
    }
    return DM_OK;
}

int32_t DmServiceHiChainConnector::UpdateMultiMembers(bool isAdd, const int32_t groupType,
    const std::string &userId, const JsonObject &jsonDeviceList)
{
    if (deviceGroupManager_ == nullptr) {
        LOGE("deviceGroupManager_ is nullptr.");
        return ERR_DM_INPUT_PARA_INVALID;
    }
    std::string params;
    int32_t osAccountUserId = 0;
    if (ParseRemoteCredential(groupType, userId, jsonDeviceList, params, osAccountUserId) != DM_OK) {
        LOGE("ParseRemoteCredential failed!");
        return ERR_DM_FAILED;
    }
    int32_t ret = DM_OK;
    if (isAdd) {
        ret = deviceGroupManager_->addMultiMembersToGroup(osAccountUserId, DM_SERVICE, params.c_str());
    } else {
        ret = deviceGroupManager_->delMultiMembersFromGroup(osAccountUserId, DM_SERVICE, params.c_str());
    }
    ClearSensitiveString(params);
    if (ret != DM_OK) {
        LOGE("[HICHAIN]fail to update member of hichain group with ret:%{public}d.", ret);
        return isAdd ? ERR_DM_ADD_GROUP_FAILED : ret;
    }
    return DM_OK;
}

int32_t DmServiceHiChainConnector::addMultiMembers(const int32_t groupType, const std::string &userId,
    const JsonObject &jsonDeviceList)
{
    return UpdateMultiMembers(true, groupType, userId, jsonDeviceList);
}

int32_t DmServiceHiChainConnector::deleteMultiMembers(const int32_t groupType, const std::string &userId,
    const JsonObject &jsonDeviceList)
{
    return UpdateMultiMembers(false, groupType, userId, jsonDeviceList);
}
//LCOV_EXCL_STOP
} // namespace DistributedHardware
} // namespace OHOS
