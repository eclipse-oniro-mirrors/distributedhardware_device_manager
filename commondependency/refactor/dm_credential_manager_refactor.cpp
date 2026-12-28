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

#include "dm_credential_manager.h"

#include <securec.h>

#include "dm_anonymous.h"
#include "dm_constants.h"
#include "dm_log.h"
#include "dm_random.h"
#include "parameter.h"
#include "multiple_user_connector.h"
namespace OHOS {
namespace DistributedHardware {
const int32_t LOCAL_CREDENTIAL_DEAL_TYPE = 1;
const int32_t REMOTE_CREDENTIAL_DEAL_TYPE = 2;
const int32_t NONSYMMETRY_CREDENTIAL_TYPE = 2;
const int32_t SYMMETRY_CREDENTIAL_TYPE = 1;
const int32_t UNKNOWN_CREDENTIAL_TYPE = 0;
const int32_t SAME_ACCOUNT_TYPE = 1;
const int32_t CROSS_ACCOUNT_TYPE = 2;

constexpr const char* FIELD_CREDENTIAL_VERSION = "version";
constexpr const char* FIELD_DEVICE_PK = "devicePk";
constexpr const char* FIELD_SERVER_PK = "serverPk";
constexpr const char* FIELD_PKINFO_SIGNATURE = "pkInfoSignature";
constexpr const char* FIELD_PKINFO = "pkInfo";
constexpr const char* FIELD_PROCESS_TYPE = "processType";
constexpr const char* FIELD_AUTH_TYPE = "authType";
constexpr const char* FIELD_CREDENTIAL_DATA = "credentialData";
constexpr const char* FIELD_CREDENTIAL_ID = "credentialId";
constexpr const char* FIELD_PEER_CREDENTIAL_INFO = "peerCredentialInfo";
constexpr const char* FIELD_TYPE = "TType";

struct CredentialDataInfo {
    int32_t credentialType;
    std::string credentialId;
    std::string serverPk;
    std::string pkInfoSignature;
    std::string pkInfo;
    std::string authCode;
    std::string peerDeviceId;
    std::string userId;
    CredentialDataInfo() : credentialType(UNKNOWN_CREDENTIAL_TYPE)
    {
    }
};

struct PeerCredentialInfo {
    std::string peerDeviceId;
    std::string peerCredentialId;
};

namespace {
bool ReadString(const JsonItemObject &jsonObject, const char *key, std::string &value)
{
    if (!IsString(jsonObject, key)) {
        return false;
    }
    value = jsonObject[key].Get<std::string>();
    return true;
}

bool ReadInt32(const JsonItemObject &jsonObject, const char *key, int32_t &value)
{
    if (!IsInt32(jsonObject, key)) {
        return false;
    }
    value = jsonObject[key].Get<int32_t>();
    return true;
}

bool IsCredentialRegistered(const std::vector<std::string> &credentialVec, const std::string &pkgName)
{
    return std::find(credentialVec.begin(), credentialVec.end(), pkgName) != credentialVec.end();
}

int32_t MapAuthTypeToGroupType(int32_t authType)
{
    if (authType == SAME_ACCOUNT_TYPE) {
        return IDENTICAL_ACCOUNT_GROUP;
    }
    if (authType == CROSS_ACCOUNT_TYPE) {
        return ACROSS_ACCOUNT_AUTHORIZE_GROUP;
    }
    return authType;
}

bool ResolveRemoteAccount(const JsonObject &jsonObject, int32_t authType, std::string &userId,
    int32_t &groupType)
{
    if (authType == SAME_ACCOUNT_TYPE) {
        if (!ReadString(jsonObject, FIELD_USER_ID, userId)) {
            LOGE("userId string key not exist!");
            return false;
        }
        groupType = IDENTICAL_ACCOUNT_GROUP;
    } else if (authType == CROSS_ACCOUNT_TYPE) {
        if (!ReadString(jsonObject, FIELD_PEER_USER_ID, userId)) {
            LOGE("peerUserId string key not exist!");
            return false;
        }
        groupType = ACROSS_ACCOUNT_AUTHORIZE_GROUP;
    }
    return true;
}

int32_t AppendAsymmetricCredential(const std::string &credentialInfo,
    const CredentialData &inputCreData, JsonObject &jsonCreObj)
{
    JsonObject jsonObject(credentialInfo);
    if (jsonObject.IsDiscarded()) {
        LOGE("credentialInfo string not a json type.");
        return ERR_DM_FAILED;
    }
    if (!IsString(jsonObject, FIELD_USER_ID) || !IsString(jsonObject, FIELD_CREDENTIAL_VERSION) ||
        !IsString(jsonObject, FIELD_DEVICE_ID) || !IsString(jsonObject, FIELD_DEVICE_PK)) {
        LOGE("err json string!");
        return ERR_DM_FAILED;
    }
    JsonObject jsonPkInfo;
    std::string value;
    if (ReadString(jsonObject, FIELD_USER_ID, value)) {
        jsonPkInfo[FIELD_USER_ID] = value;
    }
    if (ReadString(jsonObject, FIELD_DEVICE_ID, value)) {
        jsonPkInfo[FIELD_DEVICE_ID] = value;
    }
    if (ReadString(jsonObject, FIELD_CREDENTIAL_VERSION, value)) {
        jsonPkInfo[FIELD_CREDENTIAL_VERSION] = value;
    }
    if (ReadString(jsonObject, FIELD_DEVICE_PK, value)) {
        jsonPkInfo[FIELD_DEVICE_PK] = value;
    }
    jsonCreObj.Insert(FIELD_PKINFO, jsonPkInfo);
    jsonCreObj[FIELD_SERVER_PK] = inputCreData.serverPk;
    jsonCreObj[FIELD_PKINFO_SIGNATURE] = inputCreData.pkInfoSignature;
    return DM_OK;
}

void FillCredentialUser(const JsonObject &jsonObject, int32_t authType,
    std::vector<CredentialDataInfo> &credentialDataList)
{
    const char *accountField = nullptr;
    if (authType == SAME_ACCOUNT_TYPE) {
        accountField = FIELD_USER_ID;
    } else if (authType == CROSS_ACCOUNT_TYPE) {
        accountField = FIELD_PEER_USER_ID;
    }
    std::string userId;
    if (accountField == nullptr || !IsString(jsonObject, accountField)) {
        return;
    }
    userId = jsonObject[accountField].Get<std::string>();
    for (auto &credentialData : credentialDataList) {
        credentialData.userId = userId;
    }
}
} // namespace

void FromJson(const JsonItemObject &jsonObject, CredentialData &credentialData)
{
    if (!IsInt32(jsonObject, FIELD_CREDENTIAL_TYPE) || !IsString(jsonObject, FIELD_CREDENTIAL_ID) ||
        !IsString(jsonObject, FIELD_SERVER_PK) || !IsString(jsonObject, FIELD_PKINFO_SIGNATURE) ||
        !IsString(jsonObject, FIELD_PKINFO) || !IsString(jsonObject, FIELD_AUTH_CODE) ||
        !IsString(jsonObject, FIELD_PEER_DEVICE_ID)) {
        LOGE("CredentialData json key not complete");
        return;
    }
    credentialData.credentialType = jsonObject[FIELD_CREDENTIAL_TYPE].Get<int32_t>();
    ReadString(jsonObject, FIELD_CREDENTIAL_ID, credentialData.credentialId);
    ReadString(jsonObject, FIELD_SERVER_PK, credentialData.serverPk);
    ReadString(jsonObject, FIELD_PKINFO_SIGNATURE, credentialData.pkInfoSignature);
    ReadString(jsonObject, FIELD_PKINFO, credentialData.pkInfo);
    ReadString(jsonObject, FIELD_AUTH_CODE, credentialData.authCode);
    ReadString(jsonObject, FIELD_PEER_DEVICE_ID, credentialData.peerDeviceId);
}

DmCredentialManager::DmCredentialManager(std::shared_ptr<DmServiceHiChainConnector> hiChainConnector,
                                         std::shared_ptr<IDeviceManagerServiceListener> listener)
    : hiChainConnector_(hiChainConnector), listener_(listener)
{
    processInfo_.userId = 0;
    LOGI("constructor");
}

DmCredentialManager::~DmCredentialManager()
{
    LOGI("destructor");
}

int32_t DmCredentialManager::ImportCredential(const std::string &pkgName,
    const std::string &credentialInfo)
{
    std::lock_guard<std::mutex> autoLock(locks_);
    if (!IsCredentialRegistered(credentialVec_, pkgName)) {
        LOGE("credentialInfo not found by pkgName %{public}s", GetAnonyString(pkgName).c_str());
        return ERR_DM_FAILED;
    }
    JsonObject jsonObject(credentialInfo);
    if (jsonObject.IsDiscarded()) {
        LOGE("credentialInfo string not a json type.");
        return ERR_DM_FAILED;
    }
    int32_t processType = 0;
    if (!ReadInt32(jsonObject, FIELD_PROCESS_TYPE, processType)) {
        LOGE("credential type string key not exist!");
        return ERR_DM_FAILED;
    }
    if (processType == REMOTE_CREDENTIAL_DEAL_TYPE && IsString(jsonObject, FIELD_TYPE)) {
        int32_t ret = ImportRemoteCredentialExt(credentialInfo);
        OnGroupResultExt(ret, ret == DM_OK ? "success" : "failed");
        return ret;
    }
    if (processType == REMOTE_CREDENTIAL_DEAL_TYPE) {
        return ImportRemoteCredential(credentialInfo);
    }
    if (processType == LOCAL_CREDENTIAL_DEAL_TYPE) {
        return ImportLocalCredential(credentialInfo);
    }
    LOGE("credential type error!");
    return ERR_DM_FAILED;
}

int32_t DmCredentialManager::ImportRemoteCredentialExt(const std::string &credentialInfo)
{
    LOGI("start.");
    if (hiChainConnector_->addMultiMembersExt(credentialInfo) != DM_OK) {
        LOGE("Failed to add member to group.");
        return ERR_DM_FAILED;
    }
    return DM_OK;
}

int32_t DmCredentialManager::ImportLocalCredential(const std::string &credentialInfo)
{
    LOGI(" start");
    JsonObject jsonObject(credentialInfo);
    if (jsonObject.IsDiscarded()) {
        LOGE("credentialInfo string not a json type.");
        return ERR_DM_FAILED;
    }
    if (!IsInt32(jsonObject, FIELD_AUTH_TYPE) || !IsString(jsonObject, FIELD_USER_ID) ||
        !IsArray(jsonObject, FIELD_CREDENTIAL_DATA)) {
        LOGE("auth type or user id or credential data string key not exist!");
        return ERR_DM_FAILED;
    }
    int32_t authType = MapAuthTypeToGroupType(jsonObject[FIELD_AUTH_TYPE].Get<int32_t>());
    std::string userId = jsonObject[FIELD_USER_ID].Get<std::string>();
    requestId_ = GenRandLongLong(MIN_REQUEST_ID, MAX_REQUEST_ID);

    std::vector<CredentialData> vecCredentialData;
    jsonObject[FIELD_CREDENTIAL_DATA].Get(vecCredentialData);
    if (vecCredentialData.size() != 1) {
        LOGI("credentialData err");
        return ERR_DM_FAILED;
    }
    LOGI("get credentialData success!");
    JsonObject jsonOutObj;
    if (GetCredentialData(credentialInfo, vecCredentialData[0], jsonOutObj) != DM_OK) {
        LOGE("failed to get credentialData field from input credential.");
        return ERR_DM_FAILED;
    }
    if (hiChainConnector_->CreateGroup(requestId_, authType, userId, jsonOutObj) != DM_OK) {
        LOGE("failed to create hichain group function.");
        return ERR_DM_FAILED;
    }
    return DM_OK;
}

int32_t DmCredentialManager::DeleteCredential(const std::string &pkgName, const std::string &deleteInfo)
{
    std::lock_guard<std::mutex> autoLock(locks_);
    if (!IsCredentialRegistered(credentialVec_, pkgName)) {
        LOGE("credentialInfo not found by pkgName %{public}s", GetAnonyString(pkgName).c_str());
        return ERR_DM_FAILED;
    }
    int32_t callerUserId = -1;
    MultipleUserConnector::GetCallerUserId(callerUserId);
    processInfo_.pkgName = pkgName;
    processInfo_.userId = callerUserId;
    JsonObject jsonObject(deleteInfo);
    if (jsonObject.IsDiscarded()) {
        LOGE("deleteInfo string not a json type.");
        return ERR_DM_FAILED;
    }
    if (!IsInt32(jsonObject, FIELD_PROCESS_TYPE) || !IsInt32(jsonObject, FIELD_AUTH_TYPE) ||
        !IsString(jsonObject, FIELD_USER_ID)) {
        LOGE("err json string!");
        return ERR_DM_FAILED;
    }
    int32_t processType = jsonObject[FIELD_PROCESS_TYPE].Get<int32_t>();
    int32_t authType = MapAuthTypeToGroupType(jsonObject[FIELD_AUTH_TYPE].Get<int32_t>());
    std::string userId = jsonObject[FIELD_USER_ID].Get<std::string>();
    requestId_ = GenRandLongLong(MIN_REQUEST_ID, MAX_REQUEST_ID);
    if (processType == LOCAL_CREDENTIAL_DEAL_TYPE) {
        return hiChainConnector_->DeleteGroup(requestId_, userId, authType);
    }
    if (processType == REMOTE_CREDENTIAL_DEAL_TYPE) {
        return DeleteRemoteCredential(deleteInfo);
    }
    LOGE("credential type error!");
    if (!userId.empty()) {
        (void)memset_s(const_cast<char*>(userId.data()), userId.size(), 0, userId.size());
        userId.clear();
    }
    return ERR_DM_FAILED;
}

void DmCredentialManager::OnGroupResultExt(int32_t action, const std::string &resultInfo)
{
    LOGI("action %{public}d, resultInfo %{public}s.", action, resultInfo.c_str());
    CHECK_NULL_VOID(listener_);
    listener_->OnCredentialResult(processInfo_, action, resultInfo);
}

void DmCredentialManager::OnGroupResult(int64_t requestId, int32_t action,
    const std::string &resultInfo)
{
    LOGI("start");
    if (requestId_ != requestId) {
        return;
    }
    CHECK_NULL_VOID(listener_);
    listener_->OnCredentialResult(processInfo_, action, resultInfo);
}

int32_t DmCredentialManager::RegisterCredentialCallback(const std::string &pkgName)
{
    if (pkgName.empty()) {
        LOGE("input param is empty");
        return ERR_DM_FAILED;
    }
    int32_t userId = -1;
    MultipleUserConnector::GetCallerUserId(userId);
    LOGI("pkgName = %{public}s", GetAnonyString(pkgName).c_str());
    {
        std::lock_guard<std::mutex> autoLock(locks_);
        processInfo_.pkgName = pkgName;
        processInfo_.userId = userId;
        credentialVec_.push_back(pkgName);
    }
    return hiChainConnector_->RegisterHiChainGroupCallback(
        std::shared_ptr<IDmServiceGroupResCallback>(shared_from_this()));
}

int32_t DmCredentialManager::UnRegisterCredentialCallback(const std::string &pkgName)
{
    if (pkgName.empty()) {
        LOGE("input param is empty");
        return ERR_DM_FAILED;
    }
    LOGI("pkgName = %{public}s", GetAnonyString(pkgName).c_str());
    {
        std::lock_guard<std::mutex> autoLock(locks_);
        auto iter = std::find(credentialVec_.begin(), credentialVec_.end(), pkgName);
        if (iter != credentialVec_.end()) {
            credentialVec_.erase(iter);
        }
    }
    return hiChainConnector_->UnRegisterHiChainGroupCallback();
}

int32_t DmCredentialManager::GetCredentialData(const std::string &credentialInfo,
    const CredentialData &inputCreData, JsonObject &jsonOutObj)
{
    JsonObject jsonCreObj;
    jsonCreObj[FIELD_CREDENTIAL_TYPE] = inputCreData.credentialType;
    int32_t ret = DM_OK;
    if (inputCreData.credentialType == NONSYMMETRY_CREDENTIAL_TYPE) {
        ret = AppendAsymmetricCredential(credentialInfo, inputCreData, jsonCreObj);
    } else if (inputCreData.credentialType == SYMMETRY_CREDENTIAL_TYPE) {
        jsonCreObj[FIELD_AUTH_CODE] = inputCreData.authCode;
    } else {
        LOGE("invalid credentialType field!");
        return ERR_DM_FAILED;
    }
    if (ret != DM_OK) {
        return ret;
    }
    jsonOutObj.Duplicate(jsonCreObj);
    return DM_OK;
}

void FromJson(const JsonItemObject &jsonObject, CredentialDataInfo &credentialDataInfo)
{
    if (!ReadInt32(jsonObject, FIELD_CREDENTIAL_TYPE, credentialDataInfo.credentialType)) {
        LOGE("credentialType json key not exist");
        return;
    }
    ReadString(jsonObject, FIELD_CREDENTIAL_ID, credentialDataInfo.credentialId);
    if (credentialDataInfo.credentialType == NONSYMMETRY_CREDENTIAL_TYPE) {
        ReadString(jsonObject, FIELD_SERVER_PK, credentialDataInfo.serverPk);
        ReadString(jsonObject, FIELD_PKINFO_SIGNATURE, credentialDataInfo.pkInfoSignature);
        if (IsString(jsonObject, FIELD_PKINFO)) {
            JsonItemObject jsonPkInfo = jsonObject[FIELD_PKINFO];
            credentialDataInfo.pkInfo = jsonPkInfo.Dump();
        }
    } else if (credentialDataInfo.credentialType == SYMMETRY_CREDENTIAL_TYPE) {
        ReadString(jsonObject, FIELD_AUTH_CODE, credentialDataInfo.authCode);
    } else {
        LOGE("credentialType john key is unknown");
        return;
    }
    ReadString(jsonObject, FIELD_PEER_DEVICE_ID, credentialDataInfo.peerDeviceId);
}

void ToJson(JsonItemObject &jsonObject, const CredentialDataInfo &credentialDataInfo)
{
    jsonObject[FIELD_DEVICE_ID] = credentialDataInfo.peerDeviceId;
    jsonObject[FIELD_UDID] = credentialDataInfo.peerDeviceId;
    jsonObject[FIELD_USER_ID] = credentialDataInfo.userId;
    jsonObject[FIELD_CREDENTIAL_TYPE] = credentialDataInfo.credentialType;
    jsonObject[FIELD_CREDENTIAL_ID] = atoi(credentialDataInfo.credentialId.c_str());
    if (credentialDataInfo.credentialType == NONSYMMETRY_CREDENTIAL_TYPE) {
        jsonObject[FIELD_SERVER_PK] = credentialDataInfo.serverPk;
        jsonObject[FIELD_PKINFO_SIGNATURE] = credentialDataInfo.pkInfoSignature;
        jsonObject[FIELD_PKINFO] = credentialDataInfo.pkInfo;
    } else if (credentialDataInfo.credentialType == SYMMETRY_CREDENTIAL_TYPE) {
        jsonObject[FIELD_AUTH_CODE] = credentialDataInfo.authCode;
    }
}

int32_t DmCredentialManager::GetAddDeviceList(const JsonObject &jsonObject,
    JsonObject &jsonDeviceList)
{
    if (!jsonObject.Contains(FIELD_CREDENTIAL_DATA) || !jsonObject[FIELD_CREDENTIAL_DATA].IsArray() ||
        !IsInt32(jsonObject, FIELD_AUTH_TYPE)) {
        LOGE("credentaildata or authType string key not exist!");
        return ERR_DM_FAILED;
    }
    JsonItemObject credentialJson = jsonObject[FIELD_CREDENTIAL_DATA];
    std::vector<CredentialDataInfo> credentialDataList;
    credentialJson.Get(credentialDataList);
    int32_t authType = jsonObject[FIELD_AUTH_TYPE].Get<int32_t>();
    FillCredentialUser(jsonObject, authType, credentialDataList);
    jsonDeviceList[FIELD_DEVICE_LIST] = credentialDataList;
    return DM_OK;
}

int32_t DmCredentialManager::ImportRemoteCredential(const std::string &credentialInfo)
{
    JsonObject jsonObject(credentialInfo);
    if (jsonObject.IsDiscarded()) {
        LOGE("credentialInfo string not a json type.");
        return ERR_DM_FAILED;
    }
    if (!IsInt32(jsonObject, FIELD_AUTH_TYPE)) {
        LOGE("auth type string key not exist!");
        return ERR_DM_FAILED;
    }
    int32_t authType = jsonObject[FIELD_AUTH_TYPE].Get<int32_t>();
    std::string userId;
    int32_t groupType = 0;
    if (!ResolveRemoteAccount(jsonObject, authType, userId, groupType)) {
        return ERR_DM_FAILED;
    }
    JsonObject jsonDeviceList;
    if (GetAddDeviceList(jsonObject, jsonDeviceList) != DM_OK) {
        LOGE("failed to get add DeviceList.");
        return ERR_DM_FAILED;
    }
    if (hiChainConnector_->addMultiMembers(groupType, userId, jsonDeviceList) != DM_OK) {
        LOGE("failed to add members to group.");
        return ERR_DM_FAILED;
    }
    return DM_OK;
}

void FromJson(const JsonItemObject &jsonObject, PeerCredentialInfo &peerCredentialInfo)
{
    ReadString(jsonObject, FIELD_PEER_USER_ID, peerCredentialInfo.peerDeviceId);
}

void ToJson(JsonItemObject &jsonObject, const PeerCredentialInfo &peerCredentialInfo)
{
    jsonObject[FIELD_DEVICE_ID] = peerCredentialInfo.peerDeviceId;
}

int32_t GetDeleteDeviceList(const JsonObject &jsonObject, JsonObject &deviceList)
{
    if (!IsArray(jsonObject, FIELD_PEER_CREDENTIAL_INFO)) {
        LOGE("devicelist string key not exist!");
        return ERR_DM_FAILED;
    }
    std::vector<PeerCredentialInfo> peerCredentialInfo;
    jsonObject[FIELD_PEER_CREDENTIAL_INFO].Get(peerCredentialInfo);
    deviceList[FIELD_DEVICE_LIST] = peerCredentialInfo;
    return DM_OK;
}

int32_t DmCredentialManager::DeleteRemoteCredential(const std::string &deleteInfo)
{
    JsonObject jsonObject(deleteInfo);
    if (jsonObject.IsDiscarded()) {
        LOGE("credentialInfo string not a json type.");
        return ERR_DM_FAILED;
    }
    if (!IsInt32(jsonObject, FIELD_AUTH_TYPE)) {
        LOGE("authType, peerCredential or peerUserId string key not exist!");
        return ERR_DM_FAILED;
    }
    int32_t authType = jsonObject[FIELD_AUTH_TYPE].Get<int32_t>();
    std::string userId;
    int32_t groupType = 0;
    if (!ResolveRemoteAccount(jsonObject, authType, userId, groupType)) {
        return ERR_DM_FAILED;
    }
    JsonObject jsonDeviceList;
    if (GetDeleteDeviceList(jsonObject, jsonDeviceList) != DM_OK) {
        LOGE("failed to get delete DeviceList.");
        return ERR_DM_FAILED;
    }
    if (hiChainConnector_->deleteMultiMembers(groupType, userId, jsonDeviceList) != DM_OK) {
        LOGE("failed to delete members from group.");
        return ERR_DM_FAILED;
    }
    return DM_OK;
}
} // namespace DistributedHardware
} // namespace OHOS
