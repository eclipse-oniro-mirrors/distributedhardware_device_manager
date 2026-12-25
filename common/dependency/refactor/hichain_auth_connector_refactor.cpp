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

#include <cstdlib>
#include <cstring>
#include <securec.h>
#include "hichain_auth_connector_refactor.h"

#include "cJSON.h"
#include "dm_anonymous.h"
#include "dm_constants.h"
#include "dm_crypto.h"
#include "dm_log.h"
#include "hichain_connector_callback.h"
#include "parameter.h"

namespace OHOS {
namespace DistributedHardware {

namespace {

constexpr int32_t HICHAIN_DATA_SIZE = 10240;

}

std::shared_ptr<IDmDeviceAuthCallback> HiChainAuthConnector::dmDeviceAuthCallback_ = nullptr;
std::map<int64_t, std::shared_ptr<IDmDeviceAuthCallback>> HiChainAuthConnector::dmDeviceAuthCallbackMap_;
ffrt::mutex HiChainAuthConnector::dmDeviceAuthCallbackMutex_;

void HiChainAuthConnector::FreeJsonString(char *&jsonStr)
{
    if (jsonStr == nullptr) {
        return;
    }
    size_t dataLen = strlen(jsonStr);
    if (dataLen > 0) {
        (void)memset_s(jsonStr, dataLen, 0, dataLen);
    }
    cJSON_free(jsonStr);
    jsonStr = nullptr;
}

void HiChainAuthConnector::FreeCharArray(char *&charArray)
{
    if (charArray == nullptr) {
        return;
    }
    size_t dataLen = strlen(charArray);
    if (dataLen > 0) {
        (void)memset_s(charArray, dataLen, 0, dataLen);
    }
    free(charArray);
    charArray = nullptr;
}

void HiChainAuthConnector::DestroyCredInfo(const CredManager *credManager, char *&info)
{
    if (info == nullptr) {
        return;
    }
    if (credManager == nullptr) {
        FreeJsonString(info);
        return;
    }
    size_t dataLen = strlen(info);
    if (dataLen > 0) {
        (void)memset_s(info, dataLen, 0, dataLen);
    }
    credManager->destroyInfo(&info);
}

DeviceAuthCallback HiChainAuthConnector::BuildDeviceAuthCallback()
{
    DeviceAuthCallback callback = {.onTransmit = HiChainAuthConnector::onTransmit,
                                   .onSessionKeyReturned = HiChainAuthConnector::onSessionKeyReturned,
                                   .onFinish = HiChainAuthConnector::onFinish,
                                   .onError = HiChainAuthConnector::onError,
                                   .onRequest = HiChainAuthConnector::onRequest};
    return callback;
}

HiChainAuthConnector::HiChainAuthConnector()
{
    deviceAuthCallback_ = BuildDeviceAuthCallback();
    LOGI("hichain GetGaInstance success.");
}

void HiChainAuthConnector::ClearDeviceAuthCallbacks()
{
    std::lock_guard<ffrt::mutex> lock(dmDeviceAuthCallbackMutex_);
    for (auto& pair : dmDeviceAuthCallbackMap_) {
        pair.second = nullptr;
    }
    dmDeviceAuthCallbackMap_.clear();
    dmDeviceAuthCallback_ = nullptr;
}

HiChainAuthConnector::~HiChainAuthConnector()
{
    ClearDeviceAuthCallbacks();
    LOGI("start");
}

int32_t HiChainAuthConnector::RegisterHiChainAuthCallback(std::shared_ptr<IDmDeviceAuthCallback> callback)
{
    std::lock_guard<ffrt::mutex> lock(dmDeviceAuthCallbackMutex_);
    dmDeviceAuthCallback_ = callback;
    return DM_OK;
}

int32_t HiChainAuthConnector::UnRegisterHiChainAuthCallback()
{
    std::lock_guard<ffrt::mutex> lock(dmDeviceAuthCallbackMutex_);
    dmDeviceAuthCallback_ = nullptr;
    return DM_OK;
}

// 当前id为tokenId对应生成的requestId
int32_t HiChainAuthConnector::RegisterHiChainAuthCallbackById(int64_t id,
    std::shared_ptr<IDmDeviceAuthCallback> callback)
{
    std::lock_guard<ffrt::mutex> lock(dmDeviceAuthCallbackMutex_);
    dmDeviceAuthCallbackMap_[id] = callback;
    return DM_OK;
}

int32_t HiChainAuthConnector::UnRegisterHiChainAuthCallbackById(int64_t id)
{
    std::lock_guard<ffrt::mutex> lock(dmDeviceAuthCallbackMutex_);
    if (dmDeviceAuthCallbackMap_.find(id) != dmDeviceAuthCallbackMap_.end()) {
        dmDeviceAuthCallbackMap_[id] = nullptr;
    }
    return DM_OK;
}

std::shared_ptr<IDmDeviceAuthCallback> HiChainAuthConnector::GetDeviceAuthCallback(int64_t id)
{
    std::lock_guard<ffrt::mutex> lock(dmDeviceAuthCallbackMutex_);
    if (dmDeviceAuthCallbackMap_.find(id) != dmDeviceAuthCallbackMap_.end()) {
        LOGD("dmDeviceAuthCallbackMap_ id: %{public}" PRId64 ".", id);
        return dmDeviceAuthCallbackMap_[id];
    }
    LOGD("dmDeviceAuthCallbackMap_ not found, id: %{public}"
        PRId64 ".", id);
    // If the callback registered by the new protocol ID cannot be found, the callback registered
    // by the old protocol is used. However, the old protocol callback may be empty.
    return dmDeviceAuthCallback_;
}

bool HiChainAuthConnector::GetCallbackForNotify(int64_t requestId,
    std::shared_ptr<IDmDeviceAuthCallback> &callback)
{
    callback = GetDeviceAuthCallback(requestId);
    if (callback == nullptr) {
        LOGE("dmDeviceAuthCallback_ is nullptr.");
        return false;
    }
    return true;
}

int32_t HiChainAuthConnector::MapHichainErrorCode(int errorCode)
{
    if (errorCode == PROOF_MISMATCH) {
        return ERR_DM_HICHAIN_PROOFMISMATCH;
    }
    return ERR_DM_FAILED;
}

const CredManager *HiChainAuthConnector::GetCredManagerChecked()
{
    const CredManager *credManager = GetCredMgrInstance();
    if (credManager == nullptr) {
        LOGE("credManager is null.");
    }
    return credManager;
}

const CredAuthManager *HiChainAuthConnector::GetCredAuthManagerChecked()
{
    const CredAuthManager *credAuthManager = GetCredAuthInstance();
    if (credAuthManager == nullptr) {
        LOGE("credAuthManager is null.");
    }
    return credAuthManager;
}

std::string HiChainAuthConnector::BuildAuthDeviceParam(const std::string &pinCode, int32_t osAccountId)
{
    JsonObject authParamJson;
    authParamJson["osAccountId"] = osAccountId;
    authParamJson["pinCode"] = pinCode;
    authParamJson["acquireType"] = AcquireType::P2P_BIND;
    return authParamJson.Dump();
}

std::string HiChainAuthConnector::BuildAuthDataParam(const std::string &authData, int32_t osAccountId)
{
    JsonObject jsonAuthParam;
    jsonAuthParam["osAccountId"] = osAccountId;
    jsonAuthParam["data"] = authData;
    return jsonAuthParam.Dump();
}

std::string HiChainAuthConnector::BuildAuthCredentialParam(const std::string &credId,
    const std::string &pinCode)
{
    JsonObject jsonAuthParam;
    if (!credId.empty()) {
        jsonAuthParam["credId"] = credId;
    }
    if (!pinCode.empty()) {
        jsonAuthParam["pinCode"] = pinCode;
    }
    return jsonAuthParam.Dump();
}

std::string HiChainAuthConnector::BuildPinCodeAuthParam(const std::string &pinCode)
{
    JsonObject jsonAuthParam;
    jsonAuthParam[FIELD_PIN_CODE] = pinCode;
    jsonAuthParam[FIELD_SERVICE_PKG_NAME] = std::string(DM_PKG_NAME);
    return jsonAuthParam.Dump();
}

std::string HiChainAuthConnector::BuildCredDeviceParam(int32_t osAccountId, const std::string &deviceId)
{
    JsonObject jsonObj;
    jsonObj["osAccountId"] = osAccountId;
    jsonObj["deviceId"] = deviceId;
    jsonObj["acquireType"] = AcquireType::P2P_BIND;
    jsonObj["flag"] = 1;
    return jsonObj.Dump();
}

std::string HiChainAuthConnector::BuildQueryCredentialParam(const std::string &deviceId, int32_t osAccountId,
    int32_t peerOsAccountId)
{
    JsonObject jsonObj;
    jsonObj["osAccountId"] = osAccountId;
    jsonObj["peerOsAccountId"] = peerOsAccountId;
    jsonObj["deviceId"] = deviceId;
    jsonObj["acquireType"] = AcquireType::P2P_BIND;
    jsonObj["flag"] = 1;
    return jsonObj.Dump();
}

std::string HiChainAuthConnector::BuildImportCredentialParam(int32_t osAccountId, int32_t peerOsAccountId,
    const std::string &deviceId, const std::string &publicKey)
{
    JsonObject jsonObj;
    jsonObj["osAccountId"] = osAccountId;
    jsonObj["peerOsAccountId"] = peerOsAccountId;
    jsonObj["deviceId"] = deviceId;
    jsonObj["acquireType"] = AcquireType::P2P_BIND;
    jsonObj["publicKey"] = publicKey;
    return jsonObj.Dump();
}

std::string HiChainAuthConnector::BuildDeleteCredentialParam(const std::string &deviceId, int32_t userId,
    int32_t peerUserId)
{
    JsonObject jsonObj;
    jsonObj["deviceId"] = deviceId;
    jsonObj["acquireType"] = AcquireType::P2P_BIND;
    jsonObj["osAccountId"] = userId;
    jsonObj["peerOsAccountId"] = peerUserId;
    return jsonObj.Dump();
}

int32_t HiChainAuthConnector::AuthDevice(const std::string &pinCode, int32_t osAccountId, int64_t requestId)
{
    std::string pinCodeHash = GetAnonyString(Crypto::Sha256(pinCode));
    LOGI("pinCodeHash: %{public}s", pinCodeHash.c_str());
    std::string authParam = BuildAuthDeviceParam(pinCode, osAccountId);
    LOGI("StartAuthDevice authParam %{public}s ,requestId %{public}" PRId64, GetAnonyString(authParam).c_str(),
        requestId);
    int32_t ret = StartAuthDevice(requestId, authParam.c_str(), &deviceAuthCallback_);
    if (ret != HC_SUCCESS) {
        LOGE("Hichain authDevice failed, ret is %{public}d.", ret);
        return ERR_DM_FAILED;
    }
    return DM_OK;
}

int32_t HiChainAuthConnector::ProcessAuthData(int64_t requestId, std::string authData, int32_t osAccountId)
{
    LOGI("start.");
    std::string authParam = BuildAuthDataParam(authData, osAccountId);
    int32_t ret = ProcessAuthDevice(requestId, authParam.c_str(), &deviceAuthCallback_);
    if (ret != HC_SUCCESS) {
        LOGE("Hichain processData failed ret %{public}d.", ret);
        return ERR_DM_FAILED;
    }
    return DM_OK;
}

int32_t HiChainAuthConnector::ProcessCredData(int64_t authReqId, const std::string &data)
{
    LOGI("start.");
    const CredAuthManager *credAuthManager = GetCredAuthManagerChecked();
    if (credAuthManager == nullptr) {
        return ERR_DM_FAILED;
    }
    int32_t ret = credAuthManager->processCredData(authReqId, reinterpret_cast<const uint8_t *>(data.c_str()),
        data.length(), &deviceAuthCallback_);
    if (ret != HC_SUCCESS) {
        LOGE("Hichain processData failed ret %{public}d.", ret);
        return ERR_DM_FAILED;
    }
    LOGI("leave.");
    return DM_OK;
}

int32_t HiChainAuthConnector::AddCredential(int32_t osAccountId, const std::string &authParams, std::string &credId)
{
    char *returnData = nullptr;
    const CredManager *credManager = GetCredManagerChecked();
    if (credManager == nullptr) {
        return ERR_DM_FAILED;
    }
    int32_t ret = credManager->addCredential(osAccountId, authParams.c_str(), &returnData);
    if (ret != HC_SUCCESS || returnData == nullptr) {
        LOGE("Hichain addCredential failed ret %{public}d.", ret);
        DestroyCredInfo(credManager, returnData);
        return ERR_DM_FAILED;
    }
    LOGI("success ret=%{public}d, returnData=%{public}s.", ret, GetAnonyString(returnData).c_str());
    credId = std::string(returnData);
    DestroyCredInfo(credManager, returnData);
    return DM_OK;
}

int32_t HiChainAuthConnector::ParseExportedKeyValue(JsonObject &jsonAuthParam, std::string &publicKey)
{
    if (jsonAuthParam.IsDiscarded() || !jsonAuthParam["keyValue"].IsString()) {
        LOGE("Hichain exportCredential failed, returnData is invalid.");
        return ERR_DM_FAILED;
    }
    publicKey = jsonAuthParam["keyValue"].Get<std::string>();
    return DM_OK;
}

int32_t HiChainAuthConnector::ExportCredential(int32_t osAccountId, const std::string &credId,
    std::string &publicKey)
{
    LOGI("start. osAccountId=%{public}d, credId=%{public}s", osAccountId, GetAnonyString(credId).c_str());
    char *returnData = nullptr;
    const CredManager *credManager = GetCredManagerChecked();
    if (credManager == nullptr) {
        return ERR_DM_FAILED;
    }
    int32_t ret = credManager->exportCredential(osAccountId, credId.c_str(), &returnData);
    if (ret != HC_SUCCESS || returnData == nullptr) {
        LOGE("Hichain exportCredential failed ret %{public}d.", ret);
        DestroyCredInfo(credManager, returnData);
        return ERR_DM_FAILED;
    }
    JsonObject jsonAuthParam(returnData);
    DestroyCredInfo(credManager, returnData);
    return ParseExportedKeyValue(jsonAuthParam, publicKey);
}

int32_t HiChainAuthConnector::AgreeCredential(int32_t osAccountId, const std::string selfCredId,
    const std::string &authParams, std::string &credId)
{
    LOGI("start.");
    char *returnData = nullptr;
    const CredManager *credManager = GetCredManagerChecked();
    if (credManager == nullptr) {
        return ERR_DM_FAILED;
    }
    int32_t ret = credManager->agreeCredential(osAccountId, selfCredId.c_str(), authParams.c_str(), &returnData);
    if (ret != HC_SUCCESS || returnData == nullptr) {
        LOGE("Hichain agreeCredential failed ret %{public}d.", ret);
        DestroyCredInfo(credManager, returnData);
        return ERR_DM_FAILED;
    }
    credId = returnData;
    DestroyCredInfo(credManager, returnData);
    LOGI("leave agreeCredId=%{public}s.", GetAnonyString(credId).c_str());
    return DM_OK;
}

int32_t HiChainAuthConnector::DeleteCredential(int32_t osAccountId, const std::string &creId)
{
    LOGI("start. osAccountId=%{public}d, credId=%{public}s", osAccountId,
        GetAnonyString(creId).c_str());
    const CredManager *credManager = GetCredManagerChecked();
    if (credManager == nullptr) {
        return ERR_DM_FAILED;
    }
    int32_t ret = credManager->deleteCredential(osAccountId, creId.c_str());
    if (ret != HC_SUCCESS) {
        LOGE("Hichain deleteCredential failed ret %{public}d.", ret);
        return ERR_DM_FAILED;
    }
    LOGI("leave.");
    return DM_OK;
}

int32_t HiChainAuthConnector::InvokeAuthCredential(const CredAuthManager *credAuthManager, int32_t osAccountId,
    int64_t authReqId, const std::string &authParams)
{
    int32_t ret = credAuthManager->authCredential(osAccountId, authReqId, authParams.c_str(),
        &deviceAuthCallback_);
    if (ret != HC_SUCCESS) {
        LOGE("failed ret %{public}d.", ret);
        return ERR_DM_FAILED;
    }
    return DM_OK;
}

int32_t HiChainAuthConnector::AuthCredential(int32_t osAccountId, int64_t authReqId, const std::string &credId,
    const std::string &pinCode)
{
    LOGI("start. osAccountId=%{public}d, credId=%{public}s", osAccountId,
        GetAnonyString(credId).c_str());
    if (credId.empty() && pinCode.empty()) {
        LOGE("credId and pinCode is empty.");
        return ERR_DM_FAILED;
    }
    const CredAuthManager *credAuthManager = GetCredAuthManagerChecked();
    if (credAuthManager == nullptr) {
        return ERR_DM_FAILED;
    }
    std::string authParams = BuildAuthCredentialParam(credId, pinCode);
    return InvokeAuthCredential(credAuthManager, osAccountId, authReqId, authParams);
}

bool HiChainAuthConnector::IsValidPinCode(const std::string &pinCode)
{
    if (static_cast<int32_t>(pinCode.size()) < MIN_PINCODE_SIZE) {
        LOGE("pinCode size is %{public}zu.", pinCode.size());
        return false;
    }
    return true;
}

int32_t HiChainAuthConnector::AuthCredentialPinCode(int32_t osAccountId, int64_t authReqId,
    const std::string &pinCode)
{
    std::string pinCodeHash = GetAnonyString(Crypto::Sha256(pinCode));
    LOGI("pinCodeHash: %{public}s", pinCodeHash.c_str());
    if (!IsValidPinCode(pinCode)) {
        return ERR_DM_FAILED;
    }
    const CredAuthManager *credAuthManager = GetCredAuthManagerChecked();
    if (credAuthManager == nullptr) {
        return ERR_DM_FAILED;
    }
    std::string authParams = BuildPinCodeAuthParam(pinCode);
    return InvokeAuthCredential(credAuthManager, osAccountId, authReqId, authParams);
}

bool HiChainAuthConnector::onTransmit(int64_t requestId, const uint8_t *data, uint32_t dataLen)
{
    LOGI("AuthDevice onTransmit, requestId %{public}" PRId64, requestId);
    if (dataLen > HICHAIN_DATA_SIZE) {
        LOGE("dataLen = %{public}u is invalid.", dataLen);
        return false;
    }
    CHECK_NULL_RETURN(data, false);
    std::shared_ptr<IDmDeviceAuthCallback> callback;
    if (!GetCallbackForNotify(requestId, callback)) {
        return false;
    }
    return callback->AuthDeviceTransmit(requestId, data, dataLen);
}

char *HiChainAuthConnector::onRequest(int64_t requestId, int operationCode, const char *reqParams)
{
    LOGI("start.");
    std::shared_ptr<IDmDeviceAuthCallback> callback;
    if (!GetCallbackForNotify(requestId, callback)) {
        return nullptr;
    }
    return callback->AuthDeviceRequest(requestId, operationCode, reqParams);
}

void HiChainAuthConnector::onFinish(int64_t requestId, int operationCode, const char *returnData)
{
    LOGI("reqId:%{public}" PRId64 ", operation:%{public}d.",
        requestId, operationCode);
    (void)returnData;
    std::shared_ptr<IDmDeviceAuthCallback> callback;
    if (!GetCallbackForNotify(requestId, callback)) {
        return;
    }
    callback->AuthDeviceFinish(requestId);
}

void HiChainAuthConnector::onError(int64_t requestId, int operationCode, int errorCode, const char *errorReturn)
{
    LOGI("reqId:%{public}" PRId64 ", operation:%{public}d, errorCode:%{public}d.",
        requestId, operationCode, errorCode);
    (void)operationCode;
    (void)errorReturn;
    std::shared_ptr<IDmDeviceAuthCallback> callback;
    if (!GetCallbackForNotify(requestId, callback)) {
        return;
    }
    callback->AuthDeviceError(requestId, MapHichainErrorCode(errorCode));
}

void HiChainAuthConnector::onSessionKeyReturned(int64_t requestId, const uint8_t *sessionKey,
    uint32_t sessionKeyLen)
{
    LOGI("start.");
    if (sessionKeyLen > HICHAIN_DATA_SIZE) {
        LOGE("sessionKeyLen = %{public}u is invalid.", sessionKeyLen);
        return;
    }
    CHECK_NULL_VOID(sessionKey);
    std::shared_ptr<IDmDeviceAuthCallback> callback;
    if (!GetCallbackForNotify(requestId, callback)) {
        return;
    }
    callback->AuthDeviceSessionKey(requestId, sessionKey, sessionKeyLen);
}

int32_t HiChainAuthConnector::ExecuteCredentialOp(int32_t operationCode, const std::string &requestParam,
    char *&returnData)
{
    int32_t ret = ProcessCredential(operationCode, requestParam.c_str(), &returnData);
    if (ret != HC_SUCCESS) {
        LOGE("Hichain ProcessCredential failed, operationCode %{public}d, ret %{public}d.",
            operationCode, ret);
        FreeJsonString(returnData);
        return ERR_DM_FAILED;
    }
    return DM_OK;
}

bool HiChainAuthConnector::GetPublicKeyFromReturnData(char *&returnData, std::string &publicKey)
{
    if (returnData == nullptr) {
        LOGE("Return data is null.");
        return false;
    }
    JsonObject jsonObject(returnData);
    FreeJsonString(returnData);
    if (jsonObject.IsDiscarded()) {
        LOGE("Decode return data jsonStr error.");
        return false;
    }
    if (!IsString(jsonObject, "publicKey")) {
        LOGI("Credential not exist.");
        return false;
    }
    publicKey = jsonObject["publicKey"].Get<std::string>();
    return true;
}

int32_t HiChainAuthConnector::GenerateCredential(std::string &localUdid, int32_t osAccountId,
    std::string &publicKey)
{
    LOGI("start.");
    std::string requestParam = BuildCredDeviceParam(osAccountId, localUdid);
    char *returnData = nullptr;
    if (ExecuteCredentialOp(CRED_OP_CREATE, requestParam, returnData) != DM_OK) {
        return ERR_DM_FAILED;
    }
    if (!GetPublicKeyFromReturnData(returnData, publicKey)) {
        return ERR_DM_FAILED;
    }
    return DM_OK;
}

bool HiChainAuthConnector::QueryCredential(std::string &localUdid, int32_t osAccountId, int32_t peerOsAccountId)
{
    LOGI("start, deviceId: %{public}s, peerOsAccountId: %{public}s",
        GetAnonyString(localUdid).c_str(), GetAnonyInt32(peerOsAccountId).c_str());
    std::string requestParam = BuildQueryCredentialParam(localUdid, osAccountId, peerOsAccountId);
    char *returnData = nullptr;
    if (ExecuteCredentialOp(CRED_OP_QUERY, requestParam, returnData) != DM_OK) {
        return false;
    }
    std::string publicKey;
    return GetPublicKeyFromReturnData(returnData, publicKey);
}

int32_t HiChainAuthConnector::GetCredential(std::string &localUdid, int32_t osAccountId, std::string &publicKey)
{
    LOGI("start");
    std::string requestParam = BuildCredDeviceParam(osAccountId, localUdid);
    char *returnData = nullptr;
    if (ExecuteCredentialOp(CRED_OP_QUERY, requestParam, returnData) != DM_OK) {
        return ERR_DM_FAILED;
    }
    if (!GetPublicKeyFromReturnData(returnData, publicKey)) {
        return ERR_DM_FAILED;
    }
    return DM_OK;
}

int32_t HiChainAuthConnector::ImportCredential(int32_t osAccountId, int32_t peerOsAccountId, std::string deviceId,
    std::string publicKey)
{
    LOGI("start, deviceId: %{public}s, peerOsAccountId: %{public}s",
        GetAnonyString(deviceId).c_str(), GetAnonyInt32(peerOsAccountId).c_str());
    std::string requestParam = BuildImportCredentialParam(osAccountId, peerOsAccountId, deviceId, publicKey);
    char *returnData = nullptr;
    int32_t ret = ExecuteCredentialOp(CRED_OP_IMPORT, requestParam, returnData);
    FreeJsonString(returnData);
    return ret;
}

int32_t HiChainAuthConnector::DeleteCredential(const std::string &deviceId, int32_t userId, int32_t peerUserId)
{
    LOGI("start, deviceId: %{public}s, peerUserId: %{public}d",
        GetAnonyString(deviceId).c_str(), peerUserId);
    std::string requestParam = BuildDeleteCredentialParam(deviceId, userId, peerUserId);
    char *returnData = nullptr;
    int32_t ret = ExecuteCredentialOp(CRED_OP_DELETE, requestParam, returnData);
    FreeJsonString(returnData);
    return ret;
}

int32_t HiChainAuthConnector::QueryAndAppendCredInfo(const CredManager *credManager, int32_t userId,
    const std::string &credId, JsonObject &resultJson)
{
    char *returnCredInfo = nullptr;
    int32_t ret = credManager->queryCredInfoByCredId(userId, credId.c_str(), &returnCredInfo);
    if (ret != DM_OK || returnCredInfo == nullptr) {
        LOGE("fail to query credential info.");
        FreeJsonString(returnCredInfo);
        return ERR_DM_FAILED;
    }
    JsonObject credInfoJson(returnCredInfo);
    FreeJsonString(returnCredInfo);
    if (credInfoJson.IsDiscarded()) {
        LOGE("credential info jsonStr error");
        return ERR_DM_FAILED;
    }
    resultJson.Insert(credId, credInfoJson);
    return DM_OK;
}

int32_t HiChainAuthConnector::AppendAllCredInfo(const CredManager *credManager, int32_t userId,
    char *credIdList, JsonObject &resultJson)
{
    JsonObject credIdListJson(credIdList);
    FreeJsonString(credIdList);
    if (credIdListJson.IsDiscarded()) {
        LOGE("credential id list to jsonStr error");
        return ERR_DM_FAILED;
    }
    for (const auto& element : credIdListJson.Items()) {
        if (!element.IsString()) {
            continue;
        }
        std::string credId = element.Get<std::string>();
        int32_t ret = QueryAndAppendCredInfo(credManager, userId, credId, resultJson);
        if (ret != DM_OK) {
            return ERR_DM_FAILED;
        }
    }
    return DM_OK;
}

int32_t HiChainAuthConnector::QueryCredentialInfo(int32_t userId, const JsonObject &queryParams,
    JsonObject &resultJson)
{
    const CredManager *credManager = GetCredManagerChecked();
    if (credManager == nullptr) {
        return ERR_DM_FAILED;
    }
    char *credIdList = nullptr;
    int32_t ret = credManager->queryCredentialByParams(userId, queryParams.Dump().c_str(), &credIdList);
    if (ret != DM_OK || credIdList == nullptr) {
        LOGE("fail to query credential id list with ret %{public}d.", ret);
        FreeJsonString(credIdList);
        return ERR_DM_FAILED;
    }
    ret = AppendAllCredInfo(credManager, userId, credIdList, resultJson);
    if (ret != DM_OK) {
        return ERR_DM_FAILED;
    }
    return DM_OK;
}

int32_t HiChainAuthConnector::QueryCredInfoByCredId(int32_t userId, const std::string &credId,
    JsonObject &resultJson)
{
    const CredManager *credManager = GetCredManagerChecked();
    if (credManager == nullptr) {
        return ERR_DM_FAILED;
    }
    return QueryAndAppendCredInfo(credManager, userId, credId, resultJson);
}

int32_t HiChainAuthConnector::UpdateAuthorizedAppList(const CredManager *credManager, const std::string &credId,
    int32_t userId, const std::vector<std::string> &appList)
{
    JsonObject jsonObj;
    jsonObj[FIELD_AUTHORIZED_APP_LIST] = appList;
    int32_t ret = credManager->updateCredInfo(userId, credId.c_str(), jsonObj.Dump().c_str());
    if (ret != DM_OK) {
        LOGE("[HICHAIN]::updateCredInfo failed, ret: %{public}d.", ret);
        return ret;
    }
    return DM_OK;
}

int32_t HiChainAuthConnector::GetAuthorizedAppList(const CredManager *credManager, const std::string &credId,
    int32_t userId, std::vector<std::string> &appList)
{
    char *returnCredInfo = nullptr;
    int32_t ret = credManager->queryCredInfoByCredId(userId, credId.c_str(), &returnCredInfo);
    if (ret != DM_OK) {
        LOGE("[HICHAIN]::QueryCredInfoByCredId failed, ret: %{public}d.", ret);
        FreeCharArray(returnCredInfo);
        return ret;
    }
    if (returnCredInfo == nullptr) {
        LOGE("[HICHAIN]::QueryCredInfoByCredId return null info.");
        return ERR_DM_FAILED;
    }
    JsonObject credInfoJson(returnCredInfo);
    FreeCharArray(returnCredInfo);
    if (credInfoJson.IsDiscarded()) {
        LOGE("QueryCredInfoByCredId credential info jsonStr error");
        return ERR_DM_FAILED;
    }
    if (credInfoJson.Contains(FIELD_AUTHORIZED_APP_LIST)) {
        credInfoJson[FIELD_AUTHORIZED_APP_LIST].Get(appList);
    }
    return DM_OK;
}

int32_t HiChainAuthConnector::AddTokensToCredential(const std::string &credId, int32_t userId,
    std::vector<std::string> &tokenIds)
{
    const CredManager *credManager = GetCredManagerChecked();
    if (credManager == nullptr) {
        return ERR_DM_FAILED;
    }
    std::vector<std::string> appList;
    int32_t ret = GetAuthorizedAppList(credManager, credId, userId, appList);
    if (ret != DM_OK) {
        return ret;
    }
    appList.insert(appList.end(), tokenIds.begin(), tokenIds.end());
    return UpdateAuthorizedAppList(credManager, credId, userId, appList);
}

int32_t HiChainAuthConnector::UpdateCredential(const std::string &credId, int32_t userId,
    std::vector<std::string> &tokenIds)
{
    const CredManager *credManager = GetCredManagerChecked();
    if (credManager == nullptr) {
        return ERR_DM_FAILED;
    }
    return UpdateAuthorizedAppList(credManager, credId, userId, tokenIds);
}
} // namespace DistributedHardware
} // namespace OHOS
