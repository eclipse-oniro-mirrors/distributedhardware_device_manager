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

#ifndef OHOS_DM_CREDENTIAL_MANAGER_REFACTOR_H
#define OHOS_DM_CREDENTIAL_MANAGER_REFACTOR_H

#include "device_auth.h"
#include "idevice_manager_service_listener.h"
#include "dm_timer.h"
#include "hichain_connector.h"

namespace OHOS {
namespace DistributedHardware {
typedef struct {
    int32_t credentialType {0};
    std::string credentialId;
    std::string serverPk;
    std::string pkInfoSignature;
    std::string pkInfo;
    std::string authCode;
    std::string peerDeviceId;
} CredentialData;

class DmCredentialManager final : public IDmGroupResCallback,
    public std::enable_shared_from_this<DmCredentialManager> {
public:
    DmCredentialManager(
        std::shared_ptr<HiChainConnector> hiChainConnector,
        std::shared_ptr<IDeviceManagerServiceListener> listener);
    ~DmCredentialManager();

    int32_t RegisterCredentialCallback(
        const std::string &pkgName);
    int32_t UnRegisterCredentialCallback(
        const std::string &pkgName);
    int32_t RequestCredential(const std::string &reqJsonStr,
        std::string &returnJsonStr);
    int32_t ImportCredential(const std::string &pkgName,
        const std::string &credentialInfo);
    int32_t ImportLocalCredential(
        const std::string &credentialInfo);
    int32_t ImportRemoteCredential(
        const std::string &credentialInfo);
    int32_t DeleteRemoteCredential(
        const std::string &deleteInfo);
    int32_t DeleteCredential(const std::string &pkgName,
        const std::string &deleteInfo);
    void OnGroupResult(int64_t requestId, int32_t action,
        const std::string &resultInfo);
    int32_t ImportRemoteCredentialExt(
        const std::string &credentialInfo);
    void OnGroupResultExt(int32_t action,
        const std::string &resultInfo);
    void HandleCredentialAuthStatus(
        const std::string &deviceList,
        uint16_t deviceTypeId, int32_t errcode);

private:
    int32_t GetCredentialData(const std::string &credentialInfo,
        const CredentialData &inputCreData,
        JsonObject &jsonOutObj);
    int32_t GetAddDeviceList(const JsonObject &jsonObject,
        JsonObject &jsonDeviceList);
    int32_t ConvertAuthType(int32_t authType);
    int32_t ResolveGroupTypeAndUserId(
        const JsonObject &jsonObj,
        int32_t &groupType, std::string &userId);
    bool IsPkgNameRegistered(const std::string &pkgName);

private:
    std::shared_ptr<HiChainConnector>
        hiChainConnector_ {nullptr};
    std::shared_ptr<IDeviceManagerServiceListener>
        listener_ {nullptr};
    std::vector<std::string> credentialVec_;
    int64_t requestId_ = 0;
    std::mutex locks_;
    ProcessInfo processInfo_;
};
} // namespace DistributedHardware
} // namespace OHOS
#endif // OHOS_DM_CREDENTIAL_MANAGER_REFACTOR_H
