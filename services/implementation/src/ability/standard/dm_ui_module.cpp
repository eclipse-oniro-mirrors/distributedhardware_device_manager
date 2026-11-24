/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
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

#include "dm_ui_api.h"

#include <string>
#include <type_traits>

#include "ability_manager_client.h"
#include "dm_anonymous.h"
#include "dm_constants.h"
#include "dm_ui_constants.h"
#include "iservice_registry.h"
#include "json_object.h"
#include "system_ability_definition.h"

namespace OHOS::DistributedHardware {
namespace {
constexpr int32_t UI_FAILURE = -1;
constexpr int32_t WINDOW_LEVEL_UPPER = 2;
constexpr int32_t WINDOW_LEVEL_DEFAULT = 1;
constexpr int32_t PROXY_DEFAULT = 11;
constexpr char USER_ID[] = "userId";

sptr<AAFwk::IAbilityManager> GetAbilityManager()
{
    // Resolve the official proxy factory without caching the proxy or registering a death recipient.
    if (AAFwk::AbilityManagerClient::GetInstance() == nullptr) {
        return nullptr;
    }
    auto samgr = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    if (samgr == nullptr) {
        return nullptr;
    }
    auto remote = samgr->GetSystemAbility(ABILITY_MGR_SERVICE_ID);
    return remote == nullptr ? nullptr : iface_cast<AAFwk::IAbilityManager>(remote);
}

template <typename T> T Read(const JsonObject &params, const char *key, T defaultValue)
{
    if constexpr (std::is_same_v<T, int32_t>) {
        return IsInt32(params, key) ? params[key].Get<int32_t>() : defaultValue;
    } else if constexpr (std::is_same_v<T, bool>) {
        return IsBool(params, key) ? params[key].Get<bool>() : defaultValue;
    } else {
        return IsString(params, key) ? params[key].Get<std::string>() : defaultValue;
    }
}

void SetConfirmParams(JsonObject &payload, const JsonObject &params, DmDialogType type, int32_t &userId)
{
    if (params.IsDiscarded()) {
        return;
    }
    payload["deviceName"] = Read(params, DmUiConstants::TAG_REQUESTER, std::string{});
    payload["appOperationStr"] = Read(params, DmUiConstants::TAG_APP_OPERATION, std::string{});
    payload["customDescriptionStr"] = Read(params, DmUiConstants::TAG_CUSTOM_DESCRIPTION, std::string{});
    payload["deviceType"] = Read(params, DmUiConstants::TAG_LOCAL_DEVICE_TYPE, -1);
    payload[DmUiConstants::TAG_HOST_PKGLABEL] = Read(params, DmUiConstants::TAG_HOST_PKGLABEL, std::string{});
    payload["isProxyBind"] = Read(params, PARAM_KEY_IS_PROXY_BIND, false);
    payload["title"] = Read(params, TITLE, std::string{});
    if (type == DmDialogType::SERVICE_CONFIRM) {
        payload["isServiceBind"] = Read(params, PARAM_KEY_IS_SERVICE_BIND, false);
        payload["serviceUserData"] = Read(params, SERVICE_USER_DATA, std::string{});
        userId = Read(params, USER_ID, userId);
        return;
    }
    payload["appUserData"] = Read(params, APP_USER_DATA, std::string{});
}

int32_t Prepare(DmDialogType type, const char *data, size_t size, int32_t *userId, WriteUiPayload write, void *output)
{
    if (data == nullptr || userId == nullptr || write == nullptr || output == nullptr) {
        return UI_FAILURE;
    }
    JsonObject payload;
    payload["ability.want.params.uiExtensionType"] = "sysDialog/common";
    payload["sysDialogZOrder"] = type == DmDialogType::INPUT ? WINDOW_LEVEL_UPPER : WINDOW_LEVEL_DEFAULT;
    payload["isProxyBind"] = false;
    payload["isServiceBind"] = false;
    payload["appUserData"] = "";
    payload["serviceUserData"] = "";
    payload["title"] = "";
    payload["pinCode"] = "";
    payload["deviceName"] = "";
    payload["appOperationStr"] = "";
    payload["customDescriptionStr"] = "";
    payload["deviceType"] = -1;
    payload["serviceType"] = "";
    payload[TAG_TARGET_DEVICE_NAME] = "";
    payload[DmUiConstants::TAG_HOST_PKGLABEL] = "";
    payload["disableUpGesture"] = 1;
    payload["metaType"] = PROXY_DEFAULT;
    const std::string params(data, size);
    switch (type) {
        case DmDialogType::CONFIRM:
        case DmDialogType::SERVICE_CONFIRM:
            SetConfirmParams(payload, JsonObject(params), type, *userId);
            break;
        case DmDialogType::PIN:
            payload["pinCode"] = params;
            break;
        case DmDialogType::INPUT:
            payload[TAG_TARGET_DEVICE_NAME] = params;
            break;
        default:
            return UI_FAILURE;
    }
    std::string serialized = payload.Dump();
    write(output, serialized.data(), serialized.size());
    return ERR_OK;
}

int32_t Connect(const void *connection, int32_t userId)
{
    if (connection == nullptr) {
        return UI_FAILURE;
    }
    const auto &callback = *static_cast<const sptr<AAFwk::IAbilityConnection> *>(connection);
    if (callback == nullptr) {
        return UI_FAILURE;
    }
    auto manager = GetAbilityManager();
    if (manager == nullptr) {
        return UI_FAILURE;
    }
    AAFwk::Want want;
    want.SetElementName("com.ohos.sceneboard", "com.ohos.sceneboard.systemdialog");
    auto connect = [&manager, &want, &callback, userId]() {
        return manager->ConnectAbilityCommon(
            want, callback, nullptr, AppExecFwk::ExtensionAbilityType::SERVICE, userId, false, 0, 0);
    };
    int32_t result = connect();
    if (result != ERR_OK) {
        want.SetElementName("com.ohos.systemui", "com.ohos.systemui.dialog");
        result = connect();
    }
    return result;
}

int32_t Disconnect(const void *connection)
{
    if (connection == nullptr) {
        return UI_FAILURE;
    }
    const auto &callback = *static_cast<const sptr<AAFwk::IAbilityConnection> *>(connection);
    if (callback == nullptr) {
        return UI_FAILURE;
    }
    auto manager = GetAbilityManager();
    if (manager == nullptr) {
        return UI_FAILURE;
    }
    return manager->DisconnectAbility(callback);
}

const DmUiApi API{Prepare, Connect, Disconnect};
} // namespace
} // namespace OHOS::DistributedHardware

extern "C" __attribute__((visibility("default"))) const OHOS::DistributedHardware::DmUiApi *DmGetUiApi()
{
    return &OHOS::DistributedHardware::API;
}
