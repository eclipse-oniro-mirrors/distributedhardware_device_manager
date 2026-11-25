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

#include "ability_manager_client.h"
#include "iservice_registry.h"
#include "system_ability_definition.h"

namespace OHOS::DistributedHardware {
namespace {
constexpr int32_t UI_FAILURE = -1;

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

const DmUiApi API{Connect, Disconnect};
} // namespace
} // namespace OHOS::DistributedHardware

extern "C" __attribute__((visibility("default"))) const OHOS::DistributedHardware::DmUiApi *DmGetUiApi()
{
    return &OHOS::DistributedHardware::API;
}
