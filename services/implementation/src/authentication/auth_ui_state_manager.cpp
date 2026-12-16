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

#include "auth_ui_state_manager.h"
#include "dm_anonymous.h"
#include "dm_dialog_client.h"
#include "dm_ui_api.h"
#include "dm_log.h"
#include "json_object.h"
#include "multiple_user_connector.h"
namespace OHOS {
namespace DistributedHardware {
constexpr const char* UI_STATE_MSG = "uiStateMsg";
constexpr const char* DM_UI_PKG_NAME_PREFIX = "com.ohos.devicemanagerui";
AuthUiStateManager::AuthUiStateManager(std::shared_ptr<IDeviceManagerServiceListener> listener) : listener_(listener)
{
    LOGI("constructor");
}

void AuthUiStateManager::RegisterUiStateCallback(const std::string pkgName)
{
    int32_t userId = -1;
    MultipleUserConnector::GetCallerUserId(userId);
    ProcessInfo processInfo;
    processInfo.userId = userId;
    processInfo.pkgName = pkgName;
    MultipleUserConnector::GetCallingTokenId(processInfo.tokenId);
    std::lock_guard<ffrt::mutex> lock(pkgSetMutex_);
    pkgSet_.emplace(processInfo);
}

void AuthUiStateManager::UnRegisterUiStateCallback(const std::string pkgName)
{
    int32_t userId = -1;
    MultipleUserConnector::GetCallerUserId(userId);
    ProcessInfo processInfo;
    processInfo.userId = userId;
    processInfo.pkgName = pkgName;
    MultipleUserConnector::GetCallingTokenId(processInfo.tokenId);
    std::lock_guard<ffrt::mutex> lock(pkgSetMutex_);
    if (pkgSet_.find(processInfo) == pkgSet_.end()) {
        LOGE("AuthUiStateManager UnRegisterUiStateCallback processInfo is not exist.");
        return;
    }
    pkgSet_.erase(processInfo);
}

void AuthUiStateManager::UpdateUiState(const DmUiStateMsg msg)
{
    if (listener_ == nullptr) {
        LOGE("listener is null.");
        return;
    }
    JsonObject jsonObj;
    jsonObj[UI_STATE_MSG] = msg;
    std::string paramJson = jsonObj.Dump();
    std::lock_guard<ffrt::mutex> lock(pkgSetMutex_);
    if (pkgSet_.empty()) {
        LOGW("pkgSet_ is empty");
        if (msg == MSG_CANCEL_CONFIRM_SHOW || msg == MSG_CANCEL_PIN_CODE_INPUT || msg == MSG_CANCEL_PIN_CODE_SHOW) {
            LOGW("cancel confirm or input pin code dialog");
            DmDialogClient::GetInstance().CloseDialog();
            return;
        }
        return;
    }
    for (auto item : pkgSet_) {
        listener_->OnUiCall(item, paramJson);
    }
    if (msg == MSG_CANCEL_CONFIRM_SHOW) {
        // Preserve the UI notification above and release only the matching native session.
        DmDialogClient::GetInstance().ReleaseSession(DM_UI_CONFIRM);
    } else if (msg == MSG_CANCEL_PIN_CODE_SHOW) {
        DmDialogClient::GetInstance().ReleaseSession(DM_UI_PIN);
    } else if (msg == MSG_CANCEL_PIN_CODE_INPUT) {
        DmDialogClient::GetInstance().ReleaseSession(DM_UI_INPUT);
    }
    LOGI("complete.");
}

void AuthUiStateManager::UpdateUiStateToUiDialog(const DmUiStateMsg msg)
{
    if (listener_ == nullptr) {
        LOGE("listener is null.");
        return;
    }
    JsonObject jsonObj;
    jsonObj[UI_STATE_MSG] = msg;
    std::string paramJson = jsonObj.Dump();
    {
        std::lock_guard<ffrt::mutex> lock(pkgSetMutex_);
        for (auto item : pkgSet_) {
            if (item.pkgName.rfind(DM_UI_PKG_NAME_PREFIX, 0) != 0) {
                continue;
            }
            listener_->OnUiCall(item, paramJson);
        }
    }
    if (msg == MSG_CANCEL_PIN_CODE_SHOW) {
        DmDialogClient::GetInstance().ReleaseSession(DM_UI_PIN);
    }
    LOGI("complete.");
}

void AuthUiStateManager::UpdateUiStateToApp(const std::string &pkgName, const DmUiStateMsg msg)
{
    if (listener_ == nullptr) {
        LOGE("listener is null.");
        return;
    }
    if (pkgName.empty()) {
        LOGE("pkgName is empty.");
        return;
    }
    JsonObject jsonObj;
    jsonObj[UI_STATE_MSG] = msg;
    std::string paramJson = jsonObj.Dump();
    listener_->OnUiCallByPkgName(pkgName, paramJson);
    LOGI("complete.");
}
} // namespace DistributedHardware
} // namespace OHOS
