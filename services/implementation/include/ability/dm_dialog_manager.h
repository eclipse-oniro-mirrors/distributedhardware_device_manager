/*
 * Copyright (c) 2024-2025 Huawei Device Co., Ltd.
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

#ifndef OHOS_DM_DIALOG_MANAGER_H
#define OHOS_DM_DIALOG_MANAGER_H

#include <atomic>
#include <cstdint>
#include <memory>
#include <string>

#include "dm_single_instance.h"
#include "ffrt.h"
#include "refbase.h"

namespace OHOS {
class IRemoteObject;
}

namespace OHOS::DistributedHardware {
class JsonObject;
class UiModule;

class DmDialogManager {
    DM_DECLARE_SINGLE_INSTANCE_BASE(DmDialogManager);

public:
    void ShowConfirmDialog(const std::string &param);
    void ShowServiceBindConfirmDialog(const std::string &param);
    void ShowPinDialog(const std::string &param);
    void ShowPinDialogWithUserId(const std::string &param, int32_t userId);
    void ShowInputDialog(const std::string &param);
    void ShowInputDialogWithUserId(const std::string &param, int32_t userId);
    void CloseDialog();
    void Finish();

private:
    class DialogAbilityConnection;
    struct DialogSession;

    DmDialogManager();
    ~DmDialogManager();
    void ConfigLocalInfo(const JsonObject &jsonObject);
    void ResetDialogAttr();
    bool PrepareDisplayLocked(uint64_t generation);
    void DisplayLocked();
    void OnConnected(const sptr<DialogAbilityConnection> &connection, const sptr<IRemoteObject> &remote,
        int32_t result);
    void OnDisconnected(const sptr<DialogAbilityConnection> &connection);
    int32_t SendDialogRequest(const DialogSession &session, uint32_t command) const;
    void ShowWindow();
    void ClosePresentation(DialogSession &session);
    void ClearDisconnectedSession();
    void DisconnectSession();
    void ReleaseModule();

    std::atomic<uint64_t> uiGeneration_{0};
    ffrt::mutex mutex_;
    std::unique_ptr<DialogSession> session_;
    std::shared_ptr<UiModule> module_;
    std::string bundleName_;
    std::string abilityName_;
    std::string deviceName_;
    std::string targetDeviceName_;
    std::string appOperationStr_;
    std::string customDescriptionStr_;
    std::string pinCode_;
    std::string hostPkgLabel_;
    int32_t deviceType_ = -1;
    bool isProxyBind_ = false;
    bool isServiceBind_ = false;
    std::string appUserData_;
    std::string serviceUserData_;
    std::string title_;
    int32_t userId_ = -1;
};
} // namespace OHOS::DistributedHardware
#endif // OHOS_DM_DIALOG_MANAGER_H
