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

#include <memory>
#include <mutex>
#include <string>

namespace OHOS::DistributedHardware {
enum class DmDialogType { CONFIRM, SERVICE_CONFIRM, PIN, INPUT };
struct DmUiBinding;

class DmDialogManager {
public:
    DmDialogManager() = default;
    ~DmDialogManager();
    void ShowConfirmDialog(const std::string &param);
    void ShowServiceBindConfirmDialog(const std::string &param);
    void ShowPinDialog(const std::string &param);
    void ShowInputDialog(const std::string &param);
    void CloseDialog(DmDialogType type);
    void Finish();

private:
    class DialogAbilityConnection;
    friend class UiHost;

    void Display(DmDialogType type, const std::string &param);
    std::mutex mutex_;
    std::shared_ptr<DmUiBinding> binding_;
};
} // namespace OHOS::DistributedHardware
#endif // OHOS_DM_DIALOG_MANAGER_H
