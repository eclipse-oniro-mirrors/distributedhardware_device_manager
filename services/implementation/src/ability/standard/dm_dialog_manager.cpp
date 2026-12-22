/*
 * Copyright (c) 2024-2026 Huawei Device Co., Ltd.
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

#include "dm_dialog_manager.h"

#include <dlfcn.h>
#include <atomic>
#include <mutex>
#include <new>
#include <utility>

#include "ability_connect_callback_stub.h"
#include "dm_anonymous.h"
#include "dm_constants.h"
#include "dm_log.h"
#include "dm_ui_api.h"
#include "dm_ui_constants.h"
#include "ffrt.h"
#include "json_object.h"
#include "message_parcel.h"
#include "string_ex.h"

namespace OHOS::DistributedHardware {
namespace {
constexpr char UI_LIBRARY[] = "libdm_ui.z.so";
constexpr char DM_UI_BUNDLE_NAME[] = "com.ohos.devicemanagerui";
constexpr char CONFIRM_ABILITY_NAME[] = "com.ohos.devicemanagerui.ConfirmUIExtAbility";
constexpr char PIN_ABILITY_NAME[] = "com.ohos.devicemanagerui.PincodeUIExtAbility";
constexpr char INPUT_ABILITY_NAME[] = "com.ohos.devicemanagerui.InputUIExtAbility";
constexpr uint32_t SHOW_DIALOG = 1;
constexpr uint32_t CLOSE_DIALOG = 3;
constexpr int32_t PARCEL_PAIRS = 3;
constexpr int32_t UI_FAILURE = -1;
constexpr int32_t WINDOW_LEVEL_UPPER = 2;
constexpr int32_t WINDOW_LEVEL_DEFAULT = 1;
constexpr int32_t PROXY_DEFAULT = 11;
constexpr char TAG_USER_ID[] = "userId";

bool HasRequiredUiFunctions(const DmUiApi *api)
{
    return api != nullptr && api->connect != nullptr && api->disconnect != nullptr;
}

} // namespace

class __attribute__((visibility("hidden"))) UiModule {
public:
    UiModule(void *handle, const DmUiApi &api) : handle_(handle), api_(api)
    {
    }
    ~UiModule()
    {
        CloseLibrary(handle_);
    }

    static std::shared_ptr<UiModule> Load()
    {
        void *handle = dlopen(UI_LIBRARY, RTLD_NOW | RTLD_LOCAL);
        if (handle == nullptr) {
            LOGE("UI_SO dlopen failed %{public}s", dlerror());
            return nullptr;
        }
        LOGI("UI_SO dlopen success");
        auto getApi = reinterpret_cast<GetDmUiApi>(dlsym(handle, DM_UI_API_SYMBOL));
        const auto *api = getApi != nullptr ? getApi() : nullptr;
        if (!HasRequiredUiFunctions(api)) {
            LOGE("UI_SO invalid function table");
            CloseLibrary(handle);
            return nullptr;
        }
        return std::make_shared<UiModule>(handle, *api);
    }

    const DmUiApi &Api() const
    {
        return api_;
    }

private:
    static void CloseLibrary(void *handle)
    {
        const int32_t result = dlclose(handle);
        LOGI("UI_SO dlclose result=%{public}d", result);
    }

    void *const handle_;
    const DmUiApi api_;
};

class __attribute__((visibility("hidden"))) DmDialogManager::DialogAbilityConnection
    : public AAFwk::AbilityConnectionStub {
public:
    enum class State { PENDING, CONNECTED, CONNECT_FAILED, DISCONNECTED };

    explicit DialogAbilityConnection(const std::shared_ptr<UiModule> &module) : pendingModule_(module)
    {
    }

    std::shared_ptr<UiModule> TakePendingModule()
    {
        return std::atomic_exchange(&pendingModule_, std::shared_ptr<UiModule>{});
    }

    void OnAbilityConnectDone(
        const AppExecFwk::ElementName &, const sptr<IRemoteObject> &remote, int32_t result) override;
    void OnAbilityDisconnectDone(const AppExecFwk::ElementName &, int32_t result) override;
    static void Disconnect(const sptr<DialogAbilityConnection> &connection, const std::shared_ptr<UiModule> &module)
    {
        if (module == nullptr || connection == nullptr || connection->state == State::DISCONNECTED) {
            return;
        }
        const sptr<AAFwk::IAbilityConnection> callback = connection;
        const int32_t result = module->Api().disconnect(&callback);
        if (result != ERR_OK) {
            LOGW("UI disconnect failed result=%{public}d", result);
        }
    }
    std::atomic<State> state{State::PENDING};

private:
    std::shared_ptr<UiModule> pendingModule_;
};

struct DmDialogManager::DialogSession {
    int32_t userId;
    bool hasPresentation;
    sptr<DialogAbilityConnection> connection;
    sptr<IRemoteObject> remote;
};

DmDialogManager::DmDialogManager() = default;
DmDialogManager::~DmDialogManager() = default;
DM_IMPLEMENT_SINGLE_INSTANCE(DmDialogManager);

void DmDialogManager::ConfigLocalInfo(const JsonObject &jsonObject)
{
    if (IsBool(jsonObject, PARAM_KEY_IS_PROXY_BIND)) {
        isProxyBind_ = jsonObject[PARAM_KEY_IS_PROXY_BIND].Get<bool>();
    }
    if (IsBool(jsonObject, PARAM_KEY_IS_SERVICE_BIND)) {
        isServiceBind_ = jsonObject[PARAM_KEY_IS_SERVICE_BIND].Get<bool>();
    }
    if (IsString(jsonObject, SERVICE_USER_DATA)) {
        serviceUserData_ = jsonObject[SERVICE_USER_DATA].Get<std::string>();
    }
    if (IsString(jsonObject, TITLE)) {
        title_ = jsonObject[TITLE].Get<std::string>();
    }
    if (IsInt32(jsonObject, TAG_USER_ID)) {
        userId_ = jsonObject[TAG_USER_ID].Get<std::int32_t>();
    }
}

void DmDialogManager::ResetDialogAttr()
{
    bundleName_.clear();
    abilityName_.clear();
    deviceName_.clear();
    appOperationStr_.clear();
    customDescriptionStr_.clear();
    deviceType_ = -1;
    hostPkgLabel_.clear();
    isProxyBind_ = false;
    isServiceBind_ = false;
    serviceUserData_.clear();
    title_.clear();
    userId_ = -1;
}

bool DmDialogManager::PrepareDisplayLocked(uint64_t generation)
{
    if (generation != uiGeneration_) {
        return false;
    }
    ClearDisconnectedSession();
    return true;
}

void DmDialogManager::ShowServiceBindConfirmDialog(const std::string &param)
{
    const auto generation = uiGeneration_.load();
    std::string deviceName = "";
    std::string appOperationStr = "";
    std::string customDescriptionStr = "";
    std::string hostPkgLabel = "";
    int32_t deviceType = -1;
    {
        std::lock_guard<ffrt::mutex> lock(mutex_);
        if (!PrepareDisplayLocked(generation)) {
            return;
        }
        ResetDialogAttr();
        JsonObject jsonObject(param);
        if (!jsonObject.IsDiscarded()) {
            if (IsString(jsonObject, DmUiConstants::TAG_REQUESTER)) {
                deviceName = jsonObject[DmUiConstants::TAG_REQUESTER].Get<std::string>();
            }
            if (IsString(jsonObject, DmUiConstants::TAG_APP_OPERATION)) {
                appOperationStr = jsonObject[DmUiConstants::TAG_APP_OPERATION].Get<std::string>();
            }
            if (IsString(jsonObject, DmUiConstants::TAG_CUSTOM_DESCRIPTION)) {
                customDescriptionStr = jsonObject[DmUiConstants::TAG_CUSTOM_DESCRIPTION].Get<std::string>();
            }
            if (IsInt32(jsonObject, DmUiConstants::TAG_LOCAL_DEVICE_TYPE)) {
                deviceType = jsonObject[DmUiConstants::TAG_LOCAL_DEVICE_TYPE].Get<std::int32_t>();
            }
            if (IsString(jsonObject, DmUiConstants::TAG_HOST_PKGLABEL)) {
                hostPkgLabel = jsonObject[DmUiConstants::TAG_HOST_PKGLABEL].Get<std::string>();
            }
            ConfigLocalInfo(jsonObject);
        }

        bundleName_ = DM_UI_BUNDLE_NAME;
        abilityName_ = CONFIRM_ABILITY_NAME;
        deviceName_ = std::move(deviceName);
        appOperationStr_ = std::move(appOperationStr);
        customDescriptionStr_ = std::move(customDescriptionStr);
        deviceType_ = deviceType;
        hostPkgLabel_ = std::move(hostPkgLabel);
        DisplayLocked();
    }
}

void DmDialogManager::ShowConfirmDialog(const std::string &param)
{
    const auto generation = uiGeneration_.load();
    {
        std::lock_guard<ffrt::mutex> lock(mutex_);
        if (!PrepareDisplayLocked(generation)) {
            return;
        }
        ResetDialogAttr();
        JsonObject jsonObject(param);
        if (!jsonObject.IsDiscarded()) {
            if (IsString(jsonObject, DmUiConstants::TAG_REQUESTER)) {
                deviceName_ = jsonObject[DmUiConstants::TAG_REQUESTER].Get<std::string>();
            }
            if (IsString(jsonObject, DmUiConstants::TAG_APP_OPERATION)) {
                appOperationStr_ = jsonObject[DmUiConstants::TAG_APP_OPERATION].Get<std::string>();
            }
            if (IsString(jsonObject, DmUiConstants::TAG_CUSTOM_DESCRIPTION)) {
                customDescriptionStr_ = jsonObject[DmUiConstants::TAG_CUSTOM_DESCRIPTION].Get<std::string>();
            }
            if (IsInt32(jsonObject, DmUiConstants::TAG_LOCAL_DEVICE_TYPE)) {
                deviceType_ = jsonObject[DmUiConstants::TAG_LOCAL_DEVICE_TYPE].Get<std::int32_t>();
            }
            if (IsString(jsonObject, DmUiConstants::TAG_HOST_PKGLABEL)) {
                hostPkgLabel_ = jsonObject[DmUiConstants::TAG_HOST_PKGLABEL].Get<std::string>();
            }
            if (IsInt32(jsonObject, TAG_USER_ID)) {
                userId_ = jsonObject[TAG_USER_ID].Get<std::int32_t>();
            }
            if (IsBool(jsonObject, PARAM_KEY_IS_PROXY_BIND)) {
                isProxyBind_ = jsonObject[PARAM_KEY_IS_PROXY_BIND].Get<bool>();
            }
            if (IsString(jsonObject, APP_USER_DATA)) {
                appUserData_ = jsonObject[APP_USER_DATA].Get<std::string>();
            }
            if (IsString(jsonObject, TITLE)) {
                title_ = jsonObject[TITLE].Get<std::string>();
            }
        }

        bundleName_ = DM_UI_BUNDLE_NAME;
        abilityName_ = CONFIRM_ABILITY_NAME;
        DisplayLocked();
    }
}

void DmDialogManager::ShowPinDialog(const std::string &param)
{
    ShowPinDialogWithUserId(param, -1);
}

void DmDialogManager::ShowPinDialogWithUserId(const std::string &param, int32_t userId)
{
    const auto generation = uiGeneration_.load();
    ffrt::submit([this, generation, param, userId]() {
        std::lock_guard lock(mutex_);
        if (!PrepareDisplayLocked(generation)) {
            return;
        }
        ResetDialogAttr();
        bundleName_ = DM_UI_BUNDLE_NAME;
        abilityName_ = PIN_ABILITY_NAME;
        pinCode_ = param;
        userId_ = userId;
        DisplayLocked();
    },
        ffrt::task_attr().name("pinDialog"));
}

void DmDialogManager::ShowInputDialog(const std::string &param)
{
    ShowInputDialogWithUserId(param, -1);
}

void DmDialogManager::ShowInputDialogWithUserId(const std::string &param, int32_t userId)
{
    const auto generation = uiGeneration_.load();
    std::lock_guard lock(mutex_);
    if (!PrepareDisplayLocked(generation)) {
        return;
    }
    ResetDialogAttr();
    targetDeviceName_ = param;
    bundleName_ = DM_UI_BUNDLE_NAME;
    abilityName_ = INPUT_ABILITY_NAME;
    userId_ = userId;
    DisplayLocked();
}

void DmDialogManager::CloseDialog()
{
    std::lock_guard lock(mutex_);
    ClearDisconnectedSession();
    if (session_) {
        ClosePresentation(*session_);
    }
}

void DmDialogManager::Finish()
{
    std::lock_guard lock(mutex_);
    ReleaseModule();
}

void DmDialogManager::ReleaseModule()
{
    DisconnectSession();
    ResetDialogAttr();
    module_.reset();
    // Requests submitted before this release must not reopen the UI module.
    ++uiGeneration_;
}

void DmDialogManager::OnConnected(const sptr<DialogAbilityConnection> &connection,
    const sptr<IRemoteObject> &remote, int32_t result)
{
    std::lock_guard lock(mutex_);
    auto pendingModule = connection->TakePendingModule();
    if (connection->state == DialogAbilityConnection::State::DISCONNECTED) {
        return;
    }
    if (!session_ || session_->connection != connection) {
        if (result == ERR_OK) {
            DialogAbilityConnection::Disconnect(connection, pendingModule);
        }
        return;
    }
    if (result != ERR_OK || remote == nullptr) {
        LOGW("UI connect callback failed result=%{public}d", result);
        if (result == ERR_OK) {
            DialogAbilityConnection::Disconnect(connection, pendingModule);
        }
        session_.reset();
        return;
    }
    session_->remote = remote;
    if (session_->hasPresentation) {
        ShowWindow();
    }
}

void DmDialogManager::OnDisconnected(const sptr<DialogAbilityConnection> &connection)
{
    std::lock_guard lock(mutex_);
    if (session_ && session_->connection == connection) {
        ClearDisconnectedSession();
    }
}

void DmDialogManager::DisplayLocked()
{
    if (module_ == nullptr) {
        module_ = UiModule::Load();
        if (module_ == nullptr) {
            return;
        }
    }
    if (session_ && session_->userId == userId_) {
        const auto state = session_->connection->state.load();
        if (state == DialogAbilityConnection::State::PENDING || state == DialogAbilityConnection::State::CONNECTED) {
            session_->hasPresentation = true;
            if (session_->remote != nullptr) {
                ShowWindow();
            }
            return;
        }
    }

    DisconnectSession();
    sptr<DialogAbilityConnection> connection(new (std::nothrow) DialogAbilityConnection(module_));
    if (connection == nullptr) {
        return;
    }
    session_ = std::make_unique<DialogSession>(DialogSession{userId_, true, connection, nullptr});
    const sptr<AAFwk::IAbilityConnection> callback = connection;
    int32_t result = module_->Api().connect(&callback, userId_);
    if (result != ERR_OK) {
        LOGE("UI connect failed result=%{public}d", result);
        session_.reset();
    }
}

int32_t DmDialogManager::SendDialogRequest(const DialogSession &session, uint32_t command) const
{
    if (session.remote == nullptr) {
        return UI_FAILURE;
    }
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    if (command == SHOW_DIALOG) {
        JsonObject param;
        param["ability.want.params.uiExtensionType"] = "sysDialog/common";
        param["sysDialogZOrder"] = abilityName_ == INPUT_ABILITY_NAME ? WINDOW_LEVEL_UPPER : WINDOW_LEVEL_DEFAULT;
        param["isProxyBind"] = isProxyBind_;
        param["isServiceBind"] = isServiceBind_;
        param["appUserData"] = appUserData_;
        param["serviceUserData"] = serviceUserData_;
        param["title"] = title_;
        param["pinCode"] = pinCode_;
        param["deviceName"] = deviceName_;
        param["appOperationStr"] = appOperationStr_;
        param["customDescriptionStr"] = customDescriptionStr_;
        param["deviceType"] = deviceType_;
        param[TAG_TARGET_DEVICE_NAME] = targetDeviceName_;
        param[DmUiConstants::TAG_HOST_PKGLABEL] = hostPkgLabel_;
        param["disableUpGesture"] = 1;
        param["metaType"] = PROXY_DEFAULT;
        if (!session.hasPresentation || !data.WriteInt32(PARCEL_PAIRS) || !data.WriteString16(u"bundleName") ||
            !data.WriteString16(Str8ToStr16(bundleName_)) || !data.WriteString16(u"abilityName") ||
            !data.WriteString16(Str8ToStr16(abilityName_)) || !data.WriteString16(u"parameters") ||
            !data.WriteString16(Str8ToStr16(param.Dump()))) {
            LOGE("UI show parcel write failed");
            return UI_FAILURE;
        }
    }
    return session.remote->SendRequest(command, data, reply, option);
}

void DmDialogManager::ShowWindow()
{
    int32_t result = SendDialogRequest(*session_, SHOW_DIALOG);
    if (result != ERR_OK) {
        LOGE("UI show failed result=%{public}d", result);
        DisconnectSession();
        ResetDialogAttr();
    }
}

void DmDialogManager::ClosePresentation(DialogSession &session)
{
    if (!session.hasPresentation) {
        return;
    }
    session.hasPresentation = false;
    if (session.remote == nullptr) {
        return;
    }
    int32_t result = SendDialogRequest(session, CLOSE_DIALOG);
    if (result != ERR_OK) {
        LOGW("UI close failed result=%{public}d", result);
    }
}

void DmDialogManager::ClearDisconnectedSession()
{
    if (session_ && session_->connection->state == DialogAbilityConnection::State::DISCONNECTED) {
        session_.reset();
        ResetDialogAttr();
    }
}

void DmDialogManager::DisconnectSession()
{
    if (!session_) {
        return;
    }
    auto closing = std::move(session_);
    if (closing->connection->state == DialogAbilityConnection::State::DISCONNECTED) {
        return;
    }
    if (closing->remote != nullptr) {
        ClosePresentation(*closing);
        DialogAbilityConnection::Disconnect(closing->connection, module_);
    }
    // A connection still being established is cleaned by its completion callback.
}

void DmDialogManager::DialogAbilityConnection::OnAbilityConnectDone(
    const AppExecFwk::ElementName &, const sptr<IRemoteObject> &remote, int32_t result)
{
    auto pending = State::PENDING;
    const auto status = result == ERR_OK && remote != nullptr ? State::CONNECTED : State::CONNECT_FAILED;
    if (!state.compare_exchange_strong(pending, status)) {
        return;
    }
    // AbilityManager may deliver a callback while ConnectAbility is still on the stack.
    ffrt::submit([connection = sptr<DialogAbilityConnection>(this), remote, result]() {
        GetInstance().OnConnected(connection, remote, result);
    });
}

void DmDialogManager::DialogAbilityConnection::OnAbilityDisconnectDone(const AppExecFwk::ElementName &, int32_t)
{
    state = State::DISCONNECTED;
    TakePendingModule();
    ffrt::submit([connection = sptr<DialogAbilityConnection>(this)]() { GetInstance().OnDisconnected(connection); });
}

} // namespace OHOS::DistributedHardware
