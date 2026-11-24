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
#include <optional>
#include <utility>

#include "ability_connect_callback_stub.h"
#include "dm_log.h"
#include "dm_ui_api.h"
#include "ffrt.h"
#include "message_parcel.h"
#include "string_ex.h"

namespace OHOS::DistributedHardware {
namespace {
constexpr char UI_LIBRARY[] = "libdm_ui.z.so";
constexpr char UI_BUNDLE[] = "com.ohos.devicemanagerui";
constexpr char CONFIRM_ABILITY[] = "com.ohos.devicemanagerui.ConfirmUIExtAbility";
constexpr char PIN_ABILITY[] = "com.ohos.devicemanagerui.PincodeUIExtAbility";
constexpr char INPUT_ABILITY[] = "com.ohos.devicemanagerui.InputUIExtAbility";
constexpr uint32_t SHOW_DIALOG = 1;
constexpr uint32_t CLOSE_DIALOG = 3;
constexpr int32_t PARCEL_PAIRS = 3;
constexpr int32_t UI_FAILURE = -1;

bool HasRequiredUiFunctions(const DmUiApi *api)
{
    return api != nullptr && api->prepare != nullptr && api->connect != nullptr &&
        api->disconnect != nullptr;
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

namespace {
struct Presentation {
    DmDialogType type;
    std::string payload;
};

const char *AbilityName(DmDialogType type)
{
    if (type == DmDialogType::PIN) {
        return PIN_ABILITY;
    }
    if (type == DmDialogType::INPUT) {
        return INPUT_ABILITY;
    }
    return CONFIRM_ABILITY;
}

} // namespace

struct DmDialogManager::DialogSession {
    int32_t userId;
    std::optional<Presentation> presentation;
    sptr<DialogAbilityConnection> connection;
    sptr<IRemoteObject> remote;
};

DmDialogManager::DmDialogManager() = default;
DmDialogManager::~DmDialogManager() = default;
DM_IMPLEMENT_SINGLE_INSTANCE(DmDialogManager);

void DmDialogManager::ShowConfirmDialog(const std::string &param)
{
    Display(uiGeneration_, DmDialogType::CONFIRM, param);
}

void DmDialogManager::ShowServiceBindConfirmDialog(const std::string &param)
{
    Display(uiGeneration_, DmDialogType::SERVICE_CONFIRM, param);
}

void DmDialogManager::ShowPinDialog(const std::string &param)
{
    const auto generation = uiGeneration_.load();
    ffrt::submit([this, generation, param]() { Display(generation, DmDialogType::PIN, param); },
        ffrt::task_attr().name("pinDialog"));
}

void DmDialogManager::ShowInputDialog(const std::string &param)
{
    Display(uiGeneration_, DmDialogType::INPUT, param);
}

void DmDialogManager::CloseDialog()
{
    std::lock_guard lock(mutex_);
    if (session_ == nullptr) {
        return;
    }
    if (session_->connection->state == DialogAbilityConnection::State::DISCONNECTED) {
        session_.reset();
        return;
    }
    ClosePresentation(*session_);
}

void DmDialogManager::Finish()
{
    std::lock_guard lock(mutex_);
    ReleaseModule();
}

void DmDialogManager::ReleaseModule()
{
    DisconnectSession();
    module_.reset();
    userId_ = -1;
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
    if (session_->presentation) {
        ShowWindow();
    }
}

void DmDialogManager::Display(uint64_t generation, DmDialogType type, const std::string &param)
{
    std::lock_guard lock(mutex_);
    if (generation != uiGeneration_) {
        return;
    }
    if (module_ == nullptr) {
        module_ = UiModule::Load();
        if (module_ == nullptr) {
            return;
        }
    }
    int32_t userId = userId_;
    std::string payload;
    auto writePayload = [](void *output, const char *data, size_t size) {
        if (output != nullptr && data != nullptr) {
            static_cast<std::string *>(output)->assign(data, size);
        }
    };
    if (module_->Api().prepare(type, param.data(), param.size(), &userId, writePayload, &payload) !=
        ERR_OK) {
        LOGE("UI prepare failed");
        return;
    }
    userId_ = userId;
    if (session_ && session_->userId == userId) {
        const auto state = session_->connection->state.load();
        if (state == DialogAbilityConnection::State::PENDING || state == DialogAbilityConnection::State::CONNECTED) {
            session_->presentation = Presentation{type, std::move(payload)};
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
    session_ = std::make_unique<DialogSession>(DialogSession{userId, Presentation{type, std::move(payload)},
        connection, nullptr});
    const sptr<AAFwk::IAbilityConnection> callback = connection;
    int32_t result = module_->Api().connect(&callback, userId);
    if (result != ERR_OK) {
        LOGE("UI connect failed result=%{public}d", result);
        session_.reset();
    }
}

int32_t DmDialogManager::SendDialogRequest(const DialogSession &session, uint32_t command)
{
    if (session.remote == nullptr) {
        return UI_FAILURE;
    }
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    if (command == SHOW_DIALOG) {
        if (!session.presentation || !data.WriteInt32(PARCEL_PAIRS) || !data.WriteString16(u"bundleName") ||
            !data.WriteString16(Str8ToStr16(UI_BUNDLE)) || !data.WriteString16(u"abilityName") ||
            !data.WriteString16(Str8ToStr16(AbilityName(session.presentation->type))) ||
            !data.WriteString16(u"parameters") || !data.WriteString16(Str8ToStr16(session.presentation->payload))) {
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
    }
}

void DmDialogManager::ClosePresentation(DialogSession &session)
{
    if (!session.presentation) {
        return;
    }
    session.presentation.reset();
    if (session.remote == nullptr) {
        return;
    }
    int32_t result = SendDialogRequest(session, CLOSE_DIALOG);
    if (result != ERR_OK) {
        LOGW("UI close failed result=%{public}d", result);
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
}

} // namespace OHOS::DistributedHardware
